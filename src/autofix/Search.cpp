// autofix/Search.cpp -- `reverseme autofix`: change a function's C until MSVC compiles it to the original's bytes.
//
// For each function: recompile its C (recomp1 --lines), take the first piece of the aligned diff that is still wrong, make every
// known edit of the C lines behind it (Variants.cpp), compile them all in batches, keep the best one that makes real progress, and
// repeat -- single edits first, then pairs of those that compiled without harm -- until the function matches or every edit for every
// piece has been tried. A normal search wants more of the original's instructions and nothing that matched made worse, each step still
// behaving like the original; a quick one goes by matching bytes and checks behaviour once, on the result; a review search stops at
// the first C that behaves like the original.
#include "autofix/Tree.h"
#include "autofix/Autofix.h"
#include "sdk/RefBuildIo.h"
#include <atomic>
#include <chrono>
#include <cmath>
#include <csignal>
#include <fstream>
#include <map>
#include <sstream>
#include <thread>
#include <tuple>
#ifdef _WIN32
#include "compat/win/rm_win_posix.h"
#include "compat/win/rm_win_extra.h"
#else
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace autofix {
namespace {

using VA = unsigned long long;
using Clock = std::chrono::steady_clock;

struct Options {
    int maxInsns = 200, limit = 0, jobs = 1, pairPool = 24, maxPairs = 200, budget = 600; double minSim = 0.9;
    bool pairs = true, behave = true, quick = false, review = false, resume = false, list = false;
    fs::path rows, outDir, vasFile; std::vector<VA> vas;
};

std::mutex g_out;
void Say(const Str& s) {
    Str o = s; for (char& c : o) if ((unsigned char)c >= 0x80) c = '?';   // (readers of the log want text)
    std::lock_guard<std::mutex> l(g_out); fwrite(o.data(), 1, o.size(), stdout); fputc('\n', stdout); fflush(stdout);
}
Str Ascii(const Json& v) { Str o; for (char c : rmjson::Dump(v)) if ((unsigned char)c < 0x80) o += c; else o += F("\\u%04x", (unsigned char)c); return o; }

bool Done(const Str& verdict) { return verdict == "exact" || verdict == "exact_reloc"; }

// What recomp1 says of one version of the C.
struct Result {
    bool ok = false;                                          // it answered
    Str verdict, error; int edits = 0; long long bytes = 0; bool hasBytes = false;
    std::vector<Hunk> hunks; std::set<Str> miss; std::multiset<Str> extra; Json score;
    bool done() const { return Done(verdict); }
    bool compiled() const { return ok && verdict != "compile-error"; }
};
Result Parse(const Json& j) {
    Result r; r.ok = true; r.verdict = j["verdict"].str(); r.error = j["error"].str(); r.edits = (int)j["edits"].num(); r.hasBytes = j.has("matching_bytes"); r.bytes = (long long)j["matching_bytes"].num();
    for (auto& h : j["hunks"].a) r.hunks.push_back({ (int)h["lo"].num(), (int)h["hi"].num(), (int)h["edits"].num(), h["listing"].str() });
    for (auto& x : j["miss"].a) r.miss.insert(rmjson::Dump(x));
    for (auto& x : j["extra"].a) r.extra.insert(rmjson::Dump(x));
    rmjson::Object s; for (auto k : { "verdict", "edits", "matching_bytes", "score" }) if (j.has(k)) s[k] = j[k];
    r.score = Json(s); return r;
}

// A warm `recomp1 <module> --serve` (one per worker): the module and the original's callee analysis stay loaded, so a behaviour check
// after the first costs a fraction of a second.
class Server {
    static std::mutex& gate() { static std::mutex m; return m; }
    static std::set<Server*>& live() { static std::set<Server*> s; return s; }
    int to = -1, from = -1; Str buf;
#ifdef _WIN32
    rmwin::Child ch;
#else
    pid_t pid = -1;
#endif
    void killIt() {
#ifdef _WIN32
        rmwin::KillChild(ch);
#else
        if (pid > 0) kill(pid, SIGKILL);
#endif
    }
public:
    bool running() const { return to >= 0; }
    bool start(const Lines& cmd) {
        std::lock_guard<std::mutex> l(gate());                // (no other worker's pipe ends may leak into this child)
#ifdef _WIN32
        if (!rmwin::SpawnPiped(cmd, ch, true)) return false;
        to = ch.to; from = ch.from;
#else
        int a[2], b[2]; if (pipe(a)) return false;
        if (pipe(b)) { close(a[0]); close(a[1]); return false; }
        for (int f : { a[0], a[1], b[0], b[1] }) fcntl(f, F_SETFD, FD_CLOEXEC);
        std::vector<char*> argv; for (auto& x : cmd) argv.push_back(const_cast<char*>(x.c_str())); argv.push_back(nullptr);
        pid = fork();
        if (pid == 0) {
            signal(SIGPIPE, SIG_DFL); dup2(a[0], 0); dup2(b[1], 1); if (int n = open("/dev/null", O_WRONLY); n >= 0) dup2(n, 2);
            execv(argv[0], argv.data()); _exit(127);
        }
        close(a[0]); close(b[1]); if (pid < 0) { close(a[1]); close(b[0]); return false; }
        to = a[1]; from = b[0];
#endif
        live().insert(this); return true;
    }
    void stop() {
        std::lock_guard<std::mutex> l(gate()); if (to < 0) return;
        live().erase(this); killIt();
#ifdef _WIN32
        bool crashed; rmwin::WaitChild(ch, crashed); rmwin::CloseChild(ch);
#else
        close(to); close(from); waitpid(pid, nullptr, 0); pid = -1;
#endif
        to = from = -1; buf.clear();
    }
    static void stopAll() { std::lock_guard<std::mutex> l(gate()); for (auto s : live()) s->killIt(); }
    // the lines up to the one that closes an answer; false: the server stopped
    bool answer(Str& out) {
        out.clear();
        for (;;) {
            for (size_t e; (e = buf.find('\n')) != Str::npos;) { Str l = buf.substr(0, e + 1); buf.erase(0, e + 1); if (l[0] == '\x1e') return true; out += l; }
            char b[65536]; auto n = read(from, b, sizeof b); if (n <= 0) return false; buf.append(b, (size_t)n);
        }
    }
    bool send(const Str& s) { for (size_t p = 0; p < s.size();) { auto n = write(to, s.data() + p, (unsigned)(s.size() - p)); if (n <= 0) return false; p += (size_t)n; } return true; }
    ~Server() { stop(); }
};

class Worker {
    const Tree& t; const Options& o; const Str& exe; Server srv; fs::path tmp; int requests = 0;

    // stdout and error text of one recomp1 request: the warm server, or a run of its own when that cannot answer
    std::pair<Str, Str> request(const Lines& args) {
        Str out, err;
        if (std::none_of(args.begin(), args.end(), [](const Str& x) { return Has(x, "\t") || Has(x, "\n"); })) {
            bool up = srv.running() || (srv.start(t.with({ exe, "recomp1", t.module, "--serve" })) && srv.answer(out));
            if (up && srv.send(Join(args, "\t") + "\n") && srv.answer(out)) { if (Has(out, "{")) return { out, "" }; } else srv.stop();
        }
        Lines argv = { exe, "recomp1", t.module }; argv.insert(argv.end(), args.begin(), args.end());
        refbuild::RunCapture(t.with(argv), "", {}, out, err); return { out, err };
    }
    // a request's files, gone when it is answered
    struct Files {
        fs::path dir; int n = 0;
        explicit Files(const fs::path& d) : dir(d) { fs::create_directories(dir); }
        ~Files() { std::error_code e; fs::remove_all(dir, e); }
        Str put(const Str& text) { fs::path p = dir / F("c%d.c", n++); std::ofstream(p, std::ios::binary) << text; return p.string(); }
    };
public:
    Worker(const Tree& t_, const Options& o_, const Str& exe_, int id) : t(t_), o(o_), exe(exe_) {
        tmp = fs::temp_directory_path() / F("rm_autofix_%ld_%d", (long)getpid(), id);
    }
    ~Worker() { std::error_code e; fs::remove_all(tmp, e); }

    // Every version compiled and compared; throws when recomp1 says nothing at all.
    std::vector<Result> compile(VA va, const Lines& texts) {
        std::vector<Result> out(texts.size());
        for (size_t a = 0; a < texts.size(); a += 48) {
            const size_t n = std::min<size_t>(48, texts.size() - a); Files files(tmp / std::to_string(requests++));
            Lines args = { t.dir.string(), F("0x%llX", va), "--json", "--lines" };
            for (size_t k = 0; k < n; ++k) { args.push_back("--cand"); args.push_back(files.put(texts[a + k])); }
            auto [text, err] = request(args); bool any = false;
            for (auto& l : Split(text)) { Json j; Str e; if (!Starts(l, "{") || !rmjson::Parse(l, j, e)) continue; size_t c = (size_t)j["cand"].num(-1); if (c < n) out[a + c] = Parse(j), any = true; }
            if (!any) { Str s = Strip(err); throw std::runtime_error("recomp1 failed: " + s.substr(s.size() > 400 ? s.size() - 400 : 0)); }
        }
        return out;
    }
    // ok / partial / differs / uncheckable (seconds the first time: the original's side is settled once per server)
    Str behave(VA va, const Str& text) {
        Files files(tmp / std::to_string(requests++)); auto [out, err] = request({ t.dir.string(), F("0x%llX", va), "--json", "--behave", "--cand", files.put(text) });
        for (auto& l : Split(out)) { Json j; Str e; if (Starts(l, "{") && rmjson::Parse(l, j, e)) return j["behave"].str("uncheckable"); }
        return "uncheckable";
    }
    Json fix(VA va, const Str& behaved);
};

// How many of the original's instructions this result gets wrong that the base got right, and new extra ones.
int Regress(const Result& j, const Result& base) {
    int n = 0; for (auto& x : j.miss) n += !base.miss.count(x);
    for (auto i = j.extra.begin(); i != j.extra.end(); i = j.extra.upper_bound(*i)) n += std::max(0, (int)j.extra.count(*i) - (int)base.extra.count(*i));
    return n;
}
// More of the original's instructions, or only fewer extra ones -- and then without deleting C statements (deleting the code that
// compiles wrong is not fixing it).
bool Progress(const Result& j, const Result& base, const Str& now, const Str& was) {
    if (j.done()) return true;
    if (Regress(j, base)) return false;
    if (j.miss.size() < base.miss.size()) return true;        // (a subset: nothing regressed)
    auto statements = [](const Str& t) { size_t p = t.find("\n{\n"); return p == Str::npos ? 0 : std::count(t.begin() + (long)p, t.end(), ';'); };
    return j.miss.size() == base.miss.size() && j.extra.size() < base.extra.size() && statements(now) >= statements(was);
}

struct Cand { Variant v; Str text; Result r; };
struct State { Str text; Result r; size_t steps; };

Json Worker::fix(VA va, const Str& behavedIn) {
    static const Re named("(?:__fastcall|__cdecl|__stdcall)\\s+([A-Za-z_]\\w*)\\s*\\("), any("\\b([A-Za-z_]\\w*)\\s*\\(");
    const auto t0 = Clock::now(); auto seconds = [&] { return std::chrono::duration<double>(Clock::now() - t0).count(); };
    const Externs ext = t.externs(va); const Str original = t.region(va); Str text = original, own; Match m;
    if (named.search(text, m)) own = m[1]; else { Str sig = Split(text.substr(0, text.find("\n{\n"))).back(); if (any.search(sig, m)) own = m[1]; }
    Result base = compile(va, { text })[0];
    rmjson::Object rec; rmjson::Array steps; int compiled = 0; const bool quick = o.quick, review = o.review;
    rec["va"] = F("0x%llX", va); rec["name"] = own; rec["key"] = t.key(text); Json start = base.score, best;
    auto say = [&](const Str& s) { Say(F("0x%llX ", va) + s); };
    auto finish = [&] { rec["start"] = start; rec["best"] = best; rec["steps"] = steps; rec["compiled"] = compiled; return Json(rec); };
    if (!base.compiled()) { rec["compile_error"] = base.error.substr(0, 400); say("its C does not compile: " + base.error.substr(0, 400)); }
    if (base.done() || !base.compiled()) { best = start; return finish(); }
    if (!base.hasBytes) throw std::runtime_error("recomp1 reports no matching_bytes");
    say(own + ": " + base.verdict + F(", %d edits in %zu pieces", base.edits, base.hunks.size()));

    std::map<Str, Str> seen; auto behaves = [&](const Str& x) { auto i = seen.find(x); return i != seen.end() ? i->second : seen[x] = behave(va, x); };
    Str baseline, accepted; int probes = 24;
    // may this version replace the C as far as behaviour goes? (a quick search asks once, at the end)
    auto acceptable = [&](const Str& x, const Result& r) {
        if (r.done() || quick || !o.behave) { accepted.clear(); return true; }
        if (baseline.empty()) { baseline = behave(va, original); say("  baseline behavior: " + baseline); }
        if (baseline != "ok" && baseline != "partial") return true;
        const Str v = behave(va, x); if (v != "ok" && v != "partial") return false;
        accepted = v; return true;
    };
    auto rank = [&](const Result& r) { return std::tuple<bool, long long, int>(!r.done(), quick ? -r.bytes : r.edits, r.edits); };
    auto closer = [&](const Result& r) { return quick ? r.bytes > base.bytes : r.edits < base.edits; };
    // a review search is after one thing: C that does what the original does. The first version shown to is the result, however far its
    // bytes are, and a function that already does (the check has improved since) needs no search at all
    auto settled = [&] { return review && (base.verdict == "regs_only" || behaves(text) == "ok"); };
    Str behaved = behavedIn;
    if (review) {
        rec["review"] = rec["quick"] = true; behaved = base.verdict == "regs_only" ? "ok" : behaves(text); start.o["behavior"] = behaved;
        if (behaved == "ok") { best = start; rec["seconds"] = std::nearbyint(seconds()); say("  it already behaves the same"); return finish(); }
    }
    std::vector<State> trail = { { text, base, 0 } };         // every state the search moved to, for the check at the end of a quick search
    auto step = [&](const Hunk* piece, const Str& by, const Str& family, const Str& x, const Result& r, size_t tried) {
        rmjson::Object s; s["by"] = by; s["family"] = family; s["tried"] = (double)tried; s["edits"] = rmjson::Array{ base.edits, r.edits };
        s["piece"] = piece ? Json(rmjson::Array{ piece->lo, piece->hi }) : Json(); steps.push_back(Json(s));
        text = x; base = r; trail.push_back({ text, base, steps.size() });
    };

    // loops cl would count first: a wrong optimisation goal can look better than such a loop does
    { std::vector<Variant> v; LoopBound(text, text, v); Str x = text; for (auto& e : v) x = e.edit(x);
      if (x != text) { Result r = compile(va, { x })[0]; ++compiled; if (r.compiled() && (r.done() || (r.bytes > base.bytes && r.edits < base.edits)) && acceptable(x, r)) { say("  " + v.back().what + F(": %d edits", r.edits)); step(nullptr, v.back().what, "loop", x, r, 1); } } }
    // the optimisation goal first: under the wrong one no change of the C can match. One image mixes both: every static library keeps
    // the flags it was built with, and a function built for speed repeats its epilogue, unrolls and aligns
    if (Str x = t.speedDefault ? PreferSize(text) : PreferSpeed(text); x != text) {
        Result r = compile(va, { x })[0]; ++compiled; const Str by = t.speedDefault ? "built for size" : "built for speed";
        if (r.compiled() && (r.done() || closer(r)) && acceptable(x, r)) { say("  " + by + F(": %d edits", r.edits)); step(nullptr, by, "flags", x, r, 1); }
    }
    // every subset (up to 3) of the whole-function restructures, kept on a lower total and the same behaviour
    auto global = [&] {
        std::vector<Variant> g; WholeFunction(text, g); IfElse(text, 1, (int)Split(text).size(), g); const int n = (int)g.size();
        std::vector<Cand> c; auto full = [&] { return (int)c.size() >= o.maxPairs; };
        auto add = [&](std::initializer_list<int> ks) {
            Str x = text, by; try { for (int k : ks) x = g[k].edit(x), by += (by.empty() ? "" : " + ") + g[k].what; } catch (std::exception&) { return; }
            if (x != text) c.push_back({ { "global", by, {} }, x, {} });
        };
        for (int a = 0; a < n && !full(); ++a) add({ a });
        for (int a = 0; a < n && !full(); ++a) for (int b = a + 1; b < n && !full(); ++b) add({ a, b });
        for (int a = 0; a < n && !full(); ++a) for (int b = a + 1; b < n && !full(); ++b) for (int d = b + 1; d < n && !full(); ++d) add({ a, b, d });
        Lines xs; for (auto& x : c) xs.push_back(x.text);
        auto rs = compile(va, xs); compiled += (int)c.size(); std::vector<Cand*> ok;
        for (size_t k = 0; k < c.size(); ++k) { c[k].r = rs[k]; if (rs[k].compiled() && (rs[k].done() || closer(rs[k]))) ok.push_back(&c[k]); }
        std::stable_sort(ok.begin(), ok.end(), [&](auto a, auto b) { return rank(a->r) < rank(b->r); });
        for (size_t k = 0; k < ok.size() && k < 4; ++k) if (acceptable(ok[k]->text, ok[k]->r)) {
            say("  whole function: " + ok[k]->v.what + F(" -> %d edits (%zu tried)", ok[k]->r.edits, c.size()));
            step(nullptr, ok[k]->v.what, "global", ok[k]->text, ok[k]->r, c.size()); return true;
        }
        return false;
    };
    for (int k = 0; k < 6; ++k) if (!global() || base.done() || settled()) break;

    auto pick = [&](std::vector<Cand>& c) -> const Cand* {
        std::vector<const Cand*> ok;
        for (auto& x : c) {
            if (!x.r.compiled()) continue;
            if (quick) { if (x.r.done() || closer(x.r)) ok.push_back(&x); continue; }
            const int r = Regress(x.r, base);                 // (a big net win counts too: the total drops by at least twice what it breaks)
            if (Progress(x.r, base, x.text, text) || (r && x.r.edits <= base.edits - std::max(4, 2 * r))) ok.push_back(&x);
        }
        std::stable_sort(ok.begin(), ok.end(), [&](auto a, auto b) { return rank(a->r) < rank(b->r); });
        for (size_t k = 0; k < ok.size() && k < 4; ++k) if (acceptable(ok[k]->text, ok[k]->r)) return ok[k];
        return nullptr;
    };
    auto tryAll = [&](std::vector<Cand>& c) { Lines xs; for (auto& x : c) xs.push_back(x.text); auto rs = compile(va, xs); compiled += (int)c.size(); for (size_t k = 0; k < c.size(); ++k) c[k].r = rs[k]; };
    std::set<Str> skipped; bool movedSince = false;
    while (!base.done() && !settled()) {
        if (seconds() > o.budget) { say(F("  budget of %ds spent", o.budget)); rec["budget"] = true; break; }
        const Hunk* first = nullptr; for (auto& h : base.hunks) if (!skipped.count(h.listing)) { first = &h; break; }
        if (!first && !skipped.empty() && movedSince && base.edits <= 6) { skipped.clear(); movedSince = false; continue; }   // nearly there: what could not be helped before may be now
        if (!first) break;
        const Hunk h = *first; std::vector<Variant> vs; Variants(text, h, ext, own, vs); std::vector<Cand> singles, pairs;
        for (auto& v : vs) { Str x; try { x = v.edit(text); } catch (std::exception&) {} if (!x.empty() && x != text) singles.push_back({ v, x, {} }); }
        tryAll(singles); size_t tried = singles.size(); const Cand* won = pick(singles);
        if (review && !won) {                                 // nothing brings the bytes closer: does one of the nearest ones do the right thing all the same?
            std::vector<const Cand*> near; for (auto& c : singles) if (c.r.compiled() && !Harmless(c.v.family) && !(c.r.bytes == base.bytes && c.r.edits == base.edits && c.r.hunks == base.hunks)) near.push_back(&c);
            std::stable_sort(near.begin(), near.end(), [&](auto a, auto b) { return rank(a->r) < rank(b->r); });
            for (size_t k = 0; k < near.size() && k < 6 && probes > 0 && !won; ++k) { --probes; if (behaves(near[k]->text) == "ok") won = near[k]; }
        }
        if (!won && o.pairs) {                                // pairs of edits that compiled without making anything worse
            std::vector<const Cand*> n; for (auto& c : singles) if (c.r.compiled() && (quick ? c.r.bytes >= base.bytes : !Regress(c.r, base))) n.push_back(&c);
            std::stable_sort(n.begin(), n.end(), [&](auto a, auto b) { return rank(a->r) < rank(b->r); });
            if ((int)n.size() > o.pairPool) n.resize((size_t)o.pairPool);
            for (size_t a = 0; a < n.size(); ++a) for (size_t b = a + 1; b < n.size() && (int)pairs.size() < o.maxPairs; ++b) {
                if (n[a]->v.family == "ret" && n[b]->v.family == "ret") continue;
                Str x; try { x = n[b]->v.edit(n[a]->text); } catch (std::exception&) {}
                if (!x.empty() && x != n[a]->text && x != text) pairs.push_back({ { n[a]->v.family + "+" + n[b]->v.family, n[a]->v.what + " + " + n[b]->v.what, {} }, x, {} });
            }
            tryAll(pairs); tried += pairs.size(); won = pick(pairs);
        }
        if (!won) { skipped.insert(h.listing); say(F("  piece L%d-%d: nothing of %zu variants helped", h.lo, h.hi, tried)); continue; }
        say(F("  piece L%d-%d: ", h.lo, h.hi) + won->v.what + F(" -> %d edits (%zu tried)", won->r.edits, tried));
        step(&h, won->v.what, won->v.family, won->text, won->r, tried); movedSince = true;
        if (!base.done() && !settled()) global();
    }

    // Before the result may replace the C, it must behave at least as well as the C it replaces: step back to the last state that does
    // (a byte-exact one needs no check)
    if (o.behave && text != original && !base.done()) {
        if (BehaveRank(behaved) < 0) behaved = behaves(original);
        text = original; base = trail[0].r; int unsafe = 0;
        for (size_t k = trail.size(); --k > 0;) {
            const State& s = trail[k]; const Str v = behaves(s.text);
            // (a registers-only difference counts as right by itself: what replaces it must be proven, not just partly run)
            const Str need = trail[0].r.verdict == "regs_only" && s.r.verdict != "regs_only" ? "ok" : behaved;
            const bool proven = v == "ok" || std::all_of(steps.begin(), steps.begin() + (long)s.steps, [](const Json& x) { return Harmless(x["family"].str()); });
            if (std::max(0, BehaveRank(v)) >= BehaveRank(need) && proven) { text = s.text; base = s.r; accepted = v; break; }
            ++unsafe;
        }
        if (unsafe) rec["unsafe"] = unsafe;
        if (text == original) say("  the byte gains changed what it does: kept the original C");
    }
    best = base.score;
    if (text != original) {
        auto apart = Isolate(t, original, text, own, t.sourceOf(va)); Str why;
        if (!apart) why = "a file-private function keeps its signature";
        else if (*apart != text) { Result r = compile(va, { *apart })[0]; if (r.ok && rank(r) == rank(base)) text = *apart; else why = r.error.empty() ? "different code" : r.error; }
        if (!why.empty()) { text = original; best = start; rec["isolate"] = why; }
    }
    rec["result_key"] = t.key(text); if (!accepted.empty()) best.o["behavior"] = accepted;
    rec["quick"] = quick; const double took = std::nearbyint(seconds()); rec["seconds"] = took;
    fs::create_directories(o.outDir); const fs::path out = o.outDir / F("%llX.c", va);
    if (!quick || text != original) WriteFile(out, text);
    else if (auto earlier = ReadText(out)) {                  // no result of this run; when it is the C now in place, <VA>.applied.c goes on saying whose edit that is
        if (Strip(SplitRegion(*earlier).definition) == Strip(SplitRegion(original).definition)) MoveOver(out, o.outDir / F("%llX.applied.c", va)); else fs::remove(out);
    }
    // what the search started from: whoever applies the result can tell that nobody edited the function meanwhile
    WriteFile(o.outDir / F("%llX.start.c", va), original);
    say("DONE " + start["verdict"].str() + F("/%d -> ", (int)start["edits"].num()) + base.verdict + F("/%d, %d compiled, %ds", base.edits, compiled, (int)took));
    return finish();
}

// Build the whole tree once under the other optimisation goal and compare it (seconds, against hours of one-function compiles): which
// functions that alone fixes, and how close the others get. Empty when the build fails.
std::map<VA, Json> Sweep(const Tree& t, const Options& o, const Str& exe) {
    const fs::path work = t.dir / "build" / "sweep", rows = work / "rows.json"; Lines f = t.cflags; std::map<VA, Json> out;
    for (auto& x : f) x = x == "/O1" ? "/O2" : x == "/O2" ? "/O1" : x;
    if (f == t.cflags) return out;
    Say(Str("Trying ") + (t.speedDefault ? "/O1" : "/O2") + " on the whole module"); fs::create_directories(work);
    for (auto& cmd : { Lines{ exe, "msvcbuild", t.dir.string(), work.string(), "--jobs", std::to_string(std::max(o.jobs, 4)), "--flags", Join(f, " ") }, t.with({ exe, "bytecmp", t.module, t.dir.string(), (work / "obj").string(), "--rows", rows.string() }) }) {
        Str a, b; if (refbuild::RunCapture(cmd, "", {}, a, b)) { Say("  sweep skipped: " + Split(Strip(b)).back().substr(0, 200)); return {}; }
    }
    const Json all = ReadJson(rows); for (auto& r : all.a) out[(VA)r["va"].num()] = r;
    return out;
}

// Functions no source line stands for: C++ cleanup and catch code cut out of its function (from the unwind data).
std::set<VA> CompilerMade(const Tree& t, const Str& exe) {
    std::set<VA> out; Str a, b; if (!t.hasBase) return out;
    refbuild::RunCapture(t.with({ exe, "sdk", "funclets", t.module, "--csv" }), "", {}, a, b);
    for (auto& l : Split(a)) if (Starts(l, "0x")) out.insert(t.base + strtoull(l.c_str(), nullptr, 16));
    return out;
}

std::vector<VA> Queue(const Tree& t, Options& o, const Str& exe, std::map<VA, Str>& behaved) {
    std::set<VA> library, undone, queue; std::vector<VA> vas = o.vas, listed; std::map<VA, Json> rows;
    // functions whose published source already gives the original's bytes: nothing left to search
    for (auto& l : Split(ReadText(t.dir / "library" / "matches.jsonl").value_or(""))) { Json m; Str e; if (rmjson::Parse(l, m, e) && m["exact"].boolean()) library.insert(strtoull(m["va"].str().c_str(), nullptr, 16)); }
    if (!o.vasFile.empty()) { auto s = ReadText(o.vasFile); if (!s) throw std::runtime_error("cannot read " + o.vasFile.string()); std::istringstream in(*s); for (Str v; in >> v;) listed.push_back(strtoull(v.c_str(), nullptr, 0)); queue.insert(listed.begin(), listed.end()); }
    if (!o.rows.empty()) {
        const Json all = ReadJson(o.rows); if (!all.isArr()) throw std::runtime_error("cannot read " + o.rows.string());
        if (o.quick) undone = UndoWrong(t, all);
        std::vector<std::pair<int, VA>> found;
        for (auto& r : all.a) {
            const VA va = (VA)r["va"].num(); const int n = (int)r["ni_orig"].num(); const Str b = r["behave"].str(); rows[va] = r; behaved[va] = undone.count(va) ? "" : b;
            if (r["exact_reloc"].boolean() || r["exact"].boolean() || !n || library.count(va)) continue;
            if (o.review && (o.vasFile.empty() ? r["regs_only"].boolean() || b == "ok" : !queue.count(va))) continue;
            if (o.quick || ((b == "ok" || b == "partial") && r["sim"].num() >= o.minSim && n <= o.maxInsns)) found.push_back({ n, va });
        }
        std::sort(found.begin(), found.end()); std::vector<VA> v; for (auto& f : found) v.push_back(f.second); vas.insert(vas.end(), v.begin(), v.end());
    }
    if (!(o.review && !o.rows.empty())) vas.insert(vas.end(), listed.begin(), listed.end());
    std::set<VA> once; std::vector<VA> v; for (VA x : vas) if (once.insert(x).second) v.push_back(x);
    if (o.resume) { auto done = Completed(t, o.outDir / "summary.jsonl", o.review); std::erase_if(v, [&](VA x) { return done.count(x) && !undone.count(x); }); }
    if (o.limit && (int)v.size() > o.limit) v.resize((size_t)o.limit);
    Say(F("%zu functions", v.size())); if (o.list || rows.empty()) return v;
    std::map<VA, std::tuple<bool, bool, double, double>> order; const Json none;
    auto row = [&](const std::map<VA, Json>& m, VA x) -> const Json& { auto i = m.find(x); return i == m.end() ? none : i->second; };
    if (o.review) for (VA x : v) order[x] = { row(rows, x)["behave"].str() != "differs", false, row(rows, x)["ni_orig"].num(), 0 };   // what is known to be wrong first, small before big
    else if (v.size() >= 200) {                               // likely wins first: what the other optimisation goal alone fixes, then the closest and smallest
        const auto made = CompilerMade(t, exe); const auto other = Sweep(t, o, exe);
        for (VA x : v) {
            const Json &a = row(other, x), &b = row(rows, x); const double n = b["ni_orig"].num(), sim = std::max(a["sim"].num(), b["sim"].num());
            // last: what only the compiler itself writes, C++ cleanup code and `this` adjusting jumps
            const bool last = (b["sim"].num() == 1 && n == b["ni_new"].num() && n <= 4 && rmjson::Dump(b["orig"]) != rmjson::Dump(b["new"])) || (n ? n : 9) <= 2 || made.count(x);
            order[x] = { last, !a["exact_reloc"].boolean(), std::nearbyint((1 - sim) * n), n };
        }
    }
    if (!order.empty()) std::stable_sort(v.begin(), v.end(), [&](VA a, VA b) { return order[a] < order[b]; });
    return v;
}

// Every edit for one piece of a function, without compiling: what the search would try.
int ShowEdits(const Tree* t, const fs::path& c, const fs::path& listing, int lo, int hi) {
    auto text = ReadText(c), l = listing.empty() ? std::optional<Str>("") : ReadText(listing); if (!text || !l) { fprintf(stderr, "[ERROR] cannot read %s\n", (text ? listing : c).string().c_str()); return 2; }
    static const Re name("\\b([A-Za-z_]\\w*)\\s*\\("); Match m; Lines x = Split(*text); int si = SigIndex(x); const Str own = si >= 0 && name.search(x[si], m) ? m[1] : "";
    Externs e; if (t) e.all = &t->protos;
    for (size_t i = 0; i < x.size() && x[i] != "{"; ++i) if (Ends(x[i], ";") && name.search(x[i], m)) e.own.emplace(m[1], x[i]);   // (declarations in front of it)
    std::vector<Variant> v; Variants(*text, { lo, hi, 0, *l }, e, own, v); WholeFunction(*text, v);
    for (auto& a : v) {
        Str y; try { y = a.edit(*text); } catch (std::exception&) {}
        if (y.empty() || y == *text) continue;
        printf("== %s: %s\n", a.family.c_str(), a.what.c_str()); Lines n = Split(y);
        size_t p = 0, q = 0; while (p < x.size() && p < n.size() && x[p] == n[p]) ++p;
        while (q < x.size() - p && q < n.size() - p && x[x.size() - 1 - q] == n[n.size() - 1 - q]) ++q;
        for (size_t k = p; k + q < x.size(); ++k) printf("-%s\n", x[k].c_str());
        for (size_t k = p; k + q < n.size(); ++k) printf("+%s\n", n[k].c_str());
    }
    return 0;
}

}   // namespace

int Run(const Str& exe, const Str& module, const Str& dll, int argc, char** argv) {
    Options o; fs::path shown, listing; int lo = 0, hi = 0; Str tree;
    auto bad = [&](const Str& s) { fprintf(stderr, "[ERROR] %s\n", s.c_str()); return 2; };
    for (int i = 3; i < argc; ++i) {
        const Str a = argv[i]; bool missing = false;
        auto next = [&]() -> Str { if (i + 1 < argc) return argv[++i]; missing = true; return ""; };
        auto num = [&](int& v) { v = atoi(next().c_str()); };
        if (a == "--rows") o.rows = next(); else if (a == "--out-dir") o.outDir = next(); else if (a == "--vas-file") o.vasFile = next();
        else if (a == "--min-sim") o.minSim = atof(next().c_str()); else if (a == "--max-insns") num(o.maxInsns); else if (a == "--limit") num(o.limit);
        else if (a == "--jobs" || a == "-j") num(o.jobs); else if (a == "--pair-pool") num(o.pairPool); else if (a == "--max-pairs") num(o.maxPairs); else if (a == "--budget-s") num(o.budget);
        else if (a == "--no-pairs") o.pairs = false; else if (a == "--no-behave") o.behave = false; else if (a == "--quick") o.quick = true; else if (a == "--review") o.review = o.quick = true;
        else if (a == "--resume") o.resume = true; else if (a == "--list") o.list = true; else if (a == "--show-edits") shown = next(); else if (a == "--listing") listing = next();
        else if (a == "--lines") { const Str s = next(); lo = atoi(s.c_str()); size_t d = s.find('-'); hi = d == Str::npos ? lo : atoi(s.c_str() + d + 1); }
        else if (Starts(a, "-")) return bad("unknown option " + a);
        else if (tree.empty()) tree = a;
        else { char* e; VA v = strtoull(a.c_str(), &e, 0); if (*e || a.empty()) return bad("not an address: " + a); o.vas.push_back(v); }
        if (missing) return bad(a + " needs a value");
    }
    if (!shown.empty() && tree.empty()) return ShowEdits(nullptr, shown, listing, lo, hi);
    Tree t; t.dll = dll; Str err; if (tree.empty()) return bad("which emit folder?");
    if (!t.open(tree, module, err)) return bad(err);
    if (!shown.empty()) return ShowEdits(&t, shown, listing, lo, hi);
    if (o.outDir.empty()) o.outDir = t.dir / (o.quick ? "autovar-quick" : "autovar");
    o.outDir = fs::absolute(o.outDir); o.jobs = std::clamp(o.jobs, 1, 64);
#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#endif
    try {
        if (o.quick) Repair(t);
        std::map<VA, Str> behaved; const std::vector<VA> vas = Queue(t, o, exe, behaved);
        if (o.list) { for (VA v : vas) printf("0x%llX\n", v); return 0; }
        fs::create_directories(o.outDir); std::ofstream log(o.outDir / "summary.jsonl", std::ios::binary | std::ios::app);
        std::atomic<size_t> at{ 0 }; std::mutex m; size_t finished = 0, failed = 0;
        auto work = [&](int id) {
            Worker w(t, o, exe, id);
            for (size_t k; (k = at++) < vas.size();) {
                const VA va = vas[k]; Json rec;
                try { rec = w.fix(va, behaved.count(va) ? behaved[va] : ""); }
                catch (std::exception& e) {                   // one function's failure never ends the run
                    Say(F("0x%llX FAILED ", va) + Str(e.what()).substr(0, 200)); rmjson::Object r; r["va"] = F("0x%llX", va); r["name"] = ""; r["compiled"] = 0; r["error"] = Str(e.what()).substr(0, 200); rec = Json(r);
                }
                // every function gets a <VA>.json, so a caller (the GUI) can always tell what happened: matched, improved, nothing to do
                // (already exact / does not compile), or failed with this error -- not just silence
                try { WriteFile(o.outDir / F("%llX.json", va), Ascii(rec) + "\n"); } catch (std::exception&) {}
                std::lock_guard<std::mutex> l(m); ++finished; failed += rec.has("error");
                if (finished == 24 && failed == 24) {         // nothing works: say why now, not after thousands of functions
                    fprintf(stderr, "stopped: the first 24 functions all failed: %s\n", rec["error"].str().c_str()); fflush(stderr); Server::stopAll(); _exit(1);
                }
                rmjson::Object r; for (auto f : { "va", "name", "start", "best", "compiled", "seconds", "steps", "error", "key", "result_key", "unsafe", "review" }) r[f] = rec[f];
                const Str line = Ascii(Json(r)); log << line << '\n' << std::flush; Say("[autofix-result] " + line);
            }
        };
        std::vector<std::thread> pool; const int n = (int)std::min<size_t>((size_t)o.jobs, vas.size());
        for (int i = 1; i < n; ++i) pool.emplace_back(work, i);
        if (n) work(0);
        for (auto& p : pool) p.join();
    } catch (std::exception& e) { return bad(e.what()); }
    return 0;
}

}   // namespace autofix
