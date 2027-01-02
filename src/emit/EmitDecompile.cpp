// EmitDecompile.cpp — `decompile-all`: every function of a module through dc.
//
// dc's in-memory summary map is single-threaded, so the work runs in forked worker
// processes that share the on-disk summary cache (<cache>/<sha16>.dcsum). A worker
// takes one function at a time over a pipe; the master enforces a per-function
// timeout (SIGKILL + respawn) and survives worker crashes, so no single function can
// stop the run. Phase 1 (warm) computes callee summaries in one process so the
// parallel decompile phase starts from a complete cache instead of every worker
// re-deriving the whole binary's summaries.
#include "EmitAll.h"
#include "EmitUtil.h"
#include "dc/Bridge.h"
#include "dc/Dc.h"
#include "dc/RetUse.h"
#include "types/Db.h"
#include "mem/Mem.h"
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <deque>
#include <fstream>
#include <set>
#include <sys/stat.h>
#ifdef _WIN32
#include "compat/win/rm_win_extra.h"   // CreateProcess workers (no fork on Windows)
#else
#include <poll.h>
#include <sys/wait.h>
#endif
#include <unistd.h>

namespace emitall {

namespace {

double Now() { return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count(); }

bool WriteAll(int fd, const void* p, size_t n) {
    const char* c = (const char*)p;
    while (n) { ssize_t k = write(fd, c, n); if (k < 0 && errno == EINTR) continue; if (k <= 0) return false; c += k; n -= (size_t)k; }
    return true;
}
bool ReadAll(int fd, void* p, size_t n) {
    char* c = (char*)p;
    while (n) { ssize_t k = read(fd, c, n); if (k < 0 && errno == EINTR) continue; if (k <= 0) return false; c += k; n -= (size_t)k; }
    return true;
}

size_t Count(const std::string& s, const char* needle) {
    size_t n = 0, p = 0, l = strlen(needle);
    while ((p = s.find(needle, p)) != std::string::npos) { ++n; p += l; }
    return n;
}

// ---- worker ------------------------------------------------------------------------------
enum : uint8_t { OP_DECOMPILE = 1, OP_WARM = 2, OP_FLUSH = 3 };

void WorkerLoop(const std::string& pe, const std::string& fnDir, int in, int out) {
#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#endif
    // one translation unit prototypes every callee: pointer arguments get (__int64) (DECOMPILER.md)
    dcbridge::SetCompilable(!getenv("REVERSEME_EMIT_READABLE")); dcbridge::SetInlineMarks(true);
    dcbridge::NameFn none = [](uint32_t) { return std::string(); };   // auto names; non-null keeps record comments
    dc::Decompiler* d = nullptr;
    size_t warmed = 0;
    for (;;) {
        uint8_t op; uint32_t rva;
        if (!ReadAll(in, &op, 1) || !ReadAll(in, &rva, 4)) break;
        double t0 = Now();
        std::string text, err, line;
        char b[160];
        if (op == OP_DECOMPILE || (op == OP_WARM && !d)) {
            // dcbridge::Decompile is what enables the shared summary cache for this process
            bool ok = dcbridge::Decompile(pe, rva, false, none, none, text, err);
            if (!d) d = dc::ForPath(pe, err);
            if (op == OP_DECOMPILE) {
                if (ok) {
                    char nm[32]; snprintf(nm, sizeof nm, "/%08X.c", rva);
                    std::string path = fnDir + nm, tmp = path + ".tmp";
                    FILE* f = fopen(tmp.c_str(), "wb");
                    if (f) { fwrite(text.data(), 1, text.size(), f); fclose(f); rename(tmp.c_str(), path.c_str()); }
                }
                snprintf(b, sizeof b, "%X\t%s\t%.1f\t%zu\t%zu\t%zu\t", rva, ok ? "ok" : "fail", (Now() - t0) * 1000.0,
                         Count(text, "(decompiler bug)"), Count(text, "__asm {"), text.size());
                line = b;
                for (char c : err) line += (c == '\n' || c == '\t') ? ' ' : c;
            } else {
                snprintf(b, sizeof b, "%X\twarm\t%.1f\t0\t0\t0\t", rva, (Now() - t0) * 1000.0); line = b;
            }
        } else if (op == OP_WARM) {
            dc::OnBigStack([&] { d->summary(rva, d->maxDepth); });
            if (++warmed % 512 == 0) d->flushSummaryCache();
            snprintf(b, sizeof b, "%X\twarm\t%.1f\t0\t0\t0\t", rva, (Now() - t0) * 1000.0); line = b;
        } else if (op == OP_FLUSH) {
            if (d) d->flushSummaryCache();
            snprintf(b, sizeof b, "%X\tflushed\t0\t0\t0\t0\t", rva); line = b;
        }
        line += "\n";
        if (!WriteAll(out, line.data(), line.size())) break;
    }
    if (d) d->flushSummaryCache();
}

struct Worker {
    pid_t pid = -1; int to = -1, from = -1;
#ifdef _WIN32
    rmwin::Child ch;   // pid is just an alive marker (1) on Windows
#endif
    std::string buf;
    int k = 0;   // which worker; number 0 never waits for memory
    bool busy = false; uint32_t cur = 0; uint8_t op = 0; double t0 = 0;
};

#ifdef _WIN32
// Windows: the worker is this same executable re-run as the hidden verb
// `__emitworker <pe> <fnDir> <module> <base> [--types]` (Cli.cpp), speaking the
// same 5-byte-request / one-line-reply protocol over its stdin/stdout. A fresh
// process does not inherit in-memory state the way a fork does, so everything the
// worker needs (the --types DB) is re-established from those arguments.
struct WorkerArgs { std::string module, base; bool types = false, user = false; };
WorkerArgs g_workerArgs;
bool Spawn(Worker& w, const std::string& pe, const std::string& fnDir) {
    std::vector<std::string> a = { rmwin::ExePath(), "__emitworker", pe, fnDir, g_workerArgs.module, g_workerArgs.base };
    if (g_workerArgs.types) { a.push_back("--types"); if (!dcbridge::Types()->user()) a.push_back("--no-user-types"); }
    else if (g_workerArgs.user) a.push_back("--user-types");   // only user-supplied types (Db::UserOnly)
    { const int k = w.k; w = Worker(); w.k = k; }
    if (!rmwin::SpawnPiped(a, w.ch)) return false;
    w.pid = 1; w.to = w.ch.to; w.from = w.ch.from;
    return true;
}

void Reap(Worker& w, bool kill_) {
    if (w.pid > 0) { if (kill_) rmwin::KillChild(w.ch); bool crashed; rmwin::WaitChild(w.ch, crashed); }
    w.ch.to = w.to; w.ch.from = w.from;      // RunPool may have closed (and cleared) w.to already
    rmwin::CloseChild(w.ch);
    w.pid = -1; w.to = w.from = -1;
}
#else
bool Spawn(Worker& w, const std::string& pe, const std::string& fnDir) {
    int a[2], b[2];
    if (pipe(a) != 0) return false;
    if (pipe(b) != 0) { close(a[0]); close(a[1]); return false; }
    fflush(stdout); fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) {
        close(a[1]); close(b[0]); mem::BeWorker(w.k);
        WorkerLoop(pe, fnDir, a[0], b[1]);
        _exit(0);
    }
    close(a[0]); close(b[1]);
    { const int k = w.k; w = Worker(); w.k = k; } w.pid = pid; w.to = a[1]; w.from = b[0];
    return true;
}

void Reap(Worker& w, bool kill_) {
    if (w.pid > 0) { if (kill_) kill(w.pid, SIGKILL); int st = 0; waitpid(w.pid, &st, 0); }
    if (w.to >= 0) close(w.to);
    if (w.from >= 0) close(w.from);
    w.pid = -1; w.to = w.from = -1;
}
#endif

struct Job { uint8_t op; uint32_t rva; };

// Runs `jobs` over `nw` workers. onLine(rva, fields) per finished job; failures are reported
// as synthetic lines ("timeout"/"crash"). Returns false when workers cannot be started.
bool RunPool(const std::string& pe, const std::string& fnDir, std::deque<Job> jobs, int nw, double timeoutS,
             const std::function<void(const std::vector<std::string>&)>& onLine, const char* phase) {
    uint64_t each = 192ull << 20;   // memory one worker needs, about
#ifdef _WIN32
    each = std::max(each, mem::Own() + (64ull << 20));   // a worker here shares nothing with this process: it loads the same again
#endif
    const uint64_t kEach = each;
    const int want = nw; nw = mem::Workers(nw, kEach); mem::Say(nw, want);
    std::vector<Worker> ws((size_t)nw);
    // lets an idle worker save what it has settled and go
    auto rest = [](Worker& w) { close(w.to); w.to = -1; char buf[4096]; while (read(w.from, buf, sizeof buf) > 0) {} Reap(w, false); };
    double shortSince = 0, lastMore = Now();
#ifndef _WIN32
    mem::NewGroup();
#endif
    for (size_t i = 0; i < ws.size(); ++i) ws[i].k = (int)i;
    for (auto& w : ws) if (!Spawn(w, pe, fnDir)) { fprintf(stderr, "[ERROR] fork failed\n"); return false; }
    size_t total = jobs.size(), done = 0, crashes = 0;
    double start = Now(), lastReport = start;
    auto finish = [&](Worker& w, const std::string& status, const std::string& why) {
        char b[64]; snprintf(b, sizeof b, "%X", w.cur);
        onLine({ b, status, std::to_string((int)((Now() - w.t0) * 1000)), "0", "0", "0", why });
        w.busy = false; ++done;
    };
    for (;;) {
        // little memory left: idle workers go, one stays. Room again: one more at a time.
        if (!mem::Tight()) shortSince = 0; else if (shortSince == 0) shortSince = Now();
        const bool tight = shortSince != 0 && Now() - shortSince > 1;
        int alive = 0; for (auto& w : ws) alive += w.pid >= 0;
        if (!tight && shortSince == 0 && alive < want && jobs.size() > (size_t)alive && Now() - lastMore > 0.7 && mem::Fits(2 * kEach)) {
            lastMore = Now();
            auto i = std::find_if(ws.begin(), ws.end(), [](const Worker& w) { return w.pid < 0; }); if (i == ws.end()) { ws.emplace_back(); i = ws.end() - 1; i->k = (int)ws.size() - 1; }
            if (Spawn(*i, pe, fnDir)) ++alive;
        }
        for (auto& w : ws) {
            if (tight && !w.busy && w.pid >= 0 && alive > 1 && (w.k || jobs.empty())) { rest(w); --alive; continue; }
            if (w.busy || w.pid < 0 || jobs.empty()) continue;
            Job j = jobs.front(); jobs.pop_front();
            uint8_t msg[5]; msg[0] = j.op; memcpy(msg + 1, &j.rva, 4);
            w.busy = true; w.cur = j.rva; w.op = j.op; w.t0 = Now();
            if (!WriteAll(w.to, msg, 5)) { finish(w, "crash", "worker pipe closed"); Reap(w, true); Spawn(w, pe, fnDir); }
        }
        bool anyBusy = false;
        for (auto& w : ws) anyBusy |= w.busy;
        if (!anyBusy && jobs.empty()) break;
#ifdef _WIN32
        // poll() analogue: PeekNamedPipe every 2 ms for up to 250 ms (-1 = closed counts as readable)
        std::vector<char> ready(ws.size(), 0);
        for (double until = Now() + 0.25;;) {
            bool any = false;
            for (size_t i = 0; i < ws.size(); ++i) if (ws[i].from >= 0 && rmwin::PipeAvailable(ws[i].from) != 0) { ready[i] = 1; any = true; }
            if (any || Now() >= until) break;
            usleep(2000);
        }
#define RM_READY(i) (ready[i] != 0)
#else
        std::vector<pollfd> pf;
        for (auto& w : ws) pf.push_back({ w.from, POLLIN, 0 });
        poll(pf.data(), pf.size(), 250);
#define RM_READY(i) ((pf[i].revents & (POLLIN | POLLHUP | POLLERR)) != 0)
#endif
        for (size_t i = 0; i < ws.size(); ++i) {
            Worker& w = ws[i];
            if (w.pid < 0) continue;
            if (RM_READY(i)) {
                char buf[65536];
                ssize_t n = read(w.from, buf, sizeof buf);
                if (n > 0) {
                    w.buf.append(buf, (size_t)n);
                    size_t e;
                    while ((e = w.buf.find('\n')) != std::string::npos) {
                        std::string l = w.buf.substr(0, e); w.buf.erase(0, e + 1);
                        onLine(SplitTab(l));
                        w.busy = false; ++done;
                    }
                } else {
                    char why[96];
#ifdef _WIN32
                    bool crashed = false; int code = rmwin::WaitChild(w.ch, crashed); w.pid = -1;
                    if (crashed) snprintf(why, sizeof why, "worker died: exception 0x%08X", (unsigned)code);
                    else snprintf(why, sizeof why, "worker exited: %d", code);
#else
                    int st = 0; waitpid(w.pid, &st, 0); w.pid = -1;
                    if (WIFSIGNALED(st)) snprintf(why, sizeof why, "worker died: signal %d", WTERMSIG(st));
                    else snprintf(why, sizeof why, "worker exited: %d", WEXITSTATUS(st));
#endif
                    if (w.busy) { finish(w, "crash", why); ++crashes; }
                    Reap(w, false);
                    // a crash storm is a broken build, not a few bad functions: a dc bug that kills most workers (MergeWidth's
                    // unbounded recursion: 5,453 crashes, 1 fn/s, 18 hours of a run that should take minutes) stops the run
                    if (crashes >= 200 && crashes * 20 > done) {
                        fprintf(stderr, "[ERROR] %s: %zu of %zu functions crashed their worker (last: 0x%X, %s) -- the tool is broken; stopping\n",
                                phase, crashes, done, w.cur, why);
                        for (auto& o : ws) Reap(o, true);
                        return false;
                    }
                    if (!Spawn(w, pe, fnDir)) return false;
                }
            }
            if (w.busy && Now() - w.t0 > timeoutS) {
                { char tb[48]; snprintf(tb, sizeof tb, "exceeded %.1f s", timeoutS); finish(w, "timeout", tb); }
                Reap(w, true);
                if (!Spawn(w, pe, fnDir)) return false;
            }
        }
        double t = Now();
        if (t - lastReport > 10) {
            lastReport = t;
            double rate = done / std::max(1e-6, t - start);
            fprintf(stderr, "[%s] %zu/%zu  %.1f fn/s  eta %.0f s\n", phase, done, total, rate, rate > 0 ? (total - done) / rate : 0.0);
        }
    }
    // let the workers flush their summaries
    for (auto& w : ws) if (w.pid >= 0) { close(w.to); w.to = -1; }
    for (auto& w : ws) if (w.pid >= 0) { char buf[4096]; while (read(w.from, buf, sizeof buf) > 0) {} Reap(w, false); }
    fprintf(stderr, "[%s] %zu functions in %.1f s\n", phase, total, Now() - start);
    return true;
}
#undef RM_READY

} // namespace

#ifdef _WIN32
// `__emitworker <pe> <fnDir> ...` (spawned by Spawn above). protoFd is the ORIGINAL
// stdout; the caller (Cli.cpp) has already pointed fd 1 at stderr so a stray printf
// cannot corrupt a reply.
int WorkerMain(const std::string& pe, const std::string& fnDir, int protoFd) {
    WorkerLoop(pe, fnDir, 0, protoFd);
    return 0;
}
#endif

int DecompileAll(const Ctx& c, int argc, char** argv) {
#ifdef _WIN32
    { char b[32]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)c.base);
      g_workerArgs.module = c.module; g_workerArgs.base = b; g_workerArgs.types = dcbridge::Types() != nullptr && !dcbridge::Types()->userOnly;
      g_workerArgs.user = dcbridge::Types() != nullptr && dcbridge::Types()->userOnly; }
#endif
    Options o;
    if (!ParseOptions(argc, argv, o, /*decompile*/true)) return 1;
    std::string fnDir = o.out + "/fn";
    MkdirP(fnDir);
    std::vector<uint32_t> fns = SelectFunctions(c, o);
    if (fns.empty()) { fprintf(stderr, "[ERROR] no functions selected\n"); return 1; }

    std::string statusPath = o.out + "/status.jsonl";
    std::set<uint32_t> skip;
    if (o.resume) for (auto& s : ReadStatus(statusPath)) if (s.second.status == "ok" || s.second.status == "fail") skip.insert(s.first);
    std::deque<Job> todo;
    for (uint32_t r : fns) if (!skip.count(r)) todo.push_back({ OP_DECOMPILE, r });
    fprintf(stderr, "[decompile-all] %s: %zu functions selected, %zu to do (%d jobs, timeout %d s)\n",
            c.module.c_str(), fns.size(), todo.size(), o.jobs, (int)o.timeout);
    WriteMeta(c, o, !dcbridge::Types() ? "none" : dcbridge::Types()->userOnly ? "user" : dcbridge::Types()->user() ? "inferred" : "inferred-nouser");
    if (dcbridge::Types()) {   // `--types`: the printer names struct types; emit includes this from externs.h
        std::ofstream th(o.out + "/types.h", std::ios::binary); th << dcbridge::Types()->header(false);
    }
    if (todo.empty() && !o.resume) return 0;

    double t0 = Now();
    // The "is the result read" scan (dc/RetUse.cpp) covers the whole module: do it once here, before the workers fork.
    if (!getenv("REVERSEME_EMIT_READABLE") || getenv("REVERSEME_DC_READABLE_VOID")) {
        std::string pe; dcbridge::SetCompilable(!getenv("REVERSEME_EMIT_READABLE"));
        if (dc::Decompiler* d = dc::ForPath(c.pe, pe)) dc::PrimeReturnUse(d->image());
    }
    // Both kinds of tree show inlined bodies (dc/Inline.cpp; compilable ones through marks, EmitInlined.h): one module scan here, shared by the forked workers.
    { std::string pe; if (dc::Decompiler* d = dc::ForPath(c.pe, pe)) d->primeInlines(); }
    // Phase 1: warm the summary cache. First across forked workers a call-graph level at a time (dc/WarmPlan.cpp; every worker is
    // isolated: one that crashes or hangs costs only its share), then the pass below settles what is left, one function at a time.
    if (o.warm && todo.size() >= 2000) {
        std::vector<uint32_t> rv;
        for (auto& j : todo) rv.push_back(j.rva);
        double tw = Now();
        dc::SetWarmProgress(true);
        dcbridge::WarmSummaries(c.pe, rv, o.jobs);
        dc::SetWarmProgress(false);
        fprintf(stderr, "[warm] levels settled in %.1f s\n", Now() - tw);
    }
    if (o.warm) {
        std::deque<Job> warm;
        for (auto& j : todo) warm.push_back({ OP_WARM, j.rva });
        size_t bad = 0;
        if (!RunPool(c.pe, fnDir, warm, 1, o.timeout * 4, [&](const std::vector<std::string>& f) {
            if (f.size() > 1 && f[1] != "warm") { ++bad; fprintf(stderr, "[warm] 0x%s %s %s\n", f[0].c_str(), f[1].c_str(), f.size() > 6 ? f[6].c_str() : ""); }
        }, "warm")) return 2;
        if (bad) fprintf(stderr, "[warm] %zu functions lost their worker (continuing)\n", bad);
        if (todo.size() >= 2000) dcbridge::ReloadSummaries(c.pe);   // the pass above settled what the levels did not, in its own process
    }
    double tWarm = Now() - t0;
    // Phase 2: parallel decompile.
    FILE* st = fopen(statusPath.c_str(), o.resume ? "ab" : "wb");
    if (!st) { fprintf(stderr, "[ERROR] cannot write %s\n", statusPath.c_str()); return 2; }
    std::map<std::string, size_t> counts;
    std::vector<uint32_t> fresh;   // decompiled in this round
    auto record = [&](const std::vector<std::string>& f) {
        if (f.size() < 7) return;
        uint32_t rva = (uint32_t)strtoul(f[0].c_str(), nullptr, 16);
        fprintf(st, "{\"rva\":\"0x%X\",\"status\":\"%s\",\"ms\":%s,\"bugs\":%s,\"asm\":%s,\"bytes\":%s,\"err\":%s}\n",
                rva, f[1].c_str(), f[2].c_str(), f[3].c_str(), f[4].c_str(), f[5].c_str(), JsonStr(f[6]).c_str());
        fflush(st);
        ++counts[f[1]];
        if (f[1] == "ok") fresh.push_back(rva);
    };
    bool pooled = todo.empty() || RunPool(c.pe, fnDir, todo, o.jobs, o.timeout, record, "decompile");
    fresh.insert(fresh.end(), skip.begin(), skip.end());
    // A whole-module run also takes what the C refers to and no function list has: small functions without unwind data that only
    // a jump or a table reaches. Each round can name more.
    std::set<uint32_t> known(fns.begin(), fns.end());
    size_t extra = 0;
    const dc::Image* im = nullptr;
    if (pooled && o.list.empty() && o.excludeList.empty() && o.sample <= 1 && !o.lo && o.hi == 0xFFFFFFFFu) { std::string pe; if (dc::Decompiler* d = dc::ForPath(c.pe, pe)) im = &d->image(); }
    while (im && pooled && !fresh.empty()) {
        std::set<uint32_t> named;
        for (uint32_t r : fresh) {
            char p[32]; snprintf(p, sizeof p, "/%08X.c", r);
            std::ifstream in(fnDir + p, std::ios::binary); std::string s((std::istreambuf_iterator<char>(in)), {});
            for (size_t q = s.find("sub_"); q != std::string::npos; q = s.find("sub_", q + 4)) {
                if (q && (isalnum((unsigned char)s[q - 1]) || s[q - 1] == '_')) continue;
                char* end; uint64_t va = strtoull(s.c_str() + q + 4, &end, 16);
                if (end - (s.c_str() + q + 4) >= 6 && !isalnum((unsigned char)*end) && *end != '_' && va >= c.base && va - c.base < 0xFFFFFFFFull) named.insert((uint32_t)(va - c.base));
            }
        }
        std::deque<Job> more;
        for (uint32_t r : named) {
            if (known.count(r) || r < 0x1000 || !im->isExec(r) || im->iat.count(r)) continue;
            auto pd = im->pdataAt(r); if (pd) continue;   // inside a listed function (or one itself)
            auto f = std::upper_bound(c.functions.begin(), c.functions.end(), r, [](uint32_t v, const auto& x) { return v < x.begin; });
            // (a function without unwind data is listed up to the next one that has some: an aligned start after int3 is another)
            const bool padded = (r & 15) == 0 && im->u8(r - 1) == 0xCC && im->u8(r - 2) == 0xCC;
            if (!padded && f != c.functions.begin() && r < std::prev(f)->end) continue;
            known.insert(r); more.push_back({ OP_DECOMPILE, r });
        }
        fresh.clear(); extra += more.size();
        if (!more.empty()) pooled = RunPool(c.pe, fnDir, more, o.jobs, o.timeout, record, "decompile");
    }
    if (extra) fprintf(stderr, "[decompile-all] %zu more functions the C refers to\n", extra);
    fclose(st);
    if (!pooled) return 2;
    double tAll = Now() - t0;
    printf("decompile-all %s: %zu functions  warm %.1f s  total %.1f s\n", c.module.c_str(), todo.size(), tWarm, tAll);
    for (auto& [k, n] : counts) printf("  %-8s %zu\n", k.c_str(), n);
    printf("  output: %s/fn/<RVA>.c, %s\n", o.out.c_str(), statusPath.c_str());
    return 0;
}

} // namespace emitall
