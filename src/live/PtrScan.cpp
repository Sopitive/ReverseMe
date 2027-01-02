// live/PtrScan.cpp -- see PtrScan.h.
#include "live/PtrScan.h"
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <new>
#include <thread>
#include <unordered_map>

namespace liveptr {

namespace {

using Clock = std::chrono::steady_clock;
double Since(Clock::time_point t) { return std::chrono::duration<double>(Clock::now() - t).count(); }
std::string Hx(uint64_t v) { char b[24]; snprintf(b, sizeof b, "%llX", (unsigned long long)v); return b; }
std::string Mb(uint64_t v) { return std::to_string((v + (1u << 20) - 1) >> 20) + " MB"; }
std::string Low(std::string s) { for (char& c : s) c = (char)tolower((unsigned char)c); return s; }

// A pointer: its value and where it is. Addresses of user memory leave the top bit free: set = inside a module image.
constexpr uint64_t kFixed = 1ull << 63;
struct Ptr { uint64_t val, at; };
struct Node { uint64_t at, val; };

// Runs f(0) .. f(n-1) on up to t threads; an exception (no memory) is thrown again here.
void Parallel(size_t n, int t, const std::function<void(size_t)>& f) {
    std::atomic<size_t> next{0}; std::exception_ptr ex; std::mutex mu;
    auto work = [&] { try { for (size_t i; (i = next++) < n;) f(i); } catch (...) { std::lock_guard<std::mutex> g(mu); ex = std::current_exception(); next = n; } };
    std::vector<std::thread> ws;
    for (int k = 1; k < std::min<int>(t, (int)std::min<size_t>(n, 64)); ++k) ws.emplace_back(work);
    work();
    for (auto& w : ws) w.join();
    if (ex) std::rethrow_exception(ex);
}

std::vector<Range> Merge(std::vector<Range> v) {
    std::sort(v.begin(), v.end(), [](const Range& a, const Range& b) { return a.lo < b.lo; });
    std::vector<Range> o;
    for (auto& r : v) { if (r.lo >= r.hi) continue; if (!o.empty() && r.lo <= o.back().hi) o.back().hi = std::max(o.back().hi, r.hi); else o.push_back(r); }
    return o;
}
std::vector<Range> Cut(const std::vector<Range>& a, const std::vector<Range>& b) {   // both merged: what is in both
    std::vector<Range> o; size_t i = 0, j = 0;
    while (i < a.size() && j < b.size()) {
        uint64_t lo = std::max(a[i].lo, b[j].lo), hi = std::min(a[i].hi, b[j].hi);
        if (lo < hi) o.push_back({ lo, hi });
        (a[i].hi < b[j].hi ? i : j)++;
    }
    return o;
}
std::vector<Range> Without(const std::vector<Range>& a, const std::vector<Range>& b) {   // both merged: in a, not in b
    std::vector<Range> o; size_t j = 0;
    for (auto r : a) {
        while (j < b.size() && b[j].hi <= r.lo) ++j;
        for (size_t k = j; k < b.size() && b[k].lo < r.hi; ++k) { if (b[k].lo > r.lo) o.push_back({ r.lo, b[k].lo }); r.lo = std::max(r.lo, b[k].hi); if (r.lo >= r.hi) break; }
        if (r.lo < r.hi) o.push_back(r);
    }
    return o;
}

// Membership in merged ranges; neighbouring questions usually have the same answer.
struct In {
    const std::vector<Range>& v; size_t last = 0;
    bool operator()(uint64_t a) {
        if (v.empty() || a < v.front().lo || a >= v.back().hi) return false;
        if (a >= v[last].lo && a < v[last].hi) return true;
        size_t i = (size_t)(std::upper_bound(v.begin(), v.end(), a, [](uint64_t x, const Range& r) { return x < r.lo; }) - v.begin());
        if (!i || a >= v[i - 1].hi) return false;
        last = i - 1; return true;
    }
};

bool NeedsQuotes(const std::string& n) { return n.find_first_of("+- ]") != std::string::npos; }

int FindImage(const std::vector<Image>& images, const std::string& name) {
    std::string n = Low(name);
    for (size_t i = 0; i < images.size(); ++i) if (Low(images[i].name) == n) return (int)i;
    return -1;
}

bool Walk(uint64_t a, const uint32_t* offs, uint32_t n, const std::function<bool(uint64_t, uint64_t&)>& ptr, uint64_t& out) {
    for (uint32_t i = 0; i < n; ++i) { uint64_t v = 0; if (!ptr(a, v)) return false; a = v + offs[i]; }
    out = a; return true;
}

void SortPaths(PathSet& s, size_t from) {
    std::sort(s.paths.begin() + (std::ptrdiff_t)from, s.paths.end(), [&](const Path& a, const Path& b) {
        if (a.n != b.n) return a.n < b.n;
        if (s.mods[a.image].main != s.mods[b.image].main) return s.mods[a.image].main;
        if (a.sum != b.sum) return a.sum < b.sum;
        if (a.image != b.image) return a.image < b.image;
        if (a.off != b.off) return a.off < b.off;
        return std::lexicographical_compare(&s.offs[a.at], &s.offs[a.at] + a.n, &s.offs[b.at], &s.offs[b.at] + b.n);
    });
}

} // namespace

std::string PathText(const PathSet& s, const Path& p) {
    std::string o = s.mods[p.image].name + "+" + Hx(p.off);
    for (uint32_t i = 0; i < p.n; ++i) o += " -> +" + Hx(s.offs[p.at + i]);
    return o;
}
std::string PathExpr(const PathSet& s, const Path& p) {
    const std::string& n = s.mods[p.image].name;
    std::string o = std::string(p.n, '[') + (NeedsQuotes(n) ? "\"" + n + "\"" : n) + "+" + Hx(p.off);
    for (uint32_t i = 0; i < p.n; ++i) o += "]+" + Hx(s.offs[p.at + i]);
    return o;
}
bool Follow(const PathSet& s, const Path& p, const std::vector<Image>& images, const Reader& rd, uint64_t& out) {
    int m = FindImage(images, s.mods[p.image].name);
    if (m < 0) return false;
    return Walk(images[(size_t)m].base + p.off, s.offs.data() + p.at, p.n, [&](uint64_t a, uint64_t& v) { return rd(a, &v, 8) == 8; }, out);
}

// ---- the file: text, one path a line -----------------------------------------------------------------------------
//   reverseme-pointer-paths 1
//   module <size, hex> <main 0|1> <name>         the first one is module 0
//   <module> <offset> <offset after the 1st read> ...     hex
bool Save(const PathSet& s, const std::string& file, std::string& err) {
    std::string tmp = file + ".tmp";
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        f << "reverseme-pointer-paths 1\n";
        for (auto& m : s.mods) f << "module " << Hx(m.size) << " " << (m.main ? 1 : 0) << " " << m.name << "\n";
        for (auto& p : s.paths) {
            f << Hx(p.image) << " " << Hx(p.off);
            for (uint32_t i = 0; i < p.n; ++i) f << " " << Hx(s.offs[p.at + i]);
            f << "\n";
        }
        f.flush();
        if (!f) { err = "cannot write " + tmp + ": choose a folder you can write to, with free space"; std::error_code ec; std::filesystem::remove(tmp, ec); return false; }
    }
    std::error_code ec; (std::filesystem::rename)(tmp, file, ec);
    if (ec) { err = "cannot replace " + file + ": " + ec.message(); std::error_code e2; std::filesystem::remove(tmp, e2); return false; }
    return true;
}

bool Load(const std::string& file, PathSet& out, std::string& err) {
    constexpr size_t kLine = 4096, kMods = 65536, kPaths = 20000000;
    std::ifstream f(file, std::ios::binary);
    if (!f) { err = "cannot read " + file; return false; }
    PathSet s; char b[kLine]; size_t ln = 0;
    auto bad = [&](const std::string& why) { err = file + ", line " + std::to_string(ln) + ": " + why; return false; };
    while (f.getline(b, kLine)) {
        ++ln; size_t n = strlen(b); if (n && b[n - 1] == '\r') b[--n] = 0;
        if (ln == 1) { if (strcmp(b, "reverseme-pointer-paths 1") != 0) return bad("not a pointer path list (or one from a newer version)"); continue; }
        if (!n) continue;
        char* e = nullptr;
        if (!strncmp(b, "module ", 7)) {
            PathSet::Mod m; m.size = strtoull(b + 7, &e, 16);
            if (e == b + 7 || e[0] != ' ' || (e[1] != '0' && e[1] != '1') || e[2] != ' ' || !e[3]) return bad("expected: module <size> <0|1> <name>");
            m.main = e[1] == '1'; m.name = e + 3;
            if (!s.paths.empty() || s.mods.size() >= kMods) return bad("a module after the paths, or too many modules");
            s.mods.push_back(m); continue;
        }
        uint64_t v[kMaxDepth + 2]; size_t k = 0; const char* q = b;
        while (*q) {
            if (k == kMaxDepth + 2) return bad("more than " + std::to_string(kMaxDepth) + " steps");
            v[k++] = strtoull(q, &e, 16);
            if (e == q || *q == '-' || *q == '+' || *q == ' ' || (*e && *e != ' ')) return bad("expected hex numbers with one space between them");
            q = *e ? e + 1 : e;
        }
        if (k < 2) return bad("a path needs a module and an offset");
        if (v[0] >= s.mods.size()) return bad("module " + Hx(v[0]) + " is not in the list");
        if (s.paths.size() >= kPaths) return bad("more than " + std::to_string(kPaths) + " paths");
        Path p; p.image = (uint32_t)v[0]; p.off = v[1]; p.n = (uint32_t)(k - 2); p.at = s.offs.size();
        for (size_t i = 2; i < k; ++i) { if (v[i] > 0xFFFFFFFFull) return bad("an offset past 32 bits"); s.offs.push_back((uint32_t)v[i]); p.sum += v[i]; }
        s.paths.push_back(p);
    }
    if (!f.eof()) { ++ln; return bad("longer than " + std::to_string(kLine - 1) + " characters"); }
    if (!ln) { err = file + " is empty"; return false; }
    SortPaths(s, 0);
    out = std::move(s); return true;
}

// ---- the scanner -------------------------------------------------------------------------------------------------
size_t Scanner::count() const { std::lock_guard<std::mutex> g(mu_); return set_.paths.size(); }
Scanner::Stats Scanner::stats() const { std::lock_guard<std::mutex> g(mu_); return st_; }
std::string Scanner::phase() const { std::lock_guard<std::mutex> g(mu_); return phase_; }
std::vector<std::string> Scanner::notes() const { std::lock_guard<std::mutex> g(mu_); return notes_; }
bool Scanner::save(const std::string& file, std::string& err) const { std::lock_guard<std::mutex> g(mu_); return Save(set_, file, err); }
void Scanner::begin(const char* phase) { std::lock_guard<std::mutex> g(mu_); phase_ = phase; notes_.clear(); st_ = {}; done = 0; total = 0; found = 0; }
void Scanner::say(const std::string& p) { std::lock_guard<std::mutex> g(mu_); phase_ = p; }
void Scanner::note(const std::string& n) { std::lock_guard<std::mutex> g(mu_); notes_.push_back(n); }
void Scanner::set(PathSet s) { std::lock_guard<std::mutex> g(mu_); set_ = std::move(s); notes_.clear(); st_ = {}; phase_.clear(); found = set_.paths.size(); }
PathSet Scanner::page(size_t off, size_t n) const {
    std::lock_guard<std::mutex> g(mu_);
    PathSet o; o.mods = set_.mods;
    for (size_t i = off; i < set_.paths.size() && o.paths.size() < n; ++i) {
        Path p = set_.paths[i]; const uint32_t* from = set_.offs.data() + p.at;
        p.at = o.offs.size(); o.offs.insert(o.offs.end(), from, from + p.n); o.paths.push_back(p);
    }
    return o;
}

bool Scanner::scan(const std::vector<Range>& readable0, const std::vector<Image>& images, uint64_t target, const Limits& lim0, const Reader& rd, std::string& err) {
    const auto t0 = Clock::now();
    begin("reading memory");
    Limits lim = lim0;
    lim.depth = std::clamp(lim.depth, 1, kMaxDepth); lim.threads = std::clamp(lim.threads, 1, 16);
    if (!(lim.seconds > 0)) lim.seconds = 1;
    auto late = [&] { return Since(t0) > lim.seconds; };
    auto stop = [&] { return cancel.load() || late(); };
    auto finish = [&](Stats s) { s.seconds = Since(t0); std::lock_guard<std::mutex> g(mu_); st_ = s; phase_ = "done"; };
    Stats st;
    PathSet out;
    for (auto& m : images) out.mods.push_back({ m.name, m.end - m.base, m.main });

    for (size_t i = 0; i < images.size(); ++i) if (target >= images[i].base && target < images[i].end) {
        Path p; p.image = (uint32_t)i; p.off = target - images[i].base; out.paths.push_back(p);
        set(std::move(out)); finish(st);
        note("this address is inside " + images[i].name + ": module + offset finds it again in every run, no pointers are needed");
        return true;
    }

    const std::vector<Range> readable = Merge(readable0);
    std::vector<Range> fixed; for (auto& m : images) fixed.push_back({ m.base, m.end });
    fixed = Merge(fixed);
    if (!In{ readable }(target)) { err = "the address " + Hx(target) + " is not readable in this process: find it again with a value scan"; finish(st); return false; }
    if (fixed.empty()) { err = "no module is loaded, so there is no fixed place a path could start at"; finish(st); return false; }

    // Only values from which an address outside the images can be reached matter: pointers to code, vtables and strings go.
    std::vector<Range> useful;
    for (auto& r : Without(readable, fixed)) useful.push_back({ r.lo > lim.maxOff ? r.lo - lim.maxOff : 0, r.hi });
    useful = Cut(Merge(useful), readable);

    try {
    // ---- 1. the pointers, one shard a thread (each sorted for itself: no second copy while merging)
    struct Chunk { uint64_t at; uint32_t size; };
    constexpr uint32_t kChunk = 1u << 20;
    std::vector<Chunk> chunks;
    for (auto& r : readable) for (uint64_t a = (r.lo + 7) & ~7ull; a + 8 <= r.hi; a += kChunk) { chunks.push_back({ a, (uint32_t)std::min<uint64_t>(kChunk, r.hi - a) }); total += chunks.back().size; }
    const size_t nShard = (size_t)lim.threads;
    // the steps need memory too: the map gets three fifths
    const uint64_t cap = std::max<uint64_t>(lim.maxBytes / 5 * 3 / sizeof(Ptr) / nShard, 2 * kChunk / 8);
    std::vector<std::vector<Ptr>> shard(nShard);
    std::atomic<size_t> next{0};
    Parallel(nShard, lim.threads, [&](size_t s) {
        auto& v = shard[s];
        v.reserve((size_t)cap);   // untouched pages cost nothing, and growing never needs old and new at once
        std::vector<uint64_t> buf(kChunk / 8);
        In useIn{ useful }, fixIn{ fixed };
        while (!stop() && v.size() + kChunk / 8 <= cap) {
            size_t i = next++; if (i >= chunks.size()) break;
            const Chunk& c = chunks[i];
            for (uint32_t o = 0; o + 8 <= c.size;) {
                size_t got = std::min<size_t>(rd(c.at + o, buf.data(), c.size - o), c.size - o);
                for (size_t k = 0; k < got / 8; ++k) {
                    uint64_t x = buf[k]; if (!x || !useIn(x)) continue;
                    uint64_t at = c.at + o + k * 8;
                    v.push_back({ x, fixIn(at) ? at | kFixed : at });
                }
                if (got >= c.size - o) break;
                uint64_t skip = ((c.at + o + got) & ~0xFFFull) + 0x1000;   // a page that does not read: on after it
                o = (uint32_t)std::min<uint64_t>(skip - c.at, c.size);
            }
            done += c.size;
        }
    });
    uint64_t np = 0; for (auto& v : shard) np += v.size();
    st.pointers = np; st.bytesRead = done; st.memory = np * sizeof(Ptr);
    { std::lock_guard<std::mutex> g(mu_); st_ = st; }
    if (next < chunks.size() && !stop())
        note("memory limit (" + Mb(lim.maxBytes) + "): only " + Mb(done) + " of " + Mb(total) + " were searched for pointers, so paths can be missing. Raise the limit to search everything");
    auto stopped = [&](const std::string& what) {
        if (cancel) note("cancelled: " + what);
        else note("time limit (" + std::to_string((int)lim.seconds) + " s): " + what + ". Raise the limit, or lower the steps or the largest offset");
    };
    if (stop()) { finish(st); stopped("memory was still being read, no paths were looked for and the list is unchanged"); return true; }

    say("sorting " + std::to_string(np) + " pointers");
    Parallel(nShard, lim.threads, [&](size_t s) { std::sort(shard[s].begin(), shard[s].end(), [](const Ptr& a, const Ptr& b) { return a.val < b.val; }); });

    // ---- 2. backwards: step[k] = the pointers that lead to the target in k reads, sorted by address
    std::vector<std::vector<Node>> step(1, { Node{ target, 0 } });
    uint64_t used = st.memory;
    auto first = [](const std::vector<Ptr>& v, uint64_t x) { return std::lower_bound(v.begin(), v.end(), x, [](const Ptr& p, uint64_t y) { return p.val < y; }); };
    for (int k = 1; k <= lim.depth; ++k) {
        say("step " + std::to_string(k) + " of " + std::to_string(lim.depth));
        const std::string longer = "paths with " + std::to_string(k) + " or more steps were not all searched";
        if (stop()) { stopped(longer); break; }
        // the values that lead to some node of the last step: [node - maxOff, node], joined where they overlap
        std::vector<Range> want;
        for (auto& n : step.back()) {
            uint64_t lo = n.at > lim.maxOff ? n.at - lim.maxOff : 0;
            if (!want.empty() && lo <= want.back().hi) want.back().hi = n.at + 1; else want.push_back({ lo, n.at + 1 });
        }
        const size_t parts = std::min<size_t>(want.size(), nShard * 16);
        struct Cnt { uint64_t fix = 0, var = 0; };
        std::vector<Cnt> cnt(parts);
        auto each = [&](size_t part, const std::function<void(const Ptr&)>& f) {
            for (size_t w = part * want.size() / parts; w < (part + 1) * want.size() / parts && !stop(); ++w)
                for (auto& v : shard) for (auto it = first(v, want[w].lo); it != v.end() && it->val < want[w].hi; ++it) f(*it);
        };
        Parallel(parts, lim.threads, [&](size_t p) { each(p, [&](const Ptr& x) { (x.at & kFixed ? cnt[p].fix : cnt[p].var)++; }); });
        if (stop()) { stopped(longer); break; }
        Cnt sum; std::vector<Cnt> pos(parts);
        for (size_t p = 0; p < parts; ++p) { pos[p] = sum; sum.fix += cnt[p].fix; sum.var += cnt[p].var; }
        bool last = k == lim.depth;
        if (!last && used + (sum.fix + sum.var) * sizeof(Node) > lim.maxBytes) {
            last = true;
            note("memory limit (" + Mb(lim.maxBytes) + "): paths with more than " + std::to_string(k) + " steps were not searched. Raise the limit, or lower the largest offset");
        }
        std::vector<Node> roots((size_t)sum.fix), more(last ? 0 : (size_t)sum.var);
        used += more.size() * sizeof(Node);
        st.memory = std::max(st.memory, used + roots.size() * sizeof(Node));
        Parallel(parts, lim.threads, [&](size_t p) {
            Cnt c = pos[p];
            each(p, [&](const Ptr& x) { if (x.at & kFixed) roots[(size_t)c.fix++] = { x.at & ~kFixed, x.val }; else if (!last) more[(size_t)c.var++] = { x.at, x.val }; });
        });
        if (stop()) { stopped(longer); break; }   // the arrays may have holes
        auto byAt = [](const Node& a, const Node& b) { return a.at < b.at; };
        std::sort(roots.begin(), roots.end(), byAt); std::sort(more.begin(), more.end(), byAt);

        // ---- 3. the paths of k steps: forwards from each fixed place, every node on the way is known to arrive
        struct Root { Node n; uint32_t image; uint64_t given = 0; bool all = false; };
        std::vector<Root> rs;
        for (auto& r : roots) for (size_t i = 0; i < images.size(); ++i) if (r.at >= images[i].base && r.at < images[i].end) { rs.push_back({ r, (uint32_t)i }); break; }
        const size_t from = out.paths.size();
        uint64_t left = lim.maxPaths > from ? lim.maxPaths - from : 0, ticks = 0; bool halt = false;
        // the list counts as well, twice: it is copied when a step is done
        const uint64_t busy = used + roots.size() * (sizeof(Node) + sizeof(Root)) + 2 * (from * sizeof(Path) + out.offs.size() * 4);
        const uint64_t room = lim.maxBytes > busy ? (lim.maxBytes - busy) / (2 * (sizeof(Path) + 4 * (uint64_t)k)) : 0;
        const bool tight = room < left; if (tight) left = room;
        uint32_t off[kMaxDepth]; uint64_t seen[kMaxDepth + 1];
        // a share for every fixed place first, so that one with a million paths does not take the whole list
        uint64_t quota = std::max<uint64_t>(1, rs.empty() ? 1 : left / rs.size());
        for (bool open = !rs.empty(), last2 = false; open && !last2 && !halt; quota = quota > (1ull << 40) ? quota : quota * 4) {
            open = false;
            for (auto& r : rs) {
                if (r.all || halt) continue;
                if (!left) { if (open) break; last2 = true; }   // the list is full: only whether there is one more
                uint64_t skip = r.given, want2 = std::min(quota, left), got = 0; bool full = false;
                seen[0] = r.n.at;
                std::function<void(int, uint64_t)> go = [&](int d, uint64_t val) {   // d pointers read, the last one held val
                    const auto& to = step[(size_t)(k - d)];
                    for (auto it = std::lower_bound(to.begin(), to.end(), val, [](const Node& n, uint64_t x) { return n.at < x; }); it != to.end() && it->at - val <= lim.maxOff; ++it) {
                        if ((++ticks & 0xFFF) == 0 && stop()) halt = true;
                        if (halt || full) return;
                        off[d - 1] = (uint32_t)(it->at - val);
                        if (d == k) {
                            if (skip) { --skip; continue; }
                            if (got == want2) { full = true; return; }
                            Path p; p.image = r.image; p.off = r.n.at - images[r.image].base; p.n = (uint32_t)k; p.at = out.offs.size();
                            for (int i = 0; i < k; ++i) { out.offs.push_back(off[i]); p.sum += off[i]; }
                            out.paths.push_back(p); ++got; ++found; continue;
                        }
                        bool loop = false; for (int i = 0; i < d; ++i) loop |= seen[i] == it->at;
                        if (loop) continue;
                        seen[d] = it->at; go(d + 1, it->val);
                    }
                };
                go(1, r.n.val);
                r.given += got; left -= got; r.all = !full && !halt; open |= full;
            }
        }
        bool cut = false; for (auto& r : rs) cut |= !r.all;
        SortPaths(out, from);
        st.memory = std::max(st.memory, used + roots.size() * (sizeof(Node) + sizeof(Root)) + 2 * (out.paths.size() * sizeof(Path) + out.offs.size() * 4));
        { std::lock_guard<std::mutex> g(mu_); set_ = out; st_ = st; }
        if (halt) { stopped(longer); break; }
        if (cut && tight) { note("memory limit (" + Mb(lim.maxBytes) + "): the list ends at " + std::to_string(out.paths.size()) + " paths, there are more with " + std::to_string(k) + " steps. Lower the largest offset, or raise the limit"); break; }
        if (cut) { note("limit of " + std::to_string(lim.maxPaths) + " paths: there are more with " + std::to_string(k) + " steps" + (k < lim.depth ? ", and longer ones were not searched" : "") + ". Lower the largest offset, or raise the limit"); break; }
        if (last || more.empty()) break;
        step.push_back(std::move(more));
    }
    } catch (const std::bad_alloc&) {
        finish(st); err = "not enough memory for the pointer map: lower the memory limit"; return false;
    }
    if (!(cancel && out.paths.empty())) { std::lock_guard<std::mutex> g(mu_); set_ = std::move(out); }   // (cancelled before the first path: the old list stays)
    finish(st);
    return true;
}

bool Scanner::rescan(const std::vector<Image>& images, uint64_t target, int threads, const Reader& rd, std::string& err) {
    const auto t0 = Clock::now();
    PathSet in; { std::lock_guard<std::mutex> g(mu_); in = set_; }
    begin("following the paths");
    Stats st;
    auto finish = [&] { st.seconds = Since(t0); std::lock_guard<std::mutex> g(mu_); st_ = st; phase_ = "done"; };
    if (in.paths.empty()) { finish(); err = "there are no paths to check: scan first, or load a list"; return false; }
    total = in.paths.size(); found = in.paths.size();
    std::vector<int> img; for (auto& m : in.mods) img.push_back(FindImage(images, m.name));
    std::vector<char> keep(in.paths.size(), 0);
    const size_t kPart = 4096, parts = (in.paths.size() + kPart - 1) / kPart;
    Parallel(parts, std::clamp(threads, 1, 16), [&](size_t part) {
        std::unordered_map<uint64_t, std::vector<uint8_t>> pages;   // many paths share their first steps
        auto ptr = [&](uint64_t a, uint64_t& v) {
            if ((a & 0xFFF) > 0xFF8) return rd(a, &v, 8) == 8;
            auto it = pages.find(a >> 12);
            if (it == pages.end()) {
                if (pages.size() >= 1024) pages.clear();
                std::vector<uint8_t> b(0x1000); b.resize(rd(a & ~0xFFFull, b.data(), 0x1000));
                it = pages.emplace(a >> 12, std::move(b)).first;
            }
            size_t o = a & 0xFFF; if (o + 8 > it->second.size()) return false;
            memcpy(&v, &it->second[o], 8); return true;
        };
        for (size_t i = part * kPart; i < std::min(in.paths.size(), (part + 1) * kPart) && !cancel; ++i) {
            const Path& p = in.paths[i]; uint64_t a = 0;
            if (img[p.image] >= 0 && Walk(images[(size_t)img[p.image]].base + p.off, in.offs.data() + p.at, p.n, ptr, a) && a == target) keep[i] = 1;
            ++done;
        }
    });
    if (cancel) { finish(); note("cancelled: the list is unchanged"); return true; }
    PathSet out; out.mods = in.mods; size_t gone = 0;
    std::vector<char> usedMod(in.mods.size(), 0);
    for (size_t i = 0; i < in.paths.size(); ++i) {
        Path p = in.paths[i]; usedMod[p.image] = 1;
        if (img[p.image] < 0) ++gone;
        if (!keep[i]) continue;
        const uint32_t* from = in.offs.data() + p.at; p.at = out.offs.size();
        out.offs.insert(out.offs.end(), from, from + p.n); out.paths.push_back(p);
    }
    if (gone) note(std::to_string(gone) + " path(s) start in a module that is not loaded now");
    for (size_t m = 0; m < in.mods.size(); ++m)
        if (usedMod[m] && img[m] >= 0 && in.mods[m].size != images[(size_t)img[m]].end - images[(size_t)img[m]].base)
            note(in.mods[m].name + " has another size than when the paths were found: another version of the file, its offsets may have moved");
    if (out.paths.empty()) {
        finish(); err = "none of the " + std::to_string(in.paths.size()) + " paths leads to " + Hx(target) + " now. The list is unchanged: check the address, or scan again with more steps or a larger offset";
        return false;
    }
    note("kept " + std::to_string(out.paths.size()) + " of " + std::to_string(in.paths.size()));
    found = out.paths.size();
    { std::lock_guard<std::mutex> g(mu_); set_ = std::move(out); }
    finish();
    return true;
}

} // namespace liveptr
