// types/FactCache.cpp — whole-binary fact extraction (parallel, bottom-up) and its disk cache.
//
// Driver: dc's own warm-up (Decompiler::warmSummaries) settles every callee summary once, bottom-up and in
// parallel; then forked workers, which inherit those summaries, extract the functions in one flat pass from a
// shared counter. The summaries live in the <sha16>.dcsum that `func` and `decompile-all` use, so whichever ran
// first saves the others the work.
//
// Cache: <cacheDir>/<sha16>.tyfacts. Header = magic, format, sha256 of the binary,
// identity of the tool build (mtime + size of the running executable, as the dc summary
// cache). Any mismatch = re-extract. Written to a per-process temp file + rename().
#include "types/Facts.h"
#include "dc/Dc.h"
#include "dc/RetUse.h"
#include "sha256.h"
#include "rm_version.h"   // RM_VERSION_STR -- the facts cache is keyed on the tool version (see ToolId)
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <functional>
#include <set>
#include <sys/stat.h>
#include <cerrno>
#ifndef _WIN32
#include <poll.h>
#include <sys/mman.h>
#include <sys/wait.h>
#endif
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>

namespace types {

// ---- serialisation ---------------------------------------------------------------------
namespace {
struct W {
    std::vector<uint8_t>& b;
    void u8(uint8_t v) { b.push_back(v); }
    void u32(uint32_t v) { for (int i = 0; i < 4; ++i) b.push_back((uint8_t)(v >> (8 * i))); }
    void u64(uint64_t v) { for (int i = 0; i < 8; ++i) b.push_back((uint8_t)(v >> (8 * i))); }
};
struct R {
    const uint8_t*& p; const uint8_t* end; bool bad = false;
    bool need(size_t n) { if ((size_t)(end - p) < n) { bad = true; return false; } return true; }
    uint8_t u8() { if (!need(1)) return 0; return *p++; }
    uint32_t u32() { if (!need(4)) return 0; uint32_t v; memcpy(&v, p, 4); p += 4; return v; }
    uint64_t u64() { if (!need(8)) return 0; uint64_t v; memcpy(&v, p, 8); p += 8; return v; }
};
} // namespace

void PutFacts(std::vector<uint8_t>& b, const FnFacts& f) {
    W w{ b };
    w.u32(f.rva); w.u8(f.ok); w.u8(f.retSize); w.u8(f.retFloat); w.u8(f.variadic); w.u32(f.ninsns);
    w.u32((uint32_t)f.params.size()); for (auto& p : f.params) { w.u8(p.size); w.u8(p.isFloat); }
    w.u32((uint32_t)f.terms.size()); for (auto& t : f.terms) { w.u8((uint8_t)t.k); w.u8(t.use); w.u32(t.a); w.u64((uint64_t)t.b); w.u32(t.c); }
    w.u32((uint32_t)f.acc.size()); for (auto& a : f.acc) { w.u32(a.term); w.u32((uint32_t)a.off); w.u8(a.size); w.u8(a.kind); w.u8(a.write); }
    w.u32((uint32_t)f.sites.size()); for (auto& s : f.sites) { w.u32(s.target); w.u32(s.ip); w.u32(s.import); w.u32((uint32_t)s.vtTerm); w.u32((uint32_t)s.vtOff); w.u32((uint32_t)s.vslot); w.u8(s.nargs); }
    w.u32((uint32_t)f.args.size()); for (auto& a : f.args) { w.u32(a.site); w.u8(a.idx); w.u8(a.kind); w.u32(a.term); w.u32((uint32_t)a.delta); }
    w.u32((uint32_t)f.eqs.size()); for (auto& e : f.eqs) { w.u32(e.a); w.u32(e.b); w.u32((uint32_t)e.delta); }
    w.u32((uint32_t)f.cst.size()); for (auto& c : f.cst) { w.u32(c.term); w.u32((uint32_t)c.off); w.u32(c.value); }
    w.u32((uint32_t)f.rets.size()); for (auto& r : f.rets) { w.u32(r.term); w.u32((uint32_t)r.delta); }
    w.u32((uint32_t)f.cargs.size()); for (auto& c : f.cargs) { w.u32(c.site); w.u8(c.idx); w.u64(c.value); }
}

bool GetFacts(const uint8_t*& p, const uint8_t* end, FnFacts& f) {
    R r{ p, end };
    f = FnFacts{};
    f.rva = r.u32(); f.ok = r.u8(); f.retSize = r.u8(); f.retFloat = r.u8(); f.variadic = r.u8(); f.ninsns = r.u32();
    auto cnt = [&](size_t each) -> uint32_t { uint32_t n = r.u32(); if (r.bad || (size_t)(end - p) < (size_t)n * each) { r.bad = true; return 0; } return n; };
    uint32_t n = cnt(2); f.params.resize(n); for (auto& x : f.params) { x.size = r.u8(); x.isFloat = r.u8(); }
    n = cnt(18); f.terms.resize(n); for (auto& t : f.terms) { t.k = (TK)r.u8(); t.use = r.u8(); t.a = r.u32(); t.b = (int64_t)r.u64(); t.c = r.u32(); }
    n = cnt(11); f.acc.resize(n); for (auto& a : f.acc) { a.term = r.u32(); a.off = (int32_t)r.u32(); a.size = r.u8(); a.kind = r.u8(); a.write = r.u8(); }
    n = cnt(25); f.sites.resize(n); for (auto& s : f.sites) { s.target = r.u32(); s.ip = r.u32(); s.import = r.u32(); s.vtTerm = (int32_t)r.u32(); s.vtOff = (int32_t)r.u32(); s.vslot = (int32_t)r.u32(); s.nargs = r.u8(); }
    n = cnt(14); f.args.resize(n); for (auto& a : f.args) { a.site = r.u32(); a.idx = r.u8(); a.kind = r.u8(); a.term = r.u32(); a.delta = (int32_t)r.u32(); }
    n = cnt(12); f.eqs.resize(n); for (auto& e : f.eqs) { e.a = r.u32(); e.b = r.u32(); e.delta = (int32_t)r.u32(); }
    n = cnt(12); f.cst.resize(n); for (auto& c : f.cst) { c.term = r.u32(); c.off = (int32_t)r.u32(); c.value = r.u32(); }
    n = cnt(8); f.rets.resize(n); for (auto& x : f.rets) { x.term = r.u32(); x.delta = (int32_t)r.u32(); }
    n = cnt(13); f.cargs.resize(n); for (auto& c : f.cargs) { c.site = r.u32(); c.idx = r.u8(); c.value = r.u64(); }
    return !r.bad;
}

const FnFacts* FactSet::find(uint32_t rva) const {
    auto it = std::lower_bound(fns.begin(), fns.end(), rva, [](const FnFacts& f, uint32_t v) { return f.rva < v; });
    return it != fns.end() && it->rva == rva ? &*it : nullptr;
}

namespace {
constexpr char kMagic[8] = { 'T', 'Y', 'F', 'A', 'C', 'T', 'S', 1 };
constexpr uint32_t kFormat = 2;   // 2: callees carry dc's full summaries (1 dropped narrow / unread / vtable facts on the way); bump when Extract.cpp's meaning or the record layout changes
struct Hdr { char magic[8]; uint32_t format, count; uint8_t sha[32]; uint64_t toolStamp, toolSize; };

// Identity the facts cache is keyed on. Keyed on the tool VERSION (not the binary's mtime/size): a
// given release extracts facts identically, so routine rebuilds and re-downloads of the same version
// keep the cache warm -- otherwise every `reverseme` rebuild silently invalidated every module's
// cached type facts, forcing a slow whole-binary re-extraction on the next `--types` use. `kFormat`
// above still guards extraction-meaning changes; bump VERSION (or kFormat) when Extract.cpp changes.
void ToolId(uint64_t& stamp, uint64_t& size) {
    stamp = 1469598103934665603ULL;                 // FNV-1a 64 of RM_VERSION_STR
    for (const char* p = RM_VERSION_STR; *p; ++p) { stamp ^= (unsigned char)*p; stamp *= 1099511628211ULL; }
    size = 0;
}
bool ReadFile(const std::string& path, std::vector<uint8_t>& out) {
    int fd = open(path.c_str(), O_RDONLY); if (fd < 0) return false;
    struct stat st{}; if (fstat(fd, &st) != 0) { close(fd); return false; }
    out.resize((size_t)st.st_size); size_t off = 0;
    while (off < out.size()) { ssize_t r = read(fd, out.data() + off, out.size() - off); if (r <= 0) break; off += (size_t)r; }
    close(fd); return off == out.size();
}
bool WriteAtomic(const std::string& path, const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
    std::string tmp = path + "." + std::to_string((long)getpid()) + ".tmp";
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644); if (fd < 0) return false;
    bool ok = true;
    for (auto* v : { &a, &b }) { size_t off = 0; while (ok && off < v->size()) { ssize_t w = write(fd, v->data() + off, v->size() - off); if (w <= 0) ok = false; else off += (size_t)w; } }
    close(fd);
    if (!ok || rename(tmp.c_str(), path.c_str()) != 0) { unlink(tmp.c_str()); return false; }
    return true;
}
bool HexSha(const std::string& hex, uint8_t out[32]) {
    if (hex.size() < 64) return false;
    for (int i = 0; i < 32; ++i) { unsigned v; if (sscanf(hex.c_str() + 2 * i, "%2x", &v) != 1) return false; out[i] = (uint8_t)v; }
    return true;
}

} // namespace

// SCC levels: level(f) = 1 + max level of a callee outside f's SCC (leaves = 0).
std::vector<int> SccLevels(const std::vector<std::vector<int>>& g) {
    int n = (int)g.size(), counter = 0;
    std::vector<int> index(n, -1), low(n, 0), comp(n, -1), stack; std::vector<char> on(n, 0);
    std::vector<std::vector<int>> comps;
    // iterative Tarjan
    for (int s = 0; s < n; ++s) {
        if (index[s] >= 0) continue;
        std::vector<std::pair<int, size_t>> cs; cs.push_back({ s, 0 }); index[s] = low[s] = counter++; stack.push_back(s); on[s] = 1;
        while (!cs.empty()) {
            auto& [v, k] = cs.back();
            if (k < g[v].size()) {
                int w = g[v][k++];
                if (index[w] < 0) { index[w] = low[w] = counter++; stack.push_back(w); on[w] = 1; cs.push_back({ w, 0 }); }
                else if (on[w]) low[v] = std::min(low[v], index[w]);
            } else {
                if (low[v] == index[v]) {
                    std::vector<int> c; int w;
                    do { w = stack.back(); stack.pop_back(); on[w] = 0; comp[w] = (int)comps.size(); c.push_back(w); } while (w != v);
                    comps.push_back(c);
                }
                int vv = v; cs.pop_back();
                if (!cs.empty()) low[cs.back().first] = std::min(low[cs.back().first], low[vv]);
            }
        }
    }
    // Tarjan emits SCCs in reverse topological order (callees first)
    std::vector<int> clevel(comps.size(), 0), level(n, 0);
    for (size_t c = 0; c < comps.size(); ++c) {
        int L = 0;
        for (int v : comps[c]) for (int w : g[v]) if (comp[w] != (int)c) L = std::max(L, clevel[comp[w]] + 1);
        clevel[c] = L;
        for (int v : comps[c]) level[v] = L;
    }
    return level;
}
namespace {

// Workers this machine can hold: each keeps a few hundred MB of its own while it analyses large functions.
int DefaultJobs() {
    int n = (int)std::max(1u, std::thread::hardware_concurrency());
#ifdef __linux__
    if (FILE* f = fopen("/proc/meminfo", "r")) {
        char l[128]; long kb = 0;
        while (fgets(l, sizeof l, f)) if (sscanf(l, "MemAvailable: %ld kB", &kb) == 1) break;
        fclose(f);
        if (kb > 0) n = (int)std::min<long>(n, std::max(1L, kb / (768 * 1024)));
    }
#endif
    return n;
}

FnFacts ExtractOne(dc::Decompiler& d, uint32_t rva) {
    FnFacts f; std::string err;
    dc::OnBigStack([&] { if (!ExtractFacts(d, rva, f, err)) { f = FnFacts{}; f.rva = rva; } });
    return f;
}

#ifndef _WIN32
// Extract `todo` in `nw` forked workers that take functions from a shared counter; what arrives goes to `add`.
// False: a worker died (its unsent functions are missing from what was added).
bool RunForked(dc::Decompiler& d, const std::vector<uint32_t>& todo, int nw, const std::function<void(FnFacts&&)>& add) {
    using Ctr = std::atomic<uint32_t>;
    void* m = mmap(nullptr, sizeof(Ctr), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) return false;
    Ctr* next = new (m) Ctr(0);
    struct Wk { pid_t pid; int fd; std::vector<uint8_t> buf; };
    std::vector<Wk> ws; bool ok = true;
    fflush(nullptr);
    for (int w = 0; w < nw; ++w) {
        int p[2]; if (pipe(p) != 0) break;
        pid_t pid = fork();
        if (pid < 0) { close(p[0]); close(p[1]); break; }
        if (pid == 0) {
            close(p[0]); std::vector<uint8_t> buf;
            auto flush = [&] { for (size_t o = 0; o < buf.size();) { ssize_t n = write(p[1], buf.data() + o, buf.size() - o); if (n <= 0) _exit(1); o += (size_t)n; } buf.clear(); };
            for (uint32_t i; (i = next->fetch_add(1)) < todo.size();) {
                std::vector<uint8_t> rec; PutFacts(rec, ExtractOne(d, todo[i]));
                W{ buf }.u32((uint32_t)rec.size()); buf.insert(buf.end(), rec.begin(), rec.end());
                if (buf.size() > (1u << 16)) flush();
            }
            flush(); close(p[1]); _exit(0);
        }
        close(p[1]); ws.push_back({ pid, p[0], {} });
    }
    if (ws.empty()) ok = false;
    for (size_t open = ws.size(); open;) {   // every pipe as it fills: a worker must never wait for another's reader
        std::vector<struct pollfd> pf;
        for (auto& w : ws) pf.push_back({ w.fd, POLLIN, 0 });   // fd -1 is skipped by poll
        if (poll(pf.data(), pf.size(), -1) < 0) { if (errno == EINTR) continue; ok = false; break; }
        for (size_t i = 0; i < ws.size(); ++i) {
            if (ws[i].fd < 0 || !(pf[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            uint8_t tmp[1 << 16]; ssize_t n = read(ws[i].fd, tmp, sizeof tmp);
            if (n > 0) ws[i].buf.insert(ws[i].buf.end(), tmp, tmp + n);
            else { close(ws[i].fd); ws[i].fd = -1; --open; }
        }
    }
    for (auto& w : ws) {
        if (w.fd >= 0) close(w.fd);
        int st = 0; if (waitpid(w.pid, &st, 0) != w.pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) ok = false;
        const uint8_t* p = w.buf.data(); const uint8_t* end = p + w.buf.size();
        while (end - p >= 4) {
            uint32_t len; memcpy(&len, p, 4); p += 4; if ((size_t)(end - p) < len) break;
            const uint8_t* q = p; p += len;
            FnFacts f; if (GetFacts(q, p, f)) add(std::move(f));
        }
    }
    munmap(m, sizeof(Ctr));
    return ok;
}
#endif

} // namespace

// Would LoadOrExtract answer from the cache without extracting? Header only (magic, format,
// build sha256, tool identity); `db` uses it to include the type DB only when it is cheap.
// The tyfacts cache file, placed in the per-binary subfolder <cacheDir>/<sha16>/ (matches
// bincache::BinCacheDir so the whole cache groups by module). mkdir is harmless if it already exists.
static std::string TyFactsFile(const std::string& cacheDir, const std::string& sha64) {
    if (cacheDir.empty() || sha64.size() < 16) return std::string();
    std::string dir = cacheDir + "/" + sha64.substr(0, 16);
    ::mkdir(dir.c_str(), 0777);
    return dir + "/" + sha64.substr(0, 16) + ".tyfacts";
}

bool FactsCached(const std::string& sha64, const std::string& cacheDir, bool anyBuild, std::string* stamp) {
    if (cacheDir.empty() || sha64.size() < 16) return false;
    std::string file = TyFactsFile(cacheDir, sha64);
    int fd = open(file.c_str(), O_RDONLY); if (fd < 0) return false;
    Hdr h{}; struct stat st{};
    bool got = read(fd, &h, sizeof h) == (ssize_t)sizeof h && fstat(fd, &st) == 0;
    close(fd);
    Hdr want{}; memcpy(want.magic, kMagic, 8); want.format = kFormat; ToolId(want.toolStamp, want.toolSize);
    if (!got || !HexSha(sha64, want.sha) || memcmp(h.magic, want.magic, 8) || h.format != want.format || memcmp(h.sha, want.sha, 32)) return false;
    if (!anyBuild && (h.toolStamp != want.toolStamp || h.toolSize != want.toolSize)) return false;
    if (stamp) *stamp = std::to_string((long long)st.st_size) + ":" + std::to_string((long long)st.st_mtime) + ":" + std::to_string(h.count);
    return true;
}

bool LoadOrExtract(const std::string& pePath, const std::string& cacheDir, const ExtractOptions& o, FactSet& out, std::string& err) {
    out = FactSet{};
    std::string hex = rm_sha256_hex_file(pePath.c_str());
    Hdr want{}; memcpy(want.magic, kMagic, 8); want.format = kFormat;
    if (!HexSha(hex, want.sha)) { err = "cannot hash " + pePath; return false; }
    ToolId(want.toolStamp, want.toolSize);
    const bool partial = !o.only.empty() || o.sample > 1;
    std::string file = TyFactsFile(cacheDir, hex);
    if (!o.noCache && !partial && !file.empty()) {
        std::vector<uint8_t> f;
        if (ReadFile(file, f) && f.size() >= sizeof(Hdr)) {
            Hdr h; memcpy(&h, f.data(), sizeof h);
            if (!memcmp(h.magic, want.magic, 8) && h.format == want.format && !memcmp(h.sha, want.sha, 32) &&
                (o.anyBuild || (h.toolStamp == want.toolStamp && h.toolSize == want.toolSize))) {
                const uint8_t* p = f.data() + sizeof(Hdr); const uint8_t* end = f.data() + f.size();
                out.fns.resize(h.count); bool ok = true;
                for (auto& fn : out.fns) if (!GetFacts(p, end, fn)) { ok = false; break; }
                if (ok && p == end) { out.fromCache = true; return true; }
                out.fns.clear();
                if (o.verbose) fprintf(stderr, "[types] fact cache %s is torn; re-extracting\n", file.c_str());
            } else if (o.verbose) fprintf(stderr, "[types] fact cache %s is from another build; re-extracting\n", file.c_str());
        }
    }
    auto t0 = std::chrono::steady_clock::now();
    auto secs = [&] { return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count(); };
    dc::Decompiler* d = dc::ForPath(pePath, err);
    if (!d) return false;
    if (!getenv("REVERSEME_DC_NOCACHE") && !file.empty()) d->enableSummaryCache(file.substr(0, file.size() - strlen("tyfacts")) + "dcsum", want.sha);
    const dc::Image& im = d->image();

    std::vector<uint32_t> fns;
    if (!o.only.empty()) fns = o.only;
    else {
        for (auto& p : im.pdata) if (p.begin == p.root) fns.push_back(p.begin);
        std::sort(fns.begin(), fns.end()); fns.erase(std::unique(fns.begin(), fns.end()), fns.end());
        if (o.sample > 1) { std::vector<uint32_t> s; for (size_t i = 0; i < fns.size(); i += o.sample) s.push_back(fns[i]); fns.swap(s); }
    }
    int jobs = o.jobs > 0 ? o.jobs : DefaultJobs();
#ifdef _WIN32
    jobs = 1;   // forked fact workers are POSIX-only: the Windows build extracts serially
#endif
    if (!partial) fprintf(stderr, "[types] analysing all %zu functions of this module (once; saved for next time)\n", fns.size());
    std::unordered_set<uint32_t> done;
    size_t lost = 0;
    auto add = [&](FnFacts&& f) { if (done.insert(f.rva).second) out.fns.push_back(std::move(f)); };
    // rounds: .pdata functions, then direct call targets without .pdata found in the facts
    for (int round = 0; round < 4 && !fns.empty(); ++round) {
        const int nw = (int)std::min<size_t>((size_t)jobs, (fns.size() + 7) / 8);
        if (nw <= 1) for (uint32_t rva : fns) add(ExtractOne(*d, rva));
#ifndef _WIN32
        else {
            // Once, here, so every worker inherits it: the callee summaries and the module-wide scan of who reads each result.
            // A worker that starts without them derives both again for itself.
            d->warmSummaries(fns, jobs);
            dc::PrimeReturnUse(im);
            if (o.verbose) fprintf(stderr, "[types] round %d: %zu function(s), callees settled at %.1f s, %d job(s)\n", round, fns.size(), secs(), nw);
            if (!RunForked(*d, fns, nw, add)) {   // a worker died: its functions again, one result at a time, with half the workers
                std::vector<uint32_t> left; for (uint32_t r : fns) if (!done.count(r)) left.push_back(r);
                fprintf(stderr, "[types] a worker stopped early (out of memory?); running its %zu function(s) again\n", left.size());
                if (!left.empty()) RunForked(*d, left, std::max(1, nw / 2), add);
                for (uint32_t r : left) if (!done.count(r)) { FnFacts f; f.rva = r; add(std::move(f)); ++lost; }
            }
        }
#endif
        if (o.verbose) fprintf(stderr, "[types] round %d done: %zu analysed, %.1f s\n", round, done.size(), secs());
        if (!o.only.empty() || o.sample > 1) break;
        // next round: direct callees that are not .pdata functions (leaf code)
        std::set<uint32_t> extra;
        for (auto& f : out.fns) for (auto& s : f.sites)
            if (s.target && !done.count(s.target) && im.isExec(s.target) && im.ownerOf(s.target) == s.target) extra.insert(s.target);
        fns.assign(extra.begin(), extra.end());
    }
    std::sort(out.fns.begin(), out.fns.end(), [](const FnFacts& a, const FnFacts& b) { return a.rva < b.rva; });
    out.seconds = secs();
    d->flushSummaryCache();
    if (lost) fprintf(stderr, "[types] %zu function(s) could not be analysed; this result is used now but not saved\n", lost);
    if (!partial && !lost && !file.empty()) {
        std::vector<uint8_t> body;
        for (auto& f : out.fns) PutFacts(body, f);
        Hdr h = want; h.count = (uint32_t)out.fns.size();
        std::vector<uint8_t> hb((const uint8_t*)&h, (const uint8_t*)&h + sizeof h);
        if (!WriteAtomic(file, hb, body) && o.verbose) fprintf(stderr, "[types] could not write %s\n", file.c_str());
    }
    return true;
}

} // namespace types
