// dc/SumCache.cpp — callee summaries persisted across processes
// (<cache>/<sha16>.dcsum, next to the analysis index).
//
// Every `func` used to rebuild the bottom-up summaries of everything the target
// calls (the HaloScript family costs ~10 s) and threw them away at exit. The
// file keeps them:
//   header  magic "DCSUM\0\0\1", format version, sha256 of the binary, identity
//           of the tool that wrote it (mtime + size of the running executable,
//           as the index cache does) -> any mismatch and the file is ignored
//           (and replaced by the next write);
//   body    one record per function summary.
// Only settled summaries are written (never one whose recursion cycle is still open,
// nor a depth-bounded one). Recursion cycles are settled by a fixpoint from a reset
// state (Dc.cpp), so a summary does not depend on the entry point: cold, warm and
// unwarmed whole-binary runs print identical text. REVERSEME_DC_NOCACHE=1 bypasses the file.
// Readers read one complete file; a writer merges its summaries with the file
// as it is now, writes a per-process temp file and rename()s it over the old
// one (atomic on POSIX), so parallel processes never see a torn file.
#include "dc/Dc.h"
#include "dc/InlineIo.h"
#include "dc/RetUse.h"
#include "dc/VtFacts.h"
#include "NativeAnalyze.h"
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#ifndef _WIN32
#include <sys/file.h>
#endif
#include <unistd.h>

namespace dcbridge { const char* DcSourceStamp(); }   // Bridge.cpp: content hash of the analysis sources (build.sh)

namespace dc {

namespace {
constexpr char kMagic[8] = { 'D', 'C', 'S', 'U', 'M', 0, 0, 1 };
constexpr uint32_t kFormat = 99;   /* 99: wrappers of memcpy & co. */   /* 98: code a patch added */   /* 97: a second result word in rdx (Rust) */   /* 96: try blocks of older clang */   /* 95: xmm0 left alone on a path is no float result */   /* 93: a fourth parameter handed on twice is no `...` */   /* 92: float results callers take right after the call */   /* 91: a float parameter nothing uses as a double; jump tables with gaps */   /* 86: float arguments merged from two paths; their width */   /* 85: callers that read rax right after the call decide against a leftover xmm0 */   /* 84: a float only an indirect call can read is its argument */   /* 82: results handed on to the next call untouched */   /* 81: pointer parameters only read through */   /* 80: distinguish unordered equality in floating-point flags */   /* 79: callback returns forwarded directly to scalar parameters */   /* 78: infer scalar XMM parameters after final simplification */   /* 77: preserved upper XMM lanes in scalar conversions and moves */   /* 76: partial return writes over saved entry RSP */   /* 75: conditional tail calls between padded leaves */   /* 74: wrappers forwarding unread slots */   /* 73: narrow return selected by CMOV */   /* 72: narrow return over a phi with undefined upper bits */   /* 71: a pointer read at several widths is void * (PtrParams) */   /* 70: signed 2^k division folds to SDiv (printer only, bumped for safety) */   /* 69: 68 recursed forever on loop phis (MergeWidth) */   /* 68: a plain x & ~0xFFFF over a computed value is no merged-width argument */   /* 67: SDK prototypes for the DirectX / BCrypt / >4-argument imports */   /* 61: results computed only to be returned stay */   /* 57: unread params sized by callers */   /* 48: stack args stored above a branch */   /* 43: RetWidth through phis */   /* 42: x & ~0xFF and byte call results are merged-width returns */   /* 41: narrowed loads keep their width (k) */   /* 39: only memory-byte widenings are narrow evidence */   /* 38: call results the original moved late keep their variable */   /* 37: byte params widened by callers and entry */   // 35: a return path with undefined rax returns nothing (void); 34: data-named leaf functions (vtable thunks) count as callers; 33: STL [[noreturn]] helpers (?_X...@std@@, ?_Throw_...) are noreturn imports; 32: a merge whose high bytes no value reads is its low part; 31: a returned variable demands only the return width; 30: a low-byte merge's pass-through is no parameter read; 29: a scalar loaded into xmm0 only to be stored is a copy temporary; 28: `or eax, -1` / `and eax, 0` after a call do not read its result; 27: an int slot only forwarded into a resolved callee's unread gap yields to the xmm float; 26: ... integer registers only; 25: param widths through phis; 24: xmm param phi web finds stale defs; 23: import thunks must forward each argument in its own slot; 22: unread rax leaves the int/float vote first; 21: al/ax writes end a callee result in the return-use flow; 20: per-param access extent (u16); 19: ... 2-byte only; 18: params the entry widens (movzx r8w) are narrow; 17: stack parameters narrow by the callers' stores (cNarrow, slots 4..15); 16: logic ops not via a load operand; 15: a whole 16-byte load / logic over a vector is a __m128 return (sinf4); 14: an import result through a bare epilogue is no deliberate return; 13: ... only where the entry copies the arg narrow; 12: pointer-only functions keep narrow params (cNarrow); 11: zero-based merges are full width; 10: small-constant paths fit a merged (al) return; 9: param flags bit 4 = cNarrow; 8: TLS-block-pointer returns are leftovers (void); 7: caller-made register arguments (CallersSetArgFresh); 6: HVA rows (pad byte = retHva, param isFloat byte = 1 + hva rows); bump when Summary's meaning or the record layout changes

struct Hdr {
    char magic[8];
    uint32_t format;
    uint32_t count;
    uint8_t sha[32];
    uint64_t toolStamp, toolSize;
};

// The analysis code itself, not the program file: a reinstall, or a change elsewhere in the program, keeps minutes of saved work.
void ToolId(uint64_t& stamp, uint64_t& size) { stamp = strtoull(dcbridge::DcSourceStamp(), nullptr, 16); size = 0; }

// Held across a flush's read-merge-write: concurrent workers (decompile-all, the level-parallel warm) each add their summaries to the
// file instead of the last writer replacing the others' (a plain rename is atomic but not a merge).
#ifndef _WIN32
struct FileLock {
    int fd = -1;
    explicit FileLock(const std::string& path) { fd = open((path + ".lock").c_str(), O_CREAT | O_RDWR, 0644); if (fd >= 0) flock(fd, LOCK_EX); }
    ~FileLock() { if (fd >= 0) { flock(fd, LOCK_UN); close(fd); } }
};
#else
struct FileLock { explicit FileLock(const std::string&) {} };
#endif

bool ReadAll(const std::string& path, std::vector<uint8_t>& out) {
    int fd = open(path.c_str(), O_RDONLY);
    if (fd < 0) return false;
    struct stat st{};
    if (fstat(fd, &st) != 0 || st.st_size < (off_t)sizeof(Hdr) || st.st_size > (off_t)(256u << 20)) { close(fd); return false; }
    out.resize((size_t)st.st_size);
    size_t off = 0;
    while (off < out.size()) { ssize_t r = read(fd, out.data() + off, out.size() - off); if (r <= 0) break; off += (size_t)r; }
    close(fd);
    return off == out.size();
}

// record: rva u32 | flags u8 (known, retFloat, noReturn, variadic) | retSize u8 | nparams u8 | retHva u8
//         | clobbers u32 | nparams x { isFloat u8 (0 int, 1 float, (1+n) | reg<<4 an HVA of n rows from xmm reg), size u8, ty u8, flags u8 (bit 0 = unread, bits 1-3 = ptr kind, bit 4 = cNarrow, bit 5 = readOnly), extent u16 }
void Put(std::vector<uint8_t>& b, uint32_t rva, const Summary& s) {
    auto u8 = [&](uint8_t v) { b.push_back(v); };
    auto u32 = [&](uint32_t v) { for (int i = 0; i < 4; ++i) b.push_back((uint8_t)(v >> (8 * i))); };
    u32(rva);
    u8((uint8_t)((s.known ? 1 : 0) | (s.retFloat ? 2 : 0) | (s.noReturn ? 4 : 0) | (s.variadic ? 8 : 0) | (s.retPtr ? 16 : 0) | (s.retPair ? 32 : 0)));
    u8(s.retSize); u8((uint8_t)std::min<size_t>(s.params.size(), 255)); u8(s.retHva);
    u32(s.clobbers); u32(s.ctorVt); u32(s.retVt);
    for (size_t i = 0; i < s.params.size() && i < 255; ++i) { u8((uint8_t)(s.params[i].isFloat ? (1 + s.params[i].hva) | (s.params[i].hva ? s.params[i].hvaReg << 4 : 0) : 0)); u8(s.params[i].size); u8((uint8_t)s.params[i].ty); u8((s.params[i].unread ? 1 : 0) | (s.params[i].ptr << 1) | (s.params[i].cNarrow ? 0x10 : 0) | (s.params[i].readOnly ? 0x20 : 0)); u8((uint8_t)(s.params[i].extent & 0xFF)); u8((uint8_t)(s.params[i].extent >> 8)); }
    u8((uint8_t)std::min<size_t>(s.thunkName.size(), 255));
    for (size_t i = 0; i < s.thunkName.size() && i < 255; ++i) u8((uint8_t)s.thunkName[i]);   // import-thunk target (memset/...)
    static const char* const kWrap[] = { "", "memcpy", "memmove", "memset", "memcmp" };
    uint8_t w = 0; for (uint8_t i = 1; i < 5; ++i) if (s.wrapName == kWrap[i]) w = i;
    u8((uint8_t)(w | s.wrapExt << 4));
}

bool Parse(const std::vector<uint8_t>& f, const Hdr& want, std::unordered_map<uint32_t, Summary>& out) {
    if (f.size() < sizeof(Hdr)) return false;
    Hdr h; memcpy(&h, f.data(), sizeof h);
    if (memcmp(h.magic, kMagic, 8) || h.format != kFormat || memcmp(h.sha, want.sha, 32) ||
        h.toolStamp != want.toolStamp || h.toolSize != want.toolSize) return false;
    size_t p = sizeof(Hdr);
    auto rd32 = [&](size_t at) { uint32_t v = 0; for (int i = 0; i < 4; ++i) v |= (uint32_t)f[at + i] << (8 * i); return v; };
    for (uint32_t k = 0; k < h.count; ++k) {
        if (p + 20 > f.size()) return false;
        Summary s;
        uint32_t rva = rd32(p); uint8_t fl = f[p + 4];
        s.known = fl & 1; s.retFloat = fl & 2; s.noReturn = fl & 4; s.variadic = fl & 8; s.retPtr = fl & 16; s.retPair = fl & 32;
        s.retSize = f[p + 5]; uint8_t np = f[p + 6]; s.retHva = f[p + 7]; s.clobbers = rd32(p + 8); s.ctorVt = rd32(p + 12); s.retVt = rd32(p + 16);
        p += 20;
        if (p + 6u * np > f.size()) return false;
        for (uint8_t i = 0; i < np; ++i) {
            ParamInfo pi; pi.slot = i; pi.isFloat = f[p] != 0; pi.hva = f[p] > 1 ? (uint8_t)((f[p] & 15) - 1) : 0; pi.hvaReg = pi.hva ? (uint8_t)(f[p] >> 4) : 0; pi.size = f[p + 1]; pi.ty = (Ty)f[p + 2]; pi.unread = (f[p + 3] & 1) != 0; pi.ptr = (uint8_t)((f[p + 3] >> 1) & 7); pi.cNarrow = (f[p + 3] & 0x10) != 0; pi.readOnly = (f[p + 3] & 0x20) != 0; pi.extent = (uint16_t)(f[p + 4] | f[p + 5] << 8);
            s.params.push_back(pi); p += 6;
        }
        if (p >= f.size()) return false;
        uint8_t tn = f[p++];
        if (p + tn > f.size()) return false;
        s.thunkName.assign((const char*)&f[p], tn); p += tn;
        if (p >= f.size()) return false;
        static const char* const kWrap[] = { "", "memcpy", "memmove", "memset", "memcmp" };
        const uint8_t wr = f[p++];
        if ((wr & 15) > 4 || (wr >> 4) > 2) return false;
        s.wrapName = kWrap[wr & 15]; s.wrapExt = wr >> 4;
        out.emplace(rva, std::move(s));
    }
    return true;
}
} // namespace

// "<cache>/<sha16>" from any summary file name: "<sha16>[.kc|.k|.c][.d<facts id>].dcsum" ("" when it is not one)
static std::string SumBase(const std::string& f) {
    static const char kEnd[] = ".dcsum";
    if (f.size() <= sizeof kEnd - 1 || f.compare(f.size() - (sizeof kEnd - 1), sizeof kEnd - 1, kEnd) != 0) return "";
    std::string b = f.substr(0, f.size() - (sizeof kEnd - 1));
    if (b.size() > 10 && b[b.size() - 10] == '.' && b[b.size() - 9] == 'd') b.resize(b.size() - 10);
    for (const char* x : { ".kc", ".k", ".c" }) { size_t n = strlen(x); if (b.size() > n && b.compare(b.size() - n, n, x) == 0) { b.resize(b.size() - n); break; } }
    return b;
}

std::string Decompiler::modeFile(const std::string& file) const {
    std::string b = SumBase(file);
    if (b.empty()) return file;
    std::string suf = CollapseInlines() ? (VoidUnreadReturns() ? ".kc" : ".k") : VoidUnreadReturns() ? ".c" : "";
    // the closed-world level (--devirt=cha): its summaries depend on the module facts in force, which name the file
    if (DevirtLevel() >= 2) { char id[16]; snprintf(id, sizeof id, ".d%08x", factsHash_); suf += id; }
    { std::string vt = DcVariantTag(); if (!vt.empty()) { uint32_t hh = 2166136261u; for (char c : vt) hh = (hh ^ (uint8_t)c) * 16777619u; char id[16]; snprintf(id, sizeof id, ".v%08x", hh); suf += id; } }   // (a variant run: its own summaries)
    return b + suf + ".dcsum";
}

void Decompiler::setDevirtFacts(std::shared_ptr<const ModuleFacts> f) { facts_ = std::move(f); factsHash_ = facts_ ? facts_->hash() : 0u; syncMode(); }

void Decompiler::syncMode() {
    int m = (VoidUnreadReturns() ? 1 : 0) | (CollapseInlines() ? 2 : 0) | (DevirtLevel() >= 2 ? 4 : 0);
    if (m & 4) m |= (int)((factsHash_ << 3) & 0x7FFFFFF8u);   // (never negative: sumMode_ < 0 means "unset")
    if (sumMode_ == m) return;
    static const bool tr = getenv("REVERSEME_DC_SYNC_TRACE") != nullptr;
    if (tr) fprintf(stderr, "[dc] syncMode %d -> %d (void %d collapse %d level %d facts %08x)\n", sumMode_, m, (int)VoidUnreadReturns(), (int)CollapseInlines(), DevirtLevel(), factsHash_);
    if (sumMode_ >= 0) {   // summaries of the other mode: written back to their file, then dropped
        flushSummaryCache();
        sums_.clear(); volatile_.clear(); cached_.clear();
    }
    sumMode_ = m;
    if (!cacheFile_.empty() && cacheHdr_.size() >= sizeof(Hdr)) {
        Hdr h; memcpy(&h, cacheHdr_.data(), sizeof h);
        enableSummaryCache(cacheFile_, h.sha);
    }
}

void Decompiler::enableSummaryCache(const std::string& file0, const uint8_t sha256[32]) {
    if (sumMode_ < 0) sumMode_ = (VoidUnreadReturns() ? 1 : 0) | (CollapseInlines() ? 2 : 0) | (DevirtLevel() >= 2 ? 4 : 0);
    std::string file = modeFile(file0);
    cacheFile_ = file;
    Hdr h{}; memcpy(h.magic, kMagic, 8); h.format = kFormat; memcpy(h.sha, sha256, 32); ToolId(h.toolStamp, h.toolSize);
    cacheHdr_.assign((const uint8_t*)&h, (const uint8_t*)&h + sizeof h);
    std::vector<uint8_t> f;
    std::unordered_map<uint32_t, Summary> got;
    if (ReadAll(file, f) && Parse(f, h, got)) {
        for (auto& [rva, s] : got) if (!sums_.count(rva)) { sums_.emplace(rva, s); cached_.insert(rva); }
        cacheLoaded_ = got.size();
    }
}

std::vector<uint8_t> Decompiler::exportSummaries(const std::unordered_set<uint32_t>& before) const {
    std::vector<uint8_t> body; uint32_t n = 0;
    for (auto& [rva, s] : sums_) {
        if (before.count(rva) || open_.count(rva) || volatile_.count(rva)) continue;   // only what this process settled, order-independent
        Put(body, rva, s); ++n;
    }
    Hdr h{}; if (cacheHdr_.size() >= sizeof h) memcpy(&h, cacheHdr_.data(), sizeof h);
    h.count = n;
    std::vector<uint8_t> out((const uint8_t*)&h, (const uint8_t*)&h + sizeof h);
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

size_t Decompiler::absorbSummaries(const std::vector<uint8_t>& blob) {
    if (cacheHdr_.size() < sizeof(Hdr)) return 0;
    Hdr h; memcpy(&h, cacheHdr_.data(), sizeof h);
    std::unordered_map<uint32_t, Summary> got;
    if (!Parse(blob, h, got)) return 0;   // a torn or foreign blob (a worker that died) adds nothing
    size_t added = 0;
    for (auto& [rva, s] : got) if (!sums_.count(rva)) { sums_.emplace(rva, std::move(s)); ++added; }
    cacheDirty_ += added;
    return added;
}

size_t Decompiler::reloadSummaryCache() {
    if (cacheFile_.empty() || cacheHdr_.size() < sizeof(Hdr)) return 0;
    Hdr h; memcpy(&h, cacheHdr_.data(), sizeof h);
    std::vector<uint8_t> f;
    std::unordered_map<uint32_t, Summary> got;
    size_t added = 0;
    if (ReadAll(cacheFile_, f) && Parse(f, h, got))
        for (auto& [rva, s] : got) if (!sums_.count(rva)) { sums_.emplace(rva, s); cached_.insert(rva); ++added; }
    return added;
}

void Decompiler::reloadIfWritten() {
    struct stat st{};
    if (cacheFile_.empty() || stat(cacheFile_.c_str(), &st) != 0) return;
#ifdef _WIN32
    const int64_t ns = 0;
#else
    const int64_t ns = st.st_mtim.tv_nsec;
#endif
    const int64_t seen = ((int64_t)st.st_mtime * 1000000007 + ns) ^ ((int64_t)st.st_size << 20);
    if (seen == cacheSeen_) return;
    cacheSeen_ = seen;
    reloadSummaryCache();
}

bool Decompiler::callersIgnoreResult(uint32_t rva) {
    if (!ignoredLoaded_) {
        ignoredLoaded_ = true;
        std::string file;
        file = SumBase(cacheFile_).empty() ? std::string() : SumBase(cacheFile_) + ".dcvoid";
        Hdr h{};
        if (cacheHdr_.size() >= sizeof h) memcpy(&h, cacheHdr_.data(), sizeof h);
        static const char kVoid[8] = { 'D', 'C', 'V', 'O', 'I', 'D', 0, 1 };
        memcpy(h.magic, kVoid, 8);
        std::vector<uint8_t> f;
        bool ok = false;
        if (!file.empty() && ReadAll(file, f) && f.size() >= sizeof(Hdr)) {
            Hdr g; memcpy(&g, f.data(), sizeof g);
            if (!memcmp(g.magic, h.magic, 8) && g.format == h.format && !memcmp(g.sha, h.sha, 32) && g.toolStamp == h.toolStamp &&
                g.toolSize == h.toolSize && f.size() == sizeof(Hdr) + 4ull * g.count) {
                for (uint32_t i = 0; i < g.count; ++i) { uint32_t v; memcpy(&v, f.data() + sizeof(Hdr) + 4 * i, 4); ignoredBy_.insert(v); }
                ok = true;
            }
        }
        if (!ok) {
            std::vector<uint32_t> v = ResultsCallersIgnore(*im_);
            ignoredBy_.insert(v.begin(), v.end());
            if (!file.empty()) {
                h.count = (uint32_t)v.size();
                std::string tmp = file + "." + std::to_string((long)getpid()) + ".tmp";
                int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (fd >= 0) {
                    bool w = write(fd, &h, sizeof h) == (ssize_t)sizeof h && (v.empty() || write(fd, v.data(), 4 * v.size()) == (ssize_t)(4 * v.size()));
                    close(fd);
                    if (!w || rename(tmp.c_str(), file.c_str()) != 0) unlink(tmp.c_str());
                }
            }
        }
    }
    return ignoredBy_.count(rva) != 0;
}

// ---- inlined bodies (Inline.h): the module scan, persisted as <sha16>.dcinl ---------------------------------------------
namespace {
constexpr uint32_t kInlFormat = 3;
void PutU32(std::vector<uint8_t>& b, uint32_t v) { b.insert(b.end(), (uint8_t*)&v, (uint8_t*)&v + 4); }
bool GetU32(const std::vector<uint8_t>& b, size_t& o, uint32_t& v) { if (o + 4 > b.size()) return false; memcpy(&v, &b[o], 4); o += 4; return true; }
}

// ---- the whole inline scan, persisted: <sha16>.i<options hash>.dcisc -------------------------------------------------------
// header (Hdr: magic DCISC, format, count = site count, sha256, tool stamp) | u64 key (hash of the options + function extents) | InlineScan.
// `inlines`, `db --inlines` and the first `func` of a module all want this scan (3 s on haloreach.dll); it depends on the image,
// the function extents and the options only, never on names or annotations.
namespace {
constexpr uint32_t kIscFormat = 1;
uint64_t Fnv(const void* p, size_t n, uint64_t h = 1469598103934665603ull) {
    for (size_t i = 0; i < n; ++i) { h ^= ((const uint8_t*)p)[i]; h *= 1099511628211ull; }
    return h;
}
}

bool Decompiler::loadBlob(const char* tag, uint64_t key, std::vector<uint8_t>& payload) {
    std::string base = SumBase(cacheFile_);
    if (base.empty() || cacheHdr_.size() < sizeof(Hdr)) return false;
    Hdr h; memcpy(&h, cacheHdr_.data(), sizeof h);
    static const char kBlob[8] = { 'D', 'C', 'B', 'L', 'O', 'B', 0, 1 };
    std::vector<uint8_t> f;
    if (!ReadAll(base + "." + tag, f) || f.size() < sizeof(Hdr) + 8) return false;
    Hdr g; memcpy(&g, f.data(), sizeof g);
    uint64_t k2; memcpy(&k2, &f[sizeof(Hdr)], 8);
    if (memcmp(g.magic, kBlob, 8) || g.format != kIscFormat || memcmp(g.sha, h.sha, 32) || g.toolStamp != h.toolStamp || g.toolSize != h.toolSize || k2 != key) return false;
    payload.assign(f.begin() + sizeof(Hdr) + 8, f.end());
    return true;
}

void Decompiler::saveBlob(const char* tag, uint64_t key, const std::vector<uint8_t>& payload) {
    std::string base = SumBase(cacheFile_);
    if (base.empty() || cacheHdr_.size() < sizeof(Hdr)) return;
    Hdr h; memcpy(&h, cacheHdr_.data(), sizeof h);
    static const char kBlob[8] = { 'D', 'C', 'B', 'L', 'O', 'B', 0, 1 };
    memcpy(h.magic, kBlob, 8); h.format = kIscFormat; h.count = 0;
    std::string file = base + "." + tag, tmp = file + "." + std::to_string((long)getpid()) + ".tmp";
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return;
    bool ok = write(fd, &h, sizeof h) == (ssize_t)sizeof h && write(fd, &key, 8) == 8;
    for (size_t off = 0; ok && off < payload.size();) { ssize_t n = write(fd, payload.data() + off, payload.size() - off); if (n <= 0) ok = false; else off += (size_t)n; }
    close(fd);
    if (!ok || rename(tmp.c_str(), file.c_str()) != 0) unlink(tmp.c_str());
}

InlineScan Decompiler::scanInlinesCached(const std::vector<std::pair<uint32_t, uint32_t>>& fns, const InlineOptions& o) {
    inlio::W ow; inlio::PutOpts(ow, o);
    uint64_t key = Fnv(ow.b.data(), ow.b.size());
    key = Fnv(fns.data(), fns.size() * sizeof fns[0], key);
    std::string base = SumBase(cacheFile_), file;
    if (!base.empty() && cacheHdr_.size() >= sizeof(Hdr)) { char id[24]; snprintf(id, sizeof id, ".i%08x.dcisc", (unsigned)(key >> 32)); file = base + id; }
    Hdr h{};
    if (!file.empty()) {
        memcpy(&h, cacheHdr_.data(), sizeof h);
        static const char kIsc[8] = { 'D', 'C', 'I', 'S', 'C', 0, 0, 1 };
        memcpy(h.magic, kIsc, 8); h.format = kIscFormat;
        std::vector<uint8_t> f;
        if (ReadAll(file, f)) {
            Hdr g; memcpy(&g, f.data(), sizeof g);
            if (!memcmp(g.magic, h.magic, 8) && g.format == h.format && !memcmp(g.sha, h.sha, 32) && g.toolStamp == h.toolStamp && g.toolSize == h.toolSize
                && f.size() >= sizeof(Hdr) + 8) {
                uint64_t k2; memcpy(&k2, &f[sizeof(Hdr)], 8);
                inlio::R r(f.data() + sizeof(Hdr) + 8, f.size() - sizeof(Hdr) - 8);
                InlineScan S;
                if (k2 == key && inlio::Get(r, S) && S.sites.size() == g.count) return S;
            }
        }
    }
    InlineScan S = ScanInlines(*im_, fns, o);
    if (!file.empty()) {
        inlio::W w; w.u64(key); inlio::Put(w, S);
        h.count = (uint32_t)S.sites.size();
        std::string tmp = file + "." + std::to_string((long)getpid()) + ".tmp";
        int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            bool ok = write(fd, &h, sizeof h) == (ssize_t)sizeof h;
            for (size_t off = 0; ok && off < w.b.size();) { ssize_t n = write(fd, w.b.data() + off, w.b.size() - off); if (n <= 0) ok = false; else off += (size_t)n; }
            close(fd);
            if (!ok || rename(tmp.c_str(), file.c_str()) != 0) unlink(tmp.c_str());
        }
    }
    return S;
}

const std::vector<InlineSite>* Decompiler::inlineSites(uint32_t rva) {
    static const bool off = getenv("REVERSEME_DC_NO_INLINES") != nullptr;
    if (off) return nullptr;
    if (!inlLoaded_) {
        inlLoaded_ = true;
        std::string file;
        file = SumBase(cacheFile_).empty() ? std::string() : SumBase(cacheFile_) + ".dcinl";
        Hdr h{};
        if (cacheHdr_.size() >= sizeof h) memcpy(&h, cacheHdr_.data(), sizeof h);
        static const char kInl[8] = { 'D', 'C', 'I', 'N', 'L', 0, 0, 1 };
        memcpy(h.magic, kInl, 8); h.format = kInlFormat;
        std::vector<uint8_t> f;
        bool ok = false;
        std::vector<InlineSite> all;
        if (!file.empty() && ReadAll(file, f)) {
            Hdr g; memcpy(&g, f.data(), sizeof g);
            if (!memcmp(g.magic, h.magic, 8) && g.format == h.format && !memcmp(g.sha, h.sha, 32) && g.toolStamp == h.toolStamp && g.toolSize == h.toolSize) {
                size_t o = sizeof(Hdr); ok = true;
                for (uint32_t i = 0; i < g.count && ok; ++i) {
                    uint32_t v[22]; InlineSite s;
                    for (int k = 0; k < 22 && ok; ++k) ok = GetU32(f, o, v[k]);
                    if (!ok) break;
                    s.func = v[0]; s.start = v[1]; s.end = v[2]; s.tmpl = v[3]; s.tstart = v[4]; s.tmplLen = (int)v[5]; s.matched = (int)v[6];
                    s.skipped = (int)v[7]; s.imms = (int)v[8]; s.immsEq = (int)v[9]; s.calls = (int)v[10]; s.exact = (int)v[11];
                    s.evMatched = (int)v[12]; s.evTotal = (int)v[13]; s.kind = (char)(v[14] & 0xFF); s.fuzzy = (v[14] >> 8) & 1; s.cls = v[15];
                    uint32_t bl = v[16]; s.tcallers = (int)v[17];
                    { InlineCollapse& c = s.col; c.ok = v[18] & 1; c.intLive = (v[18] >> 1) & 1; c.fltLive = (v[18] >> 2) & 1; c.flagsWritten = (v[18] >> 3) & 1;
                      c.retIntSize = (uint8_t)(v[18] >> 8); c.retFltSize = (uint8_t)(v[18] >> 16); c.retIntReg = (uint16_t)v[19]; c.retFltReg = (uint16_t)(v[19] >> 16);
                      for (int k = 0; k < 4; ++k) { c.arg[k] = (int8_t)(v[20] >> (8 * k)); c.arg[4 + k] = (int8_t)(v[21] >> (8 * k)); } }
                    if (o + bl > f.size()) { ok = false; break; }
                    s.bindings.assign((const char*)&f[o], bl); o += bl;
                    uint32_t ni; ok = GetU32(f, o, ni);
                    for (uint32_t k = 0; k < ni && ok; ++k) { uint32_t r; ok = GetU32(f, o, r); s.insns.push_back(r); }
                    all.push_back(std::move(s));
                }
                if (o != f.size()) ok = false;
            }
        }
        if (!ok) {
            all.clear();
            NativeAnalyze::Report rep; std::string e;
            std::vector<std::pair<uint32_t, uint32_t>> fns;
            if (NativeAnalyze::Analyze(im_->path, rep, e)) for (auto& fe : rep.functions) fns.push_back({ (uint32_t)fe.beginRva, (uint32_t)fe.endRva });
            else fns = PdataExtents(*im_);
            std::sort(fns.begin(), fns.end()); fns.erase(std::unique(fns.begin(), fns.end()), fns.end());
            InlineScan S = scanInlinesCached(fns, InlineOptions());
            for (auto& s : S.sites) if (s.conf() >= 1 && s.kind == 't') all.push_back(std::move(s));   // repeated regions (kind c) stay out of the output
            if (!file.empty()) {
                std::vector<uint8_t> b;
                for (auto& s : all) {
                    uint32_t v[22] = { s.func, s.start, s.end, s.tmpl, s.tstart, (uint32_t)s.tmplLen, (uint32_t)s.matched, (uint32_t)s.skipped, (uint32_t)s.imms,
                                       (uint32_t)s.immsEq, (uint32_t)s.calls, (uint32_t)s.exact, (uint32_t)s.evMatched, (uint32_t)s.evTotal,
                                       (uint32_t)(uint8_t)s.kind | ((uint32_t)s.fuzzy << 8), s.cls, (uint32_t)s.bindings.size(), (uint32_t)s.tcallers,
                                       (uint32_t)s.col.ok | (uint32_t)s.col.intLive << 1 | (uint32_t)s.col.fltLive << 2 | (uint32_t)s.col.flagsWritten << 3 | (uint32_t)s.col.retIntSize << 8 | (uint32_t)s.col.retFltSize << 16,
                                       (uint32_t)s.col.retIntReg | (uint32_t)s.col.retFltReg << 16,
                                       (uint32_t)(uint8_t)s.col.arg[0] | (uint32_t)(uint8_t)s.col.arg[1] << 8 | (uint32_t)(uint8_t)s.col.arg[2] << 16 | (uint32_t)(uint8_t)s.col.arg[3] << 24,
                                       (uint32_t)(uint8_t)s.col.arg[4] | (uint32_t)(uint8_t)s.col.arg[5] << 8 | (uint32_t)(uint8_t)s.col.arg[6] << 16 | (uint32_t)(uint8_t)s.col.arg[7] << 24 };
                    for (uint32_t x : v) PutU32(b, x);
                    b.insert(b.end(), s.bindings.begin(), s.bindings.end());
                    PutU32(b, (uint32_t)s.insns.size());
                    for (uint32_t r : s.insns) PutU32(b, r);
                }
                h.count = (uint32_t)all.size();
                std::string tmp = file + "." + std::to_string((long)getpid()) + ".tmp";
                int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (fd >= 0) {
                    bool w = write(fd, &h, sizeof h) == (ssize_t)sizeof h && (b.empty() || write(fd, b.data(), b.size()) == (ssize_t)b.size());
                    close(fd);
                    if (!w || rename(tmp.c_str(), file.c_str()) != 0) unlink(tmp.c_str());
                }
            }
        }
        for (auto& s : all) inl_[s.func].push_back(std::move(s));
    }
    auto it = inl_.find(rva);
    return it == inl_.end() ? nullptr : &it->second;
}

void Decompiler::flushSummaryCache() {
    if (cacheFile_.empty() || !cacheDirty_) return;
    FileLock lock(cacheFile_);
    Hdr h; memcpy(&h, cacheHdr_.data(), sizeof h);
    // merge: what another process wrote since we loaded, plus ours (ours win)
    std::unordered_map<uint32_t, Summary> all;
    { std::vector<uint8_t> f; if (ReadAll(cacheFile_, f)) Parse(f, h, all); }
    for (auto& [rva, s] : sums_) {
        if (!s.known || open_.count(rva) || volatile_.count(rva)) continue;   // only settled, order-independent summaries
        all[rva] = s;
    }
    std::vector<uint8_t> body; body.reserve(all.size() * 20);
    for (auto& [rva, s] : all) Put(body, rva, s);
    h.count = (uint32_t)all.size();
    std::string tmp = cacheFile_ + "." + std::to_string((long)getpid()) + ".tmp";
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return;
    bool ok = write(fd, &h, sizeof h) == (ssize_t)sizeof h;
    size_t off = 0;
    while (ok && off < body.size()) { ssize_t w = write(fd, body.data() + off, body.size() - off); if (w <= 0) ok = false; else off += (size_t)w; }
    close(fd);
    if (!ok || rename(tmp.c_str(), cacheFile_.c_str()) != 0) { unlink(tmp.c_str()); return; }
    cacheDirty_ = 0;
}

} // namespace dc
