#pragma once
#include "platform_compat.h"
// ---------------------------------------------------------------------------
// BinaryCache.h  --  the persistent analysis index  (.reverseme/cache/<sha16>.idx)
//                    plan item C.1
//
// WHY THIS EXISTS
//   `digest --where` re-disassembles ~7.5 MB of code on EVERY invocation. Sharing
//   the parsed PE across a `script` batch saves ~0.3 s; the scan itself is ~1.5 s
//   and was paid again for every one of the 40-150 commands an investigation
//   issues. Three whole-image scans cost 25.9 s standalone and 26.0 s batched --
//   i.e. batching bought nothing, because there was no index.
//
//   So: extract the structural traits ONCE, write them to a file, and memory-map
//   that file thereafter. A trait query then costs a binary search per function
//   instead of a disassembly.
//
// THE CORRECTNESS RULE (non-negotiable, see docs/TOOLING_PLAN_PHASE2.md)
//   A cache that serves subtly stale data is worse than no cache: every
//   downstream conclusion inherits the error with no visible symptom. Therefore:
//
//     * The index is keyed by the SHA256 of the binary AND validated against it
//       on every open. A different build gets a different file; a rewritten
//       binary with the same name invalidates the index instead of answering
//       from it.
//     * The header stamps BOTH a hand-maintained extraction-format version
//       (kExtractVersion, bump it when the trait extractor changes) AND the
//       TimeDateStamp/SizeOfImage of the ReverseMe.exe that wrote it. The second
//       one is the belt to the first one's braces: if the tool binary changed at
//       all, the index is treated as stale, because a change to the extractor
//       that someone forgot to version would otherwise serve facts the current
//       tool would not produce. Over-invalidating costs one rebuild; under-
//       invalidating costs a wrong answer nobody can see.
//     * The body carries a hash, checked on open. A truncated or torn file is
//       rejected, not partially believed.
//     * The `complete` flag is written LAST. An index that does not claim to be
//       complete is never used as if it were.
//     * Every rejection path is soft: the caller falls back to the live scan and
//       SAYS the cache was bypassed. There is no "fail closed" here, and no
//       partial index is ever served as a whole one.
//
// ON-DISK LAYOUT  (little-endian, single file, designed for mmap + zero copy)
//
//   +--------------------------------------------------------------+ 0
//   | Header (256 bytes, fixed)                                    |
//   |   magic "RMIDX1", formatVersion, extractVersion              |
//   |   sha256[32] + fileSize of the indexed binary                |
//   |   imageBase, toolStamp/toolSizeOfImage, builtUnix            |
//   |   fnCount, fromAnalyzer, fromPdata, flags(bit0 = complete)   |
//   |   scannedBytes / execBytes  (the coverage numbers the verb    |
//   |                              must keep reporting truthfully)  |
//   |   fnOff, valOff/valCount, strIdxOff/strIdxCount,             |
//   |   strOff/strSize, bodyHash, totalSize                        |
//   +--------------------------------------------------------------+ fnOff
//   | FnEntry[fnCount]  -- 128 bytes each, SORTED BY `begin`        |
//   |   fixed-size records so lookup is a binary search over a      |
//   |   mapped array with no per-entry allocation and no parsing.   |
//   |   Each variable-length trait set is an (offset,count) span    |
//   |   into the value pool below.                                  |
//   +--------------------------------------------------------------+ valOff
//   | int64 valPool[valCount]                                       |
//   |   every trait set concatenated, each span ASCENDING SORTED so |
//   |   membership is std::lower_bound on the mapped bytes.         |
//   |   Spans: dispAll, dispR, dispW, imm, call, vslot, global,     |
//   |          bitSet, bitTest   (SpanId below)                     |
//   +--------------------------------------------------------------+ strIdxOff
//   | uint32 strIdx[strIdxCount]                                    |
//   |   per-function string spans; each value is a byte offset into |
//   |   the string pool. Insertion ORDER and DUPLICATES are         |
//   |   preserved, because the live scanner keeps both and the      |
//   |   --verify comparison is exact.                               |
//   +--------------------------------------------------------------+ strOff
//   | char strPool[strSize]                                         |
//   |   NUL-terminated UTF-8 blobs, deduplicated. Offset 0 is a     |
//   |   single NUL so 0 can mean "empty/none".                      |
//   +--------------------------------------------------------------+ totalSize
//
//   Everything after the header is covered by bodyHash. All four regions are
//   8-byte aligned so the mapped pointers can be used directly as
//   `const FnEntry*` / `const int64_t*` without copying.
//
// WHAT IS *NOT* IN HERE, AND WHY
//   Per-SITE information (which instruction produced a trait) is deliberately
//   absent. `digest --where` matches at FUNCTION granularity, so a set per
//   function is exactly what it needs. Verbs that answer at instruction
//   granularity (fieldio/fieldwrite) additionally recover hits from raw bytes
//   past a decoder desync, i.e. from code no function-scoped decode ever sees;
//   a function-level prefilter would drop those functions entirely and turn a
//   real hit into a silent miss. They are therefore NOT served from this index.
//
// The Windows-dependent reader/writer is behind REVERSEME_BINCACHE_IMPL so that
// NativeDecompile.cpp (which includes this header first, before <windows.h> and
// <string>) keeps compiling unchanged and only sees the POD layout.
// ---------------------------------------------------------------------------

#include <cstdint>
#include <cstddef>

namespace bincache {

static const char     kMagic[8]       = { 'R','M','I','D','X','1','\0','\0' };
static const uint32_t kFormatVersion  = 1;

// BUMP THIS whenever the meaning of any extracted trait changes (a new operand
// filter, a different notion of "global", a widened immediate set...). It is the
// human-declared half of staleness detection; the tool-binary stamp below is the
// automatic half that catches the times this constant is forgotten.
static const uint32_t kExtractVersion = 7;   // 2: tail-call (jmp) edges in SP_CALL; 3: rbp is a field base unless UNWIND_INFO says frame reg; 4: record strings; 5: indirect edges (IndRec region); 6: chunks belong to their owner (function model); 7: data_ptr edges (every fn pointer stored in data)

// Order of the per-function trait spans inside FnEntry. Do not renumber without
// bumping kFormatVersion: these indices are on disk.
enum SpanId {
    SP_DISP_ALL = 0,   // every non-stack memory displacement touched
    SP_DISP_R,         // ...that were read
    SP_DISP_W,         // ...that were written
    SP_IMM,            // immediates
    SP_CALL,           // direct call targets (RVA)
    SP_VSLOT,          // call/jmp [reg+NN] -> vtable slot NN
    SP_GLOBAL,         // rip-relative + absolute global RVAs
    SP_BITSET,         // displacements hit by bts/btr/btc
    SP_BITTEST,        // displacements hit by bt/test
    SP_COUNT
};

enum FnFlag : uint32_t {
    FF_ONLY_RET      = 1u << 0,   // body is effectively `ret`
    FF_CONST_RET     = 1u << 1,   // returns a compile-time constant
    FF_THUNK         = 1u << 2,   // single unconditional jmp elsewhere
    FF_BACK_EDGE     = 1u << 3,   // contains a backward jump -> loops
    FF_FROM_ANALYZER = 1u << 4    // came from the analyzer set, not .pdata-only
};

enum HdrFlag : uint32_t {
    HF_COMPLETE = 1u << 0,        // written last; absent => never trust the file
    HF_INDIRECT = 1u << 1         // the IndRec region was computed (it may still be empty)
};

#pragma pack(push, 1)

struct Header {
    char     magic[8];            // "RMIDX1"
    uint32_t formatVersion;
    uint32_t extractVersion;
    uint8_t  sha256[32];          // of the INDEXED BINARY, re-verified on open
    uint64_t fileSize;            // of the indexed binary
    uint64_t imageBase;
    uint64_t builtUnix;
    uint32_t toolStamp;           // PE TimeDateStamp of the ReverseMe.exe that wrote it
    uint32_t toolSizeOfImage;     // ...and its SizeOfImage; together, "same tool build?"
    uint32_t fnCount;
    uint32_t fromAnalyzer;        // provenance counts the verb must keep printing
    uint32_t fromPdata;
    uint32_t flags;               // HdrFlag
    uint64_t scannedBytes;        // coverage, verbatim from the build-time scan set
    uint64_t execBytes;
    uint64_t fnOff, valOff, valCount, strIdxOff, strIdxCount, strOff, strSize;
    uint64_t bodyHash;            // FNV-1a 64 over [sizeof(Header), totalSize)
    uint64_t totalSize;
    uint64_t indOff, indCount;    // IndRec[indCount] (indirect edges, IndirectEdges.h), sorted by (src, dst)
    uint8_t  reserved[56];
};

struct FnEntry {
    uint32_t begin, end;          // the scan range, exactly as the live path forms it
    uint32_t size;                // FnTraits::size (== end-begin at extraction time)
    uint32_t indirect;
    uint32_t insns;
    uint32_t flags;               // FnFlag
    int64_t  constRetVal;
    uint32_t spanOff[SP_COUNT];   // into valPool
    uint32_t spanCnt[SP_COUNT];
    uint32_t strOff, strCnt;      // into strIdx
    uint32_t reserved[4];
};

// One INDIRECT edge (IndirectEdges.h computes them; kinds there). Not a function
// trait: it is derived from the whole module (RTTI vtables, function-pointer tables)
// plus a per-function dataflow, so it lives in its own region, not in the spans.
struct IndRec {
    uint32_t src;                 // calling / referencing function start (0 = data: a vtable slot)
    uint32_t dst;                 // target function start
    uint32_t site;                // instruction RVA (0 for vtable slots; the data cell for data_ptr)
    uint32_t aux;                 // vtable RVA / table RVA
    uint16_t kind;                // iedge::Kind
    uint16_t slot;                // vtable slot index / table entry index
    uint32_t pad;
};

#pragma pack(pop)

static_assert(sizeof(IndRec) == 24, "indirect edge record must stay 24 bytes");
static_assert(sizeof(Header)  == 256, "index header must stay 256 bytes");
static_assert(sizeof(FnEntry) == 128, "index function record must stay 128 bytes");

// FNV-1a 64. Not a cryptographic check -- it exists to catch truncation and torn
// writes, which is what actually happens to a file two agents may be racing on.
inline uint64_t BodyHash(const void* p, size_t n) {
    const uint8_t* b = (const uint8_t*)p;
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < n; ++i) { h ^= b[i]; h *= 1099511628211ull; }
    return h;
}

} // namespace bincache

// ===========================================================================
//  Reader / writer.  Only compiled where the includer opts in.
// ===========================================================================
#if defined(REVERSEME_BINCACHE_IMPL)

#include <string>
#include <vector>
#include <map>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include "StoreAnchor.h"
#include <ctime>
// platform_compat.h (included at the top of this file) supplies the POSIX
// primitives used below — open/write/close/mkdir/mmap/stat/readlink/getpid —
// in place of <windows.h>. The Win32 HANDLE-based file mapping and the atomic
// CreateFile/WriteFile/MoveFileEx writer have been rewritten to mmap/POSIX.

namespace bincache {

// ---------------------------------------------------------------------------
// where the index lives
// ---------------------------------------------------------------------------
inline std::string CacheRoot() {
    const char* e = std::getenv("REVERSEME_CACHE_DIR");
    if (e && *e) return e;
    return rmstore::SubDir("cache");
}

inline void EnsureCacheDir() {
    // Create every parent directory in turn. StoreAnchor.h yields '/'-separated
    // POSIX paths on Linux; mkdir on an existing segment simply returns EEXIST,
    // which is fine — we only care that the leaf exists afterwards.
    std::string d = CacheRoot(), cur;
    for (size_t i = 0; i <= d.size(); ++i) {
        if (i == d.size() || d[i] == '/') {
            if (!cur.empty()) ::mkdir(cur.c_str(), 0777);
            if (i < d.size()) cur += '/';
        } else cur += d[i];
    }
}

// Per-binary subfolder: every cache file for one module lives under <cache>/<sha16>/ so the cache
// directory is browsable by binary instead of a flat soup of <sha16>.* files. Keyed by the first 16
// hex chars of the sha256 (same key the flat names used). Creates the folder (and root) on demand.
// Callers keep their existing file NAME inside it, so sibling-deriving logic (e.g. dcsum->dcinl) is
// unaffected — only the containing directory changed.
inline std::string BinCacheDir(const std::string& sha64) {
    EnsureCacheDir();
    std::string d = CacheRoot() + "/" + sha64.substr(0, 16);
    ::mkdir(d.c_str(), 0777);
    return d;
}

inline std::string PathForSha(const std::string& sha64) {
    return BinCacheDir(sha64) + "/" + sha64.substr(0, 16) + ".idx";
}

inline bool HexToSha(const std::string& sha64, uint8_t out[32]) {
    if (sha64.size() < 64) return false;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1; };
    for (int i = 0; i < 32; ++i) {
        int a = nib(sha64[i * 2]), b = nib(sha64[i * 2 + 1]);
        if (a < 0 || b < 0) return false;
        out[i] = (uint8_t)((a << 4) | b);
    }
    return true;
}

// Identity of the RUNNING reverseme tool. Used so that rebuilding the tool
// invalidates every index it wrote, whether or not anyone remembered to bump
// kExtractVersion.
//
// On Windows this read the tool's own PE TimeDateStamp/SizeOfImage. On Linux
// the running binary is an ELF with no such header, so we repurpose the two
// fields with the equivalent-strength signal from the executable on disk: its
// modification time (stands in for the build timestamp) and its byte size. A
// rebuild changes at least one of them, which is exactly the invalidation the
// original guaranteed. The on-disk field names (toolStamp/toolSizeOfImage) are
// kept for format stability; only their derivation is platform-specific.
inline void ToolIdentity(uint32_t& stamp, uint32_t& sizeOfImage) {
    stamp = 0; sizeOfImage = 0;
    char exe[4096];
    ssize_t n = ::readlink("/proc/self/exe", exe, sizeof exe - 1);
    if (n <= 0) return;
    exe[n] = '\0';
    struct stat st{};
    if (::stat(exe, &st) != 0) return;
    stamp       = (uint32_t)st.st_mtime;                 // build time  (~ PE TimeDateStamp)
    sizeOfImage = (uint32_t)((uint64_t)st.st_size & 0xFFFFFFFFu);  // tool size (~ SizeOfImage)
}

// ---------------------------------------------------------------------------
// READER -- a memory-mapped, zero-copy view
// ---------------------------------------------------------------------------
class View {
public:
    View() = default;
    ~View() { Close(); }
    View(const View&) = delete;
    View& operator=(const View&) = delete;

    bool          ok    = false;
    std::string   why;                 // why the index was NOT usable; printed by callers
    std::string   path;
    const Header* hdr    = nullptr;
    const FnEntry* fns   = nullptr;
    const int64_t* vals  = nullptr;
    const uint32_t* sidx = nullptr;
    const char*    strs  = nullptr;
    const IndRec*  ind   = nullptr;     // indirect edges (hdr->indCount of them)

    void Close() {
        map_.close();                       // munmap + reset (RAII in platform_compat)
        view_ = nullptr; size_ = 0;
        hdr = nullptr; fns = nullptr; vals = nullptr; sidx = nullptr; strs = nullptr; ind = nullptr; ok = false;
    }

    // Open + validate. NEVER throws, never half-succeeds: on any problem `ok` is
    // false and `why` explains it in one line the caller can print verbatim.
    bool Open(const std::string& sha64, uint64_t binFileSize, bool checkToolStamp = true) {
        Close();
        path = PathForSha(sha64);
        // Read-only, whole-file, private mmap. If a concurrent writer atomically
        // renames a new index over this path, our mapping keeps the old inode —
        // which is the correct, tear-free behaviour, exactly as the Win32
        // FILE_SHARE_READ|WRITE open intended.
        if (!map_.open(path.c_str())) { why = "no index on disk"; return false; }
        if (map_.size < sizeof(Header)) { why = "index file is shorter than its header"; Close(); return false; }
        size_ = map_.size;
        view_ = map_.data;

        const Header* h = (const Header*)view_;
        if (std::memcmp(h->magic, kMagic, 8) != 0)         { why = "not an index file (bad magic)"; Close(); return false; }
        if (h->formatVersion != kFormatVersion)            { why = "index format version " + std::to_string(h->formatVersion) + " != " + std::to_string(kFormatVersion); Close(); return false; }
        if (h->extractVersion != kExtractVersion)          { why = "index extraction version " + std::to_string(h->extractVersion) + " != " + std::to_string(kExtractVersion); Close(); return false; }
        if (!(h->flags & HF_COMPLETE))                     { why = "index is marked incomplete (interrupted build)"; Close(); return false; }
        if (h->totalSize != (uint64_t)size_)               { why = "index size on disk does not match its header (truncated?)"; Close(); return false; }
        uint8_t want[32];
        if (!HexToSha(sha64, want))                        { why = "cannot parse the binary's sha256"; Close(); return false; }
        if (std::memcmp(want, h->sha256, 32) != 0)         { why = "index was built for a DIFFERENT build of this binary"; Close(); return false; }
        if (binFileSize && h->fileSize != binFileSize)     { why = "indexed binary size differs"; Close(); return false; }
        if (checkToolStamp) {
            uint32_t ts = 0, si = 0; ToolIdentity(ts, si);
            if (ts && (ts != h->toolStamp || si != h->toolSizeOfImage)) {
                why = "index was written by a different reverseme build"; Close(); return false; }
        }
        // Region bounds, before any pointer is handed out.
        auto fits = [&](uint64_t off, uint64_t bytes) { return off >= sizeof(Header) && off + bytes <= (uint64_t)size_ && off + bytes >= off; };
        if (!fits(h->fnOff,     (uint64_t)h->fnCount * sizeof(FnEntry)) ||
            !fits(h->valOff,    h->valCount * sizeof(int64_t)) ||
            !fits(h->strIdxOff, h->strIdxCount * sizeof(uint32_t)) ||
            !fits(h->strOff,    h->strSize) ||
            (h->indCount && !fits(h->indOff, h->indCount * sizeof(IndRec)))) { why = "index region table is out of bounds"; Close(); return false; }
        if (h->strSize && view_[h->strOff + h->strSize - 1] != 0) { why = "index string pool is not terminated"; Close(); return false; }
        if (BodyHash(view_ + sizeof(Header), size_ - sizeof(Header)) != h->bodyHash) {
            why = "index body hash mismatch (corrupt or torn write)"; Close(); return false; }

        hdr  = h;
        fns  = (const FnEntry*)(view_ + h->fnOff);
        vals = (const int64_t*)(view_ + h->valOff);
        sidx = (const uint32_t*)(view_ + h->strIdxOff);
        strs = (const char*)(view_ + h->strOff);
        ind  = h->indCount ? (const IndRec*)(view_ + h->indOff) : nullptr;
        ok = true; why.clear();
        return true;
    }

    // Binary search by function start. Returns nullptr when absent -- the caller
    // then scans that ONE range live rather than answering without it.
    const FnEntry* find(uint32_t begin) const {
        if (!ok || !hdr->fnCount) return nullptr;
        size_t lo = 0, hi = hdr->fnCount;
        while (lo < hi) { size_t m = (lo + hi) / 2;
            if (fns[m].begin < begin) lo = m + 1; else hi = m; }
        if (lo < hdr->fnCount && fns[lo].begin == begin) return &fns[lo];
        return nullptr;
    }

    const int64_t* span(const FnEntry& fe, int sp, uint32_t& n) const {
        n = fe.spanCnt[sp];
        return n ? vals + fe.spanOff[sp] : nullptr;
    }
    // Membership on a sorted span, straight off the mapped bytes.
    bool has(const FnEntry& fe, int sp, int64_t v) const {
        uint32_t n = 0; const int64_t* a = span(fe, sp, n);
        if (!n) return false;
        return std::binary_search(a, a + n, v);
    }
    const char* str(const FnEntry& fe, uint32_t i) const {
        if (i >= fe.strCnt) return nullptr;
        uint32_t off = sidx[fe.strOff + i];
        if (off >= hdr->strSize) return nullptr;
        return strs + off;
    }

private:
    RM::MappedFile map_;                    // owns the mmap; data/size mirrored below
    const uint8_t* view_ = nullptr;
    size_t size_ = 0;
};

// ---------------------------------------------------------------------------
// WRITER
// ---------------------------------------------------------------------------
class Builder {
public:
    Header h{};
    std::vector<FnEntry>  fns;
    std::vector<int64_t>  vals;
    std::vector<uint32_t> sidx;
    std::string           strPool;
    std::map<std::string, uint32_t> strMap;
    std::vector<IndRec>   ind;          // indirect edges, written sorted by (src, dst, kind, site)

    Builder() {
        std::memcpy(h.magic, kMagic, 8);
        h.formatVersion  = kFormatVersion;
        h.extractVersion = kExtractVersion;
        ToolIdentity(h.toolStamp, h.toolSizeOfImage);
        strPool.push_back('\0');            // offset 0 == the empty string
    }

    uint32_t intern(const std::string& s) {
        if (s.empty()) return 0;
        auto it = strMap.find(s);
        if (it != strMap.end()) return it->second;
        uint32_t off = (uint32_t)strPool.size();
        strPool.append(s); strPool.push_back('\0');
        strMap.emplace(s, off);
        return off;
    }

    // `v` must already be ascending-sorted (every caller feeds it from a std::set).
    void addSpan(FnEntry& fe, int sp, const std::vector<int64_t>& v) {
        fe.spanOff[sp] = (uint32_t)vals.size();
        fe.spanCnt[sp] = (uint32_t)v.size();
        vals.insert(vals.end(), v.begin(), v.end());
    }
    void addStrings(FnEntry& fe, const std::vector<std::string>& v) {
        fe.strOff = (uint32_t)sidx.size();
        fe.strCnt = (uint32_t)v.size();
        for (auto& s : v) sidx.push_back(intern(s));
    }

    // Atomic: build the whole image in memory, write to a per-process temp file,
    // then MoveFileEx over the target. Two agents indexing at once can therefore
    // never expose a half-written file, and a crash leaves the old index intact.
    bool Write(const std::string& sha64, std::string& err) {
        EnsureCacheDir();
        if (!HexToSha(sha64, h.sha256)) { err = "bad sha256"; return false; }
        std::sort(fns.begin(), fns.end(), [](const FnEntry& a, const FnEntry& b) { return a.begin < b.begin; });
        h.fnCount = (uint32_t)fns.size();
        h.builtUnix = (uint64_t)time(nullptr);

        auto pad8 = [](uint64_t x) { return (x + 7) & ~7ull; };
        uint64_t off = sizeof(Header);
        h.fnOff = off;                       off = pad8(off + (uint64_t)fns.size() * sizeof(FnEntry));
        h.valOff = off; h.valCount = vals.size();
                                             off = pad8(off + vals.size() * sizeof(int64_t));
        h.strIdxOff = off; h.strIdxCount = sidx.size();
                                             off = pad8(off + sidx.size() * sizeof(uint32_t));
        h.strOff = off; h.strSize = strPool.size();
                                             off = pad8(off + strPool.size());
        std::sort(ind.begin(), ind.end(), [](const IndRec& a, const IndRec& b) {
            return a.src != b.src ? a.src < b.src : a.dst != b.dst ? a.dst < b.dst : a.kind != b.kind ? a.kind < b.kind
                 : a.site != b.site ? a.site < b.site : a.aux != b.aux ? a.aux < b.aux : a.slot < b.slot; });
        h.indOff = off; h.indCount = ind.size();
                                             off = pad8(off + ind.size() * sizeof(IndRec));
        h.totalSize = off;
        h.flags |= HF_COMPLETE;

        std::vector<uint8_t> buf((size_t)h.totalSize, 0);
        if (!fns.empty())     std::memcpy(&buf[(size_t)h.fnOff],     fns.data(),     fns.size() * sizeof(FnEntry));
        if (!vals.empty())    std::memcpy(&buf[(size_t)h.valOff],    vals.data(),    vals.size() * sizeof(int64_t));
        if (!sidx.empty())    std::memcpy(&buf[(size_t)h.strIdxOff], sidx.data(),    sidx.size() * sizeof(uint32_t));
        if (!strPool.empty()) std::memcpy(&buf[(size_t)h.strOff],    strPool.data(), strPool.size());
        if (!ind.empty())     std::memcpy(&buf[(size_t)h.indOff],    ind.data(),     ind.size() * sizeof(IndRec));
        h.bodyHash = BodyHash(buf.data() + sizeof(Header), (size_t)h.totalSize - sizeof(Header));
        std::memcpy(buf.data(), &h, sizeof(Header));

        // Write to a per-process temp file, then rename() over the target.
        // POSIX rename is an atomic replace within a filesystem, so two agents
        // indexing at once never expose a half-written file and a crash leaves
        // the previous index intact — the same guarantee MoveFileEx gave.
        std::string dst = PathForSha(sha64);
        std::string tmp = dst + "." + std::to_string((long)::getpid()) + ".tmp";
        int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) { err = "cannot create " + tmp; return false; }
        bool okw = true;
        size_t off2 = 0, total = buf.size();
        while (off2 < total) {
            ssize_t w = ::write(fd, buf.data() + off2, total - off2);
            if (w <= 0) { okw = false; break; }
            off2 += (size_t)w;
        }
        ::close(fd);
        if (!okw) { ::unlink(tmp.c_str()); err = "short write to index temp file"; return false; }
        if (::rename(tmp.c_str(), dst.c_str()) != 0) {
            ::unlink(tmp.c_str()); err = "cannot replace " + dst; return false; }
        return true;
    }
};

} // namespace bincache

#endif // REVERSEME_BINCACHE_IMPL
