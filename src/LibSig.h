#pragma once
// ---------------------------------------------------------------------------
// LibSig.h -- library function signatures (FLIRT-like) for statically linked code.
//
// A signature is one function's bytes with every relocated field wildcarded,
// plus the facts those relocations point at (callee name, imported API name,
// the constant bytes of referenced read-only data). Matching = the masked
// bytes are equal AND the function ends where the signature ends AND every
// checkable reference agrees. A function that several DIFFERENT names still
// fit after the reference checks is left unnamed: a missing name beats a
// wrong one. docs/SIGS.md has the format, the generator and the numbers.
// ---------------------------------------------------------------------------
#include <cstdint>
#include <map>
#include <string>
#include <unordered_map>
#include <vector>

namespace libsig {

enum RefKind : uint8_t {
    RK_WILD   = 0,   // wildcard only (unknown / writable data / section-relative)
    RK_FUNC   = 1,   // code symbol: `name` is the (decorated) callee name
    RK_IMPORT = 2,   // __imp_X: `name` is the imported API name (IAT slot)
    RK_DATA   = 3,   // read-only constant: `data` is its first bytes
};

// How the field encodes its target, so the matcher can follow it in a PE image.
enum RefEnc : uint8_t {
    RE_REL32 = 0,    // target = field + 4 + k + int32   (k = bytes after the field in the insn)
    RE_ABS64 = 1,    // target = uint64 - imageBase
    RE_RVA32 = 2,    // target = uint32  (ADDR32NB)
    RE_OTHER = 3,    // not followable (SECTION / SECREL / ADDR32 ...)
};

struct Ref {
    uint32_t off = 0;              // field offset inside the function
    uint8_t  size = 4;             // wildcarded bytes
    uint8_t  kind = RK_WILD;
    uint8_t  enc = RE_OTHER;
    uint8_t  k = 0;                // RE_REL32 only
    std::string name;              // RK_FUNC / RK_IMPORT
    std::vector<uint8_t> data;     // RK_DATA (<= 24 bytes)
};

struct Sig {
    std::string name;              // decorated (as the object file spells it)
    std::string lib;               // signature set it came from (sig:<lib> on apply)
    std::vector<uint8_t> bytes;    // wildcard positions are zero
    std::vector<uint8_t> mask;     // 1 = concrete byte (derived from refs on load)
    std::vector<Ref> refs;
    uint32_t concrete = 0;         // number of concrete bytes
    uint64_t hash = 0;             // FNV-1a over bytes (masked)
};

struct GenStats {
    size_t members = 0, coffObjs = 0, bigObjs = 0, ltcgObjs = 0, importObjs = 0, otherObjs = 0;
    size_t functions = 0, tooSmall = 0, dupSame = 0, kept = 0;
};

struct Db {
    std::string lib;               // header `lib` (one .sig file = one set)
    std::vector<Sig> sigs;
    std::map<std::string, std::string> meta;  // header key/values (source, toolset, ...)
    // filled by Index()
    std::unordered_map<uint64_t, std::vector<uint32_t>> byPrefix;  // PrefixKey(first L concrete bytes, L<=8) -> sig ids
    std::unordered_map<std::string, std::vector<uint32_t>> byName;
    void Index();
    void Add(Sig s);               // computes mask/concrete/hash
};

// ---- I/O -------------------------------------------------------------------
bool SaveDb(const Db& db, const std::string& path, std::string& err);
bool LoadDb(const std::string& path, Db& db, std::string& err);   // appends into db

// ---- generation -------------------------------------------------------------
// From a COFF archive (.lib) or a single object (.obj).
bool GenFromArchive(const std::string& path, Db& db, GenStats& st, std::string& err, size_t minLen = 6);

// ---- the PE image being matched (or a named build signatures are made from) --
struct Image {
    uint64_t base = 0;
    std::vector<uint8_t> img;                       // mapped by RVA (SizeOfImage bytes)
    struct Sec { uint32_t va = 0, vs = 0, ch = 0; std::string name; };
    std::vector<Sec> secs;
    std::unordered_map<uint32_t, std::string> iat;  // IAT slot RVA -> imported name (or "#ordinal")
    std::vector<uint32_t> relocs;                   // sorted RVAs of DIR64 base-relocation fields
    bool Load(const std::string& path, std::string& err);
    const Sec* SecOf(uint32_t rva) const;
    bool IsCode(uint32_t rva) const;
    bool IsReadOnly(uint32_t rva) const;            // initialised, not writable, not code
    bool In(uint32_t rva, uint32_t n) const { return (uint64_t)rva + n <= img.size(); }
};

struct Fn { uint32_t begin = 0, end = 0; };

// ---- matching ----------------------------------------------------------------
struct MatchOpts {
    uint32_t minConcrete = 16;      // fewer concrete bytes -> needs a verified reference too
    uint32_t minLen = 6;            // never match anything shorter
    bool exactEnd = true;           // the function must END where the signature ends
};

struct Hit {
    uint32_t rva = 0;
    std::string name;               // decorated
    std::string lib;
    uint32_t sigLen = 0, concrete = 0;
    int verified = 0;               // references positively confirmed
    std::string evidence;
};

struct MatchResult {
    std::vector<Hit> hits;
    std::vector<std::pair<uint32_t, std::vector<std::string>>> ambiguous;   // rva -> distinct names left
    size_t fnsScanned = 0, byteMatches = 0, refRejected = 0, tooWeak = 0, endRejected = 0, multiSite = 0;
};

MatchResult Match(const Db& db, const Image& im, const std::vector<Fn>& fns, const MatchOpts& o);

// Does signature `s` match the bytes at `rva` (pattern + end rule only)?
bool PatternAt(const Sig& s, const Image& im, uint32_t rva, const std::vector<Fn>* fns, bool exactEnd);

// ---- signatures from a build that already has names ---------------------------
// names: rva -> name (decorated or not). Callees named in `names` become RK_FUNC refs.
size_t GenFromImage(const Image& im, const std::vector<Fn>& fns, const std::map<uint32_t, std::string>& names,
                    const std::string& lib, Db& db, GenStats& st, size_t minLen = 6);

} // namespace libsig
