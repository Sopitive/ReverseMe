// ============================================================================
// ReAnalysisImpl.cpp — Linux reimplementation of the ReverseMe analysis engine.
//
// The original engine shipped only as a prebuilt Windows static library
// (ReverseMe_Analysis.lib; PeEditor.obj / NativeAnalyze.obj / NativeCFG.obj /
// NativeEnumDetector.obj). Its source was lost, and COFF objects cannot link
// into an ELF binary, so the referenced surface is reimplemented here against
// the authoritative declarations in src/ReAnalysis.h (+ the ported
// NativeAnalyze.h / NativeCFG.h / NativeEnumDetector.h additions).
//
// PE parsing reuses the header-only `decpp` helpers (DecompPostProcess.h) that
// already back the CLI's own analysis, so bounds/section math stays consistent
// with the rest of the tool.
//
// Deliberate honest degradations (return "not recovered" rather than a guessed
// answer — the project's rule is never to emit a confident wrong result):
//   * NativeAnalyze::RecoverJumptable  -> false  (switch targets not injected)
//   * NativeEnumDetector::Scan         -> empty  (no enum annotation overlay)
//   * NativeCFG::BuildRegionTree       -> flat Sequence of blocks (unstructured
//                                         but complete; the emitter's leftover
//                                         sweep renders every block correctly)
// Everything else (Analyze / FindContainingFunction / FindDirectCalleesOf /
// FindXrefsTo / RecoverStructAt / FindVtables / HashAllFunctions / PeEditor /
// NativeCFG::Build+Analyze) is a genuine implementation.
// ============================================================================
#include "platform_compat.h"
#include "winnt_compat.h"

#include <cstdint>
#include <cstring>
#include <cstdio>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <algorithm>
#include <mutex>
#include <fstream>
#include <regex>       // DecompPostProcess.h uses std::regex in readability()

#include "capstone/capstone.h"
#include "DecompPostProcess.h"   // decpp::Sec / pdataArray / pdataBounds / rvaToOff

#include "PeEditor.h"
#include "NativeAnalyze.h"        // + JumpTable / RecoverJumptable
#include "NativeCFG.h"            // + RegionKind / Analyze
#include "NativeEnumDetector.h"   // + LookupSlot / PickBest
#include "NativeDecompile.h"      // ReverseMe::DecompileContext (PluginHost)
#include "PluginHost.h"
#include "NativeAnalyzeDiscover.h"  // function discovery beyond .pdata (R10)
#include "StoreAnchor.h"            // cache directory
#include <sys/stat.h>
#include <unistd.h>

// ============================================================================
// Shared read-only PE loader (path-keyed cache). NativeAnalyze's free functions
// each take a path; loading a 36 MB image per call would be pathological, so the
// bytes + section map are cached exactly like the original lib did.
// ============================================================================
namespace {

struct LoadedPe {
    std::vector<uint8_t>    bytes;
    std::vector<decpp::Sec> secs;
    uint64_t                imageBase = 0;
    bool                    is64 = false;
    uint16_t                machine = 0;
    uint32_t                sizeOfImage = 0;
    uint32_t                textStart = 0, textEnd = 0;   // first executable section span
    bool                    ok = false;
};

std::mutex                          g_loadMu;
std::map<std::string, LoadedPe>     g_loadCache;

bool ParseHeaders(LoadedPe& lp) {
    const auto& b = lp.bytes;
    if (b.size() < 0x40 || b[0] != 'M' || b[1] != 'Z') return false;
    uint32_t peoff; std::memcpy(&peoff, &b[0x3C], 4);
    if ((size_t)peoff + 0x18 + 2 > b.size()) return false;
    if (std::memcmp(&b[peoff], "PE\0\0", 4) != 0) return false;
    uint16_t machine; std::memcpy(&machine, &b[(size_t)peoff + 4], 2);
    uint16_t numSecs; std::memcpy(&numSecs, &b[(size_t)peoff + 6], 2);
    uint16_t optSize; std::memcpy(&optSize, &b[(size_t)peoff + 0x14], 2);
    uint16_t magic;   std::memcpy(&magic,   &b[(size_t)peoff + 0x18], 2);
    lp.machine = machine;
    lp.is64 = (magic == 0x20B);
    // ImageBase + SizeOfImage from the optional header.
    size_t opt = (size_t)peoff + 0x18;
    if (lp.is64) {
        std::memcpy(&lp.imageBase, &b[opt + 0x18], 8);
        std::memcpy(&lp.sizeOfImage, &b[opt + 0x38], 4);
    } else {
        uint32_t ib; std::memcpy(&ib, &b[opt + 0x1C], 4); lp.imageBase = ib;
        std::memcpy(&lp.sizeOfImage, &b[opt + 0x38], 4);
    }
    size_t secTab = opt + optSize;
    for (uint16_t i = 0; i < numSecs; i++) {
        size_t s = secTab + (size_t)i * 40;
        if (s + 40 > b.size()) break;
        decpp::Sec sec{};
        std::memcpy(&sec.vsize,   &b[s + 8],  4);
        std::memcpy(&sec.va,      &b[s + 12], 4);
        std::memcpy(&sec.rawsize, &b[s + 16], 4);
        std::memcpy(&sec.rawptr,  &b[s + 20], 4);
        std::memcpy(&sec.chars,   &b[s + 36], 4);
        lp.secs.push_back(sec);
        if ((sec.chars & 0x20000000u) && lp.textStart == 0) {   // IMAGE_SCN_MEM_EXECUTE
            lp.textStart = sec.va;
            lp.textEnd   = sec.va + (sec.vsize ? sec.vsize : sec.rawsize);
        }
    }
    return true;
}

const LoadedPe* GetLoaded(const std::string& path, std::string& err) {
    std::lock_guard<std::mutex> lk(g_loadMu);
    auto it = g_loadCache.find(path);
    if (it != g_loadCache.end()) {
        if (!it->second.ok) { err = "failed to load PE: " + path; return nullptr; }
        return &it->second;
    }
    LoadedPe lp;
    std::ifstream f(path, std::ios::binary);
    if (!f) { g_loadCache.emplace(path, std::move(lp)); err = "cannot open " + path; return nullptr; }
    f.seekg(0, std::ios::end);
    std::streamoff sz = f.tellg();
    f.seekg(0, std::ios::beg);
    if (sz <= 0) { g_loadCache.emplace(path, std::move(lp)); err = "empty file " + path; return nullptr; }
    lp.bytes.resize((size_t)sz);
    f.read(reinterpret_cast<char*>(lp.bytes.data()), sz);
    if (!ParseHeaders(lp)) {
        lp.bytes.clear();
        g_loadCache.emplace(path, std::move(lp));
        err = "not a valid PE: " + path;
        return nullptr;
    }
    lp.ok = true;
    auto ins = g_loadCache.emplace(path, std::move(lp));
    return &ins.first->second;
}

bool RvaExec(const LoadedPe& lp, uint32_t rva) {
    return decpp::isExec(lp.secs, rva);
}

// Copy [rva, rva+len) of the loaded image into `out`, clamped to what is backed
// by file bytes. Returns the number of bytes actually available.
size_t ReadImage(const LoadedPe& lp, uint32_t rva, uint8_t* out, size_t len) {
    long long off = decpp::rvaToOff(lp.secs, rva);
    if (off < 0) return 0;
    const decpp::Sec* s = decpp::secOf(lp.secs, rva);
    if (!s) return 0;
    size_t availInSec = (s->rawsize > (rva - s->va)) ? (s->rawsize - (rva - s->va)) : 0;
    size_t availInBuf = ((size_t)off < lp.bytes.size()) ? (lp.bytes.size() - (size_t)off) : 0;
    size_t avail = std::min({ len, availInSec, availInBuf });
    if (avail) std::memcpy(out, &lp.bytes[(size_t)off], avail);
    return avail;
}

// FNV-1a 64.
inline uint64_t Fnv1a(const uint8_t* p, size_t n, uint64_t h = 1469598103934665603ULL) {
    for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 1099511628211ULL; }
    return h;
}

csh OpenCs(bool is64) {
    csh h = 0;
    if (cs_open(CS_ARCH_X86, is64 ? CS_MODE_64 : CS_MODE_32, &h) != CS_ERR_OK) return 0;
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    return h;
}

// MSVC RTTI type-name decode: ".?AVFoo@bar@@"  ->  "bar::Foo".
std::string DecodeRttiName(const std::string& mangled) {
    // Strip the ".?AV" / ".?AU" / ".?AW" prefix and the trailing "@@".
    size_t p = 0;
    if (mangled.rfind(".?A", 0) == 0) p = 4;            // ".?AV" etc.
    std::string body = mangled.substr(p);
    size_t end = body.rfind("@@");
    if (end != std::string::npos) body = body.substr(0, end);
    // body is "Name@Namespace@Namespace" (innermost first). Reverse the @-parts.
    std::vector<std::string> parts;
    size_t start = 0;
    for (;;) {
        size_t at = body.find('@', start);
        parts.push_back(body.substr(start, at == std::string::npos ? std::string::npos : at - start));
        if (at == std::string::npos) break;
        start = at + 1;
    }
    std::string out;
    for (auto it = parts.rbegin(); it != parts.rend(); ++it) {
        if (it->empty()) continue;
        if (!out.empty()) out += "::";
        out += *it;
    }
    return out;
}

} // anonymous namespace

// ============================================================================
// PeEditor
// ============================================================================
namespace PeEditor {

void Pe::Rebind() {
    dos = nullptr; nt32 = nullptr; nt64 = nullptr; sections = nullptr; numSections = 0;
    if (bytes.size() < 0x40) return;
    dos = reinterpret_cast<_IMAGE_DOS_HEADER*>(bytes.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) { dos = nullptr; return; }
    size_t peoff = (size_t)dos->e_lfanew;
    if (peoff + sizeof(uint32_t) + sizeof(IMAGE_FILE_HEADER) > bytes.size()) { dos = nullptr; return; }
    uint32_t sig; std::memcpy(&sig, &bytes[peoff], 4);
    if (sig != IMAGE_NT_SIGNATURE) { dos = nullptr; return; }
    auto* fh = reinterpret_cast<IMAGE_FILE_HEADER*>(&bytes[peoff + 4]);
    uint16_t magic;
    std::memcpy(&magic, &bytes[peoff + 4 + sizeof(IMAGE_FILE_HEADER)], 2);
    is64 = (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC);
    if (is64) {
        nt64 = reinterpret_cast<_IMAGE_NT_HEADERS64*>(&bytes[peoff]);
        imageBase        = nt64->OptionalHeader.ImageBase;
        fileAlignment    = nt64->OptionalHeader.FileAlignment;
        sectionAlignment = nt64->OptionalHeader.SectionAlignment;
        headersRawSize   = nt64->OptionalHeader.SizeOfHeaders;
    } else {
        nt32 = reinterpret_cast<_IMAGE_NT_HEADERS*>(&bytes[peoff]);
        imageBase        = nt32->OptionalHeader.ImageBase;
        fileAlignment    = nt32->OptionalHeader.FileAlignment;
        sectionAlignment = nt32->OptionalHeader.SectionAlignment;
        headersRawSize   = nt32->OptionalHeader.SizeOfHeaders;
    }
    numSections = fh->NumberOfSections;
    size_t secOff = peoff + 4 + sizeof(IMAGE_FILE_HEADER) + fh->SizeOfOptionalHeader;
    if (secOff + (size_t)numSections * sizeof(IMAGE_SECTION_HEADER) <= bytes.size())
        sections = reinterpret_cast<_IMAGE_SECTION_HEADER*>(&bytes[secOff]);
    else
        sections = nullptr;
}

_IMAGE_OPTIONAL_HEADER64* Pe::opt64() const { return (is64 && nt64) ? &nt64->OptionalHeader : nullptr; }
_IMAGE_OPTIONAL_HEADER*   Pe::opt32() const { return (!is64 && nt32) ? &nt32->OptionalHeader : nullptr; }

_IMAGE_DATA_DIRECTORY* Pe::dataDirs() const {
    if (is64 && nt64) return nt64->OptionalHeader.DataDirectory;
    if (!is64 && nt32) return nt32->OptionalHeader.DataDirectory;
    return nullptr;
}
unsigned short Pe::numDataDirs() const {
    if (is64 && nt64) return (unsigned short)nt64->OptionalHeader.NumberOfRvaAndSizes;
    if (!is64 && nt32) return (unsigned short)nt32->OptionalHeader.NumberOfRvaAndSizes;
    return 0;
}
unsigned int Pe::sizeOfImage() const {
    if (is64 && nt64) return nt64->OptionalHeader.SizeOfImage;
    if (!is64 && nt32) return nt32->OptionalHeader.SizeOfImage;
    return 0;
}
void Pe::setSizeOfImage(unsigned int v) {
    if (is64 && nt64) nt64->OptionalHeader.SizeOfImage = v;
    else if (!is64 && nt32) nt32->OptionalHeader.SizeOfImage = v;
}

bool Load(const std::string& path, Pe& out, std::string& err) {
    std::ifstream f(path, std::ios::binary);
    if (!f) { err = "cannot open " + path; return false; }
    f.seekg(0, std::ios::end);
    std::streamoff sz = f.tellg();
    f.seekg(0, std::ios::beg);
    if (sz <= 0) { err = "empty file " + path; return false; }
    out.bytes.resize((size_t)sz);
    f.read(reinterpret_cast<char*>(out.bytes.data()), sz);
    out.Rebind();
    if (!out.dos) { err = "not a valid PE: " + path; return false; }
    return true;
}

// Map an rva to a file offset within pe.bytes. Headers are 1:1; section bodies
// map through PointerToRawData. Returns -1 if not backed by file bytes.
static long long RvaToOff(const Pe& pe, uint32_t rva) {
    if (rva < pe.headersRawSize) return (long long)rva;
    if (!pe.sections) return -1;
    for (unsigned i = 0; i < pe.numSections; i++) {
        const auto& s = pe.sections[i];
        uint32_t span = s.Misc.VirtualSize ? s.Misc.VirtualSize : s.SizeOfRawData;
        if (rva >= s.VirtualAddress && rva < s.VirtualAddress + span) {
            uint32_t d = rva - s.VirtualAddress;
            if (d >= s.SizeOfRawData) return -1;             // zero-fill / .bss tail
            return (long long)s.PointerToRawData + d;
        }
    }
    return -1;
}

bool ReadAtRva(const Pe& pe, unsigned int rva, void* dst, uint64_t n) {
    long long off = RvaToOff(pe, rva);
    if (off < 0) return false;
    if ((uint64_t)off + n > pe.bytes.size()) return false;
    std::memcpy(dst, &pe.bytes[(size_t)off], (size_t)n);
    return true;
}

bool RvaToFileOffset(const Pe& pe, unsigned int rva, unsigned int& outOff) {
    long long off = RvaToOff(pe, rva);
    if (off < 0) return false;
    outOff = (unsigned int)off;
    return true;
}

_IMAGE_SECTION_HEADER* FindSectionByName(Pe& pe, const char* name) {
    if (!pe.sections || !name) return nullptr;
    for (unsigned i = 0; i < pe.numSections; i++) {
        char nm[9] = {};
        std::memcpy(nm, pe.sections[i].Name, 8);
        if (std::strncmp(nm, name, 8) == 0) return &pe.sections[i];
    }
    return nullptr;
}

_IMAGE_SECTION_HEADER* SectionContainingRva(Pe& pe, unsigned int rva) {
    if (!pe.sections) return nullptr;
    for (unsigned i = 0; i < pe.numSections; i++) {
        const auto& s = pe.sections[i];
        uint32_t span = s.Misc.VirtualSize ? s.Misc.VirtualSize : s.SizeOfRawData;
        if (rva >= s.VirtualAddress && rva < s.VirtualAddress + span) return &pe.sections[i];
    }
    return nullptr;
}

bool FindImportIatRva(const Pe& pe, const std::string& api, unsigned int& outRva) {
    auto* dd = pe.dataDirs();
    if (!dd || pe.numDataDirs() <= IMAGE_DIRECTORY_ENTRY_IMPORT) return false;
    const auto& idir = dd[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (idir.VirtualAddress == 0 || idir.Size == 0) return false;
    auto readCStr = [&](uint32_t r) {
        std::string s;
        for (uint32_t i = 0; i < 512; i++) {
            uint8_t c = 0;
            if (!ReadAtRva(pe, r + i, &c, 1) || !c) break;
            s.push_back((char)c);
        }
        return s;
    };
    for (uint32_t di = 0;; di++) {
        IMAGE_IMPORT_DESCRIPTOR imp{};
        if (!ReadAtRva(pe, idir.VirtualAddress + di * sizeof(imp), &imp, sizeof(imp))) break;
        if (imp.Name == 0 && imp.FirstThunk == 0) break;
        uint32_t intRva = imp.OriginalFirstThunk ? imp.OriginalFirstThunk : imp.FirstThunk;
        uint32_t iatRva = imp.FirstThunk;
        if (!intRva || !iatRva) continue;
        for (uint32_t i = 0; i < 8192; i++) {
            if (pe.is64) {
                uint64_t thunk = 0;
                if (!ReadAtRva(pe, intRva + i * 8, &thunk, 8) || thunk == 0) break;
                if (thunk & 0x8000000000000000ULL) continue;      // by-ordinal
                std::string nm = readCStr((uint32_t)thunk + 2);   // skip hint
                if (nm == api) { outRva = iatRva + i * 8; return true; }
            } else {
                uint32_t thunk = 0;
                if (!ReadAtRva(pe, intRva + i * 4, &thunk, 4) || thunk == 0) break;
                if (thunk & 0x80000000u) continue;
                std::string nm = readCStr(thunk + 2);
                if (nm == api) { outRva = iatRva + i * 4; return true; }
            }
        }
    }
    return false;
}

} // namespace PeEditor

// ============================================================================
// NativeAnalyze
// ============================================================================
namespace NativeAnalyze {

// Enumerate .pdata primary function begins (coalescing CHAININFO fragments into
// the true extent), producing (beginRva, endRva).
// Xbox 360 (PE machine 0x1F2): .pdata is an array of 8-byte big-endian entries
// {BeginAddress; word: prolog length (8 bits), function length in instructions (22 bits), 32-bit flag, exception flag}.
static void EnumeratePpcPdata(const LoadedPe& lp, std::vector<std::pair<uint32_t,uint32_t>>& fns) {
    const auto& b = lp.bytes; uint32_t pe = 0; std::memcpy(&pe, &b[0x3C], 4);
    size_t ex = (size_t)pe + 0x18 + 0x60 + 3 * 8; if (ex + 8 > b.size()) return;
    uint32_t rva = 0, sz = 0; std::memcpy(&rva, &b[ex], 4); std::memcpy(&sz, &b[ex + 4], 4);
    long long o = rva ? decpp::rvaToOff(lp.secs, rva) : -1;
    if (o < 0 || (size_t)o + sz > b.size()) return;
    auto be = [&](size_t q) { return (uint32_t)b[q] << 24 | (uint32_t)b[q + 1] << 16 | (uint32_t)b[q + 2] << 8 | b[q + 3]; };
    for (size_t i = 0; i + 8 <= sz; i += 8) {
        uint32_t va = be((size_t)o + i), w = be((size_t)o + i + 4), len = ((w >> 8) & 0x3FFFFF) * 4;
        if (!va || va < lp.imageBase || !len) continue;
        fns.push_back({ (uint32_t)(va - lp.imageBase), (uint32_t)(va - lp.imageBase) + len });
    }
}
static void EnumeratePdataFunctions(const LoadedPe& lp,
                                    std::vector<std::pair<uint32_t,uint32_t>>& fns) {
    if (lp.machine == 0x1F2) { EnumeratePpcPdata(lp, fns); return; }
    size_t pdOff, nent;
    if (!decpp::pdataArray(lp.bytes, lp.secs, pdOff, nent) || !nent) return;
    auto beg   = [&](size_t i){ uint32_t v; std::memcpy(&v, &lp.bytes[pdOff + i*12], 4); return v; };
    auto endOf = [&](size_t i){ uint32_t v; std::memcpy(&v, &lp.bytes[pdOff + i*12 + 4], 4); return v; };
    auto chain = [&](size_t i){
        uint32_t ur; std::memcpy(&ur, &lp.bytes[pdOff + i*12 + 8], 4);
        long long uo = decpp::rvaToOff(lp.secs, ur);
        return uo >= 0 && (size_t)uo < lp.bytes.size() && (((lp.bytes[(size_t)uo] >> 3) & 0x1F) & 0x4);
    };
    fns.reserve(nent);
    for (size_t i = 0; i < nent; i++) {
        // Skip CHAININFO continuations that extend the previous primary.
        if (i > 0 && chain(i) && endOf(i-1) == beg(i)) continue;
        uint32_t b = beg(i);
        uint32_t e = endOf(i);
        for (size_t j = i + 1; j < nent; j++) { if (beg(j) != e || !chain(j)) break; e = endOf(j); }
        fns.push_back({ b, e });
    }
}

// String scan: printable-ASCII runs (>=4) in the loaded sections, keyed by rva.
static void ScanStrings(const LoadedPe& lp, std::vector<StringEntry>& out) {
    auto printable = [](uint8_t c){ return (c >= 0x20 && c < 0x7F) || c == '\t'; };
    for (const auto& s : lp.secs) {
        if (s.chars & 0x20000000u) continue;                 // skip executable sections
        long long base = decpp::rvaToOff(lp.secs, s.va);
        if (base < 0) continue;
        size_t n = std::min((size_t)s.rawsize, lp.bytes.size() - (size_t)base);
        size_t i = 0;
        while (i < n) {
            if (printable(lp.bytes[(size_t)base + i])) {
                size_t j = i;
                while (j < n && printable(lp.bytes[(size_t)base + j])) j++;
                if (j - i >= 4) {
                    StringEntry se;
                    se.rva  = s.va + (uint32_t)i;
                    se.value.assign((const char*)&lp.bytes[(size_t)base + i], j - i);
                    se.wide = false;
                    out.push_back(std::move(se));
                }
                i = j + 1;
            } else i++;
        }
        if (out.size() > 400000) break;                       // sanity cap
    }
}

// ---------------------------------------------------------------------------
// Discovered (non-.pdata) functions, cached per process and on disk.
// Disk key: the file's path + size + mtime (no hashing -- Analyze runs in nearly every
// verb and must stay cheap) and kDiscoverVersion. REVERSEME_PDATA_ONLY=1 turns
// discovery off, for comparisons.
// ---------------------------------------------------------------------------
static std::string DiscCachePath(const std::string& peName, uint64_t& size, uint64_t& mtime) {
    struct stat st{}; if (::stat(peName.c_str(), &st) != 0) return "";
    size = (uint64_t)st.st_size; mtime = (uint64_t)st.st_mtime;
    uint64_t hsh = 1469598103934665603ull; for (char c : peName) { hsh ^= (uint8_t)c; hsh *= 1099511628211ull; }
    const char* e = std::getenv("REVERSEME_CACHE_DIR");
    std::string dir = (e && *e) ? std::string(e) : rmstore::SubDir("cache");
    char b[64]; snprintf(b, sizeof b, "/fns_%016llx.bin", (unsigned long long)hsh);
    return dir + b;
}

static const std::vector<nadisc::Fn>& DiscoveredFunctions(const std::string& peName, const LoadedPe& lp,
                                                           const std::vector<std::pair<uint32_t,uint32_t>>& pdata) {
    static std::mutex mu; static std::map<std::string, std::vector<nadisc::Fn>> mem;
    std::lock_guard<std::mutex> g(mu);
    auto it = mem.find(peName); if (it != mem.end()) return it->second;
    std::vector<nadisc::Fn>& res = mem[peName];
    if (const char* po = std::getenv("REVERSEME_PDATA_ONLY"); po && *po && *po != '0') return res;
    uint64_t sz = 0, mt = 0; std::string cp = DiscCachePath(peName, sz, mt);
    struct H { char magic[8]; uint32_t ver; uint32_t n; uint64_t size, mtime; };
    if (!cp.empty()) {
        std::ifstream f(cp, std::ios::binary); H h{};
        if (f && f.read((char*)&h, sizeof h) && !std::memcmp(h.magic, "RMFNS01", 7) && h.ver == nadisc::kDiscoverVersion
            && h.size == sz && h.mtime == mt && h.n < 10000000) {
            res.resize(h.n);
            if (f.read((char*)res.data(), (std::streamsize)(sizeof(nadisc::Fn) * h.n))) return res;
            res.clear();
        }
    }
    // exports
    std::vector<uint32_t> exps;
    {   const auto& b = lp.bytes; uint32_t e = 0; std::memcpy(&e, &b[0x3C], 4);
        uint16_t magic = 0; std::memcpy(&magic, &b[(size_t)e + 24], 2);
        size_t dd = (size_t)e + 24 + (magic == 0x20B ? 112 : 96);
        uint32_t erva = 0, esz = 0; if (dd + 8 <= b.size()) { std::memcpy(&erva, &b[dd], 4); std::memcpy(&esz, &b[dd + 4], 4); }
        long long eo = erva ? decpp::rvaToOff(lp.secs, erva) : -1;
        if (eo >= 0 && (size_t)eo + 40 <= b.size()) {
            uint32_t nFn = 0, aFn = 0; std::memcpy(&nFn, &b[(size_t)eo + 20], 4); std::memcpy(&aFn, &b[(size_t)eo + 28], 4);
            long long fo = decpp::rvaToOff(lp.secs, aFn);
            for (uint32_t i = 0; fo >= 0 && i < nFn && i < 200000 && (size_t)fo + 4 * i + 4 <= b.size(); ++i) {
                uint32_t r = 0; std::memcpy(&r, &b[(size_t)fo + 4 * i], 4);
                if (r && !(r >= erva && r < erva + esz)) exps.push_back(r); } }
    }
    res = nadisc::Discover(lp.bytes, lp.secs, lp.imageBase, pdata, exps);
    if (!cp.empty()) {
        std::string tmp = cp + ".tmp" + std::to_string((long long)getpid());
        { std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
          H h{}; std::memcpy(h.magic, "RMFNS01", 8); h.ver = nadisc::kDiscoverVersion; h.n = (uint32_t)res.size(); h.size = sz; h.mtime = mt;
          if (f) { f.write((const char*)&h, sizeof h); f.write((const char*)res.data(), (std::streamsize)(sizeof(nadisc::Fn) * res.size())); } }
        std::rename(tmp.c_str(), cp.c_str());
    }
    return res;
}

bool Analyze(const std::string& peName, Report& out, std::string& err) {
    const LoadedPe* lp = GetLoaded(peName, err);
    if (!lp) return false;
    out = Report{};
    out.path        = peName;
    out.imageBase   = lp->imageBase;
    out.is64        = lp->is64;
    out.sizeOfImage = lp->sizeOfImage;
    out.machine     = lp->machine;
    out.textRvaStart = lp->textStart;
    out.textRvaEnd   = lp->textEnd;

    std::vector<std::pair<uint32_t,uint32_t>> fns;
    EnumeratePdataFunctions(*lp, fns);
    out.functions.reserve(fns.size());
    for (auto& f : fns) {
        FunctionEntry fe{};
        fe.beginRva = f.first;
        fe.endRva   = f.second;
        fe.unwindRva = 0;
        fe.name.clear();               // names are overlaid by the caller (project labels)
        out.functions.push_back(std::move(fe));
    }
    // Functions without unwind data (R10). unwindRva carries the discovery provenance
    // mask (nadisc::DF_*) for these; .pdata functions keep 0.
    if (lp->is64) {
        const auto& disc = DiscoveredFunctions(peName, *lp, fns);
        std::set<uint32_t> notFn;          // chunk starts: pieces of another function
        std::map<uint32_t, uint32_t> ext;  // owner -> extended end (contiguous continuation)
        for (auto& d : disc) {
            if (d.how & nadisc::DF_CHUNK) { notFn.insert(d.b); out.chunks.push_back({ d.b, d.e, d.parent, d.how }); continue; }
            if (d.how & nadisc::DF_EXTEND) { notFn.insert(d.b); uint32_t& x = ext[d.parent]; x = std::max(x, d.e); continue; }
            // DF_SEH (standalone SEH funclet): fall through and ADD it. CHAININFO funclets are coalesced
            // out of EnumeratePdataFunctions, so it is NOT already in out.functions; it is not in notFn, so
            // it is never erased for the owner -- it stays its own addressable function (as Ghidra renders it).
            FunctionEntry fe{}; fe.beginRva = d.b; fe.endRva = d.e; fe.unwindRva = d.how;
            out.functions.push_back(std::move(fe));
        }
        if (!notFn.empty())
            out.functions.erase(std::remove_if(out.functions.begin(), out.functions.end(),
                [&](const FunctionEntry& f) { return notFn.count(f.beginRva) != 0; }), out.functions.end());
        for (auto& f : out.functions) { auto it = ext.find(f.beginRva); if (it != ext.end() && it->second > f.endRva) f.endRva = it->second; }
        std::sort(out.functions.begin(), out.functions.end(),
                  [](const FunctionEntry& a, const FunctionEntry& b) { return a.beginRva < b.beginRva; });
        std::sort(out.chunks.begin(), out.chunks.end(), [](const ChunkEntry& a, const ChunkEntry& b) { return a.beginRva < b.beginRva; });
    }
    ScanStrings(*lp, out.strings);
    return true;
}

// Chunks and continuations (pieces of another function), sorted by start; cached per module.
static const std::vector<ChunkEntry>& ChunkIndex(const std::string& peName, const LoadedPe& lp) {
    static std::mutex mu; static std::map<std::string, std::vector<ChunkEntry>> mem;
    std::lock_guard<std::mutex> g(mu);
    auto it = mem.find(peName); if (it != mem.end()) return it->second;
    std::vector<ChunkEntry>& v = mem[peName];
    if (!lp.is64) return v;
    std::vector<std::pair<uint32_t,uint32_t>> fns; EnumeratePdataFunctions(lp, fns);
    for (auto& c : DiscoveredFunctions(peName, lp, fns))
        if ((c.how & (nadisc::DF_CHUNK | nadisc::DF_EXTEND)) && c.parent != c.b) v.push_back({ c.b, c.e, c.parent, c.how });
    std::sort(v.begin(), v.end(), [](const ChunkEntry& a, const ChunkEntry& b) { return a.beginRva < b.beginRva; });
    return v;
}

bool FunctionChunks(const std::string& peName, std::vector<ChunkEntry>& out, std::string& err) {
    const LoadedPe* lp = GetLoaded(peName, err);
    if (!lp) return false;
    out = ChunkIndex(peName, *lp);
    return true;
}

// Standalone SEH funclets (DF_SEH) with their owner, sorted by funclet begin; cached per module.
// These are added as real functions by Analyze (unlike DF_CHUNK/DF_EXTEND pieces), so they are
// NOT in ChunkIndex; the owner link lives here only for display annotation.
static const std::vector<std::pair<uint32_t,uint32_t>>& SehFuncletIndex(const std::string& peName, const LoadedPe& lp) {
    static std::mutex mu; static std::map<std::string, std::vector<std::pair<uint32_t,uint32_t>>> mem;
    std::lock_guard<std::mutex> g(mu);
    auto it = mem.find(peName); if (it != mem.end()) return it->second;
    std::vector<std::pair<uint32_t,uint32_t>>& v = mem[peName];
    if (!lp.is64) return v;
    std::vector<std::pair<uint32_t,uint32_t>> fns; EnumeratePdataFunctions(lp, fns);
    for (auto& f : DiscoveredFunctions(peName, lp, fns))
        if ((f.how & nadisc::DF_SEH) && f.parent && f.parent != f.b) v.push_back({ f.b, f.parent });
    std::sort(v.begin(), v.end());
    return v;
}

bool SehFunclets(const std::string& peName, std::vector<std::pair<unsigned int,unsigned int>>& out, std::string& err) {
    const LoadedPe* lp = GetLoaded(peName, err);
    if (!lp) return false;
    out = SehFuncletIndex(peName, *lp);
    return true;
}

bool FindContainingFunction(const std::string& peName, unsigned int rva,
                            unsigned int& outStart, unsigned int& outEnd,
                            std::string& err) {
    const LoadedPe* lp = GetLoaded(peName, err);
    if (!lp) return false;
    uint32_t s = 0, e = 0;
    if (lp->machine == 0x1F2) {   // Xbox 360: the 8-byte PPC .pdata list is the function table
        static std::mutex pm; static std::map<std::string, std::vector<std::pair<uint32_t,uint32_t>>> pc;
        std::lock_guard<std::mutex> g(pm);
        auto& v = pc[peName];
        if (v.empty()) { EnumeratePpcPdata(*lp, v); std::sort(v.begin(), v.end()); }
        auto it = std::upper_bound(v.begin(), v.end(), std::make_pair((uint32_t)rva, 0xFFFFFFFFu));
        if (it != v.begin() && rva < (it - 1)->second) { outStart = (it - 1)->first; outEnd = (it - 1)->second; return true; }
        err = "no function contains rva"; return false;
    }
    if (lp->is64) {   // a chunk or a continuation belongs to its owner (R10 leftovers)
        const auto& ci = ChunkIndex(peName, *lp);
        auto it = std::upper_bound(ci.begin(), ci.end(), rva, [](uint32_t r, const ChunkEntry& c) { return r < c.beginRva; });
        if (it != ci.begin() && rva < (it - 1)->endRva) {
            unsigned os = 0, oe = 0; std::string e2;
            if (FindContainingFunction(peName, (it - 1)->ownerRva, os, oe, e2)) { outStart = os; outEnd = oe; return true; }
        }
        if (decpp::pdataBounds(lp->bytes, lp->secs, rva, s, e) && e > s) {   // owner extended by a continuation
            for (auto& c : ci) if ((c.kind & nadisc::DF_EXTEND) && c.ownerRva == s && c.endRva > e) e = c.endRva;
            outStart = s; outEnd = e; return true;
        }
    }
    if (decpp::pdataBounds(lp->bytes, lp->secs, rva, s, e) && e > s) {
        outStart = s; outEnd = e; return true;
    }
    // a function without unwind data (discovered; R10)
    if (lp->is64) {
        std::vector<std::pair<uint32_t,uint32_t>> fns; EnumeratePdataFunctions(*lp, fns);
        const auto& d = DiscoveredFunctions(peName, *lp, fns);
        auto it = std::upper_bound(d.begin(), d.end(), rva, [](uint32_t r, const nadisc::Fn& f) { return r < f.b; });
        if (it != d.begin() && rva >= (it - 1)->b && rva < (it - 1)->e) { outStart = (it - 1)->b; outEnd = (it - 1)->e; return true; }
    }
    err = "no function contains rva";
    return false;
}

bool FindDirectCalleesOf(const std::string& peName,
                         unsigned int fnStartRva, unsigned int fnEndRva,
                         std::vector<CalleeSite>& out, std::string& err) {
    const LoadedPe* lp = GetLoaded(peName, err);
    if (!lp) return false;
    if (fnEndRva <= fnStartRva) return true;
    size_t len = fnEndRva - fnStartRva;
    std::vector<uint8_t> code(len);
    size_t got = ReadImage(*lp, fnStartRva, code.data(), len);
    if (!got) return true;
    csh h = OpenCs(lp->is64);
    if (!h) { err = "cs_open failed"; return false; }
    cs_insn* insn = cs_malloc(h);
    const uint8_t* p = code.data();
    size_t remaining = got;
    uint64_t addr = lp->imageBase + fnStartRva;
    while (cs_disasm_iter(h, &p, &remaining, &addr, insn)) {
        if (insn->id == X86_INS_CALL && insn->detail) {
            const cs_x86& x = insn->detail->x86;
            if (x.op_count == 1 && x.operands[0].type == X86_OP_IMM) {
                uint64_t tgt = (uint64_t)x.operands[0].imm;
                if (tgt >= lp->imageBase) {
                    CalleeSite cs{};
                    cs.callSiteRva = (uint32_t)(insn->address - lp->imageBase);
                    cs.calleeRva   = (uint32_t)(tgt - lp->imageBase);
                    out.push_back(cs);
                }
            }
        }
    }
    cs_free(insn, 1);
    cs_close(&h);
    return true;
}

bool FindXrefsTo(const std::string& peName, unsigned int targetRva,
                 std::vector<unsigned int>& out, std::string& err) {
    const LoadedPe* lp = GetLoaded(peName, err);
    if (!lp) return false;
    csh h = OpenCs(lp->is64);
    if (!h) { err = "cs_open failed"; return false; }
    cs_insn* insn = cs_malloc(h);
    std::set<uint32_t> seen;
    for (const auto& s : lp->secs) {
        if (!(s.chars & 0x20000000u)) continue;              // executable only
        long long off = decpp::rvaToOff(lp->secs, s.va);
        if (off < 0) continue;
        size_t n = std::min((size_t)s.rawsize, lp->bytes.size() - (size_t)off);
        const uint8_t* p = &lp->bytes[(size_t)off];
        size_t remaining = n;
        uint64_t addr = lp->imageBase + s.va;
        while (cs_disasm_iter(h, &p, &remaining, &addr, insn)) {
            if (!insn->detail) continue;
            const cs_x86& x = insn->detail->x86;
            bool hit = false;
            // Direct branch/call immediate.
            if ((insn->id == X86_INS_CALL || insn->id == X86_INS_JMP ||
                 (insn->id >= X86_INS_JAE && insn->id <= X86_INS_JS)) &&
                x.op_count >= 1 && x.operands[0].type == X86_OP_IMM) {
                if ((uint64_t)x.operands[0].imm == lp->imageBase + targetRva) hit = true;
            }
            // RIP-relative memory reference (lea/mov table pointer, etc).
            if (!hit) {
                for (uint8_t i = 0; i < x.op_count; i++) {
                    const cs_x86_op& op = x.operands[i];
                    if (op.type == X86_OP_MEM && op.mem.base == X86_REG_RIP) {
                        uint64_t ref = insn->address + insn->size + (uint64_t)op.mem.disp;
                        if (ref == lp->imageBase + targetRva) { hit = true; break; }
                    }
                }
            }
            if (hit) {
                uint32_t r = (uint32_t)(insn->address - lp->imageBase);
                if (seen.insert(r).second) out.push_back(r);
            }
        }
    }
    cs_free(insn, 1);
    cs_close(&h);
    return true;
}

bool RecoverStructAt(const std::string& peName,
                     unsigned int fnStartRva, unsigned int fnEndRva,
                     unsigned int baseReg,
                     std::vector<FieldAccess>& out, std::string& err) {
    const LoadedPe* lp = GetLoaded(peName, err);
    if (!lp) return false;
    if (fnEndRva <= fnStartRva) return true;
    // baseReg == 0 => the first integer-argument register ("this"): RCX/ECX.
    // We track both the 64- and 32-bit spellings of that register.
    unsigned wantA = X86_REG_RCX, wantB = X86_REG_ECX;
    if (baseReg != 0) { wantA = baseReg; wantB = baseReg; }

    size_t len = fnEndRva - fnStartRva;
    std::vector<uint8_t> code(len);
    size_t got = ReadImage(*lp, fnStartRva, code.data(), len);
    if (!got) return true;
    csh h = OpenCs(lp->is64);
    if (!h) { err = "cs_open failed"; return false; }
    cs_insn* insn = cs_malloc(h);
    const uint8_t* p = code.data();
    size_t remaining = got;
    uint64_t addr = lp->imageBase + fnStartRva;

    std::map<uint32_t, FieldAccess> byDisp;
    while (cs_disasm_iter(h, &p, &remaining, &addr, insn)) {
        if (!insn->detail) continue;
        const cs_x86& x = insn->detail->x86;
        bool isLea = (insn->id == X86_INS_LEA);
        for (uint8_t i = 0; i < x.op_count; i++) {
            const cs_x86_op& op = x.operands[i];
            if (op.type != X86_OP_MEM) continue;
            if ((unsigned)op.mem.base != wantA && (unsigned)op.mem.base != wantB) continue;
            if (op.mem.index != X86_REG_INVALID) continue;
            if (op.mem.disp < 0) continue;
            uint32_t d = (uint32_t)op.mem.disp;
            FieldAccess& fa = byDisp[d];
            fa.displacement = d;
            if (op.size > fa.maxSize) fa.maxSize = op.size;
            if (isLea) fa.leaCount++;
            else if (op.access & CS_AC_WRITE) fa.writeCount++;
            else fa.readCount++;
        }
    }
    cs_free(insn, 1);
    cs_close(&h);
    for (auto& kv : byDisp) out.push_back(kv.second);
    return true;
}

bool FindVtables(const std::string& peName, unsigned int minSlots,
                 std::vector<VtableHit>& out, std::string& err) {
    const LoadedPe* lp = GetLoaded(peName, err);
    if (!lp) return false;
    if (!lp->is64) return true;                              // RTTI decode below is x64-only
    const uint64_t imgBase = lp->imageBase;

    auto rd32 = [&](uint32_t rva, uint32_t& v){ return ReadImage(*lp, rva, (uint8_t*)&v, 4) == 4; };
    auto rd64 = [&](uint32_t rva, uint64_t& v){ return ReadImage(*lp, rva, (uint8_t*)&v, 8) == 8; };
    auto isCodePtr = [&](uint64_t va){ return va >= imgBase && RvaExec(*lp, (uint32_t)(va - imgBase)); };

    // Validate a Complete Object Locator (x64 has pSelf, a strong check).
    auto colTypeName = [&](uint32_t colRva) -> std::string {
        uint32_t sig = 0, pTD = 0, pSelf = 0;
        if (!rd32(colRva, sig) || sig != 1) return std::string();
        if (!rd32(colRva + 0x0C, pTD) || !pTD) return std::string();
        if (!rd32(colRva + 0x14, pSelf) || pSelf != colRva) return std::string();
        std::string nm;
        for (uint32_t i = 0; i < 512; i++) {                 // TypeDescriptor.name @ +0x10
            uint8_t c = 0;
            if (ReadImage(*lp, pTD + 0x10 + i, &c, 1) != 1 || !c) break;
            nm.push_back((char)c);
        }
        return nm;
    };

    for (const auto& s : lp->secs) {
        if (s.chars & 0x20000000u) continue;                 // scan data sections only
        uint32_t secEnd = s.va + (s.vsize ? s.vsize : s.rawsize);
        for (uint32_t rva = s.va + 8; rva + 8 <= secEnd; rva += 8) {
            uint64_t meta = 0, first = 0;
            if (!rd64(rva - 8, meta)) continue;
            if (meta < imgBase || meta >= imgBase + lp->sizeOfImage) continue;
            std::string tn = colTypeName((uint32_t)(meta - imgBase));
            if (tn.empty()) continue;
            if (!rd64(rva, first) || !isCodePtr(first)) continue;
            // Count consecutive code-pointer slots.
            uint32_t slots = 0, r = rva; uint64_t v = 0;
            while (r + 8 <= secEnd && rd64(r, v) && isCodePtr(v)) { slots++; r += 8; }
            if (slots < minSlots) continue;
            VtableHit vh{};
            vh.rva = rva;
            vh.slotCount = slots;
            vh.typeName = DecodeRttiName(tn);
            vh.colRva = (uint32_t)(meta - imgBase);
            out.push_back(std::move(vh));
            rva = r - 8;                                     // skip past this table
        }
    }
    return true;
}

bool HashAllFunctions(const std::string& peName, std::vector<FnHashEntry>& out, std::string& err) {
    const LoadedPe* lp = GetLoaded(peName, err);
    if (!lp) return false;
    std::vector<std::pair<uint32_t,uint32_t>> fns;
    EnumeratePdataFunctions(*lp, fns);
    csh h = OpenCs(lp->is64);
    if (!h) { err = "cs_open failed"; return false; }
    cs_insn* insn = cs_malloc(h);
    for (auto& f : fns) {
        uint32_t start = f.first, end = f.second;
        if (end <= start) continue;
        size_t len = end - start;
        std::vector<uint8_t> code(len);
        size_t got = ReadImage(*lp, start, code.data(), len);
        if (!got) continue;
        FnHashEntry e{};
        e.beginRva = start;
        e.size     = (uint32_t)got;
        e.hash     = Fnv1a(code.data(), got);
        uint64_t mnem = 1469598103934665603ULL;
        uint64_t mask = 1469598103934665603ULL;
        const uint8_t* p = code.data();
        size_t remaining = got;
        uint64_t addr = lp->imageBase + start;
        while (cs_disasm_iter(h, &p, &remaining, &addr, insn)) {
            uint16_t id = (uint16_t)insn->id;
            mnem = Fnv1a((uint8_t*)&id, 2, mnem);
            mask = Fnv1a((uint8_t*)&id, 2, mask);
            if (insn->detail) {
                const cs_x86& x = insn->detail->x86;
                for (uint8_t i = 0; i < x.op_count; i++) {
                    uint8_t t = (uint8_t)x.operands[i].type;
                    mask = Fnv1a(&t, 1, mask);
                    if (x.operands[i].type == X86_OP_REG) {
                        uint16_t rg = (uint16_t)x.operands[i].reg;
                        mask = Fnv1a((uint8_t*)&rg, 2, mask);
                    }
                    // imm / mem displacement deliberately excluded (relocation-robust).
                }
            }
        }
        e.mnemonicHash = mnem;
        e.maskedHash   = mask;
        out.push_back(std::move(e));
    }
    cs_free(insn, 1);
    cs_close(&h);
    return true;
}

// Jump-table recovery. A guessed table would inject WRONG switch targets into
// the decompiler's worklist (a "confident wrong answer"); the caller has its own
// fallback and normal branch discovery, so we honestly report "not recovered".
bool RecoverJumptable(PeEditor::Pe& /*pe*/, uint64_t /*jmpVa*/,
                      unsigned int /*a*/, unsigned int /*b*/, unsigned int /*c*/,
                      JumpTable& /*out*/) {
    return false;
}

} // namespace NativeAnalyze

// ============================================================================
// NativeCFG
// ============================================================================
namespace NativeCFG {

bool Build(const std::vector<InsnInfo>& insns, const std::set<uint64_t>& exits, CFG& out) {
    out = CFG{};
    if (insns.empty()) return false;
    // Index instructions by address; compute the end address of each.
    std::map<uint64_t, const InsnInfo*> byAddr;
    for (auto& in : insns) byAddr[in.addr] = &in;
    out.entry = insns.front().addr;

    // Leaders: entry, every branch target, and the instruction after any branch/return.
    std::set<uint64_t> leaders;
    leaders.insert(out.entry);
    for (size_t i = 0; i < insns.size(); i++) {
        const InsnInfo& in = insns[i];
        if (in.isCondBranch || in.isUncondBranch) {
            if (in.branchTarget && byAddr.count(in.branchTarget)) leaders.insert(in.branchTarget);
            for (uint64_t t : in.extraTargets) if (byAddr.count(t)) leaders.insert(t);
        }
        if (i + 1 < insns.size() &&
            (in.isCondBranch || in.isUncondBranch || in.isReturn || in.isIndirectExit))
            leaders.insert(insns[i + 1].addr);
    }

    // Build blocks: a block runs from a leader up to (and including) the next
    // terminator or the instruction before the next leader.
    for (size_t i = 0; i < insns.size(); ) {
        uint64_t entry = insns[i].addr;
        if (!leaders.count(entry)) { i++; continue; }
        BB bb{};
        bb.entry = entry;
        size_t j = i;
        for (;;) {
            const InsnInfo& in = insns[j];
            bb.endAddr = in.addr + in.size;
            bb.terminatorAddr = in.addr;
            bool term = in.isCondBranch || in.isUncondBranch || in.isReturn || in.isIndirectExit;
            bb.isReturn        = in.isReturn;
            bb.isCondBranch    = in.isCondBranch;
            bb.isUnconditional = in.isUncondBranch;
            bb.isIndirectExit  = in.isIndirectExit;
            bool nextIsLeader = (j + 1 < insns.size()) && leaders.count(insns[j + 1].addr);
            if (term || nextIsLeader || j + 1 >= insns.size()) { j++; break; }
            j++;
        }
        // Successors.
        const InsnInfo& last = insns[j - 1];
        if (last.isCondBranch) {
            if (last.branchTarget) bb.succs.push_back(last.branchTarget);
            if (j < insns.size()) bb.succs.push_back(insns[j].addr);   // fall-through
        } else if (last.isUncondBranch) {
            if (last.branchTarget) bb.succs.push_back(last.branchTarget);
        } else if (!last.isReturn && !last.isIndirectExit) {
            if (j < insns.size()) bb.succs.push_back(insns[j].addr);   // straight-line
        }
        out.blocks[entry] = std::move(bb);
        i = j;
    }
    // Predecessors.
    for (auto& [e, bb] : out.blocks)
        for (uint64_t s : bb.succs)
            if (out.blocks.count(s)) out.blocks[s].preds.push_back(e);
    return !out.blocks.empty();
}

void Analyze(CFG& cfg) {
    if (cfg.blocks.empty()) return;
    // Iterative dominators over the block graph (entry = cfg.entry).
    std::vector<uint64_t> order;              // reverse-postorder
    {
        std::vector<uint64_t> stack{ cfg.entry };
        std::set<uint64_t> seen;
        std::vector<uint64_t> post;
        std::map<uint64_t, size_t> idx;
        // simple DFS postorder
        std::vector<std::pair<uint64_t,size_t>> work{ {cfg.entry, 0} };
        seen.insert(cfg.entry);
        while (!work.empty()) {
            auto& [node, ci] = work.back();
            auto it = cfg.blocks.find(node);
            if (it != cfg.blocks.end() && ci < it->second.succs.size()) {
                uint64_t s = it->second.succs[ci++];
                if (cfg.blocks.count(s) && seen.insert(s).second) work.push_back({ s, 0 });
            } else { post.push_back(node); work.pop_back(); }
        }
        order.assign(post.rbegin(), post.rend());
    }
    std::map<uint64_t,int> rpo;
    for (size_t i = 0; i < order.size(); i++) rpo[order[i]] = (int)i;

    auto& idom = cfg.iDom;
    idom.clear();
    idom[cfg.entry] = cfg.entry;
    auto intersect = [&](uint64_t a, uint64_t b) {
        while (a != b) {
            while (rpo.count(a) && rpo.count(b) && rpo[a] > rpo[b]) a = idom[a];
            while (rpo.count(a) && rpo.count(b) && rpo[b] > rpo[a]) b = idom[b];
            if (!rpo.count(a) || !rpo.count(b)) break;
        }
        return a;
    };
    bool changed = true;
    while (changed) {
        changed = false;
        for (uint64_t n : order) {
            if (n == cfg.entry) continue;
            auto it = cfg.blocks.find(n);
            if (it == cfg.blocks.end()) continue;
            uint64_t newIdom = 0; bool have = false;
            for (uint64_t p : it->second.preds) {
                if (!idom.count(p)) continue;
                if (!have) { newIdom = p; have = true; }
                else newIdom = intersect(p, newIdom);
            }
            if (have && (!idom.count(n) || idom[n] != newIdom)) { idom[n] = newIdom; changed = true; }
        }
    }
    // Back edges (n->h where h dominates n) + natural-loop bodies.
    auto dominates = [&](uint64_t a, uint64_t b) {
        for (uint64_t x = b; ; x = idom[x]) { if (x == a) return true; if (x == cfg.entry || !idom.count(x) || idom[x] == x) break; }
        return a == cfg.entry;
    };
    for (auto& [e, bb] : cfg.blocks) {
        for (uint64_t s : bb.succs) {
            if (cfg.blocks.count(s) && dominates(s, e)) {
                cfg.backEdges.push_back({ e, s });
                // natural loop body: all nodes that reach `e` without passing `s`.
                std::set<uint64_t>& body = cfg.loopBodies[s];
                body.insert(s);
                std::vector<uint64_t> stk{ e };
                while (!stk.empty()) {
                    uint64_t n = stk.back(); stk.pop_back();
                    if (body.insert(n).second) {
                        auto it = cfg.blocks.find(n);
                        if (it != cfg.blocks.end())
                            for (uint64_t pr : it->second.preds) stk.push_back(pr);
                    }
                }
            }
        }
    }
}

// Structural recovery is not reimplemented; emit a flat sequence of blocks in
// address order. The decompiler's region emitter renders each Block with its
// real terminator (goto/return), and its leftover-block sweep guarantees no
// instruction is lost — an unstructured but COMPLETE and correct rendering.
Region BuildRegionTree(const CFG& cfg) {
    Region root{};
    root.kind = (int)Sequence;
    root.entry = cfg.entry;
    for (auto& [e, bb] : cfg.blocks) {
        Region blk{};
        blk.kind = (int)Block;
        blk.entry = e;
        blk.exit = bb.endAddr;
        root.children.push_back(std::move(blk));
    }
    return root;
}

} // namespace NativeCFG

// ============================================================================
// NativeEnumDetector
// ============================================================================
namespace NativeEnumDetector {

// Enum-from-jumptable recovery is not reimplemented; report no tables. The
// caller uses this only to OVERLAY `// "name"` comments on switch cases, so an
// empty result degrades to "no annotation" — never a wrong label.
bool Scan(const std::string& /*moduleName*/, std::vector<EnumTable>& out, std::string& /*err*/) {
    out.clear();
    return true;
}

const std::string* LookupSlot(const EnumTable& t, int64_t value) {
    for (const auto& e : t.entries) if (e.slot == value) return &e.name;
    return nullptr;
}

const EnumTable* PickBest(const std::vector<EnumTable>& tables,
                          const std::vector<int64_t>& observedValues) {
    const EnumTable* best = nullptr;
    size_t bestScore = 0;
    for (const auto& t : tables) {
        std::set<int64_t> slots;
        for (const auto& e : t.entries) slots.insert(e.slot);
        size_t score = 0;
        for (int64_t v : observedValues) if (slots.count(v)) score++;
        if (score > bestScore) { bestScore = score; best = &t; }
    }
    return best;
}

} // namespace NativeEnumDetector

// ============================================================================
// PluginHost / bridge stubs (no plugins, no Ghidra bridge on Linux).
// ============================================================================
namespace PluginHost {
std::string ApplyDecompileHooks(const ReverseMe::DecompileContext& /*ctx*/, std::string body) {
    return body;   // no decompile plugins in this build
}
}

// The Ghidra bridge is dropped on Linux (RM_NO_LIVE). NativeDecompile only calls
// this when noBridge==false; the CLI always passes noBridge==true.
bool BridgeQuery(const std::string& /*cmd*/, std::string& /*response*/) {
    return false;
}
