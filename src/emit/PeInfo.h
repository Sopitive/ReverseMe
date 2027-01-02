#pragma once
// PeInfo.h — the PE header facts `emit` needs to write a linkable tree (docs/EMIT.md "Linking the tree"):
// base relocations, imports (also delay-loaded and by ordinal), exports with ordinals, entry point,
// subsystem, characteristics, and the byte ranges the linker writes itself (IAT, import / export /
// delay-import tables, debug data) that the data image must not carry again.
// Read from dc::Image's mapped copy of the file (headers included).
#include "dc/Image.h"
#include "emit/PtrCands.h"
#include "SafePath.h"
#include <algorithm>
#include <unordered_map>
#include <unordered_set>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace dc { std::string CIdent(const std::string& name); }   // dc/EmitVars.cpp

namespace emitall {

struct PeImport {
    std::string dll;          // "KERNEL32.dll"
    std::string name;         // export name; empty for an import by ordinal
    uint16_t ord = 0;         // the ordinal (by-ordinal imports)
    uint32_t slot = 0;        // IAT slot rva (the slot of the delay IAT for delay-loaded ones)
    bool delay = false;
};

// dc's spelling of an import name (DECOMPILER.md "Identifiers"): a leading run of non-identifier characters goes,
// every other run becomes one '_' (`?_Xlength_error@std@@YAXPEBD@Z` -> `_Xlength_error_std_YAXPEBD_Z`)
// dc's own CIdent (dc/EmitVars.cpp), never a copy: the name the C calls must be the name every declaration, import library
// alias and link line uses (a copy that turned `?` into `_` declared `?_Getcvt@_Locinfo@std@@QEBA?AU_Cvtvec@@XZ` as
// `..._QEBA_AU_...` while dc printed `..._QEBAAU_...`: an undefined symbol at link time; `??1?$basic_ios` lost its leading `_`)
inline std::string DcSpell(const std::string& n) { return ::dc::CIdent(n); }
// ... and the name dc prints for an import: the export name, or `<dll>_Ord<N>` by ordinal
inline std::string ImportPrinted(const PeImport& i) { return i.name.empty() ? i.dll + "_Ord" + std::to_string(i.ord) : i.name; }
inline std::string ImportCName(const PeImport& i) { return DcSpell(ImportPrinted(i)); }

struct PeExport { std::string name; uint32_t ordinal = 0, rva = 0; std::string fwd; };

struct PeInfo {
    uint16_t machine = 0, fileChars = 0, subsystem = 0, dllChars = 0;
    uint8_t linkMajor = 0, linkMinor = 0;
    uint16_t osMajor = 0, osMinor = 0, ssMajor = 0, ssMinor = 0;
    uint32_t entry = 0, sectAlign = 0, fileAlign = 0, sizeOfImage = 0, sizeOfHeaders = 0;
    uint64_t base = 0, stackReserve = 0, stackCommit = 0, heapReserve = 0, heapCommit = 0;
    struct Dir { uint32_t rva = 0, size = 0; } dirs[16];
    std::vector<uint32_t> reloc64;                 // IMAGE_REL_BASED_DIR64 sites (rva)
    std::vector<uint32_t> reloc32;                 // IMAGE_REL_BASED_HIGHLOW sites
    size_t relocOther = 0, relocPad = 0;           // other types, ABSOLUTE padding entries
    size_t relocsRecovered = 0;                    // DIR64 sites recovered from a /FIXED image's data (no .reloc)
    std::vector<PeImport> imports;                 // in table order
    std::vector<std::string> dlls, delayDlls;      // import / delay-import DLL names, table order
    uint32_t exportBase = 1;
    std::vector<PeExport> exports;                 // by ordinal
    uint32_t tlsDir = 0;                           // rva of the TLS directory (0 = none)
    // byte ranges [begin, end) in sections the linker rebuilds: the data image leaves them out
    std::vector<std::pair<uint32_t, uint32_t>> linkerOwned;
    std::vector<std::string> linkerOwnedWhy;       // parallel to linkerOwned
    bool ok = false;
};

// Names of the image become lines of link.rsp and .def files: a line break or space in one would add a linker option (/OUT:, another
// library). No real name holds what is replaced here.
inline std::string SafeSymbol(std::string n) {
    for (char& c : n) if ((unsigned char)c <= 0x20 || c == 0x7F || c == '"') c = '_';
    return n;
}
inline std::string SafeDllName(const std::string& n) { return SafeSymbol(n); }
// The program's own file name as a target in a Makefile (make and a shell read it) and in an MSBuild project ($(...) is evaluated).
inline std::string SafeTargetName(const std::string& n) {
    std::string o; for (char c : n) o += isalnum((unsigned char)c) || (c && strchr("._-+", c)) ? c : '_';
    return o.empty() || o[0] == '.' || o[0] == '-' ? "_" + o : o;
}

inline PeInfo ReadPeInfo(const dc::Image& im) {
    PeInfo p;
    if (im.img.size() < 0x200) return p;
    uint32_t e = im.u32(0x3C);
    if (im.u32(e) != 0x4550) return p;
    uint32_t opt = e + 24;
    p.machine = im.u16(e + 4); p.fileChars = im.u16(e + 22);
    p.linkMajor = im.u8(opt + 2); p.linkMinor = im.u8(opt + 3);
    p.entry = im.u32(opt + 16);
    p.base = im.u64(opt + 24);
    p.sectAlign = im.u32(opt + 32); p.fileAlign = im.u32(opt + 36);
    p.osMajor = im.u16(opt + 40); p.osMinor = im.u16(opt + 42);
    p.ssMajor = im.u16(opt + 48); p.ssMinor = im.u16(opt + 50);
    p.sizeOfImage = im.u32(opt + 56); p.sizeOfHeaders = im.u32(opt + 60);
    p.subsystem = im.u16(opt + 68); p.dllChars = im.u16(opt + 70);
    p.stackReserve = im.u64(opt + 72); p.stackCommit = im.u64(opt + 80);
    p.heapReserve = im.u64(opt + 88); p.heapCommit = im.u64(opt + 96);
    uint32_t nd = im.u32(opt + 108); if (nd > 16) nd = 16;
    for (uint32_t i = 0; i < nd; ++i) { p.dirs[i].rva = im.u32(opt + 112 + i * 8); p.dirs[i].size = im.u32(opt + 112 + i * 8 + 4); }
    auto cstr = [&](uint32_t r) { std::string s; for (uint32_t i = 0; i < 512 && im.valid(r + i); ++i) { char c = (char)im.u8(r + i); if (!c) break; s += c; } return s; };
    auto own = [&](uint32_t a, uint32_t n, const char* why) { if (a && n) { p.linkerOwned.push_back({ a, a + n }); p.linkerOwnedWhy.push_back(why); } };
    // base relocations
    for (uint32_t o = p.dirs[5].rva, end = (uint32_t)std::min<uint64_t>((uint64_t)o + p.dirs[5].size, im.img.size()); p.dirs[5].rva && o + 8 <= end && im.valid(o, 8);) {
        uint32_t pg = im.u32(o), bs = im.u32(o + 4);
        if (bs < 8 || bs > end - o) break;
        for (uint32_t k = 8; k + 2 <= bs; k += 2) {
            uint16_t t = im.u16(o + k);
            uint32_t r = pg + (t & 0xFFF);
            switch (t >> 12) {
                case 0: ++p.relocPad; break;
                case 10: p.reloc64.push_back(r); break;
                case 3: p.reloc32.push_back(r); break;
                default: ++p.relocOther; break;
            }
        }
        o += bs;
    }
    // an image linked /FIXED (IMAGE_FILE_RELOCS_STRIPPED, reach_tag_test.exe) has no base relocations, yet its data holds
    // pointers all the same: they are recovered as DIR64 sites from the data-section candidates (PtrCands.h)
    p.relocsRecovered = 0;
    if (p.reloc64.empty() && p.reloc32.empty() && (p.fileChars & 0x1)) {
        std::vector<PtrCand> cand = EnumeratePtrCandidates(im);
        std::unordered_set<uint32_t> candSite = PtrCandSites(cand);
        for (auto& c : cand)
            if (PtrHeuristicAccept(im, c, candSite)) { p.reloc64.push_back(c.site); ++p.relocsRecovered; }
    }
    // imports (dir 1): descriptor = ILT, time, forwarder, name, IAT
    if (p.dirs[1].rva) {
        own(p.dirs[1].rva, p.dirs[1].size, "import directory");
        for (uint32_t d = p.dirs[1].rva; im.valid(d, 20); d += 20) {
            uint32_t ilt = im.u32(d), nameRva = im.u32(d + 12), iat = im.u32(d + 16);
            if (!ilt && !nameRva && !iat) break;
            const std::string rawDll = cstr(nameRva), dll = SafeDllName(rawDll); p.dlls.push_back(dll);
            own(nameRva, (uint32_t)rawDll.size() + 1, "import DLL name");
            uint32_t src = ilt ? ilt : iat, n = 0;
            for (uint32_t k = 0; k < 100000; ++k, ++n) {
                uint64_t ent = im.u64(src + k * 8); if (!ent) break;
                PeImport imp; imp.dll = dll; imp.slot = iat + k * 8;
                if (ent >> 63) imp.ord = (uint16_t)(ent & 0xFFFF);
                else { imp.name = SafeSymbol(cstr((uint32_t)(ent & 0x7FFFFFFF) + 2)); own((uint32_t)(ent & 0x7FFFFFFF), 2 + (uint32_t)imp.name.size() + 1, "import hint/name"); }
                p.imports.push_back(imp);
            }
            own(src, (n + 1) * 8, "import lookup table");
            if (ilt && iat != ilt) own(iat, (n + 1) * 8, "IAT");
        }
    }
    own(p.dirs[12].rva, p.dirs[12].size, "IAT");
    // delay imports (dir 13): the delay IAT, name table, bound / unload tables belong to the linker
    if (p.dirs[13].rva) {
        own(p.dirs[13].rva, p.dirs[13].size, "delay-import directory");
        for (uint32_t d = p.dirs[13].rva; im.valid(d, 32); d += 32) {
            uint32_t at = im.u32(d), nameRva = im.u32(d + 4), mh = im.u32(d + 8), iat = im.u32(d + 12), inta = im.u32(d + 16);
            uint32_t bound = im.u32(d + 20), unl = im.u32(d + 24);
            if (!nameRva) break;
            const std::string rawDll = cstr(nameRva), dll = SafeDllName(rawDll); p.delayDlls.push_back(dll);
            own(nameRva, (uint32_t)rawDll.size() + 1, "delay-import DLL name");
            if (mh) own(mh, 8, "delay-import module handle");
            uint32_t n = 0;
            for (uint32_t k = 0; k < 100000; ++k, ++n) {
                uint64_t ent = im.u64(inta + k * 8); if (!ent) break;
                PeImport imp; imp.dll = dll; imp.slot = iat + k * 8; imp.delay = true;
                if (ent >> 63) imp.ord = (uint16_t)(ent & 0xFFFF);
                else { imp.name = SafeSymbol(cstr((uint32_t)(ent & 0x7FFFFFFF) + 2)); own((uint32_t)(ent & 0x7FFFFFFF), 2 + (uint32_t)imp.name.size() + 1, "delay-import hint/name"); }
                p.imports.push_back(imp);
            }
            (void)at;
            own(inta, (n + 1) * 8, "delay-import name table");
            own(iat, n * 8, "delay IAT");
            if (bound) own(bound, n * 8, "delay-import bound table");
            if (unl) own(unl, n * 8, "delay-import unload table");
        }
    }
    // exports (dir 0)
    if (p.dirs[0].rva && im.valid(p.dirs[0].rva, 40)) {
        uint32_t va = p.dirs[0].rva;
        own(va, p.dirs[0].size, "export directory");
        uint32_t nfun = im.u32(va + 20), nnames = im.u32(va + 24), afun = im.u32(va + 28), anames = im.u32(va + 32), aord = im.u32(va + 36);
        p.exportBase = im.u32(va + 16);
        own(afun, nfun * 4, "export address table"); own(anames, nnames * 4, "export name table"); own(aord, nnames * 2, "export ordinal table");
        own(im.u32(va + 12), (uint32_t)cstr(im.u32(va + 12)).size() + 1, "export DLL name");
        nfun = (uint32_t)std::min<size_t>(nfun, im.img.size() / 4); nnames = (uint32_t)std::min<size_t>(nnames, im.img.size() / 4);   // a damaged count
        p.exports.resize(nfun);
        for (uint32_t i = 0; i < nfun; ++i) { p.exports[i].ordinal = p.exportBase + i; p.exports[i].rva = im.u32(afun + i * 4); }
        for (uint32_t i = 0; i < nnames; ++i) {
            uint32_t nr = im.u32(anames + i * 4); uint16_t ord = im.u16(aord + i * 2);
            const std::string nm = cstr(nr); own(nr, (uint32_t)nm.size() + 1, "export name");
            if (ord < nfun) p.exports[ord].name = SafeSymbol(nm);
        }
        for (auto& x : p.exports) if (x.rva >= p.dirs[0].rva && x.rva < p.dirs[0].rva + p.dirs[0].size) x.fwd = SafeSymbol(cstr(x.rva));
    }
    // debug directory: entries and the data they point at (the linker writes its own)
    if (p.dirs[6].rva) {
        own(p.dirs[6].rva, p.dirs[6].size, "debug directory");
        for (uint64_t o = p.dirs[6].rva; o + 28 <= (uint64_t)p.dirs[6].rva + p.dirs[6].size && im.valid((uint32_t)o, 28); o += 28)
            own(im.u32((uint32_t)o + 20), im.u32((uint32_t)o + 16), "debug data");
    }
    p.tlsDir = p.dirs[9].rva;
    p.ok = true;
    return p;
}

} // namespace emitall
