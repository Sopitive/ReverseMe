#pragma once
// golang/GoPcln.h -- Go binaries: function names from the runtime's own symbol table (pclntab) and the
// build info (Go version, main module). Header-only; no Go toolchain needed.
//
// Every Go binary carries `runtime.pclntab` -- the table the runtime uses for stack traces -- even when the
// linker stripped the ELF / PE symbol tables (`-ldflags=-s -w`). It names every function, so a stripped
// Go program gets all its names back. Found by its header (magic + pad + instruction quantum + pointer
// size) and checked by walking the function table, so no section name is needed (PE builds have none).
//
// Layouts (src/runtime/symtab.go, src/debug/gosym/pclntab.go):
//   0xFFFFFFFB  Go 1.2 - 1.15  header 8 bytes, nfunc, then {pc uintptr, funcoff uintptr} pairs; offsets from the table
//   0xFFFFFFFA  Go 1.16 - 1.17 nfunc nfiles funcnameOff cuOff filetabOff pctabOff pclnOff; {pc uintptr, funcoff uintptr}
//   0xFFFFFFF0  Go 1.18 - 1.19 nfunc nfiles textStart funcnameOff ...; {entryoff u32, funcoff u32} from textStart
//   0xFFFFFFF1  Go 1.20+       same as 1.18
// A _func starts with its entry (uintptr before 1.18, u32 entryoff after) and an int32 name offset.
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <unordered_map>

namespace gopcln {

struct Seg { uint64_t off = 0, va = 0, size = 0; };   // file offset -> virtual address, size in the file

struct Func { uint64_t va = 0; std::string name; uint64_t rec = 0; };   // rec: file offset of its _func record

struct Info {
    bool found = false;
    uint32_t magic = 0; uint8_t ptrSize = 8, quantum = 1;
    std::string goRange;                 // "1.20+", "1.18-1.19", "1.16-1.17", "1.2-1.15"
    uint64_t tableOff = 0;               // file offset of the pclntab
    uint64_t textStart = 0;              // 1.18+: the text start the entry offsets are relative to
    std::vector<Func> funcs;
    std::string version, mainPath;       // from the build info, when present
    uint64_t imageBase = 0;              // PE ImageBase, or 0 for ELF
    bool pe = false, macho = false;
};

namespace detail {
inline uint64_t Rd(const uint8_t* p, int n) { uint64_t v = 0; memcpy(&v, p, n); return v; }
inline bool Fits(const std::vector<uint8_t>& b, uint64_t off, uint64_t n) { return off <= b.size() && n <= b.size() - off; }   // (off + n may wrap in a damaged file)
inline uint64_t Rd(const std::vector<uint8_t>& b, uint64_t off, int n) { return Fits(b, off, (uint64_t)n) ? Rd(b.data() + off, n) : 0; }

// file layout: PE sections, ELF loadable program headers or Mach-O segments
inline bool Segments(const std::vector<uint8_t>& b, std::vector<Seg>& out, uint64_t& imageBase, bool& pe) {
    out.clear(); imageBase = 0; pe = false;
    if (b.size() > 0x40 && b[0] == 'M' && b[1] == 'Z') {
        uint32_t lfa = (uint32_t)Rd(b, 0x3C, 4);
        if ((uint64_t)lfa + 24 > b.size() || memcmp(&b[lfa], "PE\0\0", 4) != 0) return false;
        pe = true;
        uint16_t nsec = (uint16_t)Rd(b, lfa + 6, 2), optSz = (uint16_t)Rd(b, lfa + 20, 2);
        size_t opt = lfa + 24; if (opt + 2 > b.size()) return false;
        uint16_t om = (uint16_t)Rd(b, opt, 2);
        imageBase = om == 0x20B ? Rd(b, opt + 24, 8) : Rd(b, opt + 28, 4);
        size_t sh = opt + optSz;
        for (uint16_t i = 0; i < nsec && sh + 40 * (size_t)(i + 1) <= b.size(); ++i) {
            const uint8_t* s = &b[sh + 40 * i];
            Seg g; g.va = imageBase + Rd(s + 12, 4); g.size = Rd(s + 16, 4); g.off = Rd(s + 20, 4);
            if (!Fits(b, g.off, g.size)) g.size = g.off < b.size() ? b.size() - g.off : 0;
            if (g.size) out.push_back(g);
        }
        return true;
    }
    if (b.size() > 0x40 && memcmp(b.data(), "\x7f" "ELF", 4) == 0) {
        bool is64 = b[4] == 2; if (b[5] != 1) return false;   // little-endian only (Go's amd64 / arm64 / 386 / arm)
        uint64_t phoff = is64 ? Rd(b, 0x20, 8) : Rd(b, 0x1C, 4);
        uint16_t phentsize = (uint16_t)Rd(b, is64 ? 0x36 : 0x2A, 2), phnum = (uint16_t)Rd(b, is64 ? 0x38 : 0x2C, 2);
        for (uint16_t i = 0; i < phnum; ++i) {
            uint64_t p = phoff + (uint64_t)i * phentsize; if (!Fits(b, p, is64 ? 56 : 32)) break;
            if (Rd(b, p, 4) != 1) continue;                    // PT_LOAD
            Seg g;
            if (is64) { g.off = Rd(b, p + 8, 8); g.va = Rd(b, p + 16, 8); g.size = Rd(b, p + 32, 8); }
            else      { g.off = Rd(b, p + 4, 4); g.va = Rd(b, p + 8, 4); g.size = Rd(b, p + 16, 4); }
            if (!Fits(b, g.off, g.size)) g.size = g.off < b.size() ? b.size() - g.off : 0;
            if (g.size) out.push_back(g);
        }
        return true;
    }
    if (b.size() > 0x40 && (uint32_t)Rd(b, 0, 4) == 0xFEEDFACFu) {   // Mach-O, 64-bit
        uint32_t n = (uint32_t)Rd(b, 0x10, 4); uint64_t c = 0x20;
        for (uint32_t i = 0; i < n && c + 72 <= b.size(); ++i) {
            uint32_t cmd = (uint32_t)Rd(b, c, 4), len = (uint32_t)Rd(b, c + 4, 4); if (len < 8) break;
            if (cmd == 0x19) { Seg g; g.va = Rd(b, c + 24, 8); g.off = Rd(b, c + 40, 8); g.size = Rd(b, c + 48, 8); if (g.off < b.size() && g.va) { g.size = std::min<uint64_t>(g.size, b.size() - g.off); if (g.size) out.push_back(g); } }
            c += len;
        }
        return true;
    }
    return false;
}

// ELF64 RELATIVE relocations: field va -> the address the loader puts there. A position-independent build stores 0 in the file.
inline std::unordered_map<uint64_t, uint64_t> Relative(const std::vector<uint8_t>& b) {
    std::unordered_map<uint64_t, uint64_t> rela;
    if (b.size() > 0x40 && memcmp(b.data(), "\x7f" "ELF", 4) == 0 && b[4] == 2) {
        uint64_t shoff = Rd(b, 0x28, 8); uint16_t shentsize = (uint16_t)Rd(b, 0x3A, 2), shnum = (uint16_t)Rd(b, 0x3C, 2);
        uint64_t left = b.size() / 24;       // sections that all claim the same bytes must not cost more than the file
        for (uint16_t i = 0; i < shnum; ++i) {
            uint64_t sh = shoff + (uint64_t)i * shentsize; if (!Fits(b, sh, 64)) break;
            if (Rd(b, sh + 4, 4) != 4) continue;
            uint64_t off = Rd(b, sh + 0x18, 8), size = Rd(b, sh + 0x20, 8);
            if (off > b.size()) continue;
            size = std::min<uint64_t>(size, b.size() - off);
            for (uint64_t r = off; r + 24 <= off + size && left; r += 24, --left) {
                uint32_t type = (uint32_t)Rd(b, r + 8, 4);
                if (type == 8 || type == 1027) rela[Rd(b, r, 8)] = Rd(b, r + 16, 8);
            }
        }
    }
    return rela;
}

// runtime.moduledata.text, the base the 1.18+ entry offsets are relative to. Recent linkers leave the
// pcHeader's textStart 0 (filling it would need a dynamic relocation), and an externally linked build puts C
// startup code ahead of runtime.text in .text, so neither the header nor the section is reliable. moduledata
// starts {pcHeader *, funcnametab []byte, cutab, filetab, pctab, pclntable, ftab, findfunctab, minpc, maxpc,
// text, etext}: found by its first two pointers (the table, the table + funcnameOffset), then checked by
// text + first entry offset == minpc. A pointer the file stores as 0 is read from its RELATIVE relocation.
inline uint64_t ModuleText(const std::vector<uint8_t>& b, uint64_t tableOff, uint64_t nameOff, uint32_t firstEntry) {
    std::vector<Seg> segs; uint64_t ib; bool pe;
    if (!Segments(b, segs, ib, pe)) return 0;
    auto vaOf = [&](uint64_t off) -> uint64_t { for (auto& g : segs) if (off >= g.off && off < g.off + g.size) return g.va + (off - g.off); return 0; };
    uint64_t pcVA = vaOf(tableOff); if (!pcVA) return 0;
    std::unordered_map<uint64_t, uint64_t> rela = Relative(b);
    auto ptr = [&](uint64_t off) -> uint64_t {
        if (!Fits(b, off, 8)) return 0;
        uint64_t v = Rd(b, off, 8); if (v) return v;
        auto it = rela.find(vaOf(off)); return it == rela.end() ? 0 : it->second;
    };
    for (uint64_t o = 0; o + 192 <= b.size(); o += 8) {
        uint64_t v = Rd(b, o, 8);
        if (v != pcVA && !(v == 0 && !rela.empty() && ptr(o) == pcVA)) continue;
        if (ptr(o + 8) != pcVA + nameOff) continue;
        uint64_t minpc = ptr(o + 160), text = ptr(o + 176);
        if (text && text + firstEntry == minpc) return text;
    }
    return 0;
}

// ELF: the address of .text (= runtime.text when Go's own linker built it). A position-independent build stores textStart as 0 in the
// file and lets a dynamic relocation fill it in; entry offsets are relative to this address.
inline uint64_t ElfTextAddr(const std::vector<uint8_t>& b) {
    if (b.size() < 0x40 || memcmp(b.data(), "\x7f" "ELF", 4) != 0 || b[5] != 1) return 0;
    bool is64 = b[4] == 2;
    uint64_t shoff = is64 ? Rd(b, 0x28, 8) : Rd(b, 0x20, 4);
    uint16_t shentsize = (uint16_t)Rd(b, is64 ? 0x3A : 0x2E, 2), shnum = (uint16_t)Rd(b, is64 ? 0x3C : 0x30, 2), shstrndx = (uint16_t)Rd(b, is64 ? 0x3E : 0x32, 2);
    auto sh = [&](uint16_t i) { return shoff + (uint64_t)i * shentsize; };
    if (shstrndx >= shnum || sh(shnum) > b.size()) return 0;
    uint64_t strOff = is64 ? Rd(b, sh(shstrndx) + 0x18, 8) : Rd(b, sh(shstrndx) + 0x10, 4);
    for (uint16_t i = 0; i < shnum; ++i) {
        uint32_t nm = (uint32_t)Rd(b, sh(i), 4);
        if (!Fits(b, strOff + nm, 6) || memcmp(&b[strOff + nm], ".text", 6) != 0) continue;
        return is64 ? Rd(b, sh(i) + 0x10, 8) : Rd(b, sh(i) + 0x0C, 4);
    }
    return 0;
}

inline bool CStr(const std::vector<uint8_t>& b, uint64_t off, std::string& s) {
    s.clear();
    for (uint64_t i = off; i < b.size() && i < off + 4096; ++i) { if (!b[i]) return !s.empty(); if (b[i] < 0x20 || b[i] == 0x7F) return false; s += (char)b[i]; }   // UTF-8 allowed (`·`)
    return false;
}

inline uint64_t Uvarint(const std::vector<uint8_t>& b, uint64_t& p) {
    uint64_t v = 0; int sh = 0;
    while (p < b.size() && sh < 64) { uint8_t c = b[p++]; v |= (uint64_t)(c & 0x7F) << sh; if (!(c & 0x80)) break; sh += 7; }
    return v;
}

// Try a pclntab at file offset t; fills funcs on success.
inline bool TryTable(const std::vector<uint8_t>& b, uint64_t t, Info& in) {
    if (t + 64 > b.size()) return false;
    uint32_t magic = (uint32_t)Rd(b, t, 4);
    uint8_t q = b[t + 6], ps = b[t + 7];
    if (b[t + 4] || b[t + 5] || (q != 1 && q != 2 && q != 4) || (ps != 4 && ps != 8)) return false;
    auto W = [&](uint64_t o) { return Fits(b, o, ps) ? Rd(b, o, ps) : ~0ull; };
    uint64_t nfunc = W(t + 8);
    if (nfunc == 0 || nfunc > 2000000) return false;
    std::vector<Func> fs; fs.reserve((size_t)nfunc);
    if (magic == 0xFFFFFFF0u || magic == 0xFFFFFFF1u) {
        uint64_t text = W(t + 8 + 2 * ps);
        uint64_t nameOff0 = W(t + 8 + 3 * ps), pclnOff0 = W(t + 8 + 7 * ps);
        if (!text && ps == 8 && t + pclnOff0 + 4 <= b.size()) text = ModuleText(b, t, nameOff0, (uint32_t)Rd(b, t + pclnOff0, 4));
        if (!text) text = ElfTextAddr(b);
        uint64_t nameOff = W(t + 8 + 3 * ps), pclnOff = W(t + 8 + 7 * ps);
        uint64_t ft = t + pclnOff, names = t + nameOff;
        if (!Fits(b, ft, (nfunc + 1) * 8) || names >= b.size()) return false;
        uint32_t prev = 0;
        for (uint64_t i = 0; i < nfunc; ++i) {
            uint32_t entry = (uint32_t)Rd(b, ft + i * 8, 4), fo = (uint32_t)Rd(b, ft + i * 8 + 4, 4);
            if (i && entry < prev) return false;                  // the table is sorted by address
            prev = entry;
            uint64_t f = ft + fo; if (!Fits(b, f, 8)) return false;
            if ((uint32_t)Rd(b, f, 4) != entry) return false;    // _func.entryoff repeats the table's
            int32_t no = (int32_t)Rd(b, f + 4, 4); std::string nm;
            if (no < 0 || !CStr(b, names + (uint64_t)no, nm)) return false;
            fs.push_back({ text + entry, nm, f });
        }
        in.textStart = text; in.goRange = magic == 0xFFFFFFF1u ? "1.20+" : "1.18-1.19";
    } else if (magic == 0xFFFFFFFAu) {
        uint64_t nameOff = W(t + 8 + 2 * ps), pclnOff = W(t + 8 + 6 * ps);
        uint64_t ft = t + pclnOff, names = t + nameOff;
        if (!Fits(b, ft, (nfunc + 1) * 2 * ps) || names >= b.size()) return false;
        uint64_t prev = 0;
        for (uint64_t i = 0; i < nfunc; ++i) {
            uint64_t pc = W(ft + i * 2 * ps), fo = W(ft + i * 2 * ps + ps);
            if (i && pc < prev) return false; prev = pc;
            uint64_t f = ft + fo; if (!Fits(b, f, ps + 4) || W(f) != pc) return false;
            int32_t no = (int32_t)Rd(b, f + ps, 4); std::string nm;
            if (no < 0 || !CStr(b, names + (uint64_t)no, nm)) return false;
            fs.push_back({ pc, nm, f });
        }
        in.goRange = "1.16-1.17";
    } else if (magic == 0xFFFFFFFBu) {
        uint64_t ft = t + 8 + ps;
        if (!Fits(b, ft, (nfunc + 1) * 2 * ps)) return false;
        uint64_t prev = 0;
        for (uint64_t i = 0; i < nfunc; ++i) {
            uint64_t pc = W(ft + i * 2 * ps), fo = W(ft + i * 2 * ps + ps);
            if (i && pc < prev) return false; prev = pc;
            uint64_t f = t + fo; if (!Fits(b, f, ps + 4) || W(f) != pc) return false;
            int32_t no = (int32_t)Rd(b, f + ps, 4); std::string nm;
            if (no < 0 || !CStr(b, t + (uint64_t)no, nm)) return false;
            fs.push_back({ pc, nm, f });
        }
        in.goRange = "1.2-1.15";
    } else return false;
    in.found = true; in.magic = magic; in.ptrSize = ps; in.quantum = q; in.tableOff = t; in.funcs.swap(fs);
    return true;
}

// The build info blob ("\xff Go buildinf:"): Go version and the main module path (Go 1.18+ inline strings).
inline void BuildInfo(const std::vector<uint8_t>& b, Info& in) {
    static const char kMagic[] = "\xff Go buildinf:";
    for (size_t i = 0; i + 32 < b.size(); i += 16) {          // 16-byte aligned
        if (memcmp(&b[i], kMagic, 14) != 0) continue;
        uint8_t flags = b[i + 15];
        if (!(flags & 2)) return;                              // pre-1.18: pointers into data; leave the version unknown
        uint64_t p = i + 32;
        uint64_t n = Uvarint(b, p); if (!Fits(b, p, n) || n > 64) return;
        in.version.assign((const char*)&b[p], (size_t)n); p += n;
        n = Uvarint(b, p); if (!Fits(b, p, n)) return;
        std::string mod((const char*)&b[p], (size_t)n);
        size_t k = mod.find("\npath\t");
        if (k == std::string::npos && mod.compare(0, 5, "path\t") == 0) k = 0; else if (k != std::string::npos) k += 1;
        if (k != std::string::npos) { size_t e = mod.find('\n', k); in.mainPath = mod.substr(k + 5, e == std::string::npos ? std::string::npos : e - k - 5); }
        return;
    }
}
} // namespace detail

// Read a Go binary (PE, ELF or Mach-O). found=false: no pclntab (not Go, or packed).
inline Info Read(const std::vector<uint8_t>& b) {
    Info in; std::vector<Seg> segs;
    if (!detail::Segments(b, segs, in.imageBase, in.pe)) return in;
    in.macho = b.size() > 4 && b[0] == 0xCF && b[1] == 0xFA;
    static const uint32_t magics[] = { 0xFFFFFFF1u, 0xFFFFFFF0u, 0xFFFFFFFAu, 0xFFFFFFFBu };
    for (uint64_t i = 0; i + 8 <= b.size() && !in.found; i += 4) {   // the table is pointer-aligned
        uint32_t m; memcpy(&m, &b[i], 4);
        bool hit = false; for (uint32_t x : magics) hit |= m == x;
        if (hit) detail::TryTable(b, i, in);
    }
    detail::BuildInfo(b, in);
    return in;
}

// Does `va` fall in a segment of the file (sanity check for entries)?
inline bool Mapped(const std::vector<uint8_t>& b, uint64_t va) {
    std::vector<Seg> s; uint64_t ib; bool pe;
    if (!detail::Segments(b, s, ib, pe)) return false;
    for (auto& g : s) if (va >= g.va && va < g.va + g.size) return true;
    return false;
}

} // namespace gopcln
