// elf/ElfDis.cpp -- read ELF binaries and disassemble their code (ARM / AArch64 / MIPS / x86 / PPC).
//
// IoT / embedded firmware, Android native libs and Linux device binaries are ELF, usually ARM or MIPS --
// the architectures ReverseMe's PE/x86 pipeline does not touch. This is a self-contained reader: it parses
// the ELF header, sections, program headers and symbol tables, and disassembles functions through Capstone,
// resolving branch/call targets to symbol names. Handles ELF32/ELF64, little- and big-endian.
//
#include "ArmImage.h"
#include <cstdint>
#include <cstdlib>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <map>
#include <capstone/capstone.h>

namespace elfv {
namespace {

struct Buf {
    const uint8_t* p; size_t n; bool be = false; bool is64 = false;
    uint16_t u16(size_t o) const { if (o + 2 > n) return 0; return be ? (p[o] << 8 | p[o+1]) : (p[o] | p[o+1] << 8); }
    uint32_t u32(size_t o) const { if (o + 4 > n) return 0; return be ? ((uint32_t)p[o]<<24|p[o+1]<<16|p[o+2]<<8|p[o+3]) : ((uint32_t)p[o]|p[o+1]<<8|p[o+2]<<16|(uint32_t)p[o+3]<<24); }
    uint64_t u64(size_t o) const { if (o + 8 > n) return 0; uint64_t v=0; for (int i=0;i<8;i++) v = be ? (v<<8)|p[o+i] : v|((uint64_t)p[o+i]<<(8*i)); return v; }
    uint64_t word(size_t o) const { return is64 ? u64(o) : u32(o); }
};

const char* machName(uint16_t m) {
    switch (m) { case 3: return "x86"; case 8: return "MIPS"; case 20: return "PowerPC"; case 21: return "PowerPC64";
        case 40: return "ARM"; case 62: return "x86-64"; case 183: return "AArch64"; case 243: return "RISC-V";
        case 4: return "m68k"; case 42: return "SuperH"; case 94: return "Xtensa"; }
    return "?";
}
const char* etypeName(uint16_t t) { switch (t) { case 1: return "relocatable"; case 2: return "executable"; case 3: return "shared object (PIE/so)"; case 4: return "core dump"; } return "?"; }

struct Section { std::string name; uint32_t type; uint64_t flags, addr, off, size, entsize; uint32_t link, info; };
struct Sym { std::string name; uint64_t value, size; uint8_t info; uint16_t shndx; };

struct Elf {
    Buf b;
    uint16_t etype = 0, machine = 0; uint64_t entry = 0;
    std::vector<Section> sections;
    std::vector<Sym> syms;              // .symtab + .dynsym (STT_FUNC/OBJECT)
    std::map<uint64_t, std::string> addrName;   // value -> name (for branch resolution)
    std::vector<std::string> needed;    // DT_NEEDED shared-lib deps
    std::string interp;                 // program interpreter
    std::string soname;
    bool ok = false, pie = false;
};

std::string strAt(const Buf& b, uint64_t tabOff, uint64_t tabSize, uint32_t idx) {
    if (tabOff > b.n || tabSize > b.n-tabOff || idx >= tabSize) return "";
    size_t s = tabOff + idx, e = s; while (e < tabOff + tabSize && e < b.n && b.p[e]) e++;
    return std::string((const char*)b.p + s, e - s);
}

bool parse(const uint8_t* data, size_t len, Elf& e) {
    if (len < 0x40 || memcmp(data, "\x7f""ELF", 4) != 0) return false;
    e.b.p = data; e.b.n = len;
    int cls = data[4]; e.b.is64 = (cls == 2);
    e.b.be = (data[5] == 2);
    const Buf& b = e.b;
    e.etype = b.u16(16); e.machine = b.u16(18);
    e.pie = (e.etype == 3);
    uint64_t shoff, phoff; uint16_t shnum, shentsize, shstrndx, phnum, phentsize;
    if (b.is64) { e.entry = b.u64(24); phoff = b.u64(32); shoff = b.u64(40); phentsize = b.u16(54); phnum = b.u16(56); shentsize = b.u16(58); shnum = b.u16(60); shstrndx = b.u16(62); }
    else { e.entry = b.u32(24); phoff = b.u32(28); shoff = b.u32(32); phentsize = b.u16(42); phnum = b.u16(44); shentsize = b.u16(46); shnum = b.u16(48); shstrndx = b.u16(50); }

    if (shnum && (shentsize < (b.is64 ? 64 : 40) || shoff > len || shnum > (len-shoff)/shentsize)) return false;
    // section headers
    uint64_t shstrOff = 0, shstrSize = 0;
    std::vector<std::tuple<uint32_t, Section>> raw;   // (name index, section)
    for (uint16_t i = 0; i < shnum; i++) {
        size_t o = shoff + (size_t)i * shentsize; if (o + shentsize > len) break;
        Section s; uint32_t nameIdx = b.u32(o);
        if (b.is64) { s.type = b.u32(o+4); s.flags = b.u64(o+8); s.addr = b.u64(o+16); s.off = b.u64(o+24); s.size = b.u64(o+32); s.link = b.u32(o+40); s.info = b.u32(o+44); s.entsize = b.u64(o+56); }
        else { s.type = b.u32(o+4); s.flags = b.u32(o+8); s.addr = b.u32(o+12); s.off = b.u32(o+16); s.size = b.u32(o+20); s.link = b.u32(o+24); s.info = b.u32(o+28); s.entsize = b.u32(o+36); }
        if (s.type != 8 && (s.off > len || s.size > len-s.off)) return false;
        raw.push_back({nameIdx, s});
    }
    if (shstrndx < raw.size()) { shstrOff = std::get<1>(raw[shstrndx]).off; shstrSize = std::get<1>(raw[shstrndx]).size; }
    for (auto& [ni, s] : raw) { s.name = strAt(b, shstrOff, shstrSize, ni); e.sections.push_back(s); }

    // symbols: read .symtab (preferred) then .dynsym; each links to its string table (sh_link)
    auto readSymtab = [&](const Section& st) {
        if (st.entsize < (b.is64 ? 24 : 16) || st.link >= e.sections.size()) return;
        const Section& strs = e.sections[st.link];
        uint64_t cnt = st.size / st.entsize;
        for (uint64_t i = 0; i < cnt; i++) {
            size_t o = st.off + i * st.entsize; Sym sy;
            if (b.is64) { uint32_t ni = b.u32(o); sy.info = b.p[o+4]; sy.shndx = b.u16(o+6); sy.value = b.u64(o+8); sy.size = b.u64(o+16); sy.name = strAt(b, strs.off, strs.size, ni); }
            else { uint32_t ni = b.u32(o); sy.value = b.u32(o+4); sy.size = b.u32(o+8); sy.info = b.p[o+12]; sy.shndx = b.u16(o+14); sy.name = strAt(b, strs.off, strs.size, ni); }
            int type = sy.info & 0xF;
            if (!sy.name.empty() && (type == 2 /*FUNC*/ || type == 1 /*OBJECT*/)) {
                if (sy.shndx) e.addrName.emplace(e.machine == 40 && type == 2 ? sy.value & ~1ull : sy.value, sy.name);   // clear Thumb bit for the map
                e.syms.push_back(std::move(sy));
            }
        }
    };
    for (auto& s : e.sections) if (s.type == 2 /*SHT_SYMTAB*/) readSymtab(s);
    if (e.syms.empty()) for (auto& s : e.sections) if (s.type == 11 /*SHT_DYNSYM*/) readSymtab(s);

    // dynamic info: DT_NEEDED, DT_SONAME, and .interp
    for (auto& s : e.sections) {
        if (s.type != 8 && s.name == ".interp" && s.size) e.interp = std::string((const char*)b.p + s.off, strnlen((const char*)b.p + s.off, s.size));
        if (s.type == 6 /*SHT_DYNAMIC*/ && s.link < e.sections.size()) {
            const Section& ds = e.sections[s.link]; uint64_t es = b.is64 ? 16 : 8;
            for (uint64_t o = s.off; o + es <= s.off + s.size; o += es) {
                uint64_t tag = b.word(o), val = b.word(o + (b.is64 ? 8 : 4));
                if (tag == 0) break;
                if (tag == 1 /*DT_NEEDED*/) e.needed.push_back(strAt(b, ds.off, ds.size, (uint32_t)val));
                else if (tag == 14 /*DT_SONAME*/) e.soname = strAt(b, ds.off, ds.size, (uint32_t)val);
            }
        }
    }
    e.ok = true;
    return true;
}

// map ELF machine -> Capstone arch + mode (returns false if unsupported)
bool csArch(const Elf& e, cs_arch& arch, cs_mode& mode) {
    cs_mode endian = e.b.be ? CS_MODE_BIG_ENDIAN : CS_MODE_LITTLE_ENDIAN;
    switch (e.machine) {
        case 62: arch = CS_ARCH_X86; mode = CS_MODE_64; return true;
        case 3:  arch = CS_ARCH_X86; mode = CS_MODE_32; return true;
        case 183: arch = CS_ARCH_AARCH64; mode = (cs_mode)(CS_MODE_ARM | endian); return true;
        case 40:  arch = CS_ARCH_ARM; mode = (cs_mode)(CS_MODE_ARM | endian); return true;
        case 8:   arch = CS_ARCH_MIPS; mode = (cs_mode)((e.b.is64 ? CS_MODE_MIPS64 : CS_MODE_MIPS32) | endian); return true;
        case 20:  arch = CS_ARCH_PPC; mode = (cs_mode)(CS_MODE_32 | endian); return true;
        case 21:  arch = CS_ARCH_PPC; mode = (cs_mode)(CS_MODE_64 | endian); return true;
        default: return false;
    }
}

// append "; <sym>" / "<sym+off>" for any hex token in op_str that lands on a known symbol
std::string annotate(const Elf& e, const char* op_str) {
    std::string extra; const char* p = op_str;
    while ((p = strstr(p, "0x")) != nullptr) {
        char* end; uint64_t v = strtoull(p, &end, 16); p = end;
        auto it = e.addrName.upper_bound(v); if (it == e.addrName.begin()) continue; --it;
        // exact symbol, or inside a known function/object
        if (it->first == v) { extra += (extra.empty() ? " ; " : ", ") + it->second; }
    }
    return extra;
}

} // namespace

// Reuse the ELF parser so analysis and the elf verb agree about addresses.
// Linked images only. Branch immediates in ET_REL need relocations first.
bool LoadArmImage(armanalysis::Image &image, std::string &err) {
    Elf e;
    if (!parse(image.d.data(), image.d.size(), e) || (e.machine != 40 && e.machine != 183) ||
        e.b.be || e.b.is64 != (e.machine == 183)) {
        err = "expected a little-endian ARM32 or AArch64 ELF";
        return false;
    }
    if (e.etype != 2 && e.etype != 3) {
        err = "ARM analysis requires a linked ELF executable or shared object. Use elf --dis for objects";
        return false;
    }
    image.format = "ELF";
    image.arm32 = e.machine == 40;
    auto executable = [](const Section &s) { return (s.flags & 6) == 6 && s.type != 8 && s.size; };
    uint64_t low = UINT64_MAX;
    for (const auto &s : e.sections)
        if (executable(s)) low = std::min(low, s.addr);
    if (low == UINT64_MAX) {
        err = "no executable ELF sections";
        return false;
    }
    // Keep ordinary ELF virtual addresses unchanged. Rebase high-address
    // AArch64 images into the same 32-bit RVA space used by the PE backend.
    image.imageBase = low & ~uint64_t(UINT32_MAX);
    image.sliceSize = image.d.size();
    for (const auto &s : e.sections) {
        uint64_t r = s.addr - image.imageBase;
        if (!(s.flags & 2) || !s.size || r > UINT32_MAX || s.size - 1 > UINT32_MAX - r) continue;
        image.sections.push_back({s.name, "", uint32_t(r), s.size,
                                  {size_t(s.off), s.type == 8 ? 0 : size_t(s.size)},
                                  executable(s), bool(s.flags & 1)});
    }
    for (const auto &s : e.sections) {
        if (!executable(s)) continue;
        uint64_t r = s.addr - image.imageBase;
        if (r > UINT32_MAX || s.size-1 > UINT32_MAX-r) {
            err = "ARM ELF code exceeds the 32-bit relative address range";
            return false;
        }
        image.code[uint32_t(r)] = {size_t(s.off), size_t(s.size)};
    }
    for (const auto &sym : e.syms) {
        if ((sym.info >> 4) == 1 || (sym.info >> 4) == 2) {
            uint64_t r = sym.value - image.imageBase;
            if (!sym.shndx) image.imports.push_back({sym.name, ""});
            else if (r <= UINT32_MAX && sym.shndx < e.sections.size())
                image.exports.push_back({sym.name, "", image.normalize(uint32_t(r))});
        }
        if ((sym.info & 15) != 2 || !sym.shndx || sym.shndx >= e.sections.size()) continue;
        const Section &s = e.sections[sym.shndx];
        uint64_t va = image.arm32 ? sym.value & ~1ull : sym.value;
        if (!executable(s) || va < s.addr || va - s.addr >= s.size) continue;
        uint32_t r = uint32_t(va - image.imageBase);
        auto &fn = image.functions[r];
        if (fn.name.empty()) fn.name = sym.name;
        if (sym.size && sym.size <= UINT32_MAX && sym.size <= s.size - (va - s.addr))
            fn.size = uint32_t(sym.size);
        image.aliases.emplace(sym.name, r);
        if (image.arm32) image.thumbModes[r] = (sym.value & 1) != 0;
    }
    if (e.entry && e.entry >= image.imageBase && e.entry - image.imageBase <= UINT32_MAX) {
        auto r = image.normalize(uint32_t(e.entry - image.imageBase));
        if (image.region(r).bytes) {
            image.entry = r;
            image.functions.try_emplace(r, armanalysis::Function{0, "entry"});
            if (image.arm32) image.thumbModes.try_emplace(r, (e.entry & 1) != 0);
        }
    }
    return true;
}

// `elf <file> [--dis <sym|addr>] [--funcs [--match RE]] [--sections] [--symbols] [--imports] [--strings]`
int RunElf(int argc, char** argv) {
    std::string path, dis, match; bool funcs = false, secs = false, symbols = false, imports = false, strings = false;
    for (int i = 2; i < argc; i++) { std::string a = argv[i];
        if (a == "--dis" && i + 1 < argc) dis = argv[++i];
        else if (a == "--match" && i + 1 < argc) match = argv[++i];
        else if (a == "--funcs") funcs = true;
        else if (a == "--sections") secs = true;
        else if (a == "--symbols") symbols = true;
        else if (a == "--imports") imports = true;
        else if (a == "--strings") strings = true;
        else if (a.size() && a[0] != '-') path = a;
    }
    if (path.empty()) { fprintf(stderr, "usage: reverseme elf <file> [--dis <sym|addr>] [--funcs] [--sections] [--symbols] [--imports] [--strings]\n"); return 1; }
    FILE* fp = fopen(path.c_str(), "rb"); if (!fp) { fprintf(stderr, "[ERROR] cannot open %s\n", path.c_str()); return 2; }
    std::vector<uint8_t> buf; { fseek(fp, 0, SEEK_END); long sz = ftell(fp); fseek(fp, 0, SEEK_SET); if (sz > 0) { buf.resize(sz); size_t rd = fread(buf.data(), 1, sz, fp); buf.resize(rd); } fclose(fp); }
    Elf e;
    if (!parse(buf.data(), buf.size(), e)) { fprintf(stderr, "[ERROR] not an ELF file (missing \\x7fELF)\n"); return 2; }

    auto lower = [](std::string s){ for (char& c : s) if (c >= 'A' && c <= 'Z') c += 32; return s; };
    auto icontains = [&](const std::string& h, const std::string& n){ return n.empty() || lower(h).find(lower(n)) != std::string::npos; };

    if (secs) { printf("%-22s %-10s %-18s %-10s %s\n", "name", "type", "addr", "size", "flags"); for (auto& s : e.sections) printf("%-22s %-10u 0x%-16llx %-10llu %s%s%s\n", s.name.c_str(), s.type, (unsigned long long)s.addr, (unsigned long long)s.size, (s.flags&4)?"X":"-", (s.flags&1)?"W":"-", (s.flags&2)?"A":"-"); return 0; }
    if (symbols) { for (auto& s : e.syms) { if (!icontains(s.name, match)) continue; int t = s.info & 0xF; printf("0x%-16llx %-6s %-8llu %s\n", (unsigned long long)s.value, t==2?"func":t==1?"object":"?", (unsigned long long)s.size, s.name.c_str()); } return 0; }
    if (imports) { if (!e.interp.empty()) printf("interpreter: %s\n", e.interp.c_str()); if (!e.soname.empty()) printf("soname: %s\n", e.soname.c_str()); for (auto& n : e.needed) printf("needs: %s\n", n.c_str()); return 0; }
    if (strings) { int c = 0; std::string cur; for (size_t i = 0; i < buf.size(); i++) { uint8_t ch = buf[i]; if (ch >= 32 && ch < 127) cur.push_back((char)ch); else { if (cur.size() >= 5) { printf("  %s\n", cur.c_str()); c++; } cur.clear(); } } printf("// %d printable run(s)\n", c); return 0; }
    if (funcs) { int n = 0; for (auto& s : e.syms) { if ((s.info & 0xF) != 2) continue; if (!icontains(s.name, match)) continue; printf("0x%-16llx %-8llu %s\n", (unsigned long long)s.value, (unsigned long long)s.size, s.name.c_str()); n++; } printf("// %d function(s)\n", n); return 0; }

    if (!dis.empty()) {
        // resolve the target: a symbol name, or a hex/decimal address
        uint64_t addr = 0, size = 0; std::string name = dis; bool thumb = false;
        const Sym* found = nullptr;
        const bool arm = e.machine == 40;
        auto start = [arm](const Sym& s) -> uint64_t {
            return arm && (s.info & 15) == 2 ? s.value & ~1ull : s.value;
        };
        for (auto& s : e.syms) if (s.shndx && s.name == dis) { found = &s; break; }
        if (found) addr = start(*found);
        else {
            char* end = nullptr;
            addr = strtoull(dis.c_str(), &end, 0);
            if (*end || dis[0] == '-') { fprintf(stderr, "[ERROR] unknown symbol or address '%s'\n", dis.c_str()); return 1; }
            thumb = arm && (addr & 1);
            if (thumb) --addr;
            for (auto& s : e.syms) {
                if (!s.shndx || (s.info & 15) != 2 || addr < start(s)) continue;
                if (addr == start(s) || addr-start(s) < s.size) { found = &s; break; }
            }
        }
        if (found) {
            name = found->name;
            thumb |= arm && (found->info & 15) == 2 && (found->value & 1);
            if (found->size) size = found->size - (addr-start(*found));
        }
        // Relocatable objects can have several code sections starting at zero.
        const Section* code = nullptr;
        for (size_t i = 0; i < e.sections.size(); ++i) {
            const auto& s = e.sections[i];
            if (found && found->shndx != i) continue;
            if ((s.flags & 4) && s.type != 8 && addr >= s.addr && addr-s.addr < s.size) { code = &s; break; }
        }
        if (!code) { fprintf(stderr, "[ERROR] address 0x%llx is not in executable code\n", (unsigned long long)addr); return 1; }
        size_t off = code->off + (addr-code->addr);
        size = std::min<uint64_t>(size ? size : 256, code->size - (addr-code->addr));
        cs_arch arch; cs_mode mode;
        if (!csArch(e, arch, mode)) { fprintf(stderr, "[ERROR] no disassembler for machine %u (%s)\n", e.machine, machName(e.machine)); return 2; }
        if (e.machine == 40 && thumb) mode = (cs_mode)((mode & ~CS_MODE_ARM) | CS_MODE_THUMB);
        csh h; if (cs_open(arch, mode, &h) != CS_ERR_OK) { fprintf(stderr, "[ERROR] capstone init failed for %s\n", machName(e.machine)); return 2; }
        printf("// %s  0x%llx  %llu bytes  [%s%s]\n", name.c_str(), (unsigned long long)addr, (unsigned long long)size, machName(e.machine), thumb ? ", Thumb" : "");
        cs_insn* insn = nullptr; size_t count = cs_disasm(h, buf.data() + off, size, addr, 0, &insn);
        for (size_t i = 0; i < count; i++) {
            std::string ann = annotate(e, insn[i].op_str);
            printf("  %8llx:  %-9s %s%s\n", (unsigned long long)insn[i].address, insn[i].mnemonic, insn[i].op_str, ann.c_str());
        }
        if (count == 0) printf("  (no instructions decoded)\n");
        cs_free(insn, count); cs_close(&h);
        return count ? 0 : 2;
    }

    // default: overview
    int cls = buf[4];
    printf("// %s\n// ELF%d %s, %s, machine: %s (0x%X)\n", path.c_str(), cls == 2 ? 64 : 32,
           e.b.be ? "big-endian" : "little-endian", etypeName(e.etype), machName(e.machine), e.machine);
    printf("entry: 0x%llx   sections: %zu   symbols: %zu (func+object)\n", (unsigned long long)e.entry, e.sections.size(), e.syms.size());
    if (!e.interp.empty()) printf("interpreter: %s\n", e.interp.c_str());
    if (!e.soname.empty()) printf("soname: %s\n", e.soname.c_str());
    if (!e.needed.empty()) { printf("needs: "); for (size_t i = 0; i < e.needed.size(); i++) printf("%s%s", i ? ", " : "", e.needed[i].c_str()); printf("\n"); }
    cs_arch arch; cs_mode mode;
    printf("disassembler: %s\n", csArch(e, arch, mode) && cs_support(arch) ? "available (--dis <sym|addr>)" : "not supported for this machine");
    printf("\n// `elf %s --funcs` lists functions;  `--dis <sym>` disassembles one;  `--sections` / `--symbols` / `--imports` / `--strings`.\n", path.c_str());
    return 0;
}

} // namespace elfv
