// dwarf/DwFile.cpp -- see DwFile.h. Formats from the ELF, Mach-O and PE/COFF specifications.
#include "dwarf/DwFile.h"
#include "winapp/AppxZip.h"          // wa::Inflate
#include <algorithm>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __linux__
#include <dlfcn.h>
#endif

namespace rmdwarf {
namespace {

const char* const kSect[S_COUNT] = { "info", "types", "abbrev", "str", "line_str", "line", "str_offsets", "addr", "ranges", "rnglists", "loc", "loclists", "cu_index", "tu_index" };
constexpr uint64_t kMaxUnpacked = 16ull << 30;      // one section; a damaged header can claim anything

#ifdef __linux__
// libzstd, loaded when a section needs it, like OpenSSL in SslDyn.h: no build or start-up dependency.
bool Zstd(const uint8_t* in, size_t n, std::vector<uint8_t>& out, uint64_t full, std::string& err) {
    struct Buf { void* p; size_t size, pos; }; struct In { const void* p; size_t size, pos; };
    using Create = void* (*)(); using Free = size_t (*)(void*); using Step = size_t (*)(void*, Buf*, In*); using IsErr = unsigned (*)(size_t);
    static void* h = dlopen("libzstd.so.1", RTLD_NOW | RTLD_LOCAL);
    if (!h) { err = "packed with zstd, and libzstd.so.1 is not installed"; return false; }
    auto create = (Create)dlsym(h, "ZSTD_createDStream"); auto release = (Free)dlsym(h, "ZSTD_freeDStream");
    auto step = (Step)dlsym(h, "ZSTD_decompressStream"); auto isErr = (IsErr)dlsym(h, "ZSTD_isError");
    if (!create || !release || !step || !isErr) { err = "packed with zstd, and the installed libzstd lacks the streaming calls"; return false; }
    void* z = create(); if (!z) { err = "zstd: out of memory"; return false; }
    In src{ in, n, 0 }; bool ok = true;
    // grown as data really arrives: the claimed size may be a lie
    while (out.size() < full) {
        const size_t at = out.size(); out.resize((size_t)std::min<uint64_t>(full, std::max<uint64_t>(at * 2, 1u << 20)));
        Buf dst{ out.data() + at, out.size() - at, 0 }; size_t r = 1;
        while (dst.pos < dst.size) {
            const size_t i = src.pos, o = dst.pos; r = step(z, &dst, &src);
            if (isErr(r)) { err = "zstd: damaged data"; ok = false; break; }
            if (src.pos == i && dst.pos == o) { ok = false; break; }
        }
        out.resize(at + dst.pos);
        if (!ok) { if (err.empty()) err = "zstd: data ends early"; break; }
    }
    release(z); return ok;
}
#else
bool Zstd(const uint8_t*, size_t, std::vector<uint8_t>&, uint64_t, std::string& err) { err = "packed with zstd, which this build cannot unpack (recompress it: objcopy --compress-debug-sections=zlib)"; return false; }
#endif

std::string HexOf(const uint8_t* p, uint64_t n) { static const char* d = "0123456789abcdef"; std::string s; for (uint64_t i = 0; i < n; ++i) { s += d[p[i] >> 4]; s += d[p[i] & 15]; } return s; }

}  // namespace

DwFile::~DwFile() { if (m_) munmap((void*)m_, (size_t)size_); if (fd_ >= 0) ::close(fd_); }

bool DwFile::open(const std::string& p, std::string& e) {
    path = p; struct stat st{};
    if (::stat(p.c_str(), &st) != 0) { e = "cannot open " + p; return false; }
    if (!S_ISREG(st.st_mode)) { e = p + " is not a file"; return false; }
    fd_ = ::open(p.c_str(), O_RDONLY);
    if (fd_ < 0) { e = "cannot open " + p; return false; }
    size_ = (uint64_t)st.st_size;
    if (size_ < 64) { e = p + " is too small to be a program"; return false; }
    void* m = mmap(nullptr, (size_t)size_, PROT_READ, MAP_PRIVATE, fd_, 0);
    if (m == MAP_FAILED) { e = "cannot map " + p; return false; }
    m_ = (const uint8_t*)m; sliceEnd_ = size_;
    bool ok; const uint32_t magic = m_[0] | m_[1] << 8 | m_[2] << 16 | (uint32_t)m_[3] << 24;
    if (magic == 0x464C457F) ok = elf(e);
    else if (magic == 0xFEEDFACF || magic == 0xFEEDFACE || magic == 0xCFFAEDFE || magic == 0xCEFAEDFE || magic == 0xBEBAFECA || magic == 0xBFBAFECA) ok = macho(e);
    else if (m_[0] == 'M' && m_[1] == 'Z') ok = pe(e);
    else { e = p + " is not an ELF, Mach-O or PE file"; return false; }
    if (!ok && e.find(p) == std::string::npos) e = p + ": " + e;
    return ok;
}

// name without its leading '.', '__' ("debug_info", "debug_info.dwo", "zdebug_info")
void DwFile::debugSection(std::string n, uint64_t off, uint64_t size, bool chdr) {
    const std::string shown = n; bool dwo = false, old = false;
    while (!n.empty() && (n[0] == '.' || n[0] == '_')) n.erase(0, 1);
    if (n.size() > 4 && n.compare(n.size() - 4, 4, ".dwo") == 0) { dwo = true; n.resize(n.size() - 4); }
    if (n.compare(0, 7, "zdebug_") == 0) { old = true; n.erase(0, 1); }
    if (n.compare(0, 6, "debug_") != 0) return;
    n.erase(0, 6); if (n == "str_offs") n = "str_offsets";                 // Mach-O names end at 16 characters
    for (int i = 0; i < S_COUNT; ++i) if (n == kSect[i]) {
        if (i == S_CUINDEX || i == S_TUINDEX) dwo = true;
        Raw& r = raw_[dwo][i]; if (r.n) { note("more than one " + shown + " section; the first is used"); return; }
        if (off > size_ || size > size_ - off) { note(shown + " lies outside the file (cut off?); it is left out"); return; }
        r.name = shown; r.off = off; r.n = r.full = size;
        if (chdr) {
            Cur c = at(off, size); const uint32_t ty = c.u32(); if (is64) c.u32();
            r.full = is64 ? c.u64() : c.u32(); if (is64) c.u64(); else c.u32();
            if (c.bad || (ty != 1 && ty != 2)) { note(shown + ": unknown compression; it is left out"); r = Raw{}; return; }
            r.z = (int)ty; r.n = c.e - c.p; r.off = c.p;
        } else if (old && size >= 12 && !memcmp(m_ + off, "ZLIB", 4)) {
            Cur c = at(off + 4, 8); c.be = true; r.full = c.u64(); r.z = 1; r.off += 12; r.n -= 12;
        }
        return;
    }
}

Span DwFile::sect(Sect s, bool dwo) {
    Raw& r = raw_[dwo][s]; auto& u = unpacked_[dwo][s];
    if (!r.n) return {};
    if (!r.z) return { m_ + r.off, r.n };
    if (!r.done) {
        r.done = true; std::string e; bool ok = false;
        if (r.full > kMaxUnpacked) e = "claims to unpack to " + std::to_string(r.full >> 30) + " GB (limit 16)";
        else if (r.z == 1) {
            // (deflate cannot expand more than 1032 times)
            if (r.n < 6 || (m_[r.off] & 15) != 8 || (m_[r.off] << 8 | m_[r.off + 1]) % 31 || (m_[r.off + 1] & 32)) e = "not zlib data";
            else { u.reserve((size_t)std::min(r.full, r.n * 16)); ok = wa::Inflate(m_ + r.off + 2, (size_t)(r.n - 2), u, (size_t)r.full, e); }
        } else ok = Zstd(m_ + r.off, (size_t)r.n, u, r.full, e);
        if (ok && u.size() != r.full) { ok = false; e = "unpacks to another size than it says"; }
        if (!ok) { note(r.name + ": " + e + "; it is left out"); u.clear(); u.shrink_to_fit(); }
    }
    return { u.data(), u.size() };
}

std::string DwFile::sectionTable() {
    std::string o = "  section                in file     unpacked  packing\n"; char b[160];
    for (int d = 0; d < 2; ++d) for (int i = 0; i < S_COUNT; ++i) { const Raw& r = raw_[d][i]; if (!r.n) continue;
        snprintf(b, sizeof b, "  %-20s %10llu  %11llu  %s\n", r.name.c_str(), (unsigned long long)r.n, (unsigned long long)r.full, r.z == 1 ? "zlib" : r.z == 2 ? "zstd" : "none"); o += b; }
    return o;
}

bool DwFile::isCode(uint64_t va) const { for (auto& r : code) if (va >= r.va && va - r.va < r.size) return true; return false; }

uint32_t DwFile::crc32() const {
    static const std::vector<uint32_t> t = [] { std::vector<uint32_t> v(256); for (uint32_t i = 0; i < 256; ++i) { uint32_t c = i; for (int k = 0; k < 8; ++k) c = c & 1 ? 0xEDB88320u ^ (c >> 1) : c >> 1; v[i] = c; } return v; }();
    uint32_t c = ~0u; for (uint64_t i = 0; i < size_; ++i) c = t[(c ^ m_[i]) & 255] ^ (c >> 8); return ~c;
}

std::string DwFile::what() const {
    std::string a = isX64() ? "x86-64" : isArm64() ? "arm64" : kind == Elf ? "machine " + std::to_string(machine) : "";
    if (kind == Elf) { if (machine == 3) a = "x86"; else if (machine == 40) a = "arm"; else if (machine == 8) a = "mips"; else if (machine == 20 || machine == 21) a = "powerpc"; else if (machine == 243) a = "risc-v"; }
    else if (a.empty()) { char b[32]; snprintf(b, sizeof b, "machine 0x%X", machine); a = kind == Pe && machine == 0x14C ? "x86" : b; }
    return std::string(kind == Elf ? "ELF " : kind == MachO ? "Mach-O " : "PE ") + a;
}

// ---- ELF ---------------------------------------------------------------------------------------------------------------
bool DwFile::elf(std::string& e) {
    is64 = m_[4] == 2; be = m_[5] == 2;
    if ((m_[4] != 1 && m_[4] != 2) || (m_[5] != 1 && m_[5] != 2)) { e = "damaged ELF header"; return false; }
    Cur h = at(16, is64 ? 48 : 36); const uint16_t type = h.u16(); machine = h.u16(); h.u32();
    const unsigned w = is64 ? 8 : 4;
    h.un(w); const uint64_t ph = h.un(w), sh = h.un(w); h.u32(); h.u16();
    const uint32_t pe = h.u16(), pn = h.u16(), se = h.u16(); uint64_t sn = h.u16(), si = h.u16();
    relocatable = type == 1;
    uint64_t low = ~0ull;
    for (uint32_t i = 0; i < pn && pe >= (is64 ? 56u : 32u); ++i) {
        Cur c = at(ph + (uint64_t)i * pe, is64 ? 56 : 32); const uint32_t ty = c.u32(); if (is64) c.u32();
        c.un(w); const uint64_t va = c.un(w); c.un(w); c.un(w); const uint64_t ms = c.un(w);
        if (c.bad) break;
        if (ty == 1 && ms) low = std::min<uint64_t>(low, va & ~0xFFFull);             // the same rule as elf/ElfPe.cpp
    }
    base = low == ~0ull ? 0 : low;
    if (se < (is64 ? 64u : 40u)) { if (sh) note("no usable section table"); return true; }
    struct S { uint32_t name, type; uint64_t flags, va, off, size; uint32_t link; };
    auto head = [&](uint64_t i, S& s) {
        if (i > size_ / se) return false;
        Cur c = at(sh + i * se, is64 ? 64 : 40); s.name = c.u32(); s.type = c.u32(); s.flags = c.un(w); s.va = c.un(w); s.off = c.un(w); s.size = c.un(w); s.link = c.u32(); return !c.bad;
    };
    S z{}; if (!head(0, z)) { note("the section table lies outside the file (cut off?)"); return true; }
    if (!sn) sn = z.size;
    if (si == 0xFFFF) si = z.link;
    S names{}; if (!head(si, names)) { note("no section names"); return true; }
    for (uint64_t i = 1; i < sn; ++i) {
        S s{}; if (!head(i, s)) { note("the section table is cut off"); break; }
        if (s.name >= names.size) continue;
        Cur nc = at(names.off, names.size); nc.skip(s.name); const std::string n = nc.str(); if (nc.bad) continue;
        if ((s.flags & 6) == 6 && s.size) code.push_back({ s.va, s.size, n });
        if (s.type == 8) continue;                                           // no bytes in this file
        if (n.compare(0, 7, ".debug_") == 0 || n.compare(0, 8, ".zdebug_") == 0) debugSection(n, s.off, s.size, (s.flags & 0x800) != 0);
        else if (n == ".gnu_debuglink") { Cur c = at(s.off, s.size); link = c.str(); c.p = ((c.p - s.off + 3) & ~3ull) + s.off; linkCrc = c.u32(); if (c.bad) link.clear(); }
        else if (n == ".gnu_debugaltlink") { Cur c = at(s.off, s.size); altLink = c.str(); if (c.bad) altLink.clear(); else altId = HexOf(m_ + c.p, std::min<uint64_t>(c.e - c.p, 64)); }
        else if (s.type == 7 && id.empty()) {                                // notes
            Cur c = at(s.off, s.size);
            while (!c.bad && c.e - c.p >= 12) { const uint32_t nn = c.u32(), dn = c.u32(), ty = c.u32(); const uint64_t np = c.p; c.skip((nn + 3ull) & ~3ull); const uint64_t dp = c.p; c.skip(std::min<uint64_t>((dn + 3ull) & ~3ull, c.e - c.p));
                if (!c.bad && ty == 3 && nn == 4 && !memcmp(m_ + np, "GNU", 4) && dn && dn <= 64 && dn <= s.off + s.size - dp) { id = HexOf(m_ + dp, dn); break; } }
        } else if (s.type == 2 && !symSize_) { S t{}; if (head(s.link, t)) { symOff_ = s.off; symSize_ = s.size; symStr_ = t.off; symStrSize_ = t.size; } }
    }
    return true;
}

void DwFile::loadSymbols() {
    if (kind != Elf || !symSize_ || !syms.empty()) return;
    Cur c = at(symOff_, symSize_), names = at(symStr_, symStrSize_); const unsigned ent = is64 ? 24 : 16;
    for (uint64_t o = symOff_; !c.bad && o + ent <= c.e; o += ent) {
        c.p = o; const uint32_t n = c.u32(); uint8_t info; uint16_t shn; uint64_t v;
        if (is64) { info = c.u8(); c.u8(); shn = c.u16(); v = c.u64(); } else { v = c.u32(); c.u32(); info = c.u8(); c.u8(); shn = c.u16(); }
        if ((info & 15) != 2 || !shn || n >= symStrSize_) continue;
        Cur s = names; s.skip(n); std::string t = s.str(); if (!s.bad && !t.empty()) syms.emplace(v, t);
    }
}

// ---- Mach-O ------------------------------------------------------------------------------------------------------------
bool DwFile::macho(std::string& e) {
    kind = MachO; Cur c = at(0, size_); c.be = true;
    const uint32_t fat = c.u32();
    if (fat == 0xCAFEBABE || fat == 0xCAFEBABF) {                            // several programs in one file: x86-64, else arm64, else the first
        const uint32_t n = c.u32(); int best = -1;
        if (n > 64) { e = "not a Mach-O file"; return false; }               // (a Java class file starts with the same four bytes)
        for (uint32_t i = 0; i < n; ++i) {
            const uint32_t cpu = c.u32(); c.u32(); const uint64_t o = fat == 0xCAFEBABF ? c.u64() : c.u32(), s = fat == 0xCAFEBABF ? c.u64() : c.u32(); c.u32(); if (fat == 0xCAFEBABF) c.u32();
            if (c.bad || o > size_ || s > size_ - o || s < 32) { e = "damaged universal header"; return false; }
            const int rank = cpu == 0x01000007 ? 3 : cpu == 0x0100000C ? 2 : 1;
            if (rank > best) { best = rank; slice_ = o; sliceEnd_ = o + s; }
        }
        if (best < 0) { e = "an empty universal file"; return false; }
        if (n > 1) note("a universal file with " + std::to_string(n) + " programs; the " + (best == 3 ? "x86-64" : best == 2 ? "arm64" : "first") + " one is read");
    }
    c = at(slice_, sliceEnd_ - slice_); const uint32_t mg = c.u32();
    be = mg == 0xCFFAEDFE || mg == 0xCEFAEDFE; c.be = be; is64 = mg == 0xFEEDFACF || mg == 0xCFFAEDFE;
    if (!is64 && mg != 0xFEEDFACE && mg != 0xCEFAEDFE) { e = "not a Mach-O file"; return false; }
    machine = c.u32(); c.u32(); const uint32_t ft = c.u32(), nc = c.u32(); c.u32(); c.u32(); if (is64) c.u32();
    relocatable = ft == 1; bool haveBase = false; const unsigned w = is64 ? 8 : 4;
    auto name16 = [&](Cur& k) { char b[17] = {}; if (k.need(16)) { memcpy(b, m_ + k.p, 16); k.p += 16; } return std::string(b); };
    for (uint32_t i = 0; i < nc; ++i) {
        const uint64_t start = c.p; const uint32_t cmd = c.u32(), len = c.u32();
        if (c.bad || len < 8 || len > c.e - start) { note("the load commands are cut off"); break; }
        Cur k = c; k.e = start + len;
        if (cmd == 0x1B) { if (k.need(16)) id = HexOf(m_ + k.p, 16); }
        else if (cmd == 0x19 || cmd == 1) {
            const std::string seg = name16(k); const uint64_t va = k.un(w); k.un(w); k.un(w); k.un(w); k.u32(); k.u32(); const uint32_t ns = k.u32(); k.u32();
            if (seg == "__TEXT" && !haveBase) { base = va; haveBase = true; }
            for (uint32_t s = 0; s < ns && !k.bad; ++s) {
                const std::string sn = name16(k); name16(k); const uint64_t sva = k.un(w), ssz = k.un(w); const uint32_t so = k.u32(); k.u32(); k.u32(); k.u32(); const uint32_t fl = k.u32(); k.u32(); k.u32(); if (is64) k.u32();
                if (k.bad) break;
                if ((fl & 0x80000400u) && ssz) code.push_back({ sva, ssz, sn });
                if (sn.compare(0, 8, "__debug_") == 0) debugSection(sn, slice_ + so, ssz, false);
            }
        } else if (cmd == 2) {                                               // symbol table: N_OSO entries name the object files
            const uint64_t so = slice_ + k.u32(); const uint32_t n = k.u32(); Cur s = at(so, std::min<uint64_t>((uint64_t)n * (is64 ? 16 : 12), so <= size_ ? size_ - so : 0));
            for (uint32_t j = 0; j < n && !debugMap; ++j) { s.u32(); const uint8_t t = s.u8(); s.u8(); s.u16(); s.un(w); if (s.bad) break; debugMap = t == 0x66; }
        }
        c.p = start + len;
    }
    return true;
}

// ---- PE (mingw, clang) -------------------------------------------------------------------------------------------------
bool DwFile::pe(std::string& e) {
    kind = Pe; Cur c = at(0x3C, 4); const uint64_t nt = c.u32(); c = at(nt, 24);
    if (c.u32() != 0x4550) { e = "not a PE file"; return false; }
    machine = c.u16(); const uint32_t ns = c.u16(); timeStamp = c.u32(); const uint64_t sym = c.u32(), nsym = c.u32(); const uint32_t os = c.u16();
    c = at(nt + 24, os); const uint16_t mg = c.u16(); is64 = mg == 0x20B;
    if (c.bad || (mg != 0x20B && mg != 0x10B)) { e = "damaged PE header"; return false; }
    c.p = nt + 24 + (is64 ? 24 : 28); base = is64 ? c.u64() : c.u32();
    const uint64_t strs = sym ? sym + nsym * 18 : 0;
    for (uint32_t i = 0; i < ns; ++i) {
        Cur s = at(nt + 24 + os + (uint64_t)i * 40, 40); if (s.bad) { note("the section table is cut off"); break; }
        std::string n((const char*)m_ + s.p, strnlen((const char*)m_ + s.p, 8)); s.skip(8);
        const uint32_t vs = s.u32(), va = s.u32(), rs = s.u32(), ro = s.u32(); s.skip(12); const uint32_t ch = s.u32();
        if (n.size() > 1 && n[0] == '/' && strs && strs < size_) {           // "/123": the name is in the COFF string table
            Cur t = at(strs, size_ - strs); t.skip(strtoull(n.c_str() + 1, nullptr, 10)); const std::string l = t.str(); if (!t.bad) n = l;
        }
        if ((ch & 0x20000000u) && vs) code.push_back({ base + va, vs, n });
        const uint64_t len = vs && vs < rs ? vs : rs;                        // the rest is alignment
        if (n.compare(0, 7, ".debug_") == 0 || n.compare(0, 8, ".zdebug_") == 0) debugSection(n, ro, len, false);
        else if (n == ".gnu_debuglink") { Cur k = at(ro, len); link = k.str(); k.p = ro + ((k.p - ro + 3) & ~3ull); linkCrc = k.u32(); if (k.bad) link.clear(); }
    }
    return true;
}

}  // namespace rmdwarf
