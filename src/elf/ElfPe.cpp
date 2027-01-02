// elf/ElfPe.cpp -- see ElfPe.h.
#include "elf/ElfPe.h"
#include <algorithm>
#include <array>
#include <cstring>
#include <map>
#include <set>

namespace rmelf {
namespace {

enum : uint32_t { PT_LOAD = 1, PT_DYNAMIC = 2, PT_EH_FRAME_HDR = 0x6474E550, PT_RELRO = 0x6474E552 };
enum : uint64_t { DT_NEEDED = 1, DT_PLTRELSZ = 2, DT_STRTAB = 5, DT_SYMTAB = 6, DT_RELA = 7, DT_RELASZ = 8, DT_STRSZ = 10,
                  DT_JMPREL = 23, DT_RELRSZ = 35, DT_RELR = 36, DT_VERSYM = 0x6FFFFFF0, DT_VERNEED = 0x6FFFFFFE, DT_VERNEEDNUM = 0x6FFFFFFF };
enum : uint32_t { R_64 = 1, R_COPY = 5, R_GLOB_DAT = 6, R_JUMP_SLOT = 7, R_RELATIVE = 8, R_IRELATIVE = 37 };

struct Seg { uint32_t type, flags; uint64_t off, va, fsz, msz; };
struct Sec { std::string name; uint32_t type; uint64_t flags, va, off, size, ent; uint32_t link; };
struct Fn { uint32_t lo, hi; bool part; uint32_t parent; };

struct Conv {
    const std::vector<uint8_t>& f; std::string& err;
    std::vector<Seg> segs; std::vector<Sec> secs;
    uint64_t low = 0, high = 0, base = 0, entry = 0;      // link addresses; base = the image base written to the PE
    std::vector<uint8_t> m;                               // memory image, indexed by RVA
    std::map<uint64_t, uint64_t> dyn; std::vector<uint64_t> needed;
    std::map<uint32_t, std::pair<std::string, std::string>> imports;    // slot RVA -> (library, name)
    std::map<uint32_t, uint32_t> own;                     // slot RVA -> the function of this very file the loader puts there
    std::map<uint32_t, std::string> names;                // RVA -> exported or known function name
    std::vector<Fn> fns;
    Conv(const std::vector<uint8_t>& e, std::string& s) : f(e), err(s) {}

    template <class T> T at(size_t o) const { T v{}; if (o <= f.size() && sizeof(T) <= f.size() - o) memcpy(&v, &f[o], sizeof(T)); return v; }
    template <class T> T mem(uint64_t r) const { T v{}; if (r <= m.size() && sizeof(T) <= m.size() - r) memcpy(&v, &m[r], sizeof(T)); return v; }
    template <class T> void put(uint64_t r, T v) { if (r <= m.size() && sizeof(T) <= m.size() - r) memcpy(&m[r], &v, sizeof(T)); }
    std::string str(uint64_t r) const { std::string s; while (r < m.size() && m[r] && s.size() < 4096) s += (char)m[r++]; return s; }
    uint32_t rva(uint64_t va) const { return (uint32_t)(va - low); }
    bool in(uint64_t va) const { return va >= low && va < high; }

    bool headers();
    bool load();
    std::string symbol(uint32_t i, uint64_t& value, bool& defined, std::string& lib) const;
    std::map<uint16_t, std::string> versionLib() const;
    void relocate();
    void frames();
    void stubs();
    void joinParts();
    void symbols();
    void findMain();
    bool write(std::vector<uint8_t>& pe);
    mutable std::map<uint16_t, std::string> libs; mutable bool libsRead = false;   // versionLib(), once
};

bool Conv::headers() {
    entry = at<uint64_t>(24);
    const uint64_t ph = at<uint64_t>(32), sh = at<uint64_t>(40);
    const uint32_t pn = at<uint16_t>(56), pe = at<uint16_t>(54), sn = at<uint16_t>(60), se = at<uint16_t>(58), si = at<uint16_t>(62);
    if (pn > 64) { err = "too many segments"; return false; }
    low = ~0ull;
    for (uint32_t i = 0; i < pn && pe >= 56; ++i) {
        const size_t o = ph + (size_t)i * pe;
        Seg s{ at<uint32_t>(o), at<uint32_t>(o + 4), at<uint64_t>(o + 8), at<uint64_t>(o + 16), at<uint64_t>(o + 32), at<uint64_t>(o + 40) };
        segs.push_back(s);
        if (s.msz > ~0ull - s.va) { err = "a segment ends past the address space (damaged header)"; return false; }
        if (s.type == PT_LOAD && s.msz) { low = std::min<uint64_t>(low, s.va & ~0xFFFull); high = std::max(high, s.va + s.msz); }
    }
    if (low == ~0ull) { err = "no loadable segments"; return false; }
    if (high - low > 0x70000000ull) { err = "the image is larger than 1.75 GB"; return false; }
    // a position-independent program has no address of its own: one above 4 GB keeps RVAs and addresses apart
    base = low >= 0x10000 ? low : 0x100000000ull;
    for (uint32_t i = 0; i < sn && se >= 64; ++i) {
        const size_t o = sh + (size_t)i * se;
        if (o + 64 > f.size()) break;
        Sec s; s.type = at<uint32_t>(o + 4); s.flags = at<uint64_t>(o + 8); s.va = at<uint64_t>(o + 16); s.off = at<uint64_t>(o + 24);
        s.size = at<uint64_t>(o + 32); s.link = at<uint32_t>(o + 40); s.ent = at<uint64_t>(o + 56); s.name = std::to_string(at<uint32_t>(o));
        secs.push_back(s);
    }
    if (si < secs.size()) {
        const uint64_t t = secs[si].off;
        for (auto& s : secs) { size_t o = t + std::stoul(s.name); s.name.clear(); while (o < f.size() && f[o] && s.name.size() < 200) s.name += (char)f[o++]; }
    } else secs.clear();
    return true;
}

bool Conv::load() {
    m.assign((size_t)(high - low), 0);
    for (auto& s : segs) if (s.type == PT_LOAD) {
        if (s.off > f.size()) { err = "a segment lies outside the file (truncated?)"; return false; }
        const uint64_t n = std::min<uint64_t>({ s.fsz, s.msz, f.size() - s.off });
        if (n) memcpy(&m[(size_t)(s.va - low)], &f[(size_t)s.off], (size_t)n);
    }
    for (auto& s : segs) if (s.type == PT_DYNAMIC && in(s.va))
        for (uint64_t o = s.va - low; o + 16 <= m.size() && o < s.va - low + s.msz; o += 16) {
            const uint64_t tag = mem<uint64_t>(o), v = mem<uint64_t>(o + 8);
            if (!tag) break;
            if (tag == DT_NEEDED) needed.push_back(v); else dyn[tag] = v;
        }
    return true;
}

// symbol version index -> the library it comes from (.gnu.version_r)
std::map<uint16_t, std::string> Conv::versionLib() const {
    std::map<uint16_t, std::string> r;
    auto v = dyn.find(DT_VERNEED), s = dyn.find(DT_STRTAB);
    if (v == dyn.end() || s == dyn.end() || !in(v->second)) return r;
    uint64_t o = v->second - low; int left = 65536;      // versions in all
    for (int i = 0; i < 4096 && left > 0; ++i) {
        const uint16_t cnt = mem<uint16_t>(o + 2); const std::string file = str(s->second - low + mem<uint32_t>(o + 4));
        uint64_t a = o + mem<uint32_t>(o + 8);
        for (int k = 0; k < cnt && left-- > 0; ++k) { r[mem<uint16_t>(a + 6) & 0x7FFF] = file; const uint32_t nx = mem<uint32_t>(a + 12); if (!nx) break; a += nx; }
        const uint32_t nx = mem<uint32_t>(o + 12); if (!nx) break; o += nx;
    }
    return r;
}

std::string Conv::symbol(uint32_t i, uint64_t& value, bool& defined, std::string& lib) const {
    auto t = dyn.find(DT_SYMTAB), s = dyn.find(DT_STRTAB); value = 0; defined = false;
    if (t == dyn.end() || s == dyn.end()) return "";
    const uint64_t o = t->second - low + (uint64_t)i * 24;
    value = mem<uint64_t>(o + 8); defined = mem<uint16_t>(o + 6) != 0;
    if (!libsRead) { libs = versionLib(); libsRead = true; }
    if (auto v = dyn.find(DT_VERSYM); v != dyn.end()) { auto l = libs.find(mem<uint16_t>(v->second - low + i * 2ull) & 0x7FFF); if (l != libs.end()) lib = l->second; }
    return str(s->second - low + mem<uint32_t>(o));
}

void Conv::relocate() {
    auto get = [&](uint64_t k) { auto i = dyn.find(k); return i == dyn.end() ? 0 : i->second; };
    if (const uint64_t r = get(DT_RELR); r && in(r)) {                  // packed relative relocations
        uint64_t where = 0;
        for (uint64_t o = r - low, e = o + get(DT_RELRSZ); o + 8 <= e && o + 8 <= m.size(); o += 8) {
            const uint64_t w = mem<uint64_t>(o);
            auto one = [&](uint64_t va) { if (in(va)) put<uint64_t>(va - low, mem<uint64_t>(va - low) - low + base); };
            if (!(w & 1)) { one(w); where = w + 8; }
            else { for (int b = 0; b < 63; ++b) if (w >> (b + 1) & 1) one(where + b * 8ull); where += 63 * 8; }
        }
    }
    auto table = [&](uint64_t t, uint64_t size) {
        if (!t || !in(t)) return;
        for (uint64_t o = t - low; o + 24 <= m.size() && o < t - low + size; o += 24) {
            const uint64_t va = mem<uint64_t>(o), info = mem<uint64_t>(o + 8), add = mem<uint64_t>(o + 16); const uint32_t ty = (uint32_t)info, sy = (uint32_t)(info >> 32);
            if (!in(va)) continue;
            if (ty == R_RELATIVE || ty == R_IRELATIVE) { put<uint64_t>(va - low, add - low + base); continue; }
            if (ty != R_64 && ty != R_GLOB_DAT && ty != R_JUMP_SLOT && ty != R_COPY) continue;      // thread-local ones stay as they are
            uint64_t v; bool def; std::string lib; const std::string n = symbol(sy, v, def, lib);
            if (ty == R_COPY) { if (!n.empty()) names.emplace(rva(va), n); continue; }
            if (def) { put<uint64_t>(va - low, v - low + base + (ty == R_64 ? add : 0)); if (ty == R_JUMP_SLOT && in(v)) own[rva(va)] = rva(v); }
            else if (!n.empty()) imports[rva(va)] = { lib.empty() ? "unknown.so" : lib, n };
        }
    };
    table(get(DT_RELA), get(DT_RELASZ)); table(get(DT_JMPREL), get(DT_PLTRELSZ));
}

// ---- function bounds: every FDE of .eh_frame ---------------------------------------------------------------------------
struct Rd {
    const std::vector<uint8_t>& m; uint64_t p, e; bool bad = false;
    uint8_t u8() { if (p >= e || p >= m.size()) { bad = true; return 0; } return m[p++]; }
    template <class T> T raw() { T v{}; if (p + sizeof(T) > e || p + sizeof(T) > m.size()) { bad = true; return v; } memcpy(&v, &m[p], sizeof(T)); p += sizeof(T); return v; }
    void skip(uint64_t n) { if (p > e || n > e - p) bad = true; else p += n; }
    uint64_t uleb() { uint64_t v = 0; for (int s = 0; s < 64; s += 7) { uint8_t b = u8(); v |= (uint64_t)(b & 0x7F) << s; if (!(b & 0x80)) break; } return v; }
    int64_t sleb() { int64_t v = 0; int s = 0; uint8_t b; do { b = u8(); v |= (int64_t)(b & 0x7F) << s; s += 7; } while ((b & 0x80) && s < 64); if (s < 64 && (b & 0x40)) v |= -(1ll << s); return v; }
    // a pointer in DWARF's encoding, as an RVA (the image is loaded at 0 here)
    uint64_t ptr(uint8_t enc, uint64_t low) {
        const uint64_t here = p; uint64_t v = 0;
        switch (enc & 0xF) { case 0: case 4: v = raw<uint64_t>() - ((enc & 0x70) ? 0 : low); break; case 1: v = uleb(); break; case 2: v = raw<uint16_t>(); break; case 3: v = raw<uint32_t>() - ((enc & 0x70) ? 0 : low); break;
            case 9: v = (uint64_t)sleb(); break; case 10: v = (uint64_t)(int64_t)raw<int16_t>(); break; case 11: v = (uint64_t)(int64_t)raw<int32_t>(); break; case 12: v = raw<uint64_t>(); break; default: bad = true; }
        return (enc & 0x70) == 0x10 ? v + here : v;
    }
    uint64_t size(uint8_t enc) { return ptr(enc & 0xF & 7 ? (enc & 0xF) : 0, 0); }
};

void Conv::frames() {
    uint64_t start = 0, end = 0;
    for (auto& s : secs) if (s.name == ".eh_frame" && in(s.va)) { start = s.va - low; end = start + s.size; }
    if (!end) for (auto& s : segs) if (s.type == PT_EH_FRAME_HDR && in(s.va)) {
        Rd r{ m, s.va - low, s.va - low + s.msz }; r.u8(); const uint8_t enc = r.u8(); r.u8(); r.u8();
        start = r.ptr(enc, low); end = m.size();      // (the zero terminator ends it)
        if ((enc & 0x70) == 0x30) start += s.va - low;
    }
    struct Cie { uint8_t enc = 0; bool aug = false; };
    std::map<uint64_t, Cie> cies;
    for (uint64_t o = start; o + 4 <= end && o + 4 <= m.size();) {
        uint64_t len = mem<uint32_t>(o), body = o + 4;
        if (!len) break;
        if (len == 0xFFFFFFFF) { len = mem<uint64_t>(o + 4); body = o + 12; }
        if (body > end || len > end - body || len < 4) break;      // (every record moves on: o only grows)
        const uint32_t id = mem<uint32_t>(body); Rd r{ m, body + 4, body + len };
        if (!id) {
            Cie c; r.u8(); std::string a; for (uint8_t b; (b = r.u8()) && !r.bad;) a += (char)b;
            r.uleb(); r.sleb(); r.uleb();
            if (!a.empty() && a[0] == 'z') { c.aug = true; r.uleb(); for (char k : a.substr(1)) { if (k == 'R') c.enc = r.u8(); else if (k == 'P') { const uint8_t e = r.u8(); r.ptr(e, low); } else if (k == 'L') r.u8(); } }
            cies[o] = c;
        } else if (auto c = cies.find(body - id); c != cies.end()) {
            const uint64_t lo = r.ptr(c->second.enc, low), n = r.size(c->second.enc);
            if (c->second.aug) { r.skip(r.uleb()); }
            // a part split off a function starts in the middle of its frame: the CFA is not at rsp + 8 on its first instruction
            bool part = false;
            while (!r.bad && r.p < r.e) {
                const uint8_t op = r.u8();
                if (op == 0) continue;
                if ((op & 0xC0) == 0x80) { r.uleb(); part = true; continue; }        // offset(reg): already saved
                if (op == 0x0E) { part |= r.uleb() != 8; continue; }                 // def_cfa_offset
                if (op == 0x0C) { const uint64_t reg = r.uleb(), off = r.uleb(); part |= !(reg == 7 && off == 8); continue; }
                if (op == 0x0D) { r.uleb(); part = true; continue; }
                if (op == 0x0F || op == 0x10) { if (op == 0x10) r.uleb(); r.skip(r.uleb()); continue; }
                break;                                                               // advance_loc: from here on it is later code
            }
            if (!r.bad && n && lo < m.size() && n <= m.size() - lo) fns.push_back({ (uint32_t)lo, (uint32_t)(lo + n), part, 0 });
        }
        o = body + len;
    }
}

// The PLT: one record covers the whole section, but each `jmp [GOT slot]` in it is a function of its own, named after its import.
void Conv::stubs() {
    std::vector<std::pair<uint32_t, uint32_t>> plt; std::vector<Fn> add;
    for (auto& s : secs) if ((s.flags & 4) && in(s.va) && s.size && s.name.compare(0, 4, ".plt") == 0) plt.push_back({ rva(s.va), (uint32_t)std::min<uint64_t>(rva(s.va) + s.size, m.size()) });
    for (auto& [lo, hi] : plt) {
        fns.erase(std::remove_if(fns.begin(), fns.end(), [lo = lo, hi = hi](const Fn& f) { return f.lo >= lo && f.lo < hi; }), fns.end());
        for (uint32_t r = lo; r + 6 <= hi; ++r) {
            if (m[r] != 0xFF || m[r + 1] != 0x25) continue;
            const uint32_t slot = r + 6 + mem<uint32_t>(r + 2); const auto i = imports.find(slot); const auto j = own.find(slot); if (i == imports.end() && j == own.end()) continue;
            uint32_t b = r; if (b > lo && m[b - 1] == 0xF2) --b; if (b >= lo + 4 && mem<uint32_t>(b - 4) == 0xFA1E0FF3) b -= 4;
            add.push_back({ b, r + 6, false, 0 }); 
            if (i != imports.end()) names.emplace(b, i->second.second);
            else { const auto n = names.find(j->second); names.emplace(b, std::string(kJumpPrefix) + (n == names.end() ? std::to_string(j->second) : n->second)); }   // (SysvAbi.cpp sends its callers on)
            r += 5;
        }
    }
    fns.insert(fns.end(), add.begin(), add.end());
}

// A split-off part belongs to the function that jumps to it. Found by the jumps themselves; a part nobody jumps to stays a function.
void Conv::joinParts() {
    std::sort(fns.begin(), fns.end(), [](const Fn& a, const Fn& b) { return a.lo != b.lo ? a.lo < b.lo : a.hi > b.hi; });
    std::vector<Fn> v; for (auto& x : fns) if (v.empty() || x.lo >= v.back().hi) v.push_back(x);   // (one owner per address)
    fns.swap(v);
    std::map<uint32_t, size_t> part; for (size_t i = 0; i < fns.size(); ++i) if (fns[i].part) part[fns[i].lo] = i;
    if (part.empty()) return;
    for (size_t i = 0; i < fns.size(); ++i) if (!fns[i].part) for (uint32_t r = fns[i].lo; r + 5 <= fns[i].hi; ++r) {
        uint32_t n = 0; if (m[r] == 0xE9) n = 5; else if (m[r] == 0x0F && (m[r + 1] & 0xF0) == 0x80 && r + 6 <= fns[i].hi) n = 6; else continue;
        const uint32_t t = r + n + mem<uint32_t>(r + n - 4);
        auto it = part.upper_bound(t); if (it == part.begin()) continue; --it;
        Fn& p = fns[it->second]; if (t >= p.hi) continue;
        if (!p.parent) p.parent = (uint32_t)i + 1;
    }
}

void Conv::symbols() {
    auto add = [&](uint64_t nameAt, bool inFile, uint8_t info, uint16_t shn, uint64_t v, uint64_t size) {
        if (!shn || shn >= 0xFF00 || ((info & 15) != 2 && (info & 15) != 10) || !in(v)) return;
        std::string n; if (inFile) { while (nameAt < f.size() && f[nameAt] && n.size() < 4096) n += (char)f[nameAt++]; } else n = str(nameAt);
        if (n.empty()) return;
        names.emplace(rva(v), n);
        if (size && size <= m.size() - rva(v)) fns.push_back({ rva(v), (uint32_t)(rva(v) + size), false, 0 });
    };
    if (dyn.count(DT_SYMTAB) && dyn.count(DT_STRTAB) && dyn[DT_STRTAB] > dyn[DT_SYMTAB])      // the string table follows the symbols
        for (uint64_t o = dyn[DT_SYMTAB] - low, e = dyn[DT_STRTAB] - low; o + 24 <= e && o + 24 <= m.size(); o += 24)
            add(dyn[DT_STRTAB] - low + mem<uint32_t>(o), false, mem<uint8_t>(o + 4), mem<uint16_t>(o + 6), mem<uint64_t>(o + 8), mem<uint64_t>(o + 16));
    for (auto& s : secs) if (s.type == 2 && s.link < secs.size()) {      // a file has one such table
        for (uint64_t o = s.off; o + 24 <= s.off + s.size && o + 24 <= f.size(); o += 24)
            add(secs[s.link].off + at<uint32_t>(o), true, at<uint8_t>(o + 4), at<uint16_t>(o + 6), at<uint64_t>(o + 8), at<uint64_t>(o + 16));
        break;
    }
}

// _start hands main to __libc_start_main in rdi
void Conv::findMain() {
    if (!in(entry)) return;
    const uint32_t e = rva(entry); names.emplace(e, "_start");
    for (uint32_t r = e; r + 7 <= m.size() && r < e + 64; ++r) {
        uint64_t t = 0;
        if (m[r] == 0x48 && m[r + 1] == 0x8D && m[r + 2] == 0x3D) t = r + 7 + (int64_t)mem<int32_t>(r + 3);
        else if (m[r] == 0x48 && m[r + 1] == 0xC7 && m[r + 2] == 0xC7) t = (uint64_t)mem<uint32_t>(r + 3) - low;
        else continue;
        if (t && t < m.size() && std::any_of(fns.begin(), fns.end(), [&](const Fn& x) { return x.lo == t; })) names.emplace((uint32_t)t, "main");
        return;
    }
}

bool Conv::write(std::vector<uint8_t>& pe) {
    struct Out { char name[9]; uint32_t va, size, raw, rawSize, ch; };
    const uint32_t kCode = 0x60000020, kRo = 0x40000040, kRw = 0xC0000040, top = (uint32_t)((m.size() + 0xFFF) & ~0xFFFull); constexpr uint32_t headers = 0x400;
    uint64_t roLo = 0, roHi = 0; for (auto& s : segs) if (s.type == PT_RELRO) { roLo = s.va - low; roHi = roLo + s.msz; }
    // what each range is: from the segments, and read-only once the loader is done (RELRO); a bss has no bytes in the file
    std::vector<Out> out;
    auto emit = [&](uint64_t lo, uint64_t hi, uint64_t fileEnd, uint32_t ch) {
        if (lo < headers) lo = headers;
        hi = std::min<uint64_t>(hi, m.size()); fileEnd = std::min(fileEnd, hi);      // (a damaged header can say anything)
        if (hi <= lo) return;
        Out o{}; const char* n = ch == kCode ? ".text" : ch == kRo ? ".rdata" : ".data"; strncpy(o.name, n, 8);
        o.va = (uint32_t)lo; o.size = (uint32_t)(hi - lo); o.rawSize = fileEnd > lo ? (uint32_t)std::min(hi, fileEnd) - (uint32_t)lo : 0; o.ch = ch; out.push_back(o);
    };
    std::vector<Seg> ls; for (auto& s : segs) if (s.type == PT_LOAD && s.msz) ls.push_back(s);
    std::sort(ls.begin(), ls.end(), [](const Seg& a, const Seg& b) { return a.va < b.va; });
    for (auto& s : ls) {
        const uint64_t lo = s.va - low, hi = lo + s.msz, fe = lo + s.fsz;
        if (s.flags & 1) {        // old linkers put the constants into the code segment: only real code sections are code
            uint64_t cLo = lo, cHi = hi; bool any = false;
            for (auto& x : secs) if ((x.flags & 6) == 6 && x.va - low >= lo && x.va - low < hi) { const uint64_t a = x.va - low; cLo = any ? std::min(cLo, a) : a; cHi = any ? std::max(cHi, a + x.size) : a + x.size; any = true; }
            emit(lo, cLo, fe, kRo); emit(cLo, cHi, fe, kCode); emit(cHi, hi, fe, kRo);
        } else if (!(s.flags & 2)) emit(lo, hi, fe, kRo);
        else {
            const uint64_t a = std::clamp(roLo, lo, hi), b = std::clamp(roHi, lo, hi);
            emit(lo, a, fe, kRw); emit(a, b, fe, kRo); emit(b, hi, fe, kRw);
        }
    }
    // the added tables
    std::vector<uint8_t> x; auto here = [&] { return top + (uint32_t)x.size(); };
    auto u32 = [&](uint32_t v) { for (int i = 0; i < 4; ++i) x.push_back((uint8_t)(v >> 8 * i)); };
    auto u16 = [&](uint16_t v) { x.push_back((uint8_t)v); x.push_back((uint8_t)(v >> 8)); };
    auto text = [&](const std::string& s) { const uint32_t at = here(); x.insert(x.end(), s.begin(), s.end()); x.push_back(0); return at; };
    auto align = [&](size_t a) { while (x.size() % a) x.push_back(0); };
    std::map<std::string, uint32_t> libAt; std::vector<std::array<uint32_t, 3>> desc;
    for (auto& [slot, im] : imports) {
        if (!libAt.count(im.first)) libAt[im.first] = text(im.first);
        align(2); const uint32_t hint = here(); u16(0); text(im.second); align(8);
        const uint32_t ilt = here(); u32(hint); u32(0); u32(0); u32(0);
        desc.push_back({ ilt, libAt[im.first], slot }); put<uint64_t>(slot, hint);
    }
    align(4); const uint32_t impAt = here(); for (auto& d : desc) { u32(d[0]); u32(0); u32(0); u32(d[1]); u32(d[2]); }
    for (int i = 0; i < 5; ++i) u32(0);
    const uint32_t impSize = here() - impAt;
    std::vector<std::pair<std::string, uint32_t>> ex; for (auto& [r, n] : names) if (ex.size() < 65000) ex.push_back({ n, r });
    std::sort(ex.begin(), ex.end()); ex.erase(std::unique(ex.begin(), ex.end(), [](auto& a, auto& b) { return a.first == b.first; }), ex.end());
    std::vector<uint32_t> nameAt; for (auto& e : ex) nameAt.push_back(text(e.first));
    const uint32_t modAt = text("program"); align(4); const uint32_t expAt = here(), k = (uint32_t)ex.size();
    for (uint32_t v : { 0u, 0u, 0u, modAt, 1u, k, k, expAt + 40, expAt + 40 + k * 4, expAt + 40 + k * 8 }) u32(v);
    for (auto& e : ex) u32(e.second);
    for (uint32_t a : nameAt) u32(a);
    for (uint32_t i = 0; i < k; ++i) u16((uint16_t)i);
    const uint32_t expSize = here() - expAt;
    align(4); const uint32_t plain = here(); u32(1);                 // unwind information without codes: version 1, nothing saved
    std::vector<uint32_t> info(fns.size(), plain);
    for (size_t i = 0; i < fns.size(); ++i) if (fns[i].parent) { const Fn& p = fns[fns[i].parent - 1]; info[i] = here(); u32(1 | 4 << 3); u32(p.lo); u32(p.hi); u32(plain); }
    const uint32_t pdAt = here(); for (size_t i = 0; i < fns.size(); ++i) { u32(fns[i].lo); u32(fns[i].hi); u32(info[i]); }
    const uint32_t pdSize = here() - pdAt;
    { Out o{}; strncpy(o.name, ".rmelf", 8); o.va = top; o.size = o.rawSize = (uint32_t)x.size(); o.ch = kRo; out.push_back(o); }

    // room for the section headers: 0x158 to the end of the header page
    constexpr size_t kMostSections = (headers - (0x50 + 24 + 240)) / 40; if (out.size() > kMostSections) { err = "its segments make more parts than a converted file can hold"; return false; }
    pe.assign(headers, 0);
    auto p16 = [&](size_t o, uint16_t v) { memcpy(&pe[o], &v, 2); }; auto p32 = [&](size_t o, uint32_t v) { memcpy(&pe[o], &v, 4); }; auto p64 = [&](size_t o, uint64_t v) { memcpy(&pe[o], &v, 8); };
    pe[0] = 'M'; pe[1] = 'Z'; memcpy(&pe[kMarkOffset], kMark, 8); p32(0x3C, 0x50); const size_t nt = 0x50, op = nt + 24, sh = op + 240;
    memcpy(&pe[nt], "PE\0\0", 4); p16(nt + 4, 0x8664); p16(nt + 6, (uint16_t)out.size()); p16(nt + 20, 240); p16(nt + 22, 0x22);
    p16(op, 0x20B); p32(op + 16, in(entry) ? rva(entry) : 0); p64(op + 24, base); p32(op + 32, 0x1000); p32(op + 36, 0x10);
    p16(op + 40, 6); p16(op + 48, 6); p32(op + 56, top + (uint32_t)((x.size() + 0xFFF) & ~0xFFFull)); p32(op + 60, headers); p16(op + 68, 3); p32(op + 108, 16);
    auto dir = [&](int i, uint32_t a, uint32_t n) { p32(op + 112 + i * 8, a); p32(op + 116 + i * 8, n); };
    if (k) dir(0, expAt, expSize);
    if (!desc.empty()) dir(1, impAt, impSize);
    if (pdSize) dir(3, pdAt, pdSize);
    for (size_t i = 0; i < out.size(); ++i) {
        Out& o = out[i]; while (pe.size() % 16) pe.push_back(0);
        o.raw = (uint32_t)pe.size(); const uint8_t* src = o.va == top ? x.data() : &m[o.va]; pe.insert(pe.end(), src, src + o.rawSize);
        const size_t h = sh + i * 40; memcpy(&pe[h], o.name, 8); p32(h + 8, o.size); p32(h + 12, o.va); p32(h + 16, o.rawSize); p32(h + 20, o.rawSize ? o.raw : 0); p32(h + 36, o.ch);
    }
    return true;
}
}  // namespace

bool IsX64Elf(const uint8_t* p, size_t n) { return n >= 64 && !memcmp(p, "\x7f" "ELF\2\1", 6) && p[18] == 62 && !p[19] && (p[16] == 2 || p[16] == 3) && !p[17]; }

bool ToPe(const std::vector<uint8_t>& elf, std::vector<uint8_t>& pe, std::string& err) {
    if (!IsX64Elf(elf.data(), elf.size())) { err = "not a linked x86-64 ELF program or library"; return false; }
    Conv c(elf, err);
    if (!c.headers() || !c.load()) return false;
    c.relocate(); c.frames(); const bool framed = !c.fns.empty(); c.symbols(); c.stubs(); c.joinParts(); c.findMain();
    if (!framed && c.fns.empty()) { err = "no function table (.eh_frame) and no symbols: nothing says where functions begin"; return false; }
    return c.write(pe);
}
}  // namespace rmelf
