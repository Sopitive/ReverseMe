// EmitVerify.cpp -- checks of a rebuilt / hybrid image against the original, without Python (docs/EMIT.md):
//   relocverify  every base-relocated pointer of the original's data points, in the rebuilt DLL, at the same symbol + offset;
//                pointer-free data objects keep their bytes; the section tables side by side   (was tools/emit/relocverify.py)
//   initcmp      after DllMain: did the rebuilt DLL's start-up leave each writable data object as the original's did
//                (two tools/emit/loadhost.c --dump files)                                         (was tools/emit/initcmp.py)
//   bytesverify  an `emit --bytes*` hybrid: every original-bytes piece identical outside its fixed fields, every field pointing
//                where the original's did, .pdata / unwind data and base relocations in place     (was tools/emit/bytesverify.py)
// Output lines and exit codes are those of the Python originals (kept in tools/emit/ for reference).
#include "EmitAll.h"
#include <capstone/capstone.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <functional>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>
#include "rm_json.h"

namespace emitall {
namespace {

// ---- small helpers ---------------------------------------------------------------------------------------

struct Sec { std::string name; uint32_t va = 0, vsize = 0, rawsize = 0, rawptr = 0, chars = 0; };
struct Pe {
    std::vector<uint8_t> data; uint64_t base = 0; uint32_t soi = 0, soh = 0; uint32_t dirs[16][2] = {}; std::vector<Sec> secs; bool ok = false;
};

uint16_t U16(const std::vector<uint8_t>& d, size_t o) { return o + 2 <= d.size() ? (uint16_t)(d[o] | d[o + 1] << 8) : 0; }
uint32_t U32(const std::vector<uint8_t>& d, size_t o) { uint32_t v = 0; if (o + 4 <= d.size()) memcpy(&v, &d[o], 4); return v; }
uint64_t U64(const std::vector<uint8_t>& d, size_t o) { uint64_t v = 0; if (o + 8 <= d.size()) memcpy(&v, &d[o], 8); return v; }

bool ReadBin(const std::string& p, std::vector<uint8_t>& d) {
    std::ifstream f(p, std::ios::binary); if (!f) return false;
    d.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()); return true;
}
// text lines as Python's open(errors='replace') yields them: universal newlines, the newline stripped
std::vector<std::string> ReadLines(const std::string& p, bool* ok = nullptr) {
    std::vector<std::string> v; std::ifstream f(p, std::ios::binary); if (ok) *ok = (bool)f; if (!f) return v;
    std::string s((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>()), cur;
    for (size_t i = 0; i < s.size(); ++i) {
        char c = s[i];
        if (c == '\r') { v.push_back(cur); cur.clear(); if (i + 1 < s.size() && s[i + 1] == '\n') ++i; }
        else if (c == '\n') { v.push_back(cur); cur.clear(); }
        else cur += c;
    }
    if (!cur.empty()) v.push_back(cur);
    return v;
}
bool Exists(const std::string& p) { std::ifstream f(p); return (bool)f; }

Pe LoadPe(const std::string& path) {
    Pe pe; if (!ReadBin(path, pe.data) || pe.data.size() < 0x40) return pe;
    const auto& d = pe.data; uint32_t e = U32(d, 0x3C);
    uint16_t nsec = U16(d, e + 6), optsz = U16(d, e + 20); size_t opt = e + 24;
    pe.base = U64(d, opt + 24); pe.soi = U32(d, opt + 56); pe.soh = U32(d, opt + 60);
    for (int i = 0; i < 16; ++i) { pe.dirs[i][0] = U32(d, opt + 112 + 8 * i); pe.dirs[i][1] = U32(d, opt + 112 + 8 * i + 4); }
    for (int i = 0; i < nsec; ++i) {
        size_t o = opt + optsz + 40 * (size_t)i; if (o + 40 > d.size()) break;
        Sec s; size_t n = 0; while (n < 8 && d[o + n]) ++n; s.name.assign((const char*)&d[o], n);
        s.vsize = U32(d, o + 8); s.va = U32(d, o + 12); s.rawsize = U32(d, o + 16); s.rawptr = U32(d, o + 20); s.chars = U32(d, o + 36);
        pe.secs.push_back(s);
    }
    pe.ok = true; return pe;
}
int SecOf(const Pe& pe, uint64_t rva) {
    for (size_t i = 0; i < pe.secs.size(); ++i) { auto& s = pe.secs[i]; if (s.va <= rva && rva < (uint64_t)s.va + std::max(s.vsize, s.rawsize)) return (int)i; }
    return -1;
}
bool PeU64(const Pe& pe, uint64_t rva, uint64_t& v) {
    int si = SecOf(pe, rva); if (si < 0) return false; auto& s = pe.secs[si];
    if (rva - s.va + 8 > s.rawsize) return false;
    size_t o = (size_t)(rva - s.va + s.rawptr); if (o + 8 > pe.data.size()) return false;
    v = U64(pe.data, o); return true;
}
std::vector<uint32_t> Relocs(const Pe& pe) {
    std::vector<uint32_t> out; uint32_t va = pe.dirs[5][0], sz = pe.dirs[5][1];
    if (!va) return out;
    int si = SecOf(pe, va); if (si < 0) return out;
    size_t o = va - pe.secs[si].va + pe.secs[si].rawptr, end = o + sz;
    while (o + 8 <= end && o + 8 <= pe.data.size()) {
        uint32_t pg = U32(pe.data, o), bs = U32(pe.data, o + 4);
        if (bs < 8) break;
        for (uint32_t k = 8; k < bs; k += 2) { uint16_t t = U16(pe.data, o + k); if (t >> 12 == 10) out.push_back(pg + (t & 0xFFF)); }
        o += bs;
    }
    return out;
}
uint32_t InitSize(const Sec& s) { return s.vsize ? std::min(s.rawsize, s.vsize) : s.rawsize; }

// Python's '%#x' (0 -> 0x0) and '%#Nx' (right-aligned in N), '%#010x'
std::string Hx(uint64_t v) { char b[32]; snprintf(b, sizeof b, "0x%llx", (unsigned long long)v); return b; }
std::string HxW(uint64_t v, int w) { std::string s = Hx(v); return s.size() < (size_t)w ? std::string((size_t)w - s.size(), ' ') + s : s; }
std::string Hx010(uint64_t v) { char b[32]; snprintf(b, sizeof b, "0x%08llx", (unsigned long long)v); return b; }
// '0x%X' of a Python int that may be negative (0x-5)
std::string HX(long long v) { char b[32]; if (v < 0) snprintf(b, sizeof b, "0x-%llX", (unsigned long long)(-v)); else snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }
std::string HexBytes(const uint8_t* p, size_t n) { std::string s; char b[4]; for (size_t i = 0; i < n; ++i) { snprintf(b, sizeof b, "%02x", p[i]); s += b; } return s; }

bool IsW(char c) { return isalnum((unsigned char)c) || c == '_'; }
bool IsHexU(char c) { return isdigit((unsigned char)c) || (c >= 'A' && c <= 'F'); }
bool IsWs(char c) { return c == ' ' || (c >= '\t' && c <= '\r') || (c >= 0x1c && c <= 0x1f); }

// externs.h, data line: re.search(r'\b(\w+)(?:\[\d+\])?;\s*/\* 0x([0-9A-F]+) (\S+) (\d+) \*/') on a line starting `extern `
bool ExternData(const std::string& l, std::string& name, uint64_t& va, std::string& sec, uint64_t& size) {
    if (l.compare(0, 7, "extern ") != 0) return false;
    for (size_t i = 0; i < l.size(); ++i) {
        if (!IsW(l[i]) || (i && IsW(l[i - 1]))) continue;                        // \b(\w+): a word start
        size_t j = i; while (j < l.size() && IsW(l[j])) ++j;
        for (size_t wend = j; wend > i; --wend) {                                 // \w+ backtracks
            size_t k = wend;
            if (k < l.size() && l[k] == '[') { size_t q = k + 1; while (q < l.size() && isdigit((unsigned char)l[q])) ++q;
                if (q > k + 1 && q < l.size() && l[q] == ']') k = q + 1; }
            auto tail = [&](size_t k2) -> bool {
                if (k2 >= l.size() || l[k2] != ';') return false; ++k2;
                while (k2 < l.size() && IsWs(l[k2])) ++k2;
                if (l.compare(k2, 5, "/* 0x") != 0) return false; k2 += 5;
                size_t h = k2; while (k2 < l.size() && IsHexU(l[k2])) ++k2; if (k2 == h || k2 >= l.size() || l[k2] != ' ') return false;
                std::string hex = l.substr(h, k2 - h); ++k2;
                size_t s0 = k2; while (k2 < l.size() && !IsWs(l[k2])) ++k2; if (k2 == s0 || k2 >= l.size() || l[k2] != ' ') return false;
                std::string sc = l.substr(s0, k2 - s0); ++k2;
                size_t d0 = k2; while (k2 < l.size() && isdigit((unsigned char)l[k2])) ++k2; if (k2 == d0) return false;
                std::string dg = l.substr(d0, k2 - d0);
                if (l.compare(k2, 3, " */") != 0) return false;
                name = l.substr(i, wend - i); va = strtoull(hex.c_str(), nullptr, 16); sec = sc; size = strtoull(dg.c_str(), nullptr, 10); return true;
            };
            if (tail(k) || (k != wend && tail(wend))) return true;
        }
    }
    return false;
}
// externs.h, function line: re.search(r'\b(\w+)\([^;]*\);\s*/\* 0x([0-9A-F]+) \*/\s*$') on a line NOT starting `extern `
bool ExternFn(const std::string& l, std::string& name, uint64_t& va) {
    if (l.compare(0, 7, "extern ") == 0) return false;
    size_t e = l.size(); while (e > 0 && IsWs(l[e - 1])) --e;                    // \s*$
    if (e < 3 || l.compare(e - 3, 3, " */") != 0) return false;
    size_t h = e - 3; size_t hs = h; while (hs > 0 && IsHexU(l[hs - 1])) --hs;
    if (hs == h || hs < 5 || l.compare(hs - 5, 5, "/* 0x") != 0) return false;
    size_t c = hs - 5; while (c > 0 && IsWs(l[c - 1])) --c;
    if (c < 2 || l[c - 1] != ';' || l[c - 2] != ')') return false;
    size_t close = c - 2;                                                          // \([^;]*\) : '(' ... ')' with no ';' between
    for (size_t i = 0; i < close; ++i) {
        if (!IsW(l[i]) || (i && IsW(l[i - 1]))) continue;
        size_t j = i; while (j < close && IsW(l[j])) ++j;
        if (j >= close || l[j] != '(') continue;
        if (l.find(';', j) < close) continue;
        name = l.substr(i, j - i); va = strtoull(l.substr(hs, h - hs).c_str(), nullptr, 16); return true;
    }
    return false;
}
// lld map line: re.match(r'\s*([0-9a-f]{8}) ([0-9a-f]{8}) +(\d+) +(\S+)$'); rest = group 4
bool LldLine(const std::string& l, uint32_t& rva, std::string& rest) {
    size_t p = 0; while (p < l.size() && IsWs(l[p])) ++p;
    auto hex8 = [&](size_t q) { if (q + 8 > l.size()) return false; for (size_t k = q; k < q + 8; ++k) if (!(isdigit((unsigned char)l[k]) || (l[k] >= 'a' && l[k] <= 'f'))) return false; return true; };
    if (!hex8(p) || p + 8 >= l.size() || l[p + 8] != ' ' || !hex8(p + 9)) return false;
    size_t q = p + 17, s = q; while (q < l.size() && l[q] == ' ') ++q; if (q == s) return false;
    s = q; while (q < l.size() && isdigit((unsigned char)l[q])) ++q; if (q == s) return false;
    s = q; while (q < l.size() && l[q] == ' ') ++q; if (q == s || q >= l.size()) return false;
    for (size_t k = q; k < l.size(); ++k) if (IsWs(l[k])) return false;
    rva = (uint32_t)strtoul(l.substr(p, 8).c_str(), nullptr, 16); rest = l.substr(q); return true;
}
// name -> rebuilt rva from an lld map (first wins; not `...)` input sections, not `.xxx`)
std::map<std::string, uint32_t> LldSymbols(const std::vector<std::string>& lines) {
    std::map<std::string, uint32_t> m; uint32_t r; std::string s;
    for (auto& l : lines) if (LldLine(l, r, s) && s.back() != ')' && s[0] != '.') m.emplace(s, r);
    return m;
}
// holes.txt: (start, end) of the linker-owned ranges
std::vector<std::pair<uint64_t, uint64_t>> Holes(const std::string& tree) {
    std::vector<std::pair<uint64_t, uint64_t>> h; std::string p = tree + "/holes.txt";
    if (!Exists(p)) return h;
    for (auto& l : ReadLines(p)) {
        std::istringstream in(l); std::string a, b; if (!(in >> a >> b) || l[0] == '#') continue;
        uint64_t s = strtoull(a.c_str(), nullptr, 16); h.push_back({ s, s + strtoull(b.c_str(), nullptr, 16) });
    }
    return h;
}
std::vector<std::string> Positionals(int argc, char** argv, int from, const char* flagPrefix) {
    std::vector<std::string> v; size_t n = strlen(flagPrefix);
    for (int i = from; i < argc; ++i) if (strncmp(argv[i], flagPrefix, n) != 0) v.push_back(argv[i]);
    return v;
}
bool HasArg(int argc, char** argv, const char* a) { for (int i = 2; i < argc; ++i) if (!strcmp(argv[i], a)) return true; return false; }
std::string ArgAfter(int argc, char** argv, const char* a) { for (int i = 2; i + 1 < argc; ++i) if (!strcmp(argv[i], a)) return argv[i + 1]; return ""; }

} // namespace

// ============================================================================================================
// relocverify <original.dll> <tree dir> <rebuilt.dll> <rebuilt.map> [--verbose]
// ============================================================================================================
int RunRelocVerifyVerb(int argc, char** argv) {
    auto args = Positionals(argc, argv, 2, "--");
    if (args.size() < 4) { fprintf(stderr, "usage: reverseme relocverify <original.dll> <tree dir> <rebuilt.dll> <rebuilt.map> [--verbose]\n"); return 2; }
    const std::string origP = args[0], tree = args[1], rebP = args[2], mapP = args[3];
    Pe orig = LoadPe(origP), reb = LoadPe(rebP);
    if (!orig.ok) { fprintf(stderr, "[ERROR] cannot read %s\n", origP.c_str()); return 2; }
    if (!reb.ok) { fprintf(stderr, "[ERROR] cannot read %s\n", rebP.c_str()); return 2; }
    bool okE = false, okM = false;
    auto ext = ReadLines(tree + "/externs.h", &okE), map = ReadLines(mapP, &okM);
    if (!okE) { fprintf(stderr, "[ERROR] cannot read %s/externs.h\n", tree.c_str()); return 2; }
    if (!okM) { fprintf(stderr, "[ERROR] cannot read %s\n", mapP.c_str()); return 2; }
    // original names -> original rvas (dict semantics: a repeated name keeps its first position, takes the last value)
    std::vector<std::string> fnOrder; std::map<std::string, uint64_t> fn; std::map<std::string, std::pair<uint64_t, uint64_t>> data;
    for (auto& l : ext) {
        std::string n, sec; uint64_t va = 0, sz = 0;
        if (ExternData(l, n, va, sec, sz)) { data[n] = { va - orig.base, sz }; continue; }
        if (ExternFn(l, n, va)) { if (!fn.count(n)) fnOrder.push_back(n); fn[n] = va - orig.base; }
    }
    auto newrva = LldSymbols(map);
    auto holes = Holes(tree); std::sort(holes.begin(), holes.end());
    std::vector<uint64_t> hkeys; for (auto& h : holes) hkeys.push_back(h.first);
    auto inHole = [&](uint64_t a, uint64_t b) {
        long i = (long)(std::lower_bound(hkeys.begin(), hkeys.end(), b) - hkeys.begin()) - 1;
        while (i >= 0 && holes[(size_t)i].second > a) { if (holes[(size_t)i].first < b && holes[(size_t)i].second > a) return true; --i; }
        return false;
    };
    // the rebuilt start of each data section's block: globals_s.o:(<section>) in lld's map
    std::map<std::string, uint32_t> chunk;
    for (auto& l : map) {
        uint32_t r; std::string s; if (!LldLine(l, r, s) || s.back() != ')') continue;
        for (size_t at = s.find("globals_s."); at != std::string::npos; at = s.find("globals_s.", at + 1)) {
            if (at && s[at - 1] != '/') continue;
            size_t q = at + 10;
            if (s.compare(q, 3, "o:(") == 0) q += 3; else if (s.compare(q, 5, "obj:(") == 0) q += 5; else continue;
            if (s.size() < q + 2) continue;
            chunk.emplace(s.substr(q, s.size() - 1 - q), r); break;
        }
    }
    auto anchored = [&](uint64_t rva, bool& ok) -> uint64_t {
        ok = false; int si = SecOf(orig, rva); if (si < 0) return 0; const Sec& so = orig.secs[si];
        uint32_t init = InitSize(so);
        if (rva - so.va < init) { auto c = chunk.find(so.name); if (c == chunk.end()) return 0; ok = true; return c->second + (rva - so.va); }
        auto c = chunk.find(so.name + "$b"); if (c != chunk.end()) { ok = true; return c->second + (rva - so.va - init); }
        c = chunk.find(".bss"); if (c != chunk.end() && so.name == ".data") { ok = true; return c->second + (rva - so.va - init); }
        return 0;
    };
    struct D { uint64_t r; std::string n; uint64_t sz; };
    std::vector<D> dstart; for (auto& kv : data) dstart.push_back({ kv.second.first, kv.first, kv.second.second });
    std::sort(dstart.begin(), dstart.end(), [](const D& a, const D& b) { return a.r != b.r ? a.r < b.r : a.n != b.n ? a.n < b.n : a.sz < b.sz; });
    std::vector<uint64_t> dkeys; for (auto& x : dstart) dkeys.push_back(x.r);
    std::map<uint64_t, std::string> fstart; for (auto& n : fnOrder) fstart[fn[n]] = n;
    auto locate = [&](uint64_t rva, bool& found, uint64_t& off) -> std::string {
        found = false; off = 0;
        auto f = fstart.find(rva); if (f != fstart.end()) { found = true; return f->second; }
        long i = (long)(std::upper_bound(dkeys.begin(), dkeys.end(), rva) - dkeys.begin()) - 1;
        if (i >= 0) { const D& x = dstart[(size_t)i]; int so = SecOf(orig, x.r), st = SecOf(orig, rva);
            if (so >= 0 && so == st && rva < x.r + std::max<uint64_t>(x.sz, 1)) { found = true; off = rva - x.r; return x.n; } }
        return "";
    };
    size_t sites = 0, ok = 0, mismatch = 0, noSite = 0, noTarget = 0, noSymbol = 0, skipped = 0;
    std::vector<std::string> bad;
    static const std::set<std::string> skipNames = { ".pdata", ".xdata", ".reloc", ".rsrc", ".edata", ".idata", ".didat" };
    std::vector<uint32_t> rsites = Relocs(orig);
    for (uint32_t site : rsites) {
        int si = SecOf(orig, site);
        if (si < 0 || (orig.secs[si].chars & 0x20000000) || skipNames.count(orig.secs[si].name)) { ++skipped; continue; }
        uint64_t v; if (!PeU64(orig, site, v)) { ++skipped; continue; }
        if (inHole(site, site + 8)) { ++skipped; continue; }
        ++sites;
        bool hf; uint64_t hoff; std::string holder = locate(site, hf, hoff);
        uint64_t siteNew;
        if (hf && newrva.count(holder)) siteNew = newrva[holder] + hoff;
        else { bool a; siteNew = anchored(site, a); if (!a) { ++noSite; continue; } }
        bool tf; uint64_t toff; std::string tname = locate(v - orig.base, tf, toff);
        uint64_t want;
        if (tf && newrva.count(tname)) want = reb.base + newrva[tname] + toff;
        else { bool a; uint64_t tn = anchored(v - orig.base, a); if (!a) { if (!tf) ++noTarget; else ++noSymbol; continue; } want = reb.base + tn; }
        uint64_t got = 0; bool hasGot = PeU64(reb, siteNew, got);
        if (hasGot && got == want) ++ok;
        else {
            ++mismatch;
            if (bad.size() < 40) bad.push_back("site " + Hx(site) + " (orig): points to " + (hasGot ? Hx(got) : std::string("none")) + ", want " + (tf ? tname : std::string("None")) + "+" + Hx(toff) + " = " + Hx(want));
        }
    }
    printf("pointer sites in data: %zu (+%zu in linker tables / code, skipped)\n", sites, skipped);
    printf("  match: %zu   mismatch: %zu   holder not found: %zu   target has no symbol in the original tree: %zu   no symbol in the rebuilt map: %zu\n",
           ok, mismatch, noSite, noTarget, noSymbol);
    for (auto& b : bad) printf("  MISMATCH %s\n", b.c_str());
    // bytes of pointer-free objects
    std::vector<uint32_t> rs = rsites; std::sort(rs.begin(), rs.end());
    size_t nobj = 0, nbytes = 0, nbad = 0;
    for (auto& x : dstart) {
        int si = SecOf(orig, x.r); if (si < 0) continue; const Sec& so = orig.secs[si];
        auto nr = newrva.find(x.n);
        if (nr == newrva.end() || skipNames.count(so.name) || (so.chars & 0x20000000)) continue;
        uint64_t end = std::min<uint64_t>(x.r + x.sz, (uint64_t)so.va + InitSize(so));
        if (end <= x.r) continue;
        auto it = std::lower_bound(rs.begin(), rs.end(), (uint32_t)x.r); if (it != rs.end() && *it < end) continue;
        if (inHole(x.r, end)) continue;
        size_t o0 = (size_t)(so.rawptr + x.r - so.va), o1 = (size_t)(so.rawptr + end - so.va);
        o0 = std::min(o0, orig.data.size()); o1 = std::min(std::max(o1, o0), orig.data.size());
        size_t len = o1 - o0;
        int sr = SecOf(reb, nr->second); if (sr < 0) continue; const Sec& rsx = reb.secs[sr];
        if (nr->second - rsx.va + len > rsx.rawsize) continue;
        size_t n0 = std::min((size_t)(rsx.rawptr + nr->second - rsx.va), reb.data.size()), n1 = std::min(n0 + len, reb.data.size());
        ++nobj; nbytes += len;
        if (n1 - n0 != len || memcmp(&orig.data[o0], &reb.data[n0], len) != 0) {
            ++nbad;
            if (nbad <= 10) printf("  BYTES differ: %s (%s, %zu bytes)\n", x.n.c_str(), Hx(x.r).c_str(), len);
        }
    }
    printf("pointer-free data objects compared: %zu (%zu bytes), differing: %zu\n", nobj, nbytes, nbad);
    printf("sections        original                              rebuilt\n");
    auto fmt = [](const Sec& s) {
        char nm[16]; snprintf(nm, sizeof nm, "%-8s", s.name.c_str());
        return std::string(nm) + " va " + HxW(s.va, 9) + " vsize " + HxW(s.vsize, 9) + " raw " + HxW(s.rawsize, 8) + " chars " + Hx010(s.chars);
    };
    for (size_t i = 0; i < std::max(orig.secs.size(), reb.secs.size()); ++i) {
        std::string a = i < orig.secs.size() ? fmt(orig.secs[i]) : std::string(60, ' ');
        std::string b = i < reb.secs.size() ? fmt(reb.secs[i]) : "";
        printf("  %s   %s\n", a.c_str(), b.c_str());
    }
    return mismatch || nbad ? 1 : 0;
}

// ============================================================================================================
// initcmp <original.dll> <tree dir> <rebuilt.map> <orig.dump> <rebuilt.dump> [--verbose] [--status file]
// ============================================================================================================
int RunInitCmpVerb(int argc, char** argv) {
    auto args = Positionals(argc, argv, 2, "--");
    bool verbose = HasArg(argc, argv, "--verbose");
    std::string stfile;
    if (HasArg(argc, argv, "--status")) {
        stfile = ArgAfter(argc, argv, "--status");
        auto it = std::find(args.begin(), args.end(), stfile); if (it != args.end()) args.erase(it);
    }
    if (args.size() < 5) { fprintf(stderr, "usage: reverseme initcmp <original.dll> <tree dir> <rebuilt.map> <orig.dump> <rebuilt.dump> [--verbose] [--status file]\n"); return 2; }
    const std::string origP = args[0], tree = args[1], mapP = args[2], odP = args[3], rdP = args[4];
    Pe orig = LoadPe(origP);
    if (!orig.ok) { fprintf(stderr, "[ERROR] cannot read %s\n", origP.c_str()); return 2; }
    auto readDump = [](const std::string& p, bool& okd) {
        std::vector<std::pair<uint32_t, std::vector<uint8_t>>> recs; std::vector<uint8_t> d; okd = ReadBin(p, d);
        size_t o = 0;
        while (o + 8 <= d.size()) {
            uint32_t rva = U32(d, o), n = U32(d, o + 4);
            size_t e = std::min(d.size(), o + 8 + (size_t)n);
            recs.push_back({ rva, std::vector<uint8_t>(d.begin() + (long)(o + 8), d.begin() + (long)e) });
            o += 8 + (size_t)n;
        }
        return recs;
    };
    bool ok1, ok2, okM, okE;
    auto od = readDump(odP, ok1), rd = readDump(rdP, ok2);
    if (!ok1) { fprintf(stderr, "[ERROR] cannot read %s\n", odP.c_str()); return 2; }
    if (!ok2) { fprintf(stderr, "[ERROR] cannot read %s\n", rdP.c_str()); return 2; }
    auto map = ReadLines(mapP, &okM); if (!okM) { fprintf(stderr, "[ERROR] cannot read %s\n", mapP.c_str()); return 2; }
    auto ext = ReadLines(tree + "/externs.h", &okE); if (!okE) { fprintf(stderr, "[ERROR] cannot read %s/externs.h\n", tree.c_str()); return 2; }
    auto newrva = LldSymbols(map);
    struct Obj { uint64_t rva; std::string name, sec; uint64_t size; };
    std::vector<Obj> objs;
    for (auto& l : ext) { std::string n, sec; uint64_t va = 0, sz = 0; if (ExternData(l, n, va, sec, sz)) objs.push_back({ va - orig.base, n, sec, sz }); }
    std::vector<uint32_t> sites = Relocs(orig); std::sort(sites.begin(), sites.end());
    auto holes = Holes(tree);
    auto hasSite = [&](uint64_t a, uint64_t b) { auto it = std::lower_bound(sites.begin(), sites.end(), a); return it != sites.end() && *it < b; };
    auto inHole = [&](uint64_t a, uint64_t b) { for (auto& h : holes) if (h.first < b && h.second > a) return true; return false; };
    auto writable = [&](uint64_t rva) { int si = SecOf(orig, rva); return si >= 0 && (orig.secs[si].chars & 0x80000000u); };
    auto at = [](const std::vector<std::pair<uint32_t, std::vector<uint8_t>>>& dump, uint64_t rva, uint64_t n, std::vector<uint8_t>& out) {
        for (auto& r : dump) if (r.first <= rva && rva + n <= r.first + r.second.size()) { out.assign(r.second.begin() + (long)(rva - r.first), r.second.begin() + (long)(rva - r.first + n)); return true; }
        return false;
    };
    auto initial = [&](uint64_t rva, uint64_t n, std::vector<uint8_t>& out) {
        int si = SecOf(orig, rva); if (si < 0) return false; const Sec& s = orig.secs[si];
        uint32_t init = InitSize(s); out.assign((size_t)n, 0);
        if (rva - s.va < init) {
            size_t k = (size_t)std::min<uint64_t>(n, init - (rva - s.va)), o = (size_t)(s.rawptr + rva - s.va);
            for (size_t i = 0; i < k && o + i < orig.data.size(); ++i) out[i] = orig.data[o + i];
        }
        return true;
    };
    auto isAddr = [](uint64_t v) { return 0x100000 <= v && v < 0x800000000000ull && !(v & 7); };
    auto sameModAddr = [&](const std::vector<uint8_t>& x, const std::vector<uint8_t>& y) {
        if (x == y) return true;
        if (x.size() != y.size()) return false;
        for (size_t i = 0; i + 7 < x.size(); i += 8) { uint64_t p, q; memcpy(&p, &x[i], 8); memcpy(&q, &y[i], 8); if (p != q && !(isAddr(p) && isAddr(q))) return false; }
        size_t t = x.size() - x.size() % 8;
        return std::equal(x.begin() + (long)t, x.end(), y.begin() + (long)t);
    };
    size_t changed = 0, sameChanged = 0, equalUnchanged = 0, unchanged = 0, skipped = 0, noise = 0;
    struct Diff { std::string name; uint64_t rva, size; std::string a, b, i; };
    std::vector<Diff> differ; std::vector<std::string> status;
    auto st = [&](const Obj& o, const char* v) { status.push_back(o.name + "\t" + Hx(o.rva) + "\t" + std::to_string(o.size) + "\t" + v + "\n"); };
    for (auto& o : objs) {
        auto nr = newrva.find(o.name);
        if (o.size > (1u << 20) || !writable(o.rva) || nr == newrva.end() || hasSite(o.rva, o.rva + o.size) || inHole(o.rva, o.rva + o.size)) { ++skipped; st(o, "skipped"); continue; }
        std::vector<uint8_t> a, b, ini;
        if (!at(od, o.rva, o.size, a) || !at(rd, nr->second, o.size, b) || !initial(o.rva, o.size, ini)) { ++skipped; st(o, "skipped"); continue; }
        auto h16 = [](const std::vector<uint8_t>& v) { return HexBytes(v.data(), std::min<size_t>(16, v.size())); };
        if (a != ini) {
            ++changed;
            if (a == b) { ++sameChanged; st(o, "same"); }
            else if (sameModAddr(a, b)) { ++noise; st(o, "address"); }
            else { differ.push_back({ o.name, o.rva, o.size, h16(a), h16(b), h16(ini) }); st(o, "other"); }
        } else {
            ++unchanged;
            if (a == b || sameModAddr(a, b)) { ++equalUnchanged; st(o, "unchanged-equal"); }
            else { differ.push_back({ o.name, o.rva, o.size, h16(a), h16(b), h16(ini) }); st(o, "unchanged-differ"); }
        }
    }
    printf("data objects in writable sections without pointers: %zu (+%zu skipped: pointers, linker tables, > 1 MB, no symbol)\n", changed + unchanged, skipped);
    printf("  changed by the original start-up: %zu   rebuilt has the same bytes: %zu   differ only in address-valued cells: %zu   other: %zu\n",
           changed, sameChanged, noise, changed - sameChanged - noise);
    printf("  untouched by the original start-up: %zu   equal in the rebuilt DLL: %zu\n", unchanged, equalUnchanged);
    for (size_t i = 0; i < differ.size() && i < (verbose ? 400u : 30u); ++i) {
        auto& x = differ[i];
        printf("  DIFF %s (%s, %llu): orig %s  rebuilt %s  initial %s\n", x.name.c_str(), Hx(x.rva).c_str(), (unsigned long long)x.size, x.a.c_str(), x.b.c_str(), x.i.c_str());
    }
    if (!stfile.empty()) {
        std::ofstream f(stfile, std::ios::binary); if (!f) { fprintf(stderr, "[ERROR] cannot write %s\n", stfile.c_str()); return 2; }
        for (auto& s : status) f << s;
    }
    return 0;
}

// ============================================================================================================
// bytesverify <emit dir> <original pe> <linked pe> <link map> [--json out.json] [--map pieces.tsv] [--skip-imports] [-v]
// ============================================================================================================
namespace {
// pefile's get_memory_mapped_image(): the headers, then each section's raw data at its virtual address
std::vector<uint8_t> MappedImage(const Pe& pe) {
    std::vector<uint8_t> m(pe.data.begin(), pe.data.begin() + (long)std::min<size_t>(pe.soh, pe.data.size()));
    for (auto& s : pe.secs) {
        if (s.vsize == 0 && s.rawsize == 0) continue;
        if (s.rawsize > pe.data.size() || s.rawptr > pe.data.size() || (uint64_t)s.rawsize + s.rawptr > pe.data.size() || s.va >= 0x10000000u) continue;
        m.resize(s.va, 0);
        m.insert(m.end(), pe.data.begin() + s.rawptr, pe.data.begin() + s.rawptr + s.rawsize);
    }
    return m;
}
// slot rva -> (dll lower-cased, name or #ordinal): the import and delay-import tables
std::map<uint32_t, std::pair<std::string, std::string>> Imports(const Pe& pe, const std::vector<uint8_t>& img) {
    std::map<uint32_t, std::pair<std::string, std::string>> out;
    auto str = [&](uint64_t rva) { std::string s; for (uint64_t k = rva; k < img.size() && img[k]; ++k) s += (char)img[k]; return s; };
    auto lower = [](std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; };
    auto thunks = [&](const std::string& dll, uint64_t intRva, uint64_t iatRva) {
        uint64_t names = intRva ? intRva : iatRva;
        for (uint64_t i = 0;; ++i) {
            if (names + 8 * i + 8 > img.size()) break;
            uint64_t t = U64(img, (size_t)(names + 8 * i)); if (!t) break;
            std::string nm;
            if (t >> 63) nm = "#" + std::to_string(t & 0xFFFF);
            else { nm = str((t & 0x7FFFFFFF) + 2); }
            out[(uint32_t)(iatRva + 8 * i)] = { lower(dll), nm };
        }
    };
    if (uint32_t va = pe.dirs[1][0]) {
        for (uint64_t o = va; o + 20 <= img.size(); o += 20) {
            uint32_t oft = U32(img, (size_t)o), nameRva = U32(img, (size_t)o + 12), ft = U32(img, (size_t)o + 16);
            if (!oft && !nameRva && !ft) break;
            thunks(str(nameRva), oft, ft);
        }
    }
    if (uint32_t va = pe.dirs[13][0]) {
        for (uint64_t o = va; o + 32 <= img.size(); o += 32) {
            uint32_t attr = U32(img, (size_t)o), nameR = U32(img, (size_t)o + 4), iat = U32(img, (size_t)o + 12), intr = U32(img, (size_t)o + 16);
            if (!nameR && !iat && !intr) break;
            uint64_t sub = (attr & 1) ? 0 : pe.base;
            thunks(str(nameR - sub), intr ? intr - sub : 0, iat - sub);
        }
    }
    return out;
}
} // namespace

int RunBytesVerifyVerb(int argc, char** argv) {
    auto args = Positionals(argc, argv, 2, "-");
    bool verbose = HasArg(argc, argv, "-v"), skipImports = HasArg(argc, argv, "--skip-imports");
    std::string outJson = HasArg(argc, argv, "--json") ? ArgAfter(argc, argv, "--json") : "", outMap = HasArg(argc, argv, "--map") ? ArgAfter(argc, argv, "--map") : "";
    if (args.size() < 4) { fprintf(stderr, "usage: reverseme bytesverify <emit dir> <original pe> <linked pe> <link map> [--json out.json] [--map pieces.tsv] [--skip-imports] [-v]\n"); return 2; }
    const std::string emit = args[0], origP = args[1], newP = args[2], mapP = args[3];
    std::string err;
    rmjson::Value rec;
    { std::ifstream f(emit + "/bytes.json", std::ios::binary); if (!f) { fprintf(stderr, "[ERROR] cannot read %s/bytes.json\n", emit.c_str()); return 2; }
      std::string t((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
      if (!rmjson::Parse(t, rec, err)) { fprintf(stderr, "[ERROR] %s/bytes.json: %s\n", emit.c_str(), err.c_str()); return 2; } }
    struct Fix { uint32_t off; std::string kind; int64_t trail; std::string expr; int64_t tgt; bool endref; };
    struct Piece { uint32_t rva = 0, size = 0; std::string sym; bool code = false; std::vector<Fix> fix; };
    std::map<uint32_t, Piece> pieces; std::vector<uint32_t> order;
    bool okF; auto fl = ReadLines(emit + "/bytes_fixups.jsonl", &okF);
    if (!okF) { fprintf(stderr, "[ERROR] cannot read %s/bytes_fixups.jsonl\n", emit.c_str()); return 2; }
    for (auto& l : fl) {
        if (l.find_first_not_of(" \t") == std::string::npos) continue;
        rmjson::Value v; if (!rmjson::Parse(l, v, err)) { fprintf(stderr, "[ERROR] bytes_fixups.jsonl: %s\n", err.c_str()); return 2; }
        Piece p; p.rva = (uint32_t)strtoull(v["rva"].str().c_str(), nullptr, 16); p.size = (uint32_t)v["size"].num(); p.sym = v["sym"].str(); p.code = v["code"].boolean();
        for (auto& f : v["fix"].a) {
            Fix x; x.off = (uint32_t)f[0].num(); x.kind = f[1].str(); x.trail = (int64_t)f[2].num(); x.expr = f[3].str(); x.tgt = (int64_t)f[4].num();
            x.endref = f.size() > 5 && f[5].num() == 1; p.fix.push_back(x);
        }
        if (!pieces.count(p.rva)) order.push_back(p.rva);
        pieces[p.rva] = p;
    }
    std::vector<uint32_t> starts; for (auto& kv : pieces) starts.push_back(kv.first);
    std::map<std::string, int64_t> osym;
    { bool okS; for (auto& l : ReadLines(emit + "/bytes_syms.tsv", &okS)) { size_t t = l.find('\t'); if (t == std::string::npos) continue;
        size_t t2 = l.find('\t', t + 1); osym[l.substr(0, t)] = (int64_t)strtoull(l.substr(t + 1, t2 == std::string::npos ? std::string::npos : t2 - t - 1).c_str(), nullptr, 16); }
      if (!okS) { fprintf(stderr, "[ERROR] cannot read %s/bytes_syms.tsv\n", emit.c_str()); return 2; } }
    Pe po = LoadPe(origP), pn = LoadPe(newP);
    if (!po.ok) { fprintf(stderr, "[ERROR] cannot read %s\n", origP.c_str()); return 2; }
    if (!pn.ok) { fprintf(stderr, "[ERROR] cannot read %s\n", newP.c_str()); return 2; }
    const int64_t ob = (int64_t)po.base, nb = (int64_t)pn.base;
    std::vector<uint8_t> io = MappedImage(po), inn = MappedImage(pn);
    auto impO = Imports(po, io), impN = Imports(pn, inn);
    std::set<uint32_t> relN; for (uint32_t r : Relocs(pn)) relN.insert(r);
    std::map<std::string, int64_t> msym;
    { bool okM; for (auto& l : ReadLines(mapP, &okM)) {      // re.match(r"\s*[0-9A-Fa-f]{4}:[0-9A-Fa-f]{8}\s+(\S+)\s+([0-9A-Fa-f]{16})")
        size_t p = 0; while (p < l.size() && IsWs(l[p])) ++p;
        auto hx = [&](size_t q, size_t n) { if (q + n > l.size()) return false; for (size_t k = q; k < q + n; ++k) if (!isxdigit((unsigned char)l[k])) return false; return true; };
        if (!hx(p, 4) || p + 4 >= l.size() || l[p + 4] != ':' || !hx(p + 5, 8)) continue;
        size_t q = p + 13, s = q; while (q < l.size() && IsWs(l[q])) ++q; if (q == s) continue;
        size_t n0 = q; while (q < l.size() && !IsWs(l[q])) ++q; std::string name = l.substr(n0, q - n0); if (name.empty()) continue;
        // (\S+) backtracks only when the rest fails; the rest needs whitespace then 16 hex digits right after the token
        s = q; while (q < l.size() && IsWs(l[q])) ++q; if (q == s || !hx(q, 16)) continue;
        msym[name] = (int64_t)strtoull(l.substr(q, 16).c_str(), nullptr, 16) - nb; }
      if (!okM) { fprintf(stderr, "[ERROR] cannot read %s\n", mapP.c_str()); return 2; } }
    std::map<uint32_t, std::pair<uint32_t, uint32_t>> pd; bool sortedOk = true;
    { uint32_t va = pn.dirs[3][0], sz = pn.dirs[3][1]; int64_t last = -1;
      for (uint32_t i = 0; i < sz / 12; ++i) { size_t o = (size_t)va + 12 * i; uint32_t b = U32(inn, o), e = U32(inn, o + 4), u = U32(inn, o + 8);
          if ((int64_t)b < last) sortedOk = false; last = b; pd[b] = { e, u }; } }
    std::vector<std::string> errs; std::map<uint32_t, int64_t> visited;
    size_t sPieces = 0, sFields = 0, sAbs64 = 0, sPdata = 0, sImports = 0;
    auto E = [&](const std::string& m) { if (errs.size() < 200) errs.push_back(m); };
    char b1[512];
    auto F = [&](const char* fmt, auto... a) { snprintf(b1, sizeof b1, fmt, a...); return std::string(b1); };
    auto impRepr = [](const std::map<uint32_t, std::pair<std::string, std::string>>& m, int64_t k) {
        if (k < 0 || k > 0xFFFFFFFFll) return std::string("None");
        auto it = m.find((uint32_t)k); return it == m.end() ? std::string("None") : "('" + it->second.first + "', '" + it->second.second + "')";
    };
    struct Hit { const Piece* p; int64_t off; };
    auto pieceOf = [&](int64_t t, bool endRef, bool allowEnd, Hit& h) -> bool {
        if (endRef) {
            long i = (long)(std::lower_bound(starts.begin(), starts.end(), t) - starts.begin()) - 1;
            if (i >= 0) { const Piece& p = pieces[starts[(size_t)i]]; if (t == (int64_t)p.rva + p.size && p.size) { h = { &p, p.size }; return true; } }
        }
        long i = (long)(std::upper_bound(starts.begin(), starts.end(), t) - starts.begin()) - 1;
        if (i >= 0) { const Piece& p = pieces[starts[(size_t)i]]; if (t < (int64_t)p.rva + p.size) { h = { &p, t - p.rva }; return true; } }
        if (!allowEnd) return false;
        i = (long)(std::lower_bound(starts.begin(), starts.end(), t) - starts.begin()) - 1;
        if (i >= 0) { const Piece& p = pieces[starts[(size_t)i]]; if (t == (int64_t)p.rva + p.size && p.size) { h = { &p, p.size }; return true; } }
        return false;
    };
    auto split = [](const std::string& e, std::string& s, int64_t& add) {     // ^(.*?)([+-]0x[0-9A-Fa-f]+)?$
        for (size_t i = 0; i <= e.size(); ++i) {
            if (i == e.size()) { s = e; add = 0; return; }
            if ((e[i] == '+' || e[i] == '-') && e.compare(i + 1, 2, "0x") == 0 && i + 3 < e.size()) {
                bool all = true; for (size_t k = i + 3; k < e.size(); ++k) if (!isxdigit((unsigned char)e[k])) { all = false; break; }
                if (all) { s = e.substr(0, i); add = (int64_t)strtoull(e.c_str() + i + 3, nullptr, 16); if (e[i] == '-') add = -add; return; }
            }
        }
    };
    std::function<void(uint32_t, int64_t, const std::string&)> check = [&](uint32_t rva, int64_t nw, const std::string& why) {
        auto pi = pieces.find(rva);
        if (pi == pieces.end()) { E(why + ": " + HX(rva) + " is no piece of bytes_fixups.jsonl"); return; }
        const Piece& p = pi->second;
        auto vi = visited.find(rva);
        if (vi != visited.end()) { if (vi->second != nw) E(why + ": piece " + HX(rva) + " placed at " + HX(vi->second) + " and " + HX(nw)); return; }
        visited[rva] = nw; ++sPieces;
        uint32_t sz = p.size;
        if (nw < 0 || (uint64_t)nw + sz > inn.size()) { E(why + ": piece " + HX(rva) + " would sit at " + HX(nw) + ", outside the linked image"); return; }
        std::vector<uint8_t> a(io.begin() + std::min<size_t>(rva, io.size()), io.begin() + std::min<size_t>((size_t)rva + sz, io.size()));
        std::vector<uint8_t> b(inn.begin() + nw, inn.begin() + nw + sz);
        struct Todo { uint32_t off; std::string kind, expr; int64_t tgt, nt; bool endref; };
        std::vector<Todo> todo;
        for (auto& fx : p.fix) {
            size_t w = fx.kind == "abs64" ? 8 : 4; int64_t nt;
            if (fx.off + w > b.size()) { E(p.sym + ": fixup at +" + HX(fx.off) + " outside the piece"); continue; }
            if (fx.kind == "rel32") { int32_t d; memcpy(&d, &b[fx.off], 4); nt = nw + fx.off + 4 + fx.trail + d; }
            else if (fx.kind == "imgrel32") { uint32_t d; memcpy(&d, &b[fx.off], 4); nt = d; }
            else {
                uint64_t d; memcpy(&d, &b[fx.off], 8); nt = (int64_t)(d - (uint64_t)nb); ++sAbs64;
                if (!relN.count((uint32_t)(nw + fx.off))) E(p.sym + ": abs64 at " + HX(nw + fx.off) + " has no base relocation");
            }
            for (size_t k = 0; k < w; ++k) { if (fx.off + k < a.size()) a[fx.off + k] = 0; b[fx.off + k] = 0; }
            todo.push_back({ fx.off, fx.kind, fx.expr, fx.tgt, nt, fx.endref });
        }
        sFields += todo.size();
        if (a != b) { size_t d = 0; while (d < a.size() && d < b.size() && a[d] == b[d]) ++d; E(p.sym + " (" + HX(rva) + "): bytes differ at +" + HX((long long)d) + " outside the fixed fields"); }
        for (auto& t : todo) {
            Hit h;
            if (pieceOf(t.tgt, t.endref, t.endref || t.kind != "rel32", h)) { check(h.p->rva, t.nt - h.off, p.sym + "+" + HX(t.off)); continue; }
            std::string s; int64_t add; split(t.expr, s, add);
            std::string at = p.sym + "+" + HX(t.off);
            if (s == "__ImageBase") {
                if (t.nt != add || t.tgt != add) E(at + ": __ImageBase" + F("%+lld", (long long)add) + " resolved to " + HX(t.nt) + " (original target " + HX(t.tgt) + ")");
            } else if (s.compare(0, 6, "__imp_") == 0) {
                ++sImports;
                bool inO = t.tgt >= 0 && t.tgt <= 0xFFFFFFFFll && impO.count((uint32_t)t.tgt), inN = t.nt >= 0 && t.nt <= 0xFFFFFFFFll && impN.count((uint32_t)t.nt);
                if (skipImports) { if (!inO) E(at + ": " + HX(t.tgt) + " is no import slot of the original"); }
                else if (!inO || !inN || impO[(uint32_t)t.tgt].second != impN[(uint32_t)t.nt].second)
                    E(at + ": import slot " + HX(t.tgt) + " -> " + impRepr(impO, t.tgt) + ", linked slot " + HX(t.nt) + " -> " + impRepr(impN, t.nt));
            } else {
                auto ms = msym.find(s);
                if (ms == msym.end()) E(at + ": symbol " + s + " is not in the link map");
                else if (ms->second + add != t.nt) E(at + ": " + s + F("%+lld", (long long)add) + " is " + HX(ms->second + add) + " in the link map but the field says " + HX(t.nt));
                auto os = osym.find(s);
                if (os != osym.end() && os->second + add != t.tgt) E(at + ": " + s + F("%+lld", (long long)add) + " is " + HX(os->second + add) + " in the original, the field named " + HX(t.tgt));
                else if (os == osym.end()) E(at + ": no original address for symbol " + s);
            }
        }
    };
    // completeness: a linear decode of every code piece of the original finds no RIP-relative field or rel32 branch that
    // leaves the piece without a fixup (modrm test, not disp_size)
    size_t missed = 0;
    {
        csh cs; if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) { fprintf(stderr, "[ERROR] capstone failed to open\n"); return 2; }
        cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);
        for (uint32_t r : order) {
            const Piece& pc = pieces[r]; if (!pc.code) continue;
            std::set<uint32_t> have; for (auto& f : pc.fix) have.insert(f.off);
            uint64_t lo = pc.rva, hi = (uint64_t)pc.rva + pc.size;
            if (lo >= io.size()) continue;
            size_t n = (size_t)(std::min<uint64_t>(hi, io.size()) - lo);
            cs_insn* ins = nullptr; size_t cnt = cs_disasm(cs, &io[lo], n, (uint64_t)ob + lo, 0, &ins);
            for (size_t k = 0; k < cnt; ++k) {
                const cs_insn& i = ins[k]; int64_t off = (int64_t)(i.address - ob - lo);
                const cs_x86& x = i.detail->x86; uint8_t mo = x.encoding.modrm_offset;
                if (mo && mo < i.size && (i.bytes[mo] & 0xC7) == 5 && x.encoding.disp_offset) {
                    int32_t d = 0; if (mo + 5u <= i.size) memcpy(&d, &i.bytes[mo + 1], 4);
                    int64_t tgt = (int64_t)i.address + i.size + d - ob;
                    if (!((int64_t)lo <= tgt && tgt < (int64_t)hi) && 0 <= tgt && tgt < (int64_t)io.size() && !have.count((uint32_t)(off + mo + 1))) {
                        ++missed;
                        if (missed <= 10) E(pc.sym + "+" + HX(off) + ": RIP-relative field (-> " + HX(tgt) + ") has no fixup: " + i.mnemonic + " " + i.op_str);
                    }
                } else if ((!strcmp(i.mnemonic, "call") || !strcmp(i.mnemonic, "jmp")) && i.size == 5 && (i.bytes[0] == 0xE8 || i.bytes[0] == 0xE9)) {
                    int32_t d; memcpy(&d, &i.bytes[1], 4); int64_t tgt = (int64_t)i.address + 5 + d - ob;
                    if (!((int64_t)lo <= tgt && tgt < (int64_t)hi) && !have.count((uint32_t)(off + 1))) {
                        ++missed;
                        if (missed <= 10) E(pc.sym + "+" + HX(off) + ": branch (-> " + HX(tgt) + ") has no fixup");
                    }
                }
            }
            if (cnt) cs_free(ins, cnt);
        }
        cs_close(&cs);
    }
    size_t nblob = 0; std::string mapfile;
    for (auto& b : rec["blobs"].a) {
        ++nblob;
        for (auto& pc : b["pieces"].a) {
            uint32_t rva = (uint32_t)strtoull(pc["rva"].str().c_str(), nullptr, 16); std::string sym = pc["symbol"].str();
            auto ms = msym.find(sym);
            if (ms == msym.end()) { E(sym + ": not in the link map"); continue; }
            int64_t nw = ms->second; uint64_t size = (uint64_t)pc["size"].num(); bool hasPd = pc["pdata"].boolean();
            char line[64]; snprintf(line, sizeof line, "%X\t%llX\t%llu\t%d\t", rva, (unsigned long long)nw, (unsigned long long)size, hasPd ? 1 : 0);
            mapfile += (mapfile.empty() ? "" : "\n") + std::string(line) + sym;
            check(rva, nw, b["symbol"].str());
            if (hasPd) {
                ++sPdata;
                auto it = nw >= 0 && nw <= 0xFFFFFFFFll ? pd.find((uint32_t)nw) : pd.end();
                if (it == pd.end()) { E(sym + ": no RUNTIME_FUNCTION at " + HX(nw)); continue; }
                if ((int64_t)it->second.first - nw != (int64_t)size) E(sym + ": pdata extent " + HX((int64_t)it->second.first - nw) + ", expected " + HX((long long)size));
                check((uint32_t)strtoull(pc["unwind"].str().c_str(), nullptr, 16), it->second.second, sym + " unwind");
            }
        }
    }
    if (!sortedOk) E("the linked .pdata is not sorted by begin address");
    printf("blobs %zu  code+data pieces %zu  fixed fields %zu  (abs64 %zu, imports %zu)  pdata entries %zu  sorted %s\n",
           nblob, sPieces, sFields, sAbs64, sImports, sPdata, sortedOk ? "True" : "False");
    if (errs.empty()) printf("PASS: every blob is identical outside its fixed fields and every field points where the original's did\n");
    else printf("FAIL: %zu problems\n", errs.size());
    for (size_t i = 0; i < errs.size() && i < (verbose ? 200u : 40u); ++i) printf("  %s\n", errs[i].c_str());
    if (!outJson.empty()) {
        std::ofstream f(outJson, std::ios::binary);
        f << "{\"blobs\": " << nblob << ", \"errors\": " << errs.size() << ", \"pieces\": " << sPieces << ", \"fields\": " << sFields << ", \"abs64\": " << sAbs64
          << ", \"pdata\": " << sPdata << ", \"imports\": " << sImports << ", \"missed\": " << missed << ", \"pdata_sorted\": " << (sortedOk ? "true" : "false") << "}";
    }
    if (!outMap.empty()) { std::ofstream f(outMap, std::ios::binary); f << mapfile << "\n"; }
    return errs.empty() ? 0 : 1;
}

} // namespace emitall
