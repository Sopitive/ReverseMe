// proto/PbScan.cpp -- where a program keeps its .proto descriptions: as plain bytes (C++, Go, Rust, Python, ...), compressed with
// gzip (older Go), as base64 text (JavaScript bundles, IL2CPP metadata), or as base64 in the string literals of a .NET program (C#).
#include "PbDesc.h"
#include "winapp/AppxZip.h"
#include <algorithm>
#include <cstring>
#include <unordered_map>

namespace pbd {

namespace {
using Buf = std::vector<uint8_t>;
uint64_t Rd(const Buf& b, uint64_t at, int n) { if (at > b.size() || b.size() - at < (size_t)n) return 0; uint64_t v = 0; for (int i = 0; i < n; ++i) v |= (uint64_t)b[at + i] << (8 * i); return v; }
uint32_t Crc(const Buf& b) {
    static const std::vector<uint32_t> t = [] { std::vector<uint32_t> v(256); for (uint32_t i = 0; i < 256; ++i) { uint32_t c = i; for (int k = 0; k < 8; ++k) c = c & 1 ? 0xEDB88320u ^ (c >> 1) : c >> 1; v[i] = c; } return v; }();
    uint32_t c = ~0u; for (uint8_t x : b) c = t[(c ^ x) & 255] ^ (c >> 8); return ~c; }
int B64(uint32_t c) { return c >= 'A' && c <= 'Z' ? (int)c - 'A' : c >= 'a' && c <= 'z' ? (int)c - 'a' + 26 : c >= '0' && c <= '9' ? (int)c - '0' + 52 : c == '+' ? 62 : c == '/' ? 63 : -1; }
// decodes whole characters up to the first that is none; returns how many it took
size_t Decode(const uint8_t* p, size_t n, size_t maxOut, Buf& out) {
    out.clear(); uint32_t acc = 0; int bits = 0; size_t i = 0;
    for (; i < n && out.size() < maxOut; ++i) { const int v = B64(p[i]); if (v < 0) break; acc = acc << 6 | (uint32_t)v; bits += 6; if (bits >= 8) { bits -= 8; out.push_back((uint8_t)(acc >> bits)); } }
    while (i < n && p[i] == '=') ++i; return i; }
bool NameChar(uint8_t c) { return c >= 0x21 && c < 0x7F && c != '"' && c != '\\' && c != '<' && c != '>' && c != '|' && c != '*' && c != '?'; }
// 0x0A, a length, and that many characters of a path: how every description starts
bool Starts(const uint8_t* p, size_t n, bool& named) {
    if (n < 6 || p[0] != 0x0A) return false;
    size_t k = p[1], at = 2; if (k >= 0x80) { if (p[2] == 0 || p[2] > 7) return false; k = (k & 0x7F) | (size_t)p[2] << 7; at = 3; }
    if (k < 1 || k > 1024 || at + k >= n) return false;
    if (!NameChar(p[at]) || !NameChar(p[at + k - 1])) return false;
    named = k > 6 && !memcmp(p + at + k - 6, ".proto", 6); const uint8_t next = p[at + k];
    if (next != 0x12 && next != 0x1A && next != 0x22 && next != 0x2A && next != 0x32 && next != 0x3A && next != 0x42 && next != 0x62 && !(named && next)) return false;
    for (size_t i = 0; i < k; ++i) if (!NameChar(p[at + i]) && p[at + i] != ' ') return false;
    return true; }

struct Scanner {
    const Buf& b; Found& r; std::vector<std::pair<uint64_t, uint64_t>> taken;                   // file ranges of what was found
    uint64_t work = 0, inflated = 0; bool full = false; const uint64_t maxWork = 0, maxInflate = 512ull << 20;
    Scanner(const Buf& x, Found& f) : b(x), r(f), maxWork((uint64_t)x.size() * 16 + (64u << 20)) {}
    bool inside(uint64_t at) const { auto i = std::upper_bound(taken.begin(), taken.end(), std::make_pair(at, ~0ull)); return i != taken.begin() && at < (--i)->second; }
    Place place(uint64_t off) const { Place p; p.off = off; p.hasVa = r.map.va(off, p.va); return p; }

    bool keep(Parsed&& q, const uint8_t* p, uint64_t off, size_t stored, const char* form, const char* sized) {
        Block k; k.at = place(off); k.size = q.used; k.stored = stored; k.form = form; k.sized = sized; k.why = q.why; k.complete = !q.damaged; k.raw.assign((const char*)p, q.used);
        if (k.complete) { k.why = Check(q.f); k.complete = k.why.empty(); }
        const bool named = q.f.name.size() > 6 && !q.f.name.compare(q.f.name.size() - 6, 6, ".proto");
        if (!k.complete && !named) return false;                                            // not even a file name: data that looks alike
        k.f = std::move(q.f); if (r.blocks.size() >= 20000) { if (!full) r.limits.push_back("more than 20000 descriptions: the rest was not read"); full = true; return false; }
        r.blocks.push_back(std::move(k)); return true; }
    bool spend(uint64_t n) { if (work > maxWork) { if (!full) r.limits.push_back("too much data that only looks like descriptions: the search stopped early"); full = true; return false; } work += n; return true; }

    void plain() {
        const uint8_t* d = b.data(); const size_t n = b.size();
        for (size_t i = 0; i + 6 < n && !full;) {
            const void* h = memchr(d + i, 0x0A, n - i); if (!h) break; i = (size_t)((const uint8_t*)h - d); bool named;
            if (!Starts(d + i, n - i, named)) { ++i; continue; }
            Parsed q = ParseFile(d + i, n - i, false); if (!spend(q.used)) break;
            const size_t used = q.used; if (q.started && keep(std::move(q), d + i, i, used, "plain", "") && r.blocks.back().complete) { taken.push_back({ i, i + used }); i += used; } else ++i; } }
    void gzip() {
        const uint8_t* d = b.data(); const size_t n = b.size(); bool stop = false;
        for (size_t i = 0; i + 18 < n && !full && !stop;) {
            const void* h = memchr(d + i, 0x1F, n - i); if (!h) break; i = (size_t)((const uint8_t*)h - d);
            if (i + 18 >= n || d[i + 1] != 0x8B || d[i + 2] != 8 || d[i + 3] & 0xE0 || inside(i)) { ++i; continue; }
            size_t p = i + 10; const uint8_t fl = d[i + 3]; if (fl & 4) p += 2 + (size_t)Rd(b, p, 2); for (int k : { 8, 16 }) if (fl & k) { while (p < n && d[p]) ++p; ++p; } if (fl & 2) p += 2;
            if (p >= n) { ++i; continue; }
            Buf out; std::string err; bool named; wa::Inflate(d + p, n - p, out, 1200, err); inflated += out.size() + 256;      // enough for the name
            if (!Starts(out.data(), out.size(), named)) { ++i; continue; }
            if (inflated > maxInflate) { r.limits.push_back("more than 512 MB of compressed data: the rest was not unpacked"); stop = true; break; }
            const bool ok = wa::Inflate(d + p, n - p, out, 32u << 20, err); inflated += out.size();
            size_t end = p; bool sum = false; const uint32_t crc = Crc(out), len = (uint32_t)out.size();                       // the stream is followed by both
            if (ok) for (size_t k = p; k + 8 <= n && k < p + out.size() + 1024; ++k) if (d[k] == (uint8_t)crc && Rd(b, k, 4) == crc && Rd(b, k + 4, 4) == len) { sum = true; end = k + 8; break; }
            Parsed q = ParseFile(out.data(), out.size(), true); if (q.started && !ok) { q.damaged = true; q.why = err; } else if (q.started && !sum) { q.damaged = true; q.why = "gzip: wrong checksum"; }
            if (q.started && keep(std::move(q), out.data(), i, end > p ? end - i : 0, "gzip", sum ? "checksum" : "")) { if (sum) { i = end; continue; } }
            ++i; } }
    void base64() {                                                                          // 0x0A and any length are "C" and one of g..v
        const uint8_t* d = b.data(); const size_t n = b.size(); Buf out;
        for (size_t i = 0; i + 12 < n && !full;) {
            const void* h = memchr(d + i, 'C', n - i); if (!h) break; i = (size_t)((const uint8_t*)h - d);
            if (i + 12 >= n || d[i + 1] < 'g' || d[i + 1] > 'v' || B64(d[i + 2]) < 0 || B64(d[i + 3]) < 0) { ++i; continue; }
            Decode(d + i, n - i, 12, out); bool named; if (out.size() < 12 || !NameChar(out[3]) || !NameChar(out[4]) || (out[1] < 0x80 && !NameChar(out[2]))) { ++i; continue; }
            Decode(d + i, n - i, 1200, out); if (!Starts(out.data(), out.size(), named) || !named) { ++i; continue; }
            const size_t took = Decode(d + i, n - i, 32u << 20, out); if (!spend(took)) break;
            const bool quoted = i && (d[i - 1] == '"' || d[i - 1] == '\'' || d[i - 1] == '`') && i + took < n && d[i + took] == d[i - 1];
            Parsed q = ParseFile(out.data(), out.size(), quoted); const size_t used = quoted ? took : std::min(took, (q.used * 4 + 2) / 3);
            if (q.started && keep(std::move(q), out.data(), i, used, "base64 text", quoted ? "length" : "") && r.blocks.back().complete) i += used; else ++i; } }

    // ---- .NET: Convert.FromBase64String(string.Concat("...", "...", ...)). Every piece is a string literal of its own, and equal
    // pieces are stored once, so their order is only in the code: a chain of ldstr with nothing but array filling between.
    struct Lits { uint64_t root, at, size; };                                                // one #US heap
    std::vector<Lits> heaps() const {
        std::vector<Lits> v; const uint8_t* d = b.data(); const size_t n = b.size();
        for (size_t i = 0; i + 32 < n && v.size() < 4096;) {
            const void* h = memchr(d + i, 'B', n - i); if (!h) break; i = (size_t)((const uint8_t*)h - d); if (i + 32 >= n || memcmp(d + i, "BSJB", 4)) { ++i; continue; }
            uint64_t p = i + 16 + Rd(b, i + 12, 4); const size_t streams = (size_t)Rd(b, p + 2, 2); p += 4;
            for (size_t k = 0; k < streams && k < 16 && p + 8 < n; ++k) { const uint64_t at = i + Rd(b, p, 4), size = Rd(b, p + 4, 4); char nm[33] = {}; size_t c = 0; while (c < 32 && p + 8 + c < n && d[p + 8 + c]) { nm[c] = (char)d[p + 8 + c]; ++c; }
                if (!strcmp(nm, "#US") && at < n && size <= n - at) v.push_back({ i, at, size }); p += 8 + ((c + 4) & ~(size_t)3); }
            i += 4; }
        return v; }
    bool literal(const Lits& h, uint32_t tok, std::string& s) {                                // base64 characters only
        uint64_t p = h.at + (tok & 0xFFFFFF); if ((tok & 0xFFFFFF) >= h.size) return false; const uint8_t* d = b.data(); uint64_t k = d[p];
        if (!(k & 0x80)) p += 1; else if (!(k & 0x40)) { k = (k & 0x3F) << 8 | Rd(b, p + 1, 1); p += 2; } else { k = (k & 0x1F) << 24 | Rd(b, p + 1, 1) << 16 | Rd(b, p + 2, 1) << 8 | Rd(b, p + 3, 1); p += 4; }
        if (k < 3 || k > h.at + h.size - std::min(p, h.at + h.size)) return false; s.clear(); k /= 2;
        for (uint64_t i = 0; i < k; ++i) { const uint8_t c = d[p + 2 * i]; if (d[p + 2 * i + 1] || (B64(c) < 0 && c != '=')) return false; s += (char)c; ++work; }
        return true; }
    size_t ldstr(size_t p) const { return p + 5 <= b.size() && b[p] == 0x72 && b[p + 4] == 0x70 ? p + 5 : 0; }
    size_t nextLdstr(size_t p) const {                                                       // over dup, ldc.i4, stelem.ref, stind.ref, ldloca, and one call (an inline array's element)
        for (int calls = 0, k = 0; k < 8 && p + 5 < b.size(); ++k) { const uint8_t c = b[p]; if (ldstr(p)) return p; if (c == 0x25 || (c >= 0x15 && c <= 0x1E) || c == 0xA2 || c == 0x51) p += 1; else if (c == 0x1F || c == 0x12) p += 2; else if (c == 0x20) p += 5; else if (c == 0xFE && b[p + 1] == 0x0D) p += 4; else if (c == 0x28 && !calls++) p += 5; else return 0; }
        return 0; }
    void dotnet() {
        const auto hs = heaps(); if (hs.empty()) return; const uint8_t* d = b.data(); const size_t n = b.size(); size_t hi = 0;
        for (size_t i = 0; i + 5 < n && !full;) {
            const void* h = memchr(d + i, 0x72, n - i); if (!h) break; i = (size_t)((const uint8_t*)h - d); if (!ldstr(i)) { ++i; continue; }
            if (!spend(0)) break;
            while (hi + 1 < hs.size() && hs[hi].root < i) ++hi;                              // compilers put the code in front of the metadata; the one before is tried too
            std::string s, x; const Lits* use = nullptr;
            for (size_t k : { hi, hi ? hi - 1 : hi }) if (literal(hs[k], (uint32_t)Rd(b, i + 1, 4), s) && s.size() > 7 && s[0] == 'C' && s[1] >= 'g' && s[1] <= 'v') { use = &hs[k]; break; }
            if (!use) { i += 1; continue; }
            Buf out; bool named; size_t p = i + 5, pieces = 1; const size_t width = s.size(); Decode((const uint8_t*)s.data(), s.size(), 1u << 20, out); if (out.size() < 6 || out[0] != 0x0A) { ++i; continue; }
            while (size_t q = nextLdstr(p)) { if (!literal(*use, (uint32_t)Rd(b, q + 1, 4), x)) break; s += x; p = q + 5; ++pieces; if (x.size() < width || x.back() == '=' || s.size() > (32u << 20)) break; }
            Decode((const uint8_t*)s.data(), s.size(), 32u << 20, out); if (!spend(s.size()) || !Starts(out.data(), out.size(), named) || !named) { ++i; continue; }
            Parsed e = ParseFile(out.data(), out.size(), true); if (e.started) keep(std::move(e), out.data(), use->at + (Rd(b, i + 1, 4) & 0xFFFFFF), s.size() * 2, pieces > 1 ? "C# base64 literals" : "C# base64 literal", "length");
            i = p; } }

    // The program often says itself how long a description is: C++ keeps the size in front of the pointer to it and the file
    // name behind, a Go slice has the length twice behind its pointer. That settles whether all of it was read.
    void sizes() {
        if (r.map.segs.empty()) return; const int P = r.map.ptr; std::unordered_map<uint64_t, std::vector<size_t>> at; uint64_t lo = ~0ull, hi = 0;
        for (size_t i = 0; i < r.blocks.size(); ++i) { auto& k = r.blocks[i]; if (k.at.hasVa && !strcmp(k.form, "plain")) { at[k.at.va].push_back(i); lo = std::min(lo, k.at.va); hi = std::max(hi, k.at.va); } } if (at.empty()) return;
        auto isName = [&](uint64_t va, const std::string& s) { uint64_t o; return r.map.off(va, o) && o < b.size() && b.size() - o > s.size() && !memcmp(b.data() + o, s.data(), s.size()) && !b[o + s.size()]; };
        for (uint64_t x = (r.map.head + 7) & ~7ull; x + 8 <= b.size(); x += (uint64_t)P) { const uint64_t v = P == 8 ? Rd(b, x, 8) : Rd(b, x, 4); if (v < lo || v > hi) continue; auto f = at.find(v); if (f == at.end()) continue;
            uint64_t slot[2] = { x, 0 }, o; int slots = 1; if (P == 8 && x >= 16 && r.map.off(Rd(b, x - 16, 8), o)) slot[slots++] = o;      // an ELF relocation: where it goes, and its value
            for (int s = 0; s < slots; ++s) { const uint64_t y = slot[s]; const uint64_t before = y >= 4 ? Rd(b, y - 4, 4) : 0, len = Rd(b, y + P, P), cap = Rd(b, y + 2 * P, P);
                for (size_t i : f->second) { auto& k = r.blocks[i]; if (*k.sized) continue; uint64_t want = 0;
                    if (before == k.size || len == k.size) { k.sized = "length"; continue; }
                    if (before && before < (64u << 20) && (isName(len, k.f.name) || (s && isName(Rd(b, x + 24, 8), k.f.name)))) want = before; else if (len && len == cap && len != v && len < (64u << 20)) want = len;
                    if (!want || want > b.size() - k.at.off) continue;
                    const std::string why = "the program says it has " + std::to_string(want) + " bytes, " + std::to_string(k.size) + " of them read as one";
                    if (want > k.size) { if (k.complete) { k.complete = false; k.why = why; } k.sized = "length"; continue; }
                    Parsed q = ParseFile(b.data() + k.at.off, (size_t)want, true); if (!q.started || q.damaged) continue;                       // it ends earlier than its bytes suggest
                    k.size = k.stored = (size_t)want; k.raw.resize((size_t)want); k.f = std::move(q.f); k.why = Check(k.f); k.complete = k.why.empty(); k.sized = "length"; } } } }
    void merge() {                                                                           // the same bytes again are one description
        std::map<std::string, size_t> seen; std::vector<Block> v; std::stable_sort(r.blocks.begin(), r.blocks.end(), [](const Block& x, const Block& y) { return x.at.off < y.at.off; });
        for (auto& k : r.blocks) { auto i = seen.find(k.raw); if (k.complete && i != seen.end()) { v[i->second].copies.push_back(k.at); continue; } if (k.complete) seen[k.raw] = v.size(); v.push_back(std::move(k)); }
        r.blocks = std::move(v); }
};
}

bool Map::va(uint64_t o, uint64_t& v) const { for (auto& s : segs) if (o >= s.off && o - s.off < s.size) { v = s.va + (o - s.off); return true; } return false; }
bool Map::off(uint64_t v, uint64_t& o) const { for (auto& s : segs) if (v >= s.va && v - s.va < s.size) { o = s.off + (v - s.va); return true; } return false; }

Map MapOf(const Buf& b) {
    Map m; const size_t n = b.size(); auto seg = [&](uint64_t off, uint64_t size, uint64_t va) { if (size && off < n) m.segs.push_back({ off, std::min<uint64_t>(size, n - off), va }); };
    if (n > 0x40 && b[0] == 'M' && b[1] == 'Z') {
        const uint64_t h = Rd(b, 0x3C, 4); if (Rd(b, h, 4) != 0x4550) return m; m.kind = "PE"; const int ns = (int)Rd(b, h + 6, 2); const bool wide = Rd(b, h + 24, 2) == 0x20B; m.ptr = wide ? 8 : 4;
        const uint64_t base = wide ? Rd(b, h + 48, 8) : Rd(b, h + 52, 4), t = h + 24 + Rd(b, h + 20, 2); for (int i = 0; i < ns && i < 96; ++i) { const uint64_t s = t + 40ull * i; seg(Rd(b, s + 20, 4), Rd(b, s + 16, 4), base + Rd(b, s + 12, 4)); }
    } else if (n > 0x40 && !memcmp(b.data(), "\x7f" "ELF", 4) && b[5] == 1) {
        m.kind = "ELF"; const bool w = b[4] == 2; m.ptr = w ? 8 : 4; const uint64_t t = w ? Rd(b, 32, 8) : Rd(b, 28, 4), es = Rd(b, w ? 54 : 42, 2), c = Rd(b, w ? 56 : 44, 2);
        m.head = t < n ? std::min<uint64_t>(t + c * es, n) : 0; for (uint64_t i = 0; i < c && i < 512 && t < n; ++i) { const uint64_t p = t + i * es; if (Rd(b, p, 4) == 1) w ? seg(Rd(b, p + 8, 8), Rd(b, p + 32, 8), Rd(b, p + 16, 8)) : seg(Rd(b, p + 4, 4), Rd(b, p + 16, 4), Rd(b, p + 8, 4)); }
    } else if (n > 0x40 && (Rd(b, 0, 4) == 0xFEEDFACF || Rd(b, 0, 4) == 0xFEEDFACE)) {
        m.kind = "Mach-O"; const bool w = b[0] == 0xCF; m.ptr = w ? 8 : 4; uint64_t p = w ? 32 : 28; const uint64_t c = Rd(b, 16, 4);
        for (uint64_t i = 0; i < c && i < 4096 && p + 8 < n; ++i) { const uint64_t k = Rd(b, p, 4), z = Rd(b, p + 4, 4); if (z < 8) break; if (k == 0x19) seg(Rd(b, p + 40, 8), Rd(b, p + 48, 8), Rd(b, p + 24, 8)); if (k == 1) seg(Rd(b, p + 32, 4), Rd(b, p + 36, 4), Rd(b, p + 24, 4)); p += z; } m.head = std::min<uint64_t>(p, n);
    }
    return m; }

Found Scan(const Buf& b) { Found r; r.map = MapOf(b); Scanner s(b, r); s.plain(); s.gzip(); s.base64(); s.dotnet(); s.sizes(); s.merge(); return r; }

} // namespace pbd
