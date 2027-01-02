// delphi/Image.cpp -- the file as it is in memory, with every read checked.
#include "Delphi.h"
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>

namespace delphi {

const Section* Image::sec(uint64_t va) const {
    auto i = std::upper_bound(secs.begin(), secs.end(), va, [](uint64_t v, const Section& s) { return v < s.va; });
    if (i == secs.begin()) return nullptr;
    --i; return va - i->va < i->size ? &*i : nullptr;
}
const uint8_t* Image::at(uint64_t va, uint64_t n) const {
    auto s = sec(va); if (!s) return nullptr;
    uint64_t o = va - s->va; return o < s->rawSize && n <= s->rawSize - o ? &b[s->raw + o] : nullptr;
}
bool Image::name(uint64_t va, std::string& s, uint64_t* end) const {
    auto p = at(va, 1); if (!p || !*p || !(p = at(va, 1 + (uint64_t)*p))) return false;
    int n = *p++; unsigned char f = p[0]; if (!isalpha(f) && f != '_' && f != '.' && f != ':' && f != '&' && f != '<' && f != '@' && f != '$' && f < 0x80) return false;
    for (int i = 0; i < n; ++i) if (p[i] < 0x20 || p[i] == 0x7f) return false;
    s.assign((const char*)p, n); if (end) *end = va + 1 + n; return true;
}

bool Image::load(const std::string& path, std::string& err) {
    std::error_code ec; auto size = std::filesystem::file_size(std::filesystem::path(path), ec); std::ifstream f(std::filesystem::path(path), std::ios::binary);
    if (ec || !f) { err = "cannot read " + path; return false; }
    if (size > 0x7fffffff) { err = path + " is larger than 2 GB, no program of this kind is"; return false; }
    b.resize((size_t)size); f.read((char*)b.data(), (std::streamsize)size); if ((uint64_t)f.gcount() != size) { err = "cannot read all of " + path; return false; }
    if (!parse(err)) { err = path + " " + err; return false; }
    return true;
}
bool Image::parse(std::string& err) {
    secs.clear(); imports.clear();
    if (!(b.size() > 64 && !memcmp(b.data(), "\x7f" "ELF", 4) ? parseElf(err) : parsePe(err))) return false;
    std::sort(secs.begin(), secs.end(), [](auto& x, auto& y) { return x.va < y.va; });
    for (size_t i = 1; i < secs.size(); ++i) if (secs[i].va - secs[i - 1].va < secs[i - 1].size) {             // damaged: the later one wins, as the loader would map it
        secs[i - 1].size = secs[i].va - secs[i - 1].va; secs[i - 1].rawSize = std::min(secs[i - 1].rawSize, secs[i - 1].size); }
    return true;
}

bool Image::parsePe(std::string& err) {
    auto R = [&](uint64_t o, int n) { return o <= b.size() && (uint64_t)n <= b.size() - o ? rd(&b[o], n) : 0; };
    uint64_t h = R(0x3c, 4); if (R(0, 2) != 0x5a4d || R(h, 4) != 0x4550) { err = "is not a Windows or Linux program"; return false; }
    machine = (uint16_t)R(h + 4, 2); unsigned n = (unsigned)R(h + 6, 2); uint64_t o = h + 24; const uint64_t magic = R(o, 2);
    if (magic != 0x20b && magic != 0x10b) { err = "has a damaged header"; return false; }
    if (n > 96) { err = "has " + std::to_string(n) + " sections; Windows loads at most 96"; return false; }
    P = magic == 0x20b ? 8 : 4; base = P == 8 ? R(o + 24, 8) : R(o + 28, 4); const uint64_t dirs = o + (P == 8 ? 112 : 96), nd = R(dirs - 4, 4);
    if (base > 0x7fffffffffffull) { err = "has a damaged header"; return false; }
    for (uint64_t s = o + R(h + 20, 2); n-- > 0 && s + 40 <= b.size(); s += 40) {
        Section x; uint64_t vs = R(s + 8, 4), rs = R(s + 16, 4); x.va = base + R(s + 12, 4); x.size = std::max(vs, rs); x.raw = R(s + 20, 4); x.rawSize = vs ? std::min(rs, vs) : rs;
        x.rawSize = x.raw >= b.size() ? 0 : std::min<uint64_t>(x.rawSize, b.size() - x.raw); x.exec = R(s + 36, 4) & 0x20000000; if (x.size) secs.push_back(x); }
    std::sort(secs.begin(), secs.end(), [](auto& x, auto& y) { return x.va < y.va; });
    if (nd > 2) { rsrc = (uint32_t)R(dirs + 16, 4); rsrcSize = (uint32_t)R(dirs + 20, 4); }
    if (nd > 1) readImports((uint32_t)R(dirs + 8, 4));
    return true;
}

// Only needed where a program uses Delphi's run-time packages: a parent class is then an import.
void Image::readImports(uint32_t rva) {
    if (!rva) return; size_t total = 0;
    for (uint64_t d = base + rva; total < 200000 && at(d, 20) && num(d + 12, 4); d += 20) {
        uint64_t look = num(d, 4), slot = num(d + 16, 4); if (!look) look = slot;
        for (look += base, slot += base; total < 200000; look += P, slot += P, ++total) {
            uint64_t v = word(look); if (!v) break; if (v >> (P * 8 - 1)) { imports[slot] = "#" + std::to_string(v & 0xffff); continue; }
            std::string s; for (uint64_t q = base + v + 2; s.size() < 512; ++q) { auto c = at(q, 1); if (!c || !*c) break; s += (char)*c; } imports[slot] = s; } }
}

bool Image::parseElf(std::string& err) {
    if (b[5] != 1 || (b[4] != 1 && b[4] != 2)) { err = "is not a little-endian ELF program"; return false; }
    pe = false; P = b[4] == 2 ? 8 : 4; const bool w = P == 8; auto R = [&](uint64_t o, int n) { return o <= b.size() && (uint64_t)n <= b.size() - o ? rd(&b[o], n) : 0; };
    machine = (uint16_t)R(18, 2); if (R(16, 2) != 2) { err = "is a position-independent Linux program; its pointers are only filled in when it is loaded, and that form is not read"; return false; }
    uint64_t ph = R(w ? 32 : 28, P), es = R(w ? 54 : 42, 2), n = R(w ? 56 : 44, 2); if (es < (w ? 56u : 32u) || n > 256) { err = "has a damaged header"; return false; }
    for (uint64_t i = 0; i < n; ++i) { uint64_t q = ph + i * es; if (R(q, 4) != 1) continue; Section x; x.raw = R(q + (w ? 8 : 4), P); x.va = R(q + (w ? 16 : 8), P); x.rawSize = R(q + (w ? 32 : 16), P); x.size = R(q + (w ? 40 : 20), P);
        x.exec = R(q + (w ? 4 : 24), 4) & 1; if (x.raw >= b.size()) x.rawSize = 0; else x.rawSize = std::min<uint64_t>({ x.rawSize, b.size() - x.raw, x.size }); if (x.size && x.va < 1ull << 48 && x.size < 1ull << 32) secs.push_back(x); }
    for (auto& s : secs) if (!base || s.va < base) base = s.va & ~0xfffull;
    return true;
}

} // namespace delphi
