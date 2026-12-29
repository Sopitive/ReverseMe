// instr/Target2.cpp — Target: backtraces, exports, pattern scans and the static lookups.
#include "instr/Target.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>

namespace instr {

// A return address: the bytes before it end a call instruction (E8 rel32, FF /2 in its
// 2/3/6/7-byte forms).
static bool AfterCall(Target& t, uint64_t ra) {
    uint8_t b[8]; if (!t.read(ra - 8, b, 8)) return false;
    if (b[3] == 0xE8) return true;                           // call rel32 (5 bytes: b[3..7])
    for (int k : { 2, 3, 6, 7 }) { uint8_t op = b[8 - k], rm = b[8 - k + 1]; if (op == 0xFF && ((rm >> 3) & 7) == 2) return true; }
    return false;
}

std::vector<uint64_t> Target::backtrace(uint64_t rsp, uint64_t rbp, bool accurate, size_t max) {
    std::vector<uint64_t> out;
    if (accurate && rbp) {
        uint64_t bp = rbp, prev = 0;
        while (out.size() < max && bp > prev && (bp & 7) == 0) {
            uint64_t fr[2]; if (!read(bp, fr, 16)) break;
            if (!isCode(fr[1])) break;
            out.push_back(fr[1]); prev = bp; bp = fr[0];
        }
        if (out.size() >= 2) return out;
        out.clear();
    }
    uint8_t buf[4096]; size_t n = sizeof buf;
    while (n >= 64 && !read(rsp, buf, n)) n /= 2;
    for (size_t o = 0; o + 8 <= n && out.size() < max; o += 8) {
        uint64_t v; memcpy(&v, buf + o, 8);
        if (isCode(v) && AfterCall(*this, v)) out.push_back(v);
    }
    return out;
}

std::vector<ExportInfo> Target::exports(Module& m) {
    std::vector<ExportInfo> out;
    uint8_t dos[0x40]; if (!read(m.base, dos, sizeof dos) || dos[0] != 'M') return out;
    uint32_t nt; memcpy(&nt, dos + 0x3C, 4);
    uint8_t oh[0x78]; if (!read(m.base + nt + 24, oh, sizeof oh)) return out;
    uint16_t magic; memcpy(&magic, oh, 2);
    size_t dd = magic == 0x20B ? 112 : 96; if (dd + 8 > sizeof oh) return out;
    uint32_t erva, esz; memcpy(&erva, oh + dd, 4); memcpy(&esz, oh + dd + 4, 4);
    if (!erva || !esz) return out;
    uint32_t h[10]; if (!read(m.base + erva, h, sizeof h)) return out;
    uint32_t nFn = h[5], nNames = h[6], aFn = h[7], aNames = h[8], aOrds = h[9];
    if (nFn > 0x10000 || nNames > 0x10000) return out;
    std::vector<uint32_t> fns(nFn), names(nNames); std::vector<uint16_t> ords(nNames);
    if (nFn && !read(m.base + aFn, fns.data(), nFn * 4)) return out;
    if (nNames && (!read(m.base + aNames, names.data(), nNames * 4) || !read(m.base + aOrds, ords.data(), nNames * 2))) return out;
    for (uint32_t i = 0; i < nNames; ++i) {
        char nm[256] = {}; size_t got = sizeof nm - 1;
        while (got && !read(m.base + names[i], nm, got)) got /= 2;
        if (ords[i] >= nFn || !fns[ords[i]]) continue;
        ExportInfo e; e.name = nm; e.address = m.base + fns[ords[i]];
        e.isFunction = isCode(e.address); out.push_back(std::move(e));
    }
    return out;
}

// "48 8b ?? 05", nibble wildcards "4?" / "?5"
static bool ParsePattern(const std::string& p, std::vector<uint8_t>& val, std::vector<uint8_t>& mask, std::string& err) {
    size_t i = 0;
    auto nib = [&](char c, int& v) { if (c == '?') { v = 0; return 0; } if (!isxdigit((unsigned char)c)) return -1; v = isdigit((unsigned char)c) ? c - '0' : (tolower(c) - 'a' + 10); return 1; };
    while (i < p.size()) {
        if (isspace((unsigned char)p[i])) { ++i; continue; }
        if (p[i] == ':') break;
        if (i + 1 >= p.size() || isspace((unsigned char)p[i + 1])) { err = "pattern: a byte needs two characters near '" + p.substr(i, 2) + "'"; return false; }
        int hi, lo; int a = nib(p[i], hi), b = nib(p[i + 1], lo);
        if (a < 0 || b < 0) { err = "pattern: bad byte '" + p.substr(i, 2) + "'"; return false; }
        val.push_back((uint8_t)(hi << 4 | lo)); mask.push_back((uint8_t)((a ? 0xF0 : 0) | (b ? 0x0F : 0)));
        i += 2;
    }
    if (val.empty()) { err = "pattern: empty"; return false; }
    return true;
}

bool Target::scan(uint64_t addr, uint64_t size, const std::string& pattern, std::vector<uint64_t>& hits,
                  size_t& patLen, std::string& err, size_t limit) {
    std::vector<uint8_t> val, mask;
    if (!ParsePattern(pattern, val, mask, err)) return false;
    patLen = val.size();
    const size_t chunk = 1 << 16; std::vector<uint8_t> buf(chunk + patLen);
    for (uint64_t off = 0; off < size && hits.size() < limit; off += chunk) {
        size_t want = (size_t)std::min<uint64_t>(chunk + patLen - 1, size - off);
        size_t got = want;
        while (got >= patLen && !read(addr + off, buf.data(), got)) got = got > 4096 ? got / 2 : 0;   // unmapped tail: shrink
        if (got < patLen) continue;
        for (size_t i = 0; i + patLen <= got && i < chunk; ++i) {
            size_t k = 0; while (k < patLen && ((buf[i + k] ^ val[k]) & mask[k]) == 0) ++k;
            if (k == patLen) { hits.push_back(addr + off + i); if (hits.size() >= limit) break; }
        }
    }
    return true;
}

} // namespace instr
