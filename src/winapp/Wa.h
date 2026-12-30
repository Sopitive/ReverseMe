#pragma once
// winapp/Wa.h -- small shared helpers of the Windows app-stack readers (docs/WINAPP.md): inventory, reg,
// winmd, com, appx, token. Plain std C++ so the Windows cross-build compiles it unchanged.
#include <algorithm>
#include <cstdint>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace wa {

inline std::string Lower(std::string s) { for (auto& c : s) if (c >= 'A' && c <= 'Z') c = (char)(c + 32); return s; }
inline bool IEq(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) { char x = a[i], y = b[i]; if (x >= 'A' && x <= 'Z') x += 32; if (y >= 'A' && y <= 'Z') y += 32; if (x != y) return false; }
    return true;
}
inline bool IContains(const std::string& hay, const std::string& needle) { return Lower(hay).find(Lower(needle)) != std::string::npos; }
inline bool StartsWith(const std::string& s, const std::string& p) { return s.size() >= p.size() && s.compare(0, p.size(), p) == 0; }
inline bool IStarts(const std::string& s, const std::string& p) { return s.size() >= p.size() && IEq(s.substr(0, p.size()), p); }
inline bool IEnds(const std::string& s, const std::string& p) { return s.size() >= p.size() && IEq(s.substr(s.size() - p.size()), p); }
inline std::string Trim(const std::string& s) {
    size_t a = 0, b = s.size(); while (a < b && (unsigned char)s[a] <= ' ') ++a; while (b > a && (unsigned char)s[b - 1] <= ' ') --b; return s.substr(a, b - a);
}
inline std::vector<std::string> Split(const std::string& s, char sep) {
    std::vector<std::string> r; size_t p = 0;
    for (;;) { size_t q = s.find(sep, p); r.push_back(s.substr(p, q == std::string::npos ? std::string::npos : q - p)); if (q == std::string::npos) break; p = q + 1; }
    return r;
}
inline std::string Join(const std::vector<std::string>& v, const char* sep) {
    std::string r; for (size_t i = 0; i < v.size(); ++i) { if (i) r += sep; r += v[i]; } return r;
}
inline std::string Fmt(const char* f, ...) __attribute__((format(printf, 1, 2)));
inline std::string Fmt(const char* f, ...) {
    char buf[1024]; va_list ap; va_start(ap, f); vsnprintf(buf, sizeof buf, f, ap); va_end(ap); return buf;
}
inline std::string Hex(uint64_t v) { return Fmt("0x%llX", (unsigned long long)v); }

// UTF-16LE (n code units) -> UTF-8; lone surrogates become U+FFFD.
inline std::string Utf16To8(const uint8_t* p, size_t units) {
    std::string o;
    for (size_t i = 0; i < units; ++i) {
        uint32_t c = p[2 * i] | (p[2 * i + 1] << 8);
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < units) { uint32_t d = p[2 * i + 2] | (p[2 * i + 3] << 8);
            if (d >= 0xDC00 && d < 0xE000) { c = 0x10000 + ((c - 0xD800) << 10) + (d - 0xDC00); ++i; } else c = 0xFFFD; }
        else if (c >= 0xD800 && c < 0xE000) c = 0xFFFD;
        if (c < 0x80) o += (char)c;
        else if (c < 0x800) { o += (char)(0xC0 | (c >> 6)); o += (char)(0x80 | (c & 63)); }
        else if (c < 0x10000) { o += (char)(0xE0 | (c >> 12)); o += (char)(0x80 | ((c >> 6) & 63)); o += (char)(0x80 | (c & 63)); }
        else { o += (char)(0xF0 | (c >> 18)); o += (char)(0x80 | ((c >> 12) & 63)); o += (char)(0x80 | ((c >> 6) & 63)); o += (char)(0x80 | (c & 63)); }
    }
    return o;
}
inline std::string Latin1To8(const uint8_t* p, size_t n) {
    std::string o; for (size_t i = 0; i < n; ++i) { unsigned c = p[i]; if (c < 0x80) o += (char)c; else { o += (char)(0xC0 | (c >> 6)); o += (char)(0x80 | (c & 63)); } } return o;
}
inline uint16_t R16(const uint8_t* p) { return (uint16_t)(p[0] | (p[1] << 8)); }
inline uint32_t R32(const uint8_t* p) { return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24); }
inline uint64_t R64(const uint8_t* p) { return R32(p) | ((uint64_t)R32(p + 4) << 32); }

// FILETIME (100 ns since 1601) -> "YYYY-MM-DD HH:MM:SS" UTC; "" for 0.
inline std::string FileTimeStr(uint64_t ft) {
    if (!ft) return "";
    int64_t s = (int64_t)(ft / 10000000ULL) - 11644473600LL; int64_t days = s / 86400, rem = s % 86400; if (rem < 0) { rem += 86400; --days; }
    int64_t z = days + 719468, era = (z >= 0 ? z : z - 146096) / 146097; int64_t doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365, y = yoe + era * 400, doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153, d = doy - (153 * mp + 2) / 5 + 1, m = mp < 10 ? mp + 3 : mp - 9; if (m <= 2) ++y;
    return Fmt("%04lld-%02lld-%02lld %02lld:%02lld:%02lld", (long long)y, (long long)m, (long long)d, (long long)(rem / 3600), (long long)(rem / 60 % 60), (long long)(rem % 60));
}

} // namespace wa
