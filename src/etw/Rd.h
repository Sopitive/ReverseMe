#pragma once
// etw/Rd.h -- a bounds-checked little-endian reader over a byte range (every read outside it yields 0 and sets `bad`).
#include <cstdint>
#include <cstring>
#include <string>

namespace etw {

struct Rd {
    const uint8_t* d; size_t n; mutable bool bad = false;
    Rd(const uint8_t* p, size_t sz) : d(p), n(sz) {}
    bool ok(uint64_t o, uint64_t len) const { return o <= n && len <= n - o; }
    uint8_t u8(uint64_t o) const { if (!ok(o, 1)) { bad = true; return 0; } return d[o]; }
    uint16_t u16(uint64_t o) const { if (!ok(o, 2)) { bad = true; return 0; } return (uint16_t)(d[o] | d[o + 1] << 8); }
    uint32_t u32(uint64_t o) const { return (uint32_t)u16(o) | (uint32_t)u16(o + 2) << 16; }
    uint64_t u64(uint64_t o) const { return (uint64_t)u32(o) | (uint64_t)u32(o + 4) << 32; }
    bool sig(uint64_t o, const char* s) const { return ok(o, 4) && !memcmp(d + o, s, 4); }
    // UTF-16LE -> UTF-8 of `chars` code units (stops at a NUL)
    std::string wstr(uint64_t o, size_t chars) const {
        std::string r;
        for (size_t i = 0; i < chars && ok(o + i * 2, 2); ++i) {
            uint32_t c = u16(o + i * 2); if (!c) break;
            if (c >= 0xD800 && c < 0xDC00 && ok(o + i * 2 + 2, 2)) { uint32_t l = u16(o + i * 2 + 2);
                if (l >= 0xDC00 && l < 0xE000) { c = 0x10000 + ((c - 0xD800) << 10) + (l - 0xDC00); ++i; } }
            if (c < 0x80) r += (char)c;
            else if (c < 0x800) { r += (char)(0xC0 | c >> 6); r += (char)(0x80 | (c & 63)); }
            else if (c < 0x10000) { r += (char)(0xE0 | c >> 12); r += (char)(0x80 | ((c >> 6) & 63)); r += (char)(0x80 | (c & 63)); }
            else { r += (char)(0xF0 | c >> 18); r += (char)(0x80 | ((c >> 12) & 63)); r += (char)(0x80 | ((c >> 6) & 63)); r += (char)(0x80 | (c & 63)); }
        }
        return r;
    }
    // a manifest string: u32 byte length (counting the length field) then UTF-16; falls back to a bare NUL-terminated string
    std::string mstr(uint64_t o) const {
        if (!ok(o, 4)) return "";
        uint32_t len = u32(o);
        if (len >= 4 && len < 0x10000 && !(len & 1) && ok(o, len)) return wstr(o + 4, (len - 4) / 2);
        return wstr(o, 4096);
    }
};

} // namespace etw
