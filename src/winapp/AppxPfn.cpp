// winapp/AppxPfn.cpp -- the documented package-family publisher id: 13 characters of SHA-256(UTF-16LE publisher).
#include "winapp/AppxRead.h"
#include "sha256.h"

namespace wa {

std::string PublisherId(const std::string& publisher) {
    std::string u16;                                           // UTF-8 -> UTF-16LE (BMP and surrogate pairs)
    for (size_t i = 0; i < publisher.size();) {
        unsigned char c = publisher[i]; uint32_t cp; int n;
        if (c < 0x80) { cp = c; n = 1; } else if ((c >> 5) == 6) { cp = c & 31; n = 2; } else if ((c >> 4) == 14) { cp = c & 15; n = 3; } else { cp = c & 7; n = 4; }
        for (int k = 1; k < n && i + k < publisher.size(); ++k) cp = (cp << 6) | (publisher[i + k] & 63);
        i += n;
        auto put = [&](uint32_t u) { u16 += (char)(u & 255); u16 += (char)(u >> 8); };
        if (cp >= 0x10000) { cp -= 0x10000; put(0xD800 + (cp >> 10)); put(0xDC00 + (cp & 0x3FF)); } else put(cp);
    }
    rm_sha256_ctx c; rm_sha256_init(&c); rm_sha256_update(&c, u16.data(), u16.size()); uint8_t h[32]; rm_sha256_final(&c, h);
    static const char al[] = "0123456789abcdefghjkmnpqrstvwxyz";
    uint64_t v = 0; for (int i = 0; i < 8; ++i) v = (v << 8) | h[i];
    std::string r; for (int i = 0; i < 13; ++i) r += al[i < 12 ? (v >> (59 - 5 * i)) & 31 : (v << 1) & 31];   // 64 bits + one pad bit
    return r;
}

} // namespace wa
