// hermes/HbcLit.cpp -- literal buffers: runs of same-typed values behind a 1-2 byte tag (0 ttt llll | 1 ttt llll llllllll).
#include "hermes/HbcBundle.h"
#include <cmath>
#include <cstdio>
#include <cstring>
namespace hbc {

static std::vector<Lit> DecodeLits(const uint8_t* p, size_t avail, uint32_t count) {
    std::vector<Lit> out; size_t i = 0;
    while (out.size() < count && i < avail) {
        uint8_t b = p[i++]; uint32_t n = b & 0xF; uint8_t t = b & 0x70;
        if (b & 0x80) { if (i >= avail) break; n = (n << 8) | p[i++]; }
        for (uint32_t k = 0; k < n && out.size() < count; ++k) {
            Lit l;
            switch (t >> 4) {
                case 0: l.kind = Lit::Null; break;
                case 1: l.kind = Lit::True; break;
                case 2: l.kind = Lit::False; break;
                case 3: if (i + 8 > avail) return out; l.kind = Lit::Num; memcpy(&l.num, p + i, 8); i += 8; break;
                case 4: if (i + 4 > avail) return out; l.kind = Lit::Str; l.str = p[i] | (p[i + 1] << 8) | (p[i + 2] << 16) | ((uint32_t)p[i + 3] << 24); i += 4; break;
                case 5: if (i + 2 > avail) return out; l.kind = Lit::Str; l.str = p[i] | (p[i + 1] << 8); i += 2; break;
                case 6: if (i + 1 > avail) return out; l.kind = Lit::Str; l.str = p[i]; i += 1; break;
                default: if (i + 4 > avail) return out; l.kind = Lit::Int; l.ival = (int32_t)(p[i] | (p[i + 1] << 8) | (p[i + 2] << 16) | ((uint32_t)p[i + 3] << 24)); i += 4; break;
            }
            out.push_back(l);
        }
    }
    return out;
}

std::vector<Lit> Bundle::ArrayLit(uint32_t off, uint32_t count) const {
    if (off >= h.arrayBufferSize) return {};
    return DecodeLits(data.data() + arrayBufOff + off, h.arrayBufferSize - off, count);
}

std::vector<std::pair<Lit, Lit>> Bundle::ObjLit(uint32_t keyOff, uint32_t valOff, uint32_t count) const {
    std::vector<std::pair<Lit, Lit>> r; if (keyOff >= h.objKeyBufferSize || valOff >= h.objValueBufferSize) return r;
    auto k = DecodeLits(data.data() + objKeyOff + keyOff, h.objKeyBufferSize - keyOff, count);
    auto v = DecodeLits(data.data() + objValOff + valOff, h.objValueBufferSize - valOff, count);
    for (size_t i = 0; i < k.size() && i < v.size(); ++i) r.push_back({ k[i], v[i] });
    return r;
}

std::string Bundle::LitText(const Lit& l) const {
    char b[48];
    switch (l.kind) {
        case Lit::Null: return "null"; case Lit::True: return "true"; case Lit::False: return "false";
        case Lit::Int: snprintf(b, sizeof b, "%lld", (long long)l.ival); return b;
        case Lit::Num: if (l.num == std::floor(l.num) && std::fabs(l.num) < 1e15) snprintf(b, sizeof b, "%.0f", l.num); else snprintf(b, sizeof b, "%.17g", l.num); return b;
        case Lit::Str: { std::string s = "\""; for (char c : Str(l.str)) { if (c == '"' || c == '\\') s += '\\'; if (c == '\n') s += "\\n"; else s += c; } return s + "\""; }
    }
    return "?";
}

} // namespace hbc
