// hermes/HbcFuncs.cpp -- function headers (small + large), exception handler tables, per-function debug offsets, names.
#include "hermes/HbcBundle.h"
namespace hbc {

static uint32_t U32(const uint8_t* p) { return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24); }

bool Bundle::Funcs(std::string& err) {
    const uint8_t* d = data.data(); funcs.resize(h.functionCount);
    for (uint32_t i = 0; i < h.functionCount; ++i) {
        const uint8_t* p = d + fhOff_ + 16 * (size_t)i; Func& f = funcs[i]; f.id = i;
        uint32_t w0 = U32(p), w1 = U32(p + 4), w2 = U32(p + 8);
        f.offset = w0 & 0x1FFFFFF; f.paramCount = w0 >> 25; f.size = w1 & 0x7FFF; f.nameId = w1 >> 15;
        f.infoOffset = w2 & 0x1FFFFFF; f.frameSize = w2 >> 25;
        f.envSize = p[12]; f.hrc = p[13]; f.hwc = p[14]; f.flags = p[15];
        uint64_t info = f.infoOffset;
        if (f.flags & 0x20) {                                  // overflowed: the small header holds the large header's offset
            f.overflowed = true; uint64_t lo = ((uint64_t)f.infoOffset << 16) | f.offset;
            if (lo + 31 > size) { err = "function " + std::to_string(i) + ": large header past end of file"; return false; }
            const uint8_t* q = d + lo;
            f.offset = U32(q); f.paramCount = U32(q + 4); f.size = U32(q + 8); f.nameId = U32(q + 12); f.infoOffset = U32(q + 16);
            f.frameSize = U32(q + 20); f.envSize = U32(q + 24); f.hrc = q[28]; f.hwc = q[29]; f.flags = q[30] | 0x20;
            info = (lo + 31 + 3) & ~(uint64_t)3;
        }
        if ((uint64_t)f.offset + f.size > size) { err = "function " + std::to_string(i) + ": bytecode past end of file"; return false; }
        if (f.hasHandler() && info + 4 <= size) {
            uint32_t n = U32(d + info); info += 4;
            if (info + (uint64_t)n * 12 <= size) for (uint32_t k = 0; k < n; ++k) f.handlers.push_back({ U32(d + info + 12 * k), U32(d + info + 12 * k + 4), U32(d + info + 12 * k + 8) });
            info += (uint64_t)n * 12; info = (info + 3) & ~(uint64_t)3;
        }
        if (f.hasDebug() && info + 12 <= size) for (int k = 0; k < 3; ++k) f.dbgOffsets[k] = U32(d + info + 4 * k);
    }
    return true;
}

std::string Bundle::FuncName(uint32_t id) const {
    if (id >= funcs.size()) return "fn" + std::to_string(id);
    const std::string& n = Str(funcs[id].nameId);
    if (n.empty()) return "fn" + std::to_string(id);
    return n;
}

} // namespace hbc
