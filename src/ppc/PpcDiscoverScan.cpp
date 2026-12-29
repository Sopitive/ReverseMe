#include "PpcDiscover.h"

namespace ppc {
namespace disc {

std::vector<Span> ExecSpans(const Image& im) {
    std::vector<Span> v;
    for (auto& s : im.secs) {
        if (!s.exec()) continue;
        uint32_t len = s.rawsize < s.vsize || !s.vsize ? s.rawsize : s.vsize;
        const uint8_t* p = im.at(s.va, 4);
        if (!len || !p) continue;
        Span sp; sp.b = s.va; sp.e = s.va + (len & ~3u); sp.p = p;
        v.push_back(sp);
    }
    return v;
}

std::vector<RawBr> ScanBranches(const Image& im, const std::vector<Span>& spans) {
    std::vector<RawBr> out;
    for (auto& sp : spans) {
        for (uint32_t r = sp.b; r < sp.e; r += 4) {
            uint32_t w = Be32(sp.p + (r - sp.b));
            uint32_t op = w >> 26;
            if (op != 18 && op != 16) continue;
            Insn in = Decode(w, im.va(r));
            uint32_t t;
            if (!BranchTarget(in, &t)) continue;
            RawBr b; b.site = r; b.lk = in.lk; b.cond = in.opc == OPC_bcx;
            if (t < im.base) continue;
            b.target = t - (uint32_t)im.base;
            out.push_back(b);
        }
    }
    return out;
}

void FindThunks(const Image& im, const std::vector<Span>& spans, std::vector<Thunk>& out) {
    for (auto& sp : spans) {
        for (uint32_t r = sp.b; r + 16 <= sp.e; r += 4) {
            const uint8_t* p = sp.p + (r - sp.b);
            if (Be32(p + 8) != 0x7D6903A6 || Be32(p + 12) != 0x4E800420) continue;
            uint32_t w0 = Be32(p), w1 = Be32(p + 4);
            if ((w0 >> 24) != 1 || (w1 >> 24) != 2) continue;
            Thunk t; t.rva = r; t.ordinal = w0 & 0xFFFF; t.flags = w0 >> 16 & 0xFF;
            out.push_back(t);
            r += 12;
        }
    }
}

}  // namespace disc
}  // namespace ppc
