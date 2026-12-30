// hermes/HbcLive.cpp -- backward register liveness over the block graph (bitsets; per-instruction live-after sets).
#include "hermes/HbcCfgInt.h"
namespace hbc {

void ComputeLiveness(const Func& f, Body& B) {
    int nb = (int)B.blockStart.size(), n = (int)B.ins.size(); B.words = (B.nregs + 31) / 32;
    std::vector<std::vector<uint32_t>> in(nb, std::vector<uint32_t>(B.words, 0)), out = in;
    std::vector<uint32_t> rd, wr;
    bool changed = true; int rounds = 0;
    while (changed && rounds++ < 64) {
        changed = false;
        for (int bl = nb - 1; bl >= 0; --bl) {
            std::vector<uint32_t> o(B.words, 0); for (int s : B.succ[bl]) for (uint32_t w = 0; w < B.words; ++w) o[w] |= in[s][w];
            std::vector<uint32_t> live = o;
            for (int i = B.blockEnd[bl] - 1; i >= B.blockStart[bl]; --i) {
                rd.clear(); wr.clear(); Roles(f, B.ins[i], rd, wr);
                if (PureDrop(B.ins[i]) && !wr.empty() && wr[0] < B.nregs && !(live[wr[0] >> 5] >> (wr[0] & 31) & 1)) continue;   // dead pure definition: reads nothing
                for (uint32_t r : wr) if (r < B.nregs) live[r >> 5] &= ~(1u << (r & 31));
                for (uint32_t r : rd) if (r < B.nregs) live[r >> 5] |= 1u << (r & 31);
            }
            if (o != out[bl]) { out[bl] = o; changed = true; }
            if (live != in[bl]) { in[bl] = live; changed = true; }
        }
    }
    B.liveAfter.assign(n, {});
    for (int bl = 0; bl < nb; ++bl) {
        std::vector<uint32_t> live = out[bl];
        for (int i = B.blockEnd[bl] - 1; i >= B.blockStart[bl]; --i) {
            B.liveAfter[i] = live; rd.clear(); wr.clear(); Roles(f, B.ins[i], rd, wr);
            if (PureDrop(B.ins[i]) && !wr.empty() && wr[0] < B.nregs && !(live[wr[0] >> 5] >> (wr[0] & 31) & 1)) continue;
            for (uint32_t r : wr) if (r < B.nregs) live[r >> 5] &= ~(1u << (r & 31));
            for (uint32_t r : rd) if (r < B.nregs) live[r >> 5] |= 1u << (r & 31);
        }
    }
}

} // namespace hbc
