#include "PpcDiscover.h"
#include <algorithm>

namespace ppc {
namespace disc {

Extent ExtentFrom(const Image& im, uint32_t s, uint32_t limit, const std::set<uint32_t>& starts) {
    Extent x;
    uint32_t base = (uint32_t)im.base, pos = s, maxFwd = s, skipTo = 0;
    while (pos < limit) {
        Insn in;
        if (!Fetch(im, pos, in) || !in.valid()) { x.bad = true; return x; }
        uint32_t tgt = 0, tr = 0;
        bool direct = BranchTarget(in, &tgt) && tgt >= base;
        if (direct) tr = tgt - base;
        bool term = false;
        if (IsReturn(in)) term = true;
        else if (in.opc == OPC_bcctrx && !in.lk && IsUncondBranch(in)) {
            term = true;
            JumpTable jt;
            if (RecoverJumpTable(im, s, pos, limit, jt)) {
                for (uint32_t t : jt.targets) maxFwd = std::max(maxFwd, t);
                if (jt.table == pos + 4) skipTo = jt.table + 4 * (uint32_t)jt.targets.size();   // inline table: data, not code
            }
        }
        else if (in.opc == OPC_bx && !in.lk && direct) {
            bool internal = tr > pos && tr < limit && !starts.count(tr);
            if (internal) maxFwd = std::max(maxFwd, tr); else term = true;
        } else if (in.opc == OPC_bcx && !in.lk && direct && tr > pos && tr <= limit) maxFwd = std::max(maxFwd, tr);
        pos += 4;
        if (skipTo) { if (skipTo > pos) pos = skipTo; skipTo = 0; if (term) term = false; }
        if (term && pos > maxFwd) {
            // an unreferenced lone `blr` right behind a tail branch is the function's own (dead) return
            if ((in.opc == OPC_bx || in.opc == OPC_bcctrx) && pos < limit && !starts.count(pos)) {
                Insn nx;
                if (Fetch(im, pos, nx) && IsReturn(nx)) pos += 4;
            }
            x.end = pos; x.terminated = true; return x;
        }
    }
    x.end = pos;
    return x;
}

}  // namespace disc
}  // namespace ppc
