#include "PpcAnalysis.h"
#include "PpcConst.h"

namespace ppc {

bool RecoverJumpTable(const Image& im, uint32_t lo, uint32_t bctr, uint32_t hi, JumpTable& out) {
    Insn in;
    if (!Fetch(im, bctr, in) || in.opc != OPC_bcctrx || in.lk || !IsUncondBranch(in)) return false;
    // mtctr rX shortly before
    int ctrReg = -1; uint32_t p = bctr;
    for (int n = 0; n < 8 && p >= lo + 4; n++) {
        p -= 4;
        if (!Fetch(im, p, in)) return false;
        if (in.opc == OPC_mtspr && in.ops[0].reg == 9) { ctrReg = in.ops[1].reg; break; }
        if (in.cls == IC::Branch) return false;
    }
    if (ctrReg < 0) return false;
    // lwzx rX, ra, rb
    int baseReg = -1, idxReg = -1; uint32_t lwzxAt = 0;
    for (int n = 0; n < 8 && p >= lo + 4; n++) {
        p -= 4;
        if (!Fetch(im, p, in)) return false;
        if (in.opc == OPC_lwzx && in.ops[0].reg == ctrReg && in.ops[1].k == OK::MemX) {
            baseReg = in.ops[1].base == 0xFF ? 0 : in.ops[1].base; idxReg = in.ops[1].idx; lwzxAt = p; break;
        }
        if (GprDefs(in) >> ctrReg & 1) return false;
        if (in.cls == IC::Branch) return false;
    }
    if (!lwzxAt) return false;
    // straight-line constant simulation over the preceding window
    uint32_t start = lwzxAt > lo + 4 * 48 ? lwzxAt - 4 * 48 : lo;
    ConstRegs cr; uint32_t cmpN = 0; bool haveCmp = false;
    for (uint32_t q = start; q < lwzxAt; q += 4) {
        if (!Fetch(im, q, in)) return false;
        if ((in.opc == OPC_cmpli || in.opc == OPC_cmpi) && in.ops[3].imm >= 0) { cmpN = (uint32_t)in.ops[3].imm; haveCmp = true; }
        if (in.opc == OPC_bcx || in.opc == OPC_bx) { if (in.lk) cr.kill(CallClobbers()); continue; }
        cr.step(in);
    }
    uint32_t tab = 0; bool ok = false;
    for (int r : {baseReg, idxReg}) if (r > 0 && cr.known[r]) {
        uint32_t v = cr.val[r], rv;
        if (im.rvaOfVa(v, rv) && !(rv & 3) && im.at(rv, 4)) { tab = rv; ok = true; break; }
    }
    if (!ok) return false;
    uint32_t maxN = haveCmp ? std::min<uint32_t>(cmpN + 1, 4096) : 512;
    out = JumpTable(); out.jmp = bctr; out.table = tab; out.fn = lo;
    for (uint32_t i = 0; i < maxN; i++) {
        uint32_t v, rv;
        if (!im.u32(tab + i * 4, v) || !im.rvaOfVa(v, rv) || (rv & 3) || !im.isExec(rv) || rv < lo || rv >= hi) {
            if (haveCmp) return false;
            break;
        }
        out.targets.push_back(rv);
    }
    return out.targets.size() >= (haveCmp ? 1u : 2u);
}

}  // namespace ppc
