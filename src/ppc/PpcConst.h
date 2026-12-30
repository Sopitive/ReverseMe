#pragma once
// ppc/PpcConst.h -- tiny straight-line constant tracker (lis/addi/ori address formation, li, mr).
#include "Ppc.h"

namespace ppc {

struct ConstRegs {
    bool known[32] = {};
    uint32_t val[32] = {};
    void clear() { for (int i = 0; i < 32; i++) known[i] = false; }
    void set(unsigned r, uint32_t v) { if (r < 32) { known[r] = true; val[r] = v; } }
    void kill(uint32_t mask) { for (int i = 0; i < 32; i++) if (mask >> i & 1) known[i] = false; }
    // Apply one instruction (straight-line): updates known registers.  Returns true if it defined a constant.
    bool step(const Insn& i);
};

inline bool ConstRegs::step(const Insn& in) {
    if (IsCall(in)) { kill(CallClobbers()); return false; }
    uint32_t defs = GprDefs(in);
    auto src = [&](const Operand& o, uint32_t& v) { if (o.k != OK::Gpr || !known[o.reg]) return false; v = val[o.reg]; return true; };
    uint32_t a;
    switch (in.opc) {
    case OPC_addi:   // rt, ra0, simm
        if (in.ops[1].reg == 0) { kill(defs); set(in.ops[0].reg, (uint32_t)in.ops[2].imm); return true; }
        if (src(in.ops[1], a)) { kill(defs); set(in.ops[0].reg, a + (uint32_t)in.ops[2].imm); return true; }
        break;
    case OPC_addis:
        if (in.ops[1].reg == 0) { kill(defs); set(in.ops[0].reg, (uint32_t)in.ops[2].imm << 16); return true; }
        if (src(in.ops[1], a)) { kill(defs); set(in.ops[0].reg, a + ((uint32_t)in.ops[2].imm << 16)); return true; }
        break;
    case OPC_ori:    // ra, rs, uimm
        if (src(in.ops[1], a)) { kill(defs); set(in.ops[0].reg, a | (uint32_t)in.ops[2].imm); return true; }
        break;
    case OPC_oris:
        if (src(in.ops[1], a)) { kill(defs); set(in.ops[0].reg, a | ((uint32_t)in.ops[2].imm << 16)); return true; }
        break;
    case OPC_orx:    // mr
        if (in.ops[1].reg == in.ops[2].reg && src(in.ops[1], a)) { kill(defs); set(in.ops[0].reg, a); return true; }
        break;
    default: break;
    }
    kill(defs);
    return false;
}

}  // namespace ppc
