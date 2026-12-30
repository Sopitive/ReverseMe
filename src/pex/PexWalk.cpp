// pex/Walk.cpp -- see Walk.h.
#include "pex/Walk.h"

namespace pex {

static bool Gp(int r) { return r >= 0 && r < 16; }

void Walker::Step(const Ins& x) {
    const Op& a = x.op[0]; const Op& b = x.op[1];
    auto setU = [&](int r) { if (Gp(r)) reg[r] = Val(); };
    switch (x.mn) {
    case M_MOV:
        if (a.k == Op::R && Gp(a.reg)) {
            if (b.k == Op::Imm) { reg[a.reg] = Val(); reg[a.reg].k = Val::Const; reg[a.reg].v = a.size == 4 ? (int64_t)(uint32_t)b.imm : b.imm; }
            else if (b.k == Op::R && Gp(b.reg)) { Val v = reg[b.reg]; if (a.size < 8 && v.k != Val::Const) v = Val(); reg[a.reg] = v; }
            else if (b.k == Op::Mem) {
                Val v;
                if (b.reg == RIP && a.size == 8) {
                    if (ci.ConstData(b.ripTarget)) { uint64_t q = ci.U64(b.ripTarget);                       // a constant in the file: a relocated pointer or a number
                        if (q >= ci.im->base && q - ci.im->base < ci.im->img.size()) { v.k = Val::Addr; v.v = (int64_t)(q - ci.im->base); } else { v.k = Val::Const; v.v = (int64_t)q; } }
                    else { v.k = Val::Global; v.v = b.ripTarget; }
                }
                else if (Gp(b.reg) && b.index == RNONE && a.size == 8) {
                    const Val& base = reg[b.reg];
                    if (base.k == Val::Global) { v.k = Val::GField; v.v = base.v; v.arg = (int)b.imm; }
                    else if (base.k == Val::Arg) { v.k = Val::ArgField; v.v = b.imm; v.arg = (int)base.v; }
                    else if (b.reg == RSP || b.reg == RBP) { auto it = slot.find(Key(b.reg, b.imm)); if (it != slot.end()) v = it->second; }
                }
                reg[a.reg] = v;
            } else setU(a.reg);
        } else if (a.k == Op::Mem) {
            Val base; bool idx = b.index != RNONE || a.index != RNONE; Val src = Get(b);
            if (a.reg == RIP) { base.k = Val::Addr; base.v = a.ripTarget; } else if (Gp(a.reg)) base = reg[a.reg];
            if ((a.reg == RSP || a.reg == RBP) && a.index == RNONE) slot[Key(a.reg, a.imm)] = src;
            OnStore(x, base, a.reg == RIP ? 0 : a.imm, a.index != RNONE, src); (void)idx;
        }
        break;
    case M_LEA:
        if (a.k == Op::R && Gp(a.reg)) {
            Val v;
            if (b.reg == RIP) { v.k = Val::Addr; v.v = b.ripTarget; }
            else if ((b.reg == RSP || b.reg == RBP) && b.index == RNONE) { v.k = Val::Stack; v.v = b.imm; v.arg = b.reg; }
            else if (Gp(b.reg) && b.index == RNONE && (reg[b.reg].k == Val::Addr || reg[b.reg].k == Val::Const)) { v = reg[b.reg]; v.v += b.imm; }
            else if (Gp(b.reg) && b.index == RNONE && reg[b.reg].k == Val::Stack) { v = reg[b.reg]; v.v += b.imm; }
            reg[a.reg] = v;
        }
        break;
    case M_XOR:
        if (a.k == Op::R && b.k == Op::R && a.reg == b.reg && Gp(a.reg)) { reg[a.reg] = Val(); reg[a.reg].k = Val::Const; }
        else if (a.k == Op::R) setU(a.reg);
        break;
    case M_ADD: case M_SUB:
        if (a.k == Op::R && Gp(a.reg)) {
            if (b.k == Op::Imm && (reg[a.reg].k == Val::Const || reg[a.reg].k == Val::Addr)) reg[a.reg].v += x.mn == M_ADD ? b.imm : -b.imm;
            else setU(a.reg);
        }
        break;
    case M_CALL:
        OnCall(x);
        for (int r : { (int)RAX, (int)RCX, (int)RDX, (int)R8, (int)R9, (int)R10, (int)R11 }) reg[r] = Val();
        break;
    case M_CMP: case M_TEST: case M_NOP: case M_INT3: case M_RET: case M_JMP: case M_JCC: case M_UD2: case M_INT: break;
    case M_PUSH: break;
    case M_STOS: setU(RDI); setU(RCX); break;
    case M_MOVS:                                                       // rep movsq from constant data into a frame structure: copy the qwords
        if (x.rep && x.elem == 8 && reg[RSI].k == Val::Addr && reg[RDI].k == Val::Stack && reg[RCX].k == Val::Const && reg[RCX].v > 0 && reg[RCX].v <= 64 && ci.ConstData((uint32_t)reg[RSI].v))
            for (int64_t k = 0; k < reg[RCX].v; ++k) {
                uint64_t q = ci.U64((uint32_t)reg[RSI].v + 8 * (uint32_t)k); Val v;
                if (q >= ci.im->base && q - ci.im->base < ci.im->img.size()) { v.k = Val::Addr; v.v = (int64_t)(q - ci.im->base); } else { v.k = Val::Const; v.v = (int64_t)q; }
                slot[Key(reg[RDI].arg, reg[RDI].v + 8 * k)] = v; }
        setU(RSI); setU(RDI); reg[RCX] = Val(); reg[RCX].k = Val::Const; break;
    case M_XCHG: if (a.k == Op::R) setU(a.reg); if (b.k == Op::R) setU(b.reg); break;
    default:
        if (a.k == Op::R) setU(a.reg);
        else if (x.nops == 0) { setU(RAX); setU(RDX); }
        break;
    }
    if (x.mn == M_CMP || x.mn == M_TEST) OnCmp(x);
}

} // namespace pex
