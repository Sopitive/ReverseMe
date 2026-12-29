#include "PpcLifter.h"
#include "../PpcFmt.h"

namespace ppc {
namespace lift {

using namespace dc;

static EP Imm(const Insn& in, int k, uint8_t sz = 8) { return Cst((uint64_t)in.ops[k].imm, sz); }

// Result written to a GPR, then CR0 for the record forms.
static void Put(Lifter& L, const Insn& in, unsigned rd, const EP& v) {
    L.setGpr(rd, v, in.addr);
    if (in.rc) L.setCr0(L.gpr(rd), in.addr);
}

bool Lifter::liftInt(const Insn& in) {
    unsigned d = in.nops ? in.ops[0].reg : 0;
    auto A = [&](int k) { return in.ops[k].zero0 && in.ops[k].reg == 0 ? Cst(0, 8) : gpr(in.ops[k].reg); };
    auto R = [&](int k) { return gpr(in.ops[k].reg); };
    auto R4 = [&](int k) { return Mk(Op::Low, 4, { R(k) }); };
    auto Sx = [&](const EP& e) { return Mk(Op::SExt, 8, { e }); };
    auto Zx = [&](const EP& e) { return Mk(Op::ZExt, 8, { e }); };
    auto B = [&](Op op, EP a, EP b) { return Mk(op, 8, { a, b }); };
    switch (in.opc) {
    case OPC_addi: {
        if (in.ops[1].reg == 0) { setGpr(d, Sx(Cst((uint64_t)in.ops[2].imm & 0xFFFFFFFF, 4)), in.addr); return true; }
        unsigned a = in.ops[1].reg;
        if (a == 1) { setGpr(d, StackAddrE(st.sp + in.ops[2].imm), in.addr); st.fr[d] = st.sp + in.ops[2].imm; return true; }
        auto k = kc.find(in.addr);
        if (k != kc.end() && k->second.known[a]) {
            uint32_t va = k->second.val[a] + (uint32_t)in.ops[2].imm, rv = im.vaToRva(va);
            setGpr(d, rv != 0xFFFFFFFFu ? GlobalE(rv) : Cst(va, 8), in.addr); return true;
        }
        if (st.fr[a]) { setGpr(d, StackAddrE(*st.fr[a] + in.ops[2].imm), in.addr); st.fr[d] = *st.fr[a] + in.ops[2].imm; return true; }
        setGpr(d, B(Op::Add, gpr(a), Imm(in, 2)), in.addr); return true; }
    case OPC_addis: setGpr(d, in.ops[1].reg == 0 ? Cst((uint64_t)(int64_t)((int32_t)((uint32_t)in.ops[2].imm << 16)), 8)
                                                  : B(Op::Add, gpr(in.ops[1].reg), Cst((uint64_t)(int64_t)((int32_t)((uint32_t)in.ops[2].imm << 16)), 8)), in.addr); return true;
    case OPC_addic: case OPC_addicx: {
        EP r = B(Op::Add, A(1), Imm(in, 2));
        setSpr(kSpCa, 1, Mk(Op::Ult, 1, { r, A(1) }), in.addr);
        Put(*this, in, d, r); return true; }
    case OPC_subficx: { EP r = B(Op::Sub, Imm(in, 2), A(1)); setSpr(kSpCa, 1, Mk(Op::Ule, 1, { A(1), Imm(in, 2) }), in.addr); Put(*this, in, d, r); return true; }
    case OPC_mulli: Put(*this, in, d, B(Op::Mul, A(1), Imm(in, 2))); return true;
    case OPC_ori: case OPC_oris: case OPC_xori: case OPC_xoris: case OPC_andix: case OPC_andisx: {
        uint64_t v = (uint64_t)in.ops[2].imm;
        if (in.opc == OPC_oris || in.opc == OPC_xoris || in.opc == OPC_andisx) v <<= 16;
        Op op = (in.opc == OPC_ori || in.opc == OPC_oris) ? Op::Or : (in.opc == OPC_xori || in.opc == OPC_xoris) ? Op::Xor : Op::And;
        if (in.opc == OPC_ori && v == 0 && in.ops[0].reg == in.ops[1].reg && in.ops[0].reg == 0) return true;   // nop
        auto k = kc.find(in.addr);
        if (op == Op::Or && k != kc.end() && k->second.known[in.ops[1].reg]) {      // lis + ori: an address / constant
            uint32_t va = k->second.val[in.ops[1].reg] | (uint32_t)v, rv = im.vaToRva(va);
            setGpr(d, rv != 0xFFFFFFFFu ? GlobalE(rv) : Cst(va, 8), in.addr); if (in.rc) setCr0(gpr(d), in.addr); return true;
        }
        Put(*this, in, d, B(op, R(1), Cst(v, 8))); return true; }
    case OPC_addx: Put(*this, in, d, B(Op::Add, R(1), R(2))); return true;
    case OPC_subfx: Put(*this, in, d, B(Op::Sub, R(2), R(1))); return true;
    case OPC_negx: Put(*this, in, d, Mk(Op::Neg, 8, { R(1) })); return true;
    case OPC_mullwx: Put(*this, in, d, B(Op::Mul, Sx(R4(1)), Sx(R4(2)))); return true;
    case OPC_mulldx: Put(*this, in, d, B(Op::Mul, R(1), R(2))); return true;
    case OPC_mulhwx: Put(*this, in, d, Sx(Mk(Op::SMulHi, 4, { R4(1), R4(2) }))); return true;
    case OPC_mulhwux: Put(*this, in, d, Zx(Mk(Op::UMulHi, 4, { R4(1), R4(2) }))); return true;
    case OPC_divwx: Put(*this, in, d, Sx(Mk(Op::SDiv, 4, { R4(1), R4(2) }))); return true;
    case OPC_divwux: Put(*this, in, d, Zx(Mk(Op::UDiv, 4, { R4(1), R4(2) }))); return true;
    case OPC_divdx: Put(*this, in, d, B(Op::SDiv, R(1), R(2))); return true;
    case OPC_divdux: Put(*this, in, d, B(Op::UDiv, R(1), R(2))); return true;
    case OPC_andx: Put(*this, in, d, B(Op::And, R(1), R(2))); return true;
    case OPC_orx: Put(*this, in, d, B(Op::Or, R(1), R(2))); return true;
    case OPC_xorx: Put(*this, in, d, B(Op::Xor, R(1), R(2))); return true;
    case OPC_norx: Put(*this, in, d, Mk(Op::Not, 8, { B(Op::Or, R(1), R(2)) })); return true;
    case OPC_nandx: Put(*this, in, d, Mk(Op::Not, 8, { B(Op::And, R(1), R(2)) })); return true;
    case OPC_andcx: Put(*this, in, d, B(Op::And, R(1), Mk(Op::Not, 8, { R(2) }))); return true;
    case OPC_orcx: Put(*this, in, d, B(Op::Or, R(1), Mk(Op::Not, 8, { R(2) }))); return true;
    case OPC_eqvx: Put(*this, in, d, Mk(Op::Not, 8, { B(Op::Xor, R(1), R(2)) })); return true;
    case OPC_extsbx: Put(*this, in, d, Sx(Mk(Op::Low, 1, { R(1) }))); return true;
    case OPC_extshx: Put(*this, in, d, Sx(Mk(Op::Low, 2, { R(1) }))); return true;
    case OPC_extswx: Put(*this, in, d, Sx(R4(1))); return true;
    case OPC_cntlzwx: Put(*this, in, d, Zx(IntrinE("__cntlzw", 4, { R4(1) }, Ty::UInt))); return true;
    case OPC_cntlzdx: Put(*this, in, d, IntrinE("__cntlzd", 8, { R(1) }, Ty::UInt)); return true;
    default: return false;
    }
}

}  // namespace lift
}  // namespace ppc
