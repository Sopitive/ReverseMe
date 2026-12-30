#include "PpcLifter.h"

namespace ppc {
namespace lift {

using namespace dc;

// fpr values are doubles; a single-precision result is stored widened (FConv 8 of a size-4 value) and
// single-precision operands are narrowed again (FConv 4), which Simplify cancels when they meet.
bool Lifter::liftFloat(const Insn& in) {
    auto F = [&](int k) { return fpr(in.ops[k].reg); };
    auto S = [&](const EP& e) { return Mk(Op::FConv, 4, { e }); };
    auto W = [&](const EP& e) { return Mk(Op::FConv, 8, { e }); };
    auto Put = [&](const EP& v) {
        setFpr(in.ops[0].reg, v, in.addr);
        if (in.rc) for (unsigned b = 4; b < 8; b++) setCr(b, UndefE(1), in.addr);     // CR1 from FPSCR: not modelled
        return true;
    };
    auto bin = [&](Op op, bool single, int b = 2) { return single ? Put(W(Mk(op, 4, { S(F(1)), S(F(b)) }))) : Put(Mk(op, 8, { F(1), F(b) })); };
    auto fma = [&](bool single, bool sub, bool neg) {
        EP r = single ? Mk(sub ? Op::FSub : Op::FAdd, 4, { Mk(Op::FMul, 4, { S(F(1)), S(F(2)) }), S(F(3)) })
                      : Mk(sub ? Op::FSub : Op::FAdd, 8, { Mk(Op::FMul, 8, { F(1), F(2) }), F(3) });
        if (neg) r = Mk(Op::FNeg, r->size, { r });
        return Put(single ? W(r) : r);
    };
    switch (in.opc) {
    case OPC_faddx: return bin(Op::FAdd, false);   case OPC_faddsx: return bin(Op::FAdd, true);
    case OPC_fsubx: return bin(Op::FSub, false);   case OPC_fsubsx: return bin(Op::FSub, true);
    case OPC_fmulx: return bin(Op::FMul, false, 2); case OPC_fmulsx: return bin(Op::FMul, true, 2);
    case OPC_fdivx: return bin(Op::FDiv, false);   case OPC_fdivsx: return bin(Op::FDiv, true);
    case OPC_fmaddx: return fma(false, false, false);  case OPC_fmaddsx: return fma(true, false, false);
    case OPC_fmsubx: return fma(false, true, false);   case OPC_fmsubsx: return fma(true, true, false);
    case OPC_fnmaddx: return fma(false, false, true);  case OPC_fnmaddsx: return fma(true, false, true);
    case OPC_fnmsubx: return fma(false, true, true);   case OPC_fnmsubsx: return fma(true, true, true);
    case OPC_fmrx: return Put(F(1));
    case OPC_fnegx: return Put(Mk(Op::FNeg, 8, { F(1) }));
    case OPC_fabsx: return Put(Mk(Op::FAbs, 8, { F(1) }));
    case OPC_fnabsx: return Put(Mk(Op::FNeg, 8, { Mk(Op::FAbs, 8, { F(1) }) }));
    case OPC_frspx: return Put(W(S(F(1))));
    case OPC_fsqrtx: return Put(Mk(Op::FSqrt, 8, { F(1) }));
    case OPC_fsqrtsx: return Put(W(Mk(Op::FSqrt, 4, { S(F(1)) })));
    case OPC_fselx: return Put(Mk(Op::Ite, 8, { Mk(Op::FGe, 1, { F(1), FCst(0.0, 8) }), F(2), F(3) }));
    case OPC_fresx: return Put(IntrinE("__fres", 8, { F(1) }, Ty::Float));
    case OPC_frsqrtex: return Put(IntrinE("__frsqrte", 8, { F(1) }, Ty::Float));
    case OPC_fctiwx: case OPC_fctiwzx: return Put(IntrinE(in.opc == OPC_fctiwzx ? "__fctiwz" : "__fctiw", 8, { F(1) }, Ty::Int));
    case OPC_fctidx: case OPC_fctidzx: return Put(IntrinE(in.opc == OPC_fctidzx ? "__fctidz" : "__fctid", 8, { F(1) }, Ty::Int));
    case OPC_fcfidx: return Put(Mk(Op::IToF, 8, { Mk(Op::Bitcast, 8, { F(1) }) }));
    default: return false;
    }
}

}  // namespace lift
}  // namespace ppc
