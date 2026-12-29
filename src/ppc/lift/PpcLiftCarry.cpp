#include "PpcLifter.h"

namespace ppc {
namespace lift {

using namespace dc;

// x + y + cin with the carry out: CA = r <u x, or (cin and r == x).  Both results read the old CA / operands, so the new carry
// goes through a temporary and is written last (pre-SSA expressions read locations when they run, not when they are built).
static void AddCarry(Lifter& L, const Insn& in, const EP& x, const EP& y, const EP& cin, bool keepCa) {
    EP c = cin ? Mk(Op::ZExt, 8, { cin }) : EP();
    EP r = Mk(Op::Add, 8, { x, y });
    if (c) r = Mk(Op::Add, 8, { r, c });
    int t = -1;
    if (keepCa) {
        EP ca = Mk(Op::Ult, 1, { r, x });
        if (cin) ca = Mk(Op::LOr, 1, { ca, Mk(Op::LAnd, 1, { cin, Mk(Op::Eq, 1, { r, x }) }) });
        t = L.ph(LocKind::Tmp, (int64_t)in.addr, 1);
        Stmt ts; ts.k = SK::Assign; ts.dst = t; ts.val = ca; ts.size = 1; ts.ip = in.addr; L.emit(std::move(ts));
    }
    L.setGpr(in.ops[0].reg, r, in.addr);
    if (keepCa) L.setSpr(kSpCa, 1, VarE(t, 1), in.addr);
    if (in.rc) L.setCr0(L.gpr(in.ops[0].reg), in.addr);
}

bool Lifter::liftCarry(const Insn& in) {
    auto R = [&](int k) { return gpr(in.ops[k].reg); };
    EP ca = spr(kSpCa, 1);
    switch (in.opc) {
    case OPC_addcx: AddCarry(*this, in, R(1), R(2), EP(), true); return true;
    case OPC_addex: AddCarry(*this, in, R(1), R(2), ca, true); return true;
    case OPC_addzex: AddCarry(*this, in, R(1), Cst(0, 8), ca, true); return true;
    case OPC_addmex: AddCarry(*this, in, R(1), Cst(~0ull, 8), ca, true); return true;
    case OPC_subfcx: {                                    // rt = rb - ra; CA = no borrow (rb >=u ra)
        setSpr(kSpCa, 1, Mk(Op::Uge, 1, { R(2), R(1) }), in.addr);
        setGpr(in.ops[0].reg, Mk(Op::Sub, 8, { R(2), R(1) }), in.addr);
        if (in.rc) setCr0(gpr(in.ops[0].reg), in.addr);
        return true; }
    case OPC_subfex: AddCarry(*this, in, Mk(Op::Not, 8, { R(1) }), R(2), ca, true); return true;
    case OPC_subfzex: AddCarry(*this, in, Mk(Op::Not, 8, { R(1) }), Cst(0, 8), ca, true); return true;
    case OPC_subfmex: AddCarry(*this, in, Mk(Op::Not, 8, { R(1) }), Cst(~0ull, 8), ca, true); return true;
    default: return false;
    }
}

}  // namespace lift
}  // namespace ppc
