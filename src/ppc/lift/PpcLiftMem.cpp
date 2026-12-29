#include "PpcLifter.h"

namespace ppc {
namespace lift {

using namespace dc;

static EP Fl(const EP& e) { auto m = std::const_pointer_cast<Expr>(e); m->ty = Ty::Float; return e; }

bool Lifter::liftMem(const Insn& in) {
    MemInfo mi = MemInfoOf(in);
    const Operand& m = in.ops[in.nops - 1];
    if (mi.vec) {                                                // VMX vector load/store: 16-byte value to/from a vector reg
        EP a = effAddr(m, in.addr);                              // (the hardware ignores the low 4 addr bits; Havok data is 16-aligned)
        unsigned vrt = in.ops[0].reg;
        if (in.cls == IC::Load) setVr(vrt, Mk(Op::Load, 16, { a }), in.addr);
        else store(a, vr(vrt), 16, in.addr);
        return true;
    }
    if (mi.reserve || (!strcmp(in.mnem, "lswx") || !strcmp(in.mnem, "lswi") || !strcmp(in.mnem, "stswx") || !strcmp(in.mnem, "stswi"))) return false;
    unsigned rt = in.ops[0].reg;
    if (!strcmp(in.mnem, "lmw") || !strcmp(in.mnem, "stmw")) {
        EP base = effAddr(m, in.addr);
        for (unsigned r = rt, k = 0; r < 32; r++, k++) {
            EP a = Mk(Op::Add, 8, { base, Cst(4 * k, 8) });
            if (in.cls == IC::Load) setGpr(r, Mk(Op::ZExt, 8, { load(a, 4) }), in.addr); else store(a, gpr(r), 4, in.addr);
        }
        return true;
    }
    // stwu r1, -N(r1): the frame allocation -- no IR, the frame offset moves
    if (in.cls == IC::Store && mi.update && m.k == OK::Mem && m.base == 1 && rt == 1) { st.sp += m.imm; return true; }
    EP a = effAddr(m, in.addr);
    if (mi.update && m.base != 0xFF) {                           // rA is rewritten after the access: keep the address in a temporary
        int t = ph(LocKind::Tmp, (int64_t)in.addr, 8);
        Stmt ts; ts.k = SK::Assign; ts.dst = t; ts.val = a; ts.size = 8; ts.ip = in.addr; emit(std::move(ts));
        a = VarE(t, 8);
    }
    uint8_t n = mi.size;
    if (in.cls == IC::Load) {
        if (mi.fp) { setFpr(rt, n == 4 ? Mk(Op::FConv, 8, { Fl(load(a, 4)) }) : Fl(load(a, 8)), in.addr); }
        else {
            EP v = mi.brev ? IntrinE(n == 8 ? "__ldbrx" : n == 4 ? "__lwbrx" : "__lhbrx", n, { a }, Ty::UInt) : load(a, n);
            if (n == 8) setGpr(rt, v, in.addr);
            else setGpr(rt, Mk(mi.algebraic ? Op::SExt : Op::ZExt, 8, { v }), in.addr);
        }
    } else {
        if (mi.fp) {
            if (!strcmp(in.mnem, "stfiwx")) store(a, Mk(Op::Low, 4, { fpr(rt) }), 4, in.addr);
            else store(a, n == 4 ? Mk(Op::FConv, 4, { fpr(rt) }) : fpr(rt), n, in.addr);
        } else if (mi.brev) {
            Stmt s; s.k = SK::Store; s.addr = a; s.size = n; s.ip = in.addr;
            s.val = IntrinE(n == 8 ? "__stdbrx" : n == 4 ? "__stwbrx" : "__sthbrx", n, { Mk(Op::Low, n, { gpr(rt) }) }, Ty::UInt);
            emit(std::move(s));
        } else store(a, gpr(rt), n, in.addr);
    }
    if (mi.update && m.base != 0xFF) { setGpr(m.base, a, in.addr); st.fr[m.base].reset(); }
    return true;
}

}  // namespace lift
}  // namespace ppc
