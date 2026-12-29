#include "PpcLifter.h"

namespace ppc {
namespace lift {

using namespace dc;

// VMX / VMX128 ALU instructions (IC::Vector). The Xenon vector unit is how Havok does all of its
// math, so without this every vector function fell back to raw `__asm { }`. We lift generically: any
// op with a vector-register destination becomes `vD = __<mnem>(srcs...)` -- a pure 16-byte (Ty::Vec)
// intrinsic -- so the dataflow is recovered (SSA, named temps, copy-prop) exactly like x86's _mm_*,
// instead of opaque inline asm. Loads/stores (lvx/stvx) are handled in liftMem. Ops without a plain
// vector destination (CR-setting compares with Rc, mtvscr, ...) return false and keep the asm form.
bool Lifter::liftVector(const Insn& in) {
    if (in.nops < 1 || in.ops[0].k != OK::Vr) return false;   // need a vector-register result to model
    std::vector<EP> args;
    for (unsigned i = 1; i < in.nops; i++) {
        const Operand& o = in.ops[i];
        if (o.k == OK::Vr) args.push_back(vr(o.reg));
        else if (o.k == OK::Imm) args.push_back(Cst((uint64_t)o.imm, 4));
        else return false;   // a GPR / memory operand in an ALU form we don't model: leave it as asm
    }
    setVr(in.ops[0].reg, IntrinE(std::string("__") + in.mnem, 16, args, Ty::Vec), in.addr);
    return true;
}

}  // namespace lift
}  // namespace ppc
