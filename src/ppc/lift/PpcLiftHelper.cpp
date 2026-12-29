// The compiler's register save / restore helpers (`__savegprlr_N`, `__restgprlr_N`, `__savefpr_N`, ...): extra entry points
// of one .pdata function that store / load r14..r31 (f14..f31, v14..v31) below the caller's r1 and return.  They are
// frame traffic, so the lifter lifts their instructions in place and SSA + DCE delete them like any other callee-save spill.
#include "PpcLifter.h"

namespace ppc {
namespace lift {

using namespace dc;

bool Lifter::isFrameHelper(uint32_t va) {
    uint32_t base = (uint32_t)im.base;
    if (va < base) return false;
    int n = 0;
    for (uint32_t a = va; n < 96; a += 4, n++) {
        Insn in;
        if (!Fetch(*A.img, a - base, in) || !in.valid()) return false;
        if (IsReturn(in)) return n >= 2;
        bool ok = false;
        if (in.cls == IC::Load || in.cls == IC::Store) {
            const Operand& m = in.ops[in.nops - 1];
            ok = (m.k == OK::Mem && (m.base == 1 || m.base == 12) && !MemInfoOf(in).update) || (m.k == OK::MemX && (m.base == 1 || m.base == 12 || m.base == 0xFF));   // __savefpr_N/__savevmx_N save via r12 (addi r12,r1,-N set by the caller), not r1
        } else if (in.opc == OPC_mfspr || in.opc == OPC_mtspr) ok = in.ops[0].reg == 8 || in.ops[1].reg == 8;
        else if (in.opc == OPC_addi) ok = in.ops[1].reg == 1 || in.ops[1].reg == 0;
        if (!ok) return false;
    }
    return false;
}

void Lifter::inlineHelper(uint32_t va) {
    uint32_t base = (uint32_t)im.base;
    for (uint32_t a = va;; a += 4) {
        Insn in;
        if (!Fetch(*A.img, a - base, in) || !in.valid() || IsReturn(in)) break;
        liftOne(in);
    }
}

}  // namespace lift
}  // namespace ppc
