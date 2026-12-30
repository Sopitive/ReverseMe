#include "PpcConstFlow.h"
#include "PpcDiscover.h"
#include <algorithm>

namespace ppc {

namespace {

// the instruction before `at` (within the same straight-line run) that defines GPR r, or false
bool FindDef(const Image& im, uint32_t lo, uint32_t at, unsigned r, Insn& out, uint32_t& where) {
    for (int n = 0; n < 14; n++) {
        if (at < lo + 4) return false;
        at -= 4;
        Insn in;
        if (!Fetch(im, at, in) || !in.valid()) return false;
        if (in.cls == IC::Branch) return false;
        if (GprDefs(in) >> r & 1) { out = in; where = at; return true; }
    }
    return false;
}

}  // namespace

void FindIndirectCalls(Analysis& A) {
    const Image& im = *A.img;
    for (auto& f : A.fns) {
        if ((f.how & (DF_THUNK | DF_ALT | DF_FUNCLET))) continue;
        for (uint32_t r = f.b; r < f.e; r += 4) {
            uint32_t w; if (!im.u32(r, w)) break;
            if (w != 0x4E800421u) continue;                                         // bctrl
            IndCall ic; ic.site = r;
            Insn ld, ld2; uint32_t at2, at3;
            // mtctr rX: the nearest preceding mtspr 9
            unsigned x = 99; uint32_t pos = r;
            for (int n = 0; n < 12 && pos >= f.b + 4; n++) {
                pos -= 4; Insn in; if (!Fetch(im, pos, in)) break;
                if (in.opc == OPC_mtspr && in.ops[0].reg == 9) { x = in.ops[1].reg; break; }
                if (in.cls == IC::Branch) break;
            }
            if (x != 99 && FindDef(im, f.b, pos, x, ld, at2) && ld.opc == OPC_lwz && ld.ops[1].k == OK::Mem && ld.ops[1].base != 0xFF) {
                unsigned y = ld.ops[1].base;
                if (FindDef(im, f.b, at2, y, ld2, at3) && ld2.opc == OPC_lwz && ld2.ops[1].k == OK::Mem && ld2.ops[1].imm == 0 && ld2.ops[1].base != 0xFF) {
                    ic.kind = IC_VCALL; ic.slot = (uint32_t)ld.ops[1].imm;
                    ic.onThis = ld2.ops[1].base == 3 && !(at3 > f.b + 4 * 40);
                }
            }
            A.indirect.push_back(ic);
        }
    }
}

}  // namespace ppc
