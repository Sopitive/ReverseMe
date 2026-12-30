#include "PpcLifter.h"

namespace ppc {
namespace lift {

using namespace dc;

bool Lifter::liftCmp(const Insn& in) {
    auto Fl = [](const EP& e) { return e; };
    switch (in.opc) {
    case OPC_cmp: case OPC_cmpl: case OPC_cmpi: case OPC_cmpli: {
        bool imm = in.opc == OPC_cmpi || in.opc == OPC_cmpli, sgn = in.opc == OPC_cmp || in.opc == OPC_cmpi;
        bool wide = in.ops[1].imm != 0;
        EP a = gpr(in.ops[2].reg), b = imm ? Cst((uint64_t)in.ops[3].imm, 8) : gpr(in.ops[3].reg);
        if (!wide) { a = Mk(Op::Low, 4, { a }); b = Mk(Op::Low, 4, { b }); }
        setCrCmp(in.ops[0].reg, a, b, sgn, in.addr);
        return true; }
    case OPC_fcmpu: case OPC_fcmpo: {
        unsigned f = in.ops[0].reg * 4;
        EP a = fpr(in.ops[1].reg), b = fpr(in.ops[2].reg);
        setCr(f + 0, Mk(Op::FLt, 1, { a, b }), in.addr); setCr(f + 1, Mk(Op::FGt, 1, { a, b }), in.addr);
        setCr(f + 2, Mk(Op::FEq, 1, { a, b }), in.addr); setCr(f + 3, Mk(Op::FUnord, 1, { a, b }), in.addr);
        return true; }
    default: (void)Fl; return false;
    }
}

bool Lifter::liftCr(const Insn& in) {
    auto bit = [&](int k) { return cr(in.ops[k].reg); };
    auto set = [&](const EP& v) { setCr(in.ops[0].reg, v, in.addr); return true; };
    switch (in.opc) {
    case OPC_crand: return set(Mk(Op::LAnd, 1, { bit(1), bit(2) }));
    case OPC_cror: return set(Mk(Op::LOr, 1, { bit(1), bit(2) }));
    case OPC_crxor: return set(Mk(Op::Ne, 1, { bit(1), bit(2) }));
    case OPC_creqv: return set(Mk(Op::Eq, 1, { bit(1), bit(2) }));
    case OPC_crnand: return set(Mk(Op::LNot, 1, { Mk(Op::LAnd, 1, { bit(1), bit(2) }) }));
    case OPC_crnor: return set(Mk(Op::LNot, 1, { Mk(Op::LOr, 1, { bit(1), bit(2) }) }));
    case OPC_crandc: return set(Mk(Op::LAnd, 1, { bit(1), Mk(Op::LNot, 1, { bit(2) }) }));
    case OPC_crorc: return set(Mk(Op::LOr, 1, { bit(1), Mk(Op::LNot, 1, { bit(2) }) }));
    case OPC_mcrf:
        for (unsigned k = 0; k < 4; k++) setCr(in.ops[0].reg * 4 + k, cr(in.ops[1].reg * 4 + k), in.addr);
        return true;
    case OPC_mfcr: case OPC_mfocrf: {
        EP v = Cst(0, 4);
        for (unsigned b = 0; b < 32; b++) {
            if (in.opc == OPC_mfocrf && !((in.ops[1].imm >> (7 - b / 4)) & 1)) continue;
            v = Mk(Op::Or, 4, { v, Mk(Op::Shl, 4, { Mk(Op::ZExt, 4, { cr(b) }), Cst(31 - b, 1) }) });
        }
        setGpr(in.ops[0].reg, Mk(Op::ZExt, 8, { v }), in.addr); return true; }
    case OPC_mtcrf: case OPC_mtocrf: {
        EP v = gpr4(in.ops[1].reg);
        for (unsigned b = 0; b < 32; b++) {
            if (!((in.ops[0].imm >> (7 - b / 4)) & 1)) continue;
            setCr(b, Mk(Op::Ne, 1, { Mk(Op::And, 4, { Mk(Op::Shr, 4, { v, Cst(31 - b, 1) }), Cst(1, 4) }), Cst(0, 4) }), in.addr);
        }
        return true; }
    default: return false;
    }
}

bool Lifter::liftSpr(const Insn& in) {
    auto barrier = [&](const char* n, std::vector<EP> a = {}) {
        Stmt s; s.k = SK::Asm; s.ip = in.addr; s.text = n; s.val = IntrinE(std::string("!") + n, 0, std::move(a)); emit(std::move(s)); return true; };
    switch (in.opc) {
    case OPC_mfspr: case OPC_mftb: {
        unsigned n = in.ops[1].reg;
        if (n == 8) setGpr(in.ops[0].reg, spr(8), in.addr);
        else if (n == 9) setGpr(in.ops[0].reg, spr(9), in.addr);
        else if (n == 1) setGpr(in.ops[0].reg, IntrinE("__mfxer", 4, {}, Ty::UInt), in.addr);
        else if (in.opc == OPC_mftb) setGpr(in.ops[0].reg, IntrinE(n == 269 ? "__mftbu" : "__mftb", 8, {}, Ty::UInt), in.addr);
        else return false;
        return true; }
    case OPC_mtspr: {
        unsigned n = in.ops[0].reg;
        if (n == 8 || n == 9) { setSpr(n, 8, gpr(in.ops[1].reg), in.addr); return true; }
        return false; }
    case OPC_sync: return barrier(in.word >> 21 & 3 ? "__lwsync" : "__sync");
    case OPC_eieio: return barrier("__eieio");
    case OPC_isync: return barrier("__isync");
    case OPC_dcbt: case OPC_dcbtst: case OPC_dcbst: case OPC_dcbf: case OPC_dcbi: case OPC_icbi: case OPC_dcbz: case OPC_dcbz128: {
        EP a = in.ops[0].reg == 0 && in.ops[0].zero0 ? gpr(in.ops[1].reg) : Mk(Op::Add, 8, { gpr(in.ops[0].reg), gpr(in.ops[1].reg) });
        return barrier(in.opc == OPC_dcbt ? "__dcbt" : in.opc == OPC_dcbtst ? "__dcbtst" : in.opc == OPC_dcbst ? "__dcbst" : in.opc == OPC_dcbf ? "__dcbf" :
                       in.opc == OPC_icbi ? "__icbi" : in.opc == OPC_dcbz ? "__dcbz" : "__dcbz128", { a }); }
    case OPC_tw: case OPC_td: case OPC_twi: case OPC_tdi: return barrier("__trap");
    default: return false;
    }
}

}  // namespace lift
}  // namespace ppc
