#include "PpcLifter.h"

namespace ppc {
namespace lift {

using namespace dc;

static uint32_t Mask32(int mb, int me) {       // MSB0 bits mb..me, wrapping when mb > me
    uint32_t a = 0xFFFFFFFFu >> mb, b = 0xFFFFFFFFu << (31 - me);
    return mb <= me ? (a & b) : (a | b);
}
static uint64_t Mask64(int mb, int me) {
    uint64_t a = ~0ull >> mb, b = ~0ull << (63 - me);
    return mb <= me ? (a & b) : (a | b);
}

bool Lifter::liftRot(const Insn& in) {
    unsigned d = in.ops[0].reg;
    auto Put = [&](const EP& v) { setGpr(d, v, in.addr); if (in.rc) setCr0(gpr(d), in.addr); };
    auto R = [&](int k) { return gpr(in.ops[k].reg); };
    auto R4 = [&](int k) { return Mk(Op::Low, 4, { R(k) }); };
    auto Zx = [&](const EP& e) { return Mk(Op::ZExt, 8, { e }); };
    auto Sx = [&](const EP& e) { return Mk(Op::SExt, 8, { e }); };
    auto sh1 = [&](int64_t n) { return Cst((uint64_t)n, 1); };
    auto cnt = [&](int k, int) { return Mk(Op::Low, 1, { R(k) }); };      // C semantics: counts at or past the width are undefined
    auto dupRot = [&](const EP& cntE) {                                    // ROTL64(x||x, n): the 32-bit rotate with its copy in the upper half
        EP x = Zx(R4(1));
        EP dup = Mk(Op::Or, 8, { Mk(Op::Shl, 8, { x, sh1(32) }), x });
        return Mk(Op::Rol, 8, { dup, cntE });
    };
    switch (in.opc) {
    case OPC_rlwinmx: {
        int sh = (int)in.ops[2].imm, mb = (int)in.ops[3].imm, me = (int)in.ops[4].imm;
        if (mb <= me) {
            uint32_t m = Mask32(mb, me); EP v;
            if (mb == 0 && me == 31 - sh && sh > 0) v = Mk(Op::Shl, 4, { R4(1), sh1(sh) });                   // slwi
            else if (me == 31 && sh == 32 - mb && mb > 0) v = Mk(Op::Shr, 4, { R4(1), sh1(mb) });             // srwi
            else if (sh == 0) v = Mk(Op::And, 4, { R4(1), Cst(m, 4) });                                       // clrlwi / clrrwi
            else v = Mk(Op::And, 4, { sh ? Mk(Op::Rol, 4, { R4(1), sh1(sh) }) : R4(1), Cst(m, 4) });
            Put(Zx(v));
        } else {
            EP dup = Mk(Op::Or, 8, { Mk(Op::Shl, 8, { Zx(R4(1)), sh1(32) }), Zx(R4(1)) });
            Put(Mk(Op::And, 8, { Mk(Op::Rol, 8, { dup, sh1(sh) }), Cst(Mask64(mb + 32, me + 32), 8) }));
        }
        return true; }
    case OPC_rlwnmx: {
        int mb = (int)in.ops[3].imm, me = (int)in.ops[4].imm;
        if (mb <= me) { Put(Zx(Mk(Op::And, 4, { Mk(Op::Rol, 4, { R4(1), cnt(2, 32) }), Cst(Mask32(mb, me), 4) }))); return true; }
        Put(Mk(Op::And, 8, { dupRot(Mk(Op::And, 1, { cnt(2, 32), Cst(31, 1) })), Cst(Mask64(mb + 32, me + 32), 8) })); return true; }
    case OPC_rlwimix: {
        int sh = (int)in.ops[2].imm, mb = (int)in.ops[3].imm, me = (int)in.ops[4].imm;
        uint64_t m = mb <= me ? Mask32(mb, me) : Mask64(mb + 32, me + 32);
        EP rot = mb <= me ? Zx(sh ? Mk(Op::Rol, 4, { R4(1), sh1(sh) }) : R4(1)) : dupRot(sh1(sh));
        Put(Mk(Op::Or, 8, { Mk(Op::And, 8, { rot, Cst(m, 8) }), Mk(Op::And, 8, { gpr(d), Cst(~m, 8) }) })); return true; }
    case OPC_rldiclx: case OPC_rldicrx: case OPC_rldicx: case OPC_rldimix: {
        int sh = (int)in.ops[2].imm, x = (int)in.ops[3].imm;
        uint64_t m = in.opc == OPC_rldiclx ? Mask64(x, 63) : in.opc == OPC_rldicrx ? Mask64(0, x) : Mask64(x, 63 - sh);
        EP rot = sh ? Mk(Op::Rol, 8, { R(1), sh1(sh) }) : R(1);
        if (in.opc == OPC_rldimix) { Put(Mk(Op::Or, 8, { Mk(Op::And, 8, { rot, Cst(m, 8) }), Mk(Op::And, 8, { gpr(d), Cst(~m, 8) }) })); return true; }
        if (in.opc == OPC_rldiclx && sh == 64 - x && x > 0) { Put(Mk(Op::Shr, 8, { R(1), sh1(x) })); return true; }   // srdi
        if (in.opc == OPC_rldicrx && x == 63 - sh) { Put(Mk(Op::Shl, 8, { R(1), sh1(sh) })); return true; }           // sldi
        Put(Mk(Op::And, 8, { rot, Cst(m, 8) })); return true; }
    case OPC_slwx: Put(Zx(Mk(Op::Shl, 4, { R4(1), cnt(2, 32) }))); return true;
    case OPC_srwx: Put(Zx(Mk(Op::Shr, 4, { R4(1), cnt(2, 32) }))); return true;
    case OPC_srawx: {
        EP n = cnt(2, 32);
        EP lost = Mk(Op::Sub, 4, { Mk(Op::Shl, 4, { Cst(1, 4), n }), Cst(1, 4) });     // the bits shifted out
        setSpr(kSpCa, 1, Mk(Op::LAnd, 1, { Mk(Op::Slt, 1, { R4(1), Cst(0, 4) }), Mk(Op::Ne, 1, { Mk(Op::And, 4, { R4(1), lost }), Cst(0, 4) }) }), in.addr);
        Put(Sx(Mk(Op::Sar, 4, { R4(1), n }))); return true; }
    case OPC_srawix: {
        int sh = (int)in.ops[2].imm;
        setSpr(kSpCa, 1, Mk(Op::LAnd, 1, { Mk(Op::Slt, 1, { R4(1), Cst(0, 4) }), Mk(Op::Ne, 1, { Mk(Op::And, 4, { R4(1), Cst((1ull << sh) - 1, 4) }), Cst(0, 4) }) }), in.addr);
        Put(Sx(Mk(Op::Sar, 4, { R4(1), sh1(sh) }))); return true; }
    case OPC_sldx: Put(Mk(Op::Shl, 8, { R(1), cnt(2, 64) })); return true;
    case OPC_srdx: Put(Mk(Op::Shr, 8, { R(1), cnt(2, 64) })); return true;
    case OPC_sradx: Put(Mk(Op::Sar, 8, { R(1), cnt(2, 64) })); return true;
    case OPC_sradix: Put(Mk(Op::Sar, 8, { R(1), sh1(in.ops[2].imm) })); return true;
    default: return false;
    }
}

}  // namespace lift
}  // namespace ppc
