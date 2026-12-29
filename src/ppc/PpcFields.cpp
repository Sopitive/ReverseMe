#include "PpcFields.h"

namespace ppc {

static const struct { const char* n; Fld f; } kTok[] = {
    {"rt", F_RT}, {"rs", F_RT}, {"ra", F_RA}, {"ra0", F_RA0}, {"rb", F_RB},
    {"frt", F_FRT}, {"frs", F_FRT}, {"fra", F_FRA}, {"frb", F_FRB}, {"frc", F_FRC},
    {"vd", F_VD}, {"va", F_VA}, {"vb", F_VB}, {"vc", F_VC},
    {"vd128", F_VD128}, {"va128", F_VA128}, {"vb128", F_VB128}, {"vc3", F_VC3},
    {"bf", F_BF}, {"bfa", F_BFA}, {"crbt", F_CRBT}, {"crba", F_CRBA}, {"crbb", F_CRBB},
    {"bo", F_BO}, {"bi", F_BI}, {"bh", F_BH}, {"simm", F_SIMM}, {"uimm", F_UIMM}, {"l", F_L}, {"l1", F_L1},
    {"to", F_TO}, {"nb", F_NB}, {"lev", F_LEV}, {"target", F_TARGET}, {"spr", F_SPR}, {"tbr", F_TBR},
    {"fxm", F_FXM}, {"flm", F_FLM}, {"fimm", F_FIMM}, {"sh5", F_SH5}, {"sh6", F_SH6}, {"sh6x", F_SH6X},
    {"mb5", F_MB5}, {"me5", F_ME5}, {"mb6", F_MB6}, {"me6", F_ME6}, {"mem", F_MEM}, {"mems", F_MEMS},
    {"memx", F_MEMX}, {"vuimm5", F_VUIMM5}, {"vsimm5", F_VSIMM5}, {"shb4", F_SHB4}, {"sh4", F_SH4},
    {"perm8", F_PERM8}, {"v128imm", F_V128IMM}, {"v128uimm", F_V128UIMM}, {"v128simm", F_V128SIMM}, {"z2", F_Z2}, {"th", F_TH},
};

Fld FieldFromToken(const char* tok, size_t n) {
    for (auto& t : kTok) if (strlen(t.n) == n && !memcmp(t.n, tok, n)) return t.f;
    return F_NONE;
}

static void Reg(Operand& o, OK k, uint32_t r) { o.k = k; o.reg = (uint16_t)r; }
static void Imm(Operand& o, int64_t v, bool uns) { o.k = OK::Imm; o.imm = v; o.uns = uns; }
static uint32_t V128D(uint32_t w) { return Bits(w, 6, 10) | (w >> 2 & 3) << 5; }
static uint32_t V128A(uint32_t w) { return Bits(w, 11, 15) | (w >> 5 & 1) << 5 | (w >> 10 & 1) << 6; }
static uint32_t V128B(uint32_t w) { return Bits(w, 16, 20) | (w & 3) << 5; }

void ExtractField(Fld f, uint32_t w, uint32_t addr, bool aa, Operand& o) {
    switch (f) {
    case F_RT: Reg(o, OK::Gpr, Bits(w, 6, 10)); break;
    case F_RA: Reg(o, OK::Gpr, Bits(w, 11, 15)); break;
    case F_RA0: Reg(o, OK::Gpr, Bits(w, 11, 15)); o.zero0 = true; break;   // r0 here is the literal 0
    case F_RB: Reg(o, OK::Gpr, Bits(w, 16, 20)); break;
    case F_FRT: Reg(o, OK::Fpr, Bits(w, 6, 10)); break;
    case F_FRA: Reg(o, OK::Fpr, Bits(w, 11, 15)); break;
    case F_FRB: Reg(o, OK::Fpr, Bits(w, 16, 20)); break;
    case F_FRC: Reg(o, OK::Fpr, Bits(w, 21, 25)); break;
    case F_VD: Reg(o, OK::Vr, Bits(w, 6, 10)); break;
    case F_VA: Reg(o, OK::Vr, Bits(w, 11, 15)); break;
    case F_VB: Reg(o, OK::Vr, Bits(w, 16, 20)); break;
    case F_VC: Reg(o, OK::Vr, Bits(w, 21, 25)); break;
    case F_VD128: Reg(o, OK::Vr, V128D(w)); break;
    case F_VA128: Reg(o, OK::Vr, V128A(w)); break;
    case F_VB128: Reg(o, OK::Vr, V128B(w)); break;
    case F_VC3: Reg(o, OK::Vr, w >> 6 & 7); break;
    case F_BF: Reg(o, OK::CrField, Bits(w, 6, 8)); break;
    case F_BFA: Reg(o, OK::CrField, Bits(w, 11, 13)); break;
    case F_CRBT: Reg(o, OK::CrBit, Bits(w, 6, 10)); break;
    case F_CRBA: Reg(o, OK::CrBit, Bits(w, 11, 15)); break;
    case F_CRBB: Reg(o, OK::CrBit, Bits(w, 16, 20)); break;
    case F_BO: Imm(o, Bits(w, 6, 10), true); break;
    case F_BI: Reg(o, OK::CrBit, Bits(w, 11, 15)); break;
    case F_BH: Imm(o, Bits(w, 19, 20), true); break;
    case F_SIMM: Imm(o, Sext(w & 0xFFFF, 16), false); break;
    case F_UIMM: Imm(o, w & 0xFFFF, true); break;
    case F_L: Imm(o, Bits(w, 10, 10), true); break;
    case F_L1: Imm(o, Bits(w, 15, 15), true); break;
    case F_TO: Imm(o, Bits(w, 6, 10), true); break;
    case F_NB: Imm(o, Bits(w, 16, 20), true); break;
    case F_LEV: Imm(o, Bits(w, 20, 26), true); break;
    case F_TARGET: {
        bool isB = (w >> 26) == 18;
        int64_t d = isB ? Sext(w & 0x03FFFFFC, 26) : Sext(w & 0xFFFC, 16);
        o.k = OK::Target; o.imm = aa ? (uint32_t)d : (uint32_t)(addr + d); break; }
    case F_SPR: case F_TBR: Reg(o, OK::Spr, Bits(w, 16, 20) << 5 | Bits(w, 11, 15)); break;
    case F_FXM: Imm(o, Bits(w, 12, 19), true); break;
    case F_FLM: Imm(o, Bits(w, 7, 14), true); break;
    case F_FIMM: Imm(o, Bits(w, 16, 19), true); break;
    case F_SH5: Imm(o, Bits(w, 16, 20), true); break;
    case F_SH6: case F_SH6X: Imm(o, Bits(w, 16, 20) | (w >> 1 & 1) << 5, true); break;
    case F_MB5: Imm(o, Bits(w, 21, 25), true); break;
    case F_ME5: Imm(o, Bits(w, 26, 30), true); break;
    case F_MB6: case F_ME6: { uint32_t v = Bits(w, 21, 26); Imm(o, (v & 1) << 5 | v >> 1, true); break; }
    case F_MEM: o.k = OK::Mem; o.base = Bits(w, 11, 15) ? (uint8_t)Bits(w, 11, 15) : 0xFF; o.imm = Sext(w & 0xFFFF, 16); break;
    case F_MEMS: o.k = OK::Mem; o.base = Bits(w, 11, 15) ? (uint8_t)Bits(w, 11, 15) : 0xFF; o.imm = Sext(w & 0xFFFC, 16); break;
    case F_MEMX: o.k = OK::MemX; o.base = Bits(w, 11, 15) ? (uint8_t)Bits(w, 11, 15) : 0xFF; o.idx = (uint8_t)Bits(w, 16, 20); break;
    case F_VUIMM5: Imm(o, Bits(w, 11, 15), true); break;
    case F_VSIMM5: Imm(o, Sext(Bits(w, 11, 15), 5), false); break;
    case F_SHB4: case F_SH4: Imm(o, w >> 6 & 0xF, true); break;
    case F_PERM8: Imm(o, Bits(w, 11, 15) | (w >> 6 & 7) << 5, true); break;
    case F_V128IMM: case F_V128UIMM: Imm(o, Bits(w, 11, 15), true); break;
    case F_V128SIMM: Imm(o, Sext(Bits(w, 11, 15), 5), false); break;
    case F_TH: Imm(o, Bits(w, 6, 10), true); break;
    case F_Z2: Imm(o, w >> 6 & 3, true); break;
    default: break;
    }
}

}  // namespace ppc
