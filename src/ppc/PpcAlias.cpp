#include "PpcFmt.h"
#include <cstdio>

namespace ppc {

namespace {

std::string R(const Operand& o) { return RegName(OK::Gpr, o.reg); }
std::string Tgt(const Operand& o, const FmtOpts& f) {
    std::string s = f.sym ? f.sym((uint32_t)o.imm) : std::string();
    if (s.empty()) { char b[24]; std::snprintf(b, sizeof b, "0x%llX", (unsigned long long)(uint32_t)o.imm); s = b; }
    return s;
}
std::string N(int64_t v) { return HexImm(v, true); }

// Conditional branches: bc / bclr / bcctr
bool BranchAlias(const Insn& i, Text& t, const FmtOpts& f) {
    int bo = (int)i.ops[0].imm, bi = i.ops[1].reg;
    const char* suf = i.opc == OPC_bclrx ? "lr" : i.opc == OPC_bcctrx ? "ctr" : "";
    std::string l = i.lk ? "l" : "", a = (i.aa && i.opc == OPC_bcx) ? "a" : "";
    bool direct = i.opc == OPC_bcx;
    if (i.opc != OPC_bcx && i.ops[2].imm != 0 && i.nops > 2) return false;   // bh hint: leave raw
    std::vector<std::string> ops;
    std::string name;
    if ((bo & 0x14) == 0x14) {                      // branch always
        if (direct) return false;
        name = std::string(i.opc == OPC_bclrx ? "blr" : "bctr") + l; t.mnem = name; t.ops.clear(); return true;
    }
    static const char* tr[] = {"lt", "gt", "eq", "so"}, *fa[] = {"ge", "le", "ne", "ns"};
    int fam = bo >> 2;                               // 01 = ...: see below
    if ((bo & 0x1C) == 0x0C || (bo & 0x1C) == 0x04) {   // 011at / 001at : branch if CR bit true / false
        bool tru = (bo & 0x1C) == 0x0C;
        int at = bo & 3;
        name = std::string("b") + (tru ? tr[bi & 3] : fa[bi & 3]) + suf + l + a;
        if (at == 2) name += "-"; else if (at == 3) name += "+"; else if (at == 1) return false;
        if (bi >> 2) ops.push_back(RegName(OK::CrField, bi >> 2));
    } else if ((bo & 0x1E) == 0x10 || (bo & 0x1E) == 0x12) {   // 1a00t / 1a01t : decrement ctr
        name = std::string((bo & 2) ? "bdz" : "bdnz") + suf + l + a;
        if (bo & 0x0C) return false;
    } else return false;
    (void)fam;
    if (direct) ops.push_back(Tgt(i.ops[2], f));
    t.mnem = name; t.ops = ops; return true;
}

bool RotAlias(const Insn& i, Text& t) {
    const Operand &ra = i.ops[0], &rs = i.ops[1];
    std::string rec = i.rc ? "." : "";
    if (i.opc == OPC_rlwinmx) {
        int sh = (int)i.ops[2].imm, mb = (int)i.ops[3].imm, me = (int)i.ops[4].imm;
        if (sh == 0 && me == 31 && mb > 0) { t.mnem = "clrlwi" + rec; t.ops = {R(ra), R(rs), N(mb)}; return true; }
        if (mb == 0 && me == 31 - sh && sh) { t.mnem = "slwi" + rec; t.ops = {R(ra), R(rs), N(sh)}; return true; }
        if (me == 31 && sh + mb == 32 && mb) { t.mnem = "srwi" + rec; t.ops = {R(ra), R(rs), N(mb)}; return true; }
        if (sh == 0 && mb == 0 && me < 31) { t.mnem = "clrrwi" + rec; t.ops = {R(ra), R(rs), N(31 - me)}; return true; }
        if (mb == 0 && me == 31) { t.mnem = "rotlwi" + rec; t.ops = {R(ra), R(rs), N(sh)}; return true; }
    } else if (i.opc == OPC_rlwnmx) {
        if (i.ops[3].imm == 0 && i.ops[4].imm == 31) { t.mnem = "rotlw" + rec; t.ops = {R(ra), R(rs), R(i.ops[2])}; return true; }
    } else if (i.opc == OPC_rldiclx) {
        int sh = (int)i.ops[2].imm, mb = (int)i.ops[3].imm;
        if (sh == 0) { t.mnem = "clrldi" + rec; t.ops = {R(ra), R(rs), N(mb)}; return true; }
        if (sh + mb == 64) { t.mnem = "srdi" + rec; t.ops = {R(ra), R(rs), N(mb)}; return true; }
        if (mb == 0) { t.mnem = "rotldi" + rec; t.ops = {R(ra), R(rs), N(sh)}; return true; }
    } else if (i.opc == OPC_rldicrx) {
        int sh = (int)i.ops[2].imm, me = (int)i.ops[3].imm;
        if (me == 63 - sh) { t.mnem = "sldi" + rec; t.ops = {R(ra), R(rs), N(sh)}; return true; }
        if (sh == 0) { t.mnem = "clrrdi" + rec; t.ops = {R(ra), R(rs), N(63 - me)}; return true; }
    }
    return false;
}

bool CmpAlias(const Insn& i, Text& t) {
    bool d = i.ops[1].imm != 0;
    const char* base = i.opc == OPC_cmp ? "cmp" : i.opc == OPC_cmpl ? "cmpl" : i.opc == OPC_cmpi ? "cmp" : "cmpl";
    bool imm = i.opc == OPC_cmpi || i.opc == OPC_cmpli;
    std::string m = std::string(base) + (d ? "d" : "w") + (imm ? "i" : "");
    t.mnem = m; t.ops.clear();
    if (i.ops[0].reg != 0) t.ops.push_back(RegName(OK::CrField, i.ops[0].reg));
    t.ops.push_back(R(i.ops[2]));
    t.ops.push_back(imm ? HexImm(i.ops[3].imm, i.ops[3].uns) : R(i.ops[3]));
    return true;
}

}  // namespace

bool ApplyAlias(const Insn& i, Text& t, const FmtOpts& f) {
    switch (i.opc) {
    case OPC_bcx: case OPC_bclrx: case OPC_bcctrx: return BranchAlias(i, t, f);
    case OPC_rlwinmx: case OPC_rlwnmx: case OPC_rldiclx: case OPC_rldicrx: return RotAlias(i, t);
    case OPC_cmp: case OPC_cmpl: case OPC_cmpi: case OPC_cmpli: return CmpAlias(i, t);
    case OPC_addi: if (i.ops[1].reg == 0) { t.mnem = "li"; t.ops = {R(i.ops[0]), HexImm(i.ops[2].imm, false)}; return true; } return false;
    case OPC_addis:
        if (i.ops[1].reg == 0) { t.mnem = "lis"; t.ops = {R(i.ops[0]), N(i.ops[2].imm & 0xFFFF)}; return true; }
        t.ops[2] = N(i.ops[2].imm & 0xFFFF); return false;
    case OPC_orx:
        if (i.ops[1].reg == i.ops[2].reg) { t.mnem = i.rc ? "mr." : "mr"; t.ops = {R(i.ops[0]), R(i.ops[1])}; return true; }
        return false;
    case OPC_norx:
        if (i.ops[1].reg == i.ops[2].reg) { t.mnem = i.rc ? "not." : "not"; t.ops = {R(i.ops[0]), R(i.ops[1])}; return true; }
        return false;
    case OPC_ori: if (i.word == 0x60000000) { t.mnem = "nop"; t.ops.clear(); return true; } return false;
    case OPC_mfspr: {
        const char* n = i.ops[1].reg == 8 ? "mflr" : i.ops[1].reg == 9 ? "mfctr" : i.ops[1].reg == 1 ? "mfxer" : i.ops[1].reg == 256 ? "mfvrsave" : nullptr;
        if (!n) return false; t.mnem = n; t.ops = {R(i.ops[0])}; return true; }
    case OPC_mtspr: {
        const char* n = i.ops[0].reg == 8 ? "mtlr" : i.ops[0].reg == 9 ? "mtctr" : i.ops[0].reg == 1 ? "mtxer" : i.ops[0].reg == 256 ? "mtvrsave" : nullptr;
        if (!n) return false; t.mnem = n; t.ops = {R(i.ops[1])}; return true; }
    case OPC_mftb:
        if (i.ops[1].reg == 268) { t.mnem = "mftb"; t.ops = {R(i.ops[0])}; return true; }
        if (i.ops[1].reg == 269) { t.mnem = "mftbu"; t.ops = {R(i.ops[0])}; return true; }
        return false;
    case OPC_mtcrf: if (i.ops[0].imm == 0xFF) { t.mnem = "mtcr"; t.ops = {R(i.ops[1])}; return true; } return false;
    case OPC_sync: {
        int l = i.word >> 21 & 3; if (l == 0) return false;
        t.mnem = l == 1 ? "lwsync" : "ptesync"; t.ops.clear(); return true; }
    case OPC_tw: case OPC_td:
        if (i.ops[0].imm == 31 && i.ops[1].reg == 0 && i.ops[2].reg == 0) { t.mnem = "trap"; t.ops.clear(); return true; } return false;
    case OPC_crxor: case OPC_creqv: case OPC_cror: case OPC_crnor: {
        unsigned a = i.ops[0].reg, b = i.ops[1].reg, c = i.ops[2].reg;
        auto cb = [](unsigned r) { return RegName(OK::CrBit, r); };
        if (i.opc == OPC_crxor && a == b && b == c) { t.mnem = "crclr"; t.ops = {cb(a)}; return true; }
        if (i.opc == OPC_creqv && a == b && b == c) { t.mnem = "crset"; t.ops = {cb(a)}; return true; }
        if (i.opc == OPC_cror && b == c) { t.mnem = "crmove"; t.ops = {cb(a), cb(b)}; return true; }
        if (i.opc == OPC_crnor && b == c) { t.mnem = "crnot"; t.ops = {cb(a), cb(b)}; return true; }
        return false; }
    default: return false;
    }
}

}  // namespace ppc
