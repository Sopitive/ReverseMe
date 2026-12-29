#include "PpcFmt.h"
#include <cstdio>

namespace ppc {

std::string HexImm(int64_t v, bool uns) {
    char b[40];
    if (!uns && v < 0) std::snprintf(b, sizeof b, "-0x%llX", (unsigned long long)(-v));
    else if (v < 10) std::snprintf(b, sizeof b, "%lld", (long long)v);
    else std::snprintf(b, sizeof b, "0x%llX", (unsigned long long)v);
    return b;
}

std::string RegName(OK k, unsigned r) {
    char b[24];
    switch (k) {
    case OK::Gpr: std::snprintf(b, sizeof b, "r%u", r); break;
    case OK::Fpr: std::snprintf(b, sizeof b, "f%u", r); break;
    case OK::Vr: std::snprintf(b, sizeof b, "v%u", r); break;
    case OK::CrField: std::snprintf(b, sizeof b, "cr%u", r); break;
    case OK::CrBit: {   // 4*crN+lt/gt/eq/so
        static const char* bn[] = {"lt", "gt", "eq", "so"};
        std::snprintf(b, sizeof b, "4*cr%u+%s", r >> 2, bn[r & 3]); break; }
    default: std::snprintf(b, sizeof b, "?%u", r);
    }
    return b;
}

std::string SprName(unsigned s) {
    switch (s) {
    case 1: return "xer"; case 8: return "lr"; case 9: return "ctr"; case 18: return "dsisr"; case 19: return "dar";
    case 22: return "dec"; case 25: return "sdr1"; case 26: return "srr0"; case 27: return "srr1";
    case 256: return "vrsave"; case 268: return "tbl"; case 269: return "tbu"; case 272: return "sprg0";
    case 273: return "sprg1"; case 274: return "sprg2"; case 275: return "sprg3"; case 287: return "pvr";
    case 1008: return "hid0"; case 1009: return "hid1"; case 1013: return "hid6"; case 1023: return "pir";
    }
    char b[24]; std::snprintf(b, sizeof b, "spr%u", s); return b;
}

std::string FullMnemonic(const Insn& i) {
    std::string m = i.mnem;
    if (i.oe) m += 'o';
    if (i.lk) m += 'l';
    if (i.aa) m += 'a';
    if (i.rc) m += '.';
    return m;
}

static void Operands(const Insn& i, const FmtOpts& o, std::vector<std::string>& out) {
    for (int k = 0; k < i.nops; k++) {
        const Operand& p = i.ops[k];
        switch (p.k) {
        case OK::Gpr:
            // rA|0 slots print as the literal 0 in the extended syntax of addi / lwzx etc.
            if (!o.raw && p.reg == 0 && p.zero0) out.push_back("0");
            else out.push_back(RegName(p.k, p.reg));
            break;
        case OK::Fpr: case OK::Vr: case OK::CrField: case OK::CrBit: out.push_back(RegName(p.k, p.reg)); break;
        case OK::Spr: out.push_back(SprName(p.reg)); break;
        case OK::Imm:
            if (!o.raw && p.imm == 0 && k == 2 && (i.opc == OPC_dcbt || i.opc == OPC_dcbtst)) break;   // TH hint 0 is implicit
            out.push_back(HexImm(p.imm, p.uns)); break;
        case OK::Target: {
            std::string s = (o.sym && !o.raw) ? o.sym((uint32_t)p.imm) : std::string();
            if (s.empty()) { char b[24]; std::snprintf(b, sizeof b, "0x%llX", (unsigned long long)(uint32_t)p.imm); s = b; }
            out.push_back(s); break; }
        case OK::Mem:
            out.push_back(HexImm(p.imm, false) + "(" + (p.base == 0xFF ? "0" : RegName(OK::Gpr, p.base)) + ")"); break;
        case OK::MemX:
            out.push_back(p.base == 0xFF ? "0" : RegName(OK::Gpr, p.base));
            out.push_back(RegName(OK::Gpr, p.idx)); break;
        default: break;
        }
    }
}

Text FormatParts(const Insn& i, const FmtOpts& o) {
    Text t;
    if (!i.valid()) { char b[24]; std::snprintf(b, sizeof b, "0x%08X", i.word); t.mnem = ".long"; t.ops.push_back(b); return t; }
    t.mnem = FullMnemonic(i);
    Operands(i, o, t.ops);
    if (o.aliases && !o.raw) ApplyAlias(i, t, o);
    return t;
}

std::string Format(const Insn& i, const FmtOpts& o) {
    Text t = FormatParts(i, o);
    std::string s = t.mnem;
    for (size_t k = 0; k < t.ops.size(); k++) s += (k ? ", " : " ") + t.ops[k];
    return s;
}

}  // namespace ppc
