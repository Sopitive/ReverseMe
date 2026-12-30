#include "Ppc.h"
#include <cstring>

namespace ppc {

MemInfo MemInfoOf(const Insn& i) {
    MemInfo m;
    const char* n = i.mnem;
    size_t len = strlen(n);
    auto has = [&](const char* s) { return strstr(n, s) != nullptr; };
    m.indexed = i.nops && i.ops[i.nops - 1].k == OK::MemX;
    m.vec = (n[0] == 'l' && n[1] == 'v') || (n[0] == 's' && n[1] == 't' && n[2] == 'v');
    m.fp = (n[0] == 'l' && n[1] == 'f') || (n[0] == 's' && n[1] == 't' && n[2] == 'f');
    m.update = len > 1 && (n[len - 1] == 'u' || (len > 2 && n[len - 2] == 'u' && n[len - 1] == 'x')) && !m.vec
               && strcmp(n, "stdcx") && strcmp(n, "stwcx");
    m.brev = has("brx");
    m.reserve = has("arx") || has("cx");
    m.algebraic = !strcmp(n, "lha") || !strcmp(n, "lhau") || !strcmp(n, "lhax") || !strcmp(n, "lhaux")
               || !strcmp(n, "lwa") || !strcmp(n, "lwax") || !strcmp(n, "lwaux");
    if (m.vec) m.size = 16;
    else if (!strcmp(n, "lmw") || !strcmp(n, "stmw") || has("sw")) m.size = 0;
    else if (m.fp) m.size = (has("fs")) ? 4 : (has("fiw") ? 4 : 8);
    else if (!strncmp(n, "lb", 2) || !strncmp(n, "stb", 3) ) m.size = 1;
    else if (!strncmp(n, "lh", 2) || !strncmp(n, "sth", 3)) m.size = 2;
    else if (!strncmp(n, "lw", 2) || !strncmp(n, "stw", 3)) m.size = 4;
    else if (!strncmp(n, "ld", 2) || !strncmp(n, "std", 3)) m.size = 8;
    if (!strcmp(n, "lvebx") || !strcmp(n, "stvebx")) m.size = 1;
    if (!strcmp(n, "lvehx") || !strcmp(n, "stvehx")) m.size = 2;
    if (!strncmp(n, "lvewx", 5) || !strncmp(n, "stvewx", 6)) m.size = 4;
    return m;
}

uint32_t GprDefs(const Insn& i) {
    if (!i.valid()) return 0;
    uint32_t m = 0;
    auto bit = [](unsigned r) { return r < 32 ? 1u << r : 0u; };
    if (i.cls == IC::Load || i.cls == IC::Store) {
        MemInfo mi = MemInfoOf(i);
        if (i.cls == IC::Load && !mi.fp && !mi.vec) {
            if (!strcmp(i.mnem, "lmw")) { for (unsigned r = i.ops[0].reg; r < 32; r++) m |= bit(r); }
            else if (i.ops[0].k == OK::Gpr) m |= bit(i.ops[0].reg);
        }
        if (mi.update && i.nops) {
            const Operand& mo = i.ops[i.nops - 1];
            if (mo.base != 0xFF) m |= bit(mo.base);
        }
        return m;
    }
    if (i.cls == IC::Branch || i.cls == IC::Cr) return 0;
    if (i.nops && i.ops[0].k == OK::Gpr) {
        switch (i.opc) {
        case OPC_mtmsr: case OPC_mtmsrd: case OPC_dcbf: case OPC_dcbi: case OPC_dcbst: case OPC_dcbt: case OPC_dcbtst:
        case OPC_dcbz: case OPC_dcbz128: case OPC_icbi: case OPC_tw: case OPC_td: case OPC_twi: case OPC_tdi: return 0;
        default: m |= bit(i.ops[0].reg);
        }
    }
    return m;
}

static bool BoAlways(const Insn& i) { return (i.ops[0].imm & 0x14) == 0x14; }

bool IsCall(const Insn& i) { return IsBranch(i) && i.lk; }
bool IsReturn(const Insn& i) { return i.opc == OPC_bclrx && !i.lk && BoAlways(i); }
bool IsUncondBranch(const Insn& i) {
    if (i.opc == OPC_bx) return true;
    return (i.opc == OPC_bclrx || i.opc == OPC_bcctrx || i.opc == OPC_bcx) && BoAlways(i);
}
bool IsCondBranch(const Insn& i) { return (i.opc == OPC_bcx || i.opc == OPC_bclrx || i.opc == OPC_bcctrx) && !BoAlways(i); }
bool IsIndirectBranch(const Insn& i) { return i.opc == OPC_bclrx || i.opc == OPC_bcctrx; }
int BranchTarget(const Insn& i, uint32_t* out) {
    if (i.opc == OPC_bx) { *out = (uint32_t)i.ops[0].imm; return 1; }
    if (i.opc == OPC_bcx) { *out = (uint32_t)i.ops[2].imm; return 1; }
    return 0;
}

}  // namespace ppc
