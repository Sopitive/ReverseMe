#pragma once
// sdk/TypesInfer.h -- which parameter of an SDK function is a pointer to which reflected class. A linear scan of the
// function tracks which registers still hold argument 1..4 (mov / lea / add keep the origin, any other write or a call
// clears it) and collects the displacements used through each. A class is assigned to an argument when most of the
// argument's displacements are fields of that class (own or inherited) and several of them belong to no other class.
#include "Stitch.h"
#include "../LibSig.h"
#include <capstone/capstone.h>

namespace sdkverb {

struct ArgUse { std::set<int64_t> disp[5], rd[5], wr[5]; std::set<uint64_t> imm; unsigned xmmArgs = 0; /* bit i: xmm<i> read before it was written (a float argument) */ };

inline ArgUse ScanArgUse(csh h, const libsig::Image& im, uint32_t b, uint32_t e) {
    ArgUse u; if (!im.In(b, e - b)) return u; cs_insn* ins = nullptr; size_t n = cs_disasm(h, im.img.data() + b, e - b, im.base + b, 0, &ins); if (!n) return u;
    std::map<unsigned, int> org = { { X86_REG_RCX, 1 }, { X86_REG_RDX, 2 }, { X86_REG_R8, 3 }, { X86_REG_R9, 4 } };
    auto canon = [](unsigned r) -> unsigned { switch (r) { case X86_REG_ECX: case X86_REG_CX: return X86_REG_RCX; case X86_REG_EDX: case X86_REG_DX: return X86_REG_RDX; case X86_REG_R8D: case X86_REG_R8W: return X86_REG_R8;
        case X86_REG_R9D: case X86_REG_R9W: return X86_REG_R9; default: return r; } };
    unsigned wrote = 0;
    for (size_t i = 0; i < n; ++i) { const cs_insn& in = ins[i]; if (!in.detail) continue; const cs_x86& d = in.detail->x86;
        for (int k = 0; k < d.op_count; ++k) { const cs_x86_op& o = d.operands[k];
            if (o.type == X86_OP_MEM && o.mem.base && !o.mem.index) { auto it = org.find(canon(o.mem.base)); if (it != org.end() && o.mem.disp >= 0 && o.mem.disp < 0x2000 && in.id != X86_INS_LEA) { u.disp[it->second].insert(o.mem.disp); (o.access & CS_AC_WRITE ? u.wr : u.rd)[it->second].insert(o.mem.disp); } }
            else if (o.type == X86_OP_IMM && in.id != X86_INS_CALL && in.id != X86_INS_JMP && (o.imm > 0xFF || o.imm < -0xFF) && in.id != X86_INS_LEA && !(in.id >= X86_INS_JAE && in.id <= X86_INS_JS)) u.imm.insert((uint64_t)o.imm & 0xFFFFFFFFull);
            else if (o.type == X86_OP_REG && o.reg >= X86_REG_XMM0 && o.reg <= X86_REG_XMM3) { unsigned x = o.reg - X86_REG_XMM0; if (!(wrote & (1u << x)) && (o.access & CS_AC_READ)) u.xmmArgs |= 1u << x; if (o.access & CS_AC_WRITE) wrote |= 1u << x; } }
        if (in.id == X86_INS_CALL) { for (unsigned r : { (unsigned)X86_REG_RAX, (unsigned)X86_REG_RCX, (unsigned)X86_REG_RDX, (unsigned)X86_REG_R8, (unsigned)X86_REG_R9, (unsigned)X86_REG_R10, (unsigned)X86_REG_R11 }) org.erase(r); continue; }
        if (d.op_count >= 1 && d.operands[0].type == X86_OP_REG && (in.id == X86_INS_MOV || in.id == X86_INS_LEA || in.id == X86_INS_ADD || in.id == X86_INS_SUB || in.id == X86_INS_CMP || in.id == X86_INS_TEST || in.id == X86_INS_MOVZX || in.id == X86_INS_MOVSX || in.id == X86_INS_MOVSXD || in.id == X86_INS_XOR || in.id == X86_INS_OR || in.id == X86_INS_AND)) {
            unsigned dst = canon(d.operands[0].reg); if (in.id == X86_INS_CMP || in.id == X86_INS_TEST) continue;
            int src = 0; if (d.op_count >= 2) { if (d.operands[1].type == X86_OP_REG) { auto s = org.find(canon(d.operands[1].reg)); if (s != org.end()) src = s->second; }
                else if (d.operands[1].type == X86_OP_MEM && in.id == X86_INS_LEA && d.operands[1].mem.base) { auto s = org.find(canon(d.operands[1].mem.base)); if (s != org.end()) src = s->second; } }
            if (in.id == X86_INS_MOV && src) org[dst] = src; else if (in.id == X86_INS_LEA && src) org[dst] = src; else if ((in.id == X86_INS_ADD || in.id == X86_INS_SUB) && org.count(dst)) {}
            else org.erase(dst); } }
    cs_free(ins, n); return u;
}

} // namespace sdkverb
#include "TypesInfer2.h"
