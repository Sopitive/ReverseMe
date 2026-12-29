// pex/Disasm.cpp -- see Disasm.h.
#include "pex/Disasm.h"
#include <capstone/capstone.h>
#include <mutex>

namespace pex {

static int Gpr(unsigned r) {
    switch (r) {
    case X86_REG_AL: case X86_REG_AH: case X86_REG_AX: case X86_REG_EAX: case X86_REG_RAX: return RAX;
    case X86_REG_CL: case X86_REG_CH: case X86_REG_CX: case X86_REG_ECX: case X86_REG_RCX: return RCX;
    case X86_REG_DL: case X86_REG_DH: case X86_REG_DX: case X86_REG_EDX: case X86_REG_RDX: return RDX;
    case X86_REG_BL: case X86_REG_BH: case X86_REG_BX: case X86_REG_EBX: case X86_REG_RBX: return RBX;
    case X86_REG_SPL: case X86_REG_SP: case X86_REG_ESP: case X86_REG_RSP: return RSP;
    case X86_REG_BPL: case X86_REG_BP: case X86_REG_EBP: case X86_REG_RBP: return RBP;
    case X86_REG_SIL: case X86_REG_SI: case X86_REG_ESI: case X86_REG_RSI: return RSI;
    case X86_REG_DIL: case X86_REG_DI: case X86_REG_EDI: case X86_REG_RDI: return RDI;
    case X86_REG_R8B: case X86_REG_R8W: case X86_REG_R8D: case X86_REG_R8: return R8;
    case X86_REG_R9B: case X86_REG_R9W: case X86_REG_R9D: case X86_REG_R9: return R9;
    case X86_REG_R10B: case X86_REG_R10W: case X86_REG_R10D: case X86_REG_R10: return R10;
    case X86_REG_R11B: case X86_REG_R11W: case X86_REG_R11D: case X86_REG_R11: return R11;
    case X86_REG_R12B: case X86_REG_R12W: case X86_REG_R12D: case X86_REG_R12: return R12;
    case X86_REG_R13B: case X86_REG_R13W: case X86_REG_R13D: case X86_REG_R13: return R13;
    case X86_REG_R14B: case X86_REG_R14W: case X86_REG_R14D: case X86_REG_R14: return R14;
    case X86_REG_R15B: case X86_REG_R15W: case X86_REG_R15D: case X86_REG_R15: return R15;
    case X86_REG_RIP: return RIP;
    case X86_REG_INVALID: return RNONE;
    default: return ROTHER;
    }
}

static Mn MnOf(unsigned id) {
    switch (id) {
    case X86_INS_MOV: return M_MOV;       case X86_INS_LEA: return M_LEA;       case X86_INS_ADD: return M_ADD;     case X86_INS_SUB: return M_SUB;
    case X86_INS_CMP: return M_CMP;       case X86_INS_TEST: return M_TEST;     case X86_INS_AND: return M_AND;     case X86_INS_OR: return M_OR;
    case X86_INS_XOR: return M_XOR;       case X86_INS_CALL: return M_CALL;     case X86_INS_JMP: return M_JMP;     case X86_INS_RET: return M_RET;
    case X86_INS_PUSH: return M_PUSH;     case X86_INS_POP: return M_POP;       case X86_INS_MOVZX: return M_MOVZX; case X86_INS_MOVSX: return M_MOVSX;
    case X86_INS_MOVSXD: return M_MOVSXD; case X86_INS_NOP: return M_NOP;       case X86_INS_INT3: return M_INT3;   case X86_INS_INC: return M_INC;
    case X86_INS_DEC: return M_DEC;       case X86_INS_XCHG: return M_XCHG;     case X86_INS_SHL: return M_SHL;     case X86_INS_SHR: return M_SHR;
    case X86_INS_IMUL: return M_IMUL;     case X86_INS_NEG: return M_NEG;       case X86_INS_NOT: return M_NOT;     case X86_INS_STOSQ: case X86_INS_STOSD: case X86_INS_STOSB: case X86_INS_STOSW: return M_STOS;
    case X86_INS_MOVSQ: case X86_INS_MOVSD: case X86_INS_MOVSB: case X86_INS_MOVSW: return M_MOVS;
    case X86_INS_UD2: return M_UD2;       case X86_INS_INT: return M_INT;
    default: return M_OTHER;
    }
}

static Cc CcOf(unsigned id) {
    switch (id) {
    case X86_INS_JE: return C_E;   case X86_INS_JNE: return C_NE; case X86_INS_JA: return C_A;   case X86_INS_JAE: return C_AE; case X86_INS_JB: return C_B;
    case X86_INS_JBE: return C_BE; case X86_INS_JG: return C_G;   case X86_INS_JGE: return C_GE; case X86_INS_JL: return C_L;   case X86_INS_JLE: return C_LE;
    case X86_INS_JS: return C_S;   case X86_INS_JNS: return C_NS;
    case X86_INS_JO: case X86_INS_JNO: case X86_INS_JP: case X86_INS_JNP: case X86_INS_JCXZ: case X86_INS_JECXZ: case X86_INS_JRCXZ: return C_OTHER;
    default: return C_NONE;
    }
}

size_t Decode(const CodeIdx& ci, uint32_t begin, uint32_t end, std::vector<Ins>& out) {
    static thread_local csh h = 0;
    if (!h) { if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) { h = 0; return 0; } cs_option(h, CS_OPT_DETAIL, CS_OPT_ON); }
    const auto& g = ci.im->img; if (begin >= end || end > g.size()) return 0;
    cs_insn* in = nullptr; size_t n = cs_disasm(h, g.data() + begin, end - begin, ci.im->base + begin, 0, &in), added = 0;
    for (size_t i = 0; i < n; ++i) {
        cs_x86& d = in[i].detail->x86; Ins x; x.rva = (uint32_t)(in[i].address - ci.im->base); x.len = (uint8_t)in[i].size;
        x.mn = MnOf(in[i].id); x.cc = CcOf(in[i].id); if (x.cc != C_NONE) x.mn = M_JCC;
        if (x.mn == M_MOVS && in[i].id == X86_INS_MOVSD && d.op_count > 0 && d.operands[0].type == X86_OP_REG && d.operands[0].reg >= X86_REG_XMM0 && d.operands[0].reg <= X86_REG_XMM31) x.mn = M_OTHER;   // SSE movsd shares the id
        if (x.mn == M_MOVS || x.mn == M_STOS) { x.rep = d.prefix[0] == X86_PREFIX_REP || d.prefix[0] == X86_PREFIX_REPNE; x.elem = in[i].id == X86_INS_MOVSQ || in[i].id == X86_INS_STOSQ ? 8 : in[i].id == X86_INS_MOVSD || in[i].id == X86_INS_STOSD ? 4 : in[i].id == X86_INS_MOVSW || in[i].id == X86_INS_STOSW ? 2 : 1; }
        x.nops = (uint8_t)std::min<int>(d.op_count, 3);
        for (int k = 0; k < x.nops; ++k) { const cs_x86_op& o = d.operands[k]; Op& p = x.op[k]; p.size = o.size;
            if (o.type == X86_OP_REG) { p.k = Op::R; p.reg = Gpr(o.reg); }
            else if (o.type == X86_OP_IMM) { p.k = Op::Imm; p.imm = o.imm; }
            else if (o.type == X86_OP_MEM) { p.k = Op::Mem; p.reg = Gpr(o.mem.base); p.index = Gpr(o.mem.index); p.scale = o.mem.scale; p.imm = o.mem.disp;
                if (p.reg == RIP) p.ripTarget = (uint32_t)(in[i].address + in[i].size + o.mem.disp - ci.im->base); } }
        if ((x.mn == M_CALL || x.mn == M_JMP || x.mn == M_JCC)) {
            if (x.nops && x.op[0].k == Op::Imm) x.target = (uint32_t)(x.op[0].imm - (int64_t)ci.im->base); else x.indirect = true; }
        out.push_back(x); ++added;
    }
    cs_free(in, n); return added;
}

} // namespace pex
