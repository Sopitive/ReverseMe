#pragma once
// sdk/Emu.h -- a tiny straight-line register tracker over a SMALL function (static-initialiser /
// accessor shapes: lea/mov/xor into argument registers, stores to globals and the stack, one call).
// It answers "what were the arguments of the call" and "what did the function store where" without a
// decompile. Not a decompiler: any control flow beyond the first ret stops it.
#include "Input.h"
#include <capstone/capstone.h>
#include <map>

namespace sdk {

struct V { bool k = false; uint64_t v = 0; uint64_t callRet = 0; int sym = 0; int64_t off = 0; };   // sym 1: arg0 + off      // known constant / result of a call to callRet
struct CallEv { uint64_t site = 0, target = 0; V reg[4]; std::map<int, V> stk; };   // reg = rcx rdx r8 r9; stk by [rsp+disp]
struct StoreEv { uint64_t dst = 0; V val; };
struct EmuOut { std::vector<CallEv> calls; std::vector<StoreEv> stores; std::vector<std::pair<int64_t, V>> thisStores; V rax; bool ok = false; };

inline int Canon(unsigned r) {   // capstone x86_reg -> 0..15 (rax rcx rdx rbx rsp rbp rsi rdi r8..r15), -1 if not a GPR
    switch (r) {
    case X86_REG_RAX: case X86_REG_EAX: case X86_REG_AX: case X86_REG_AL: return 0;
    case X86_REG_RCX: case X86_REG_ECX: case X86_REG_CX: case X86_REG_CL: return 1;
    case X86_REG_RDX: case X86_REG_EDX: case X86_REG_DX: case X86_REG_DL: return 2;
    case X86_REG_RBX: case X86_REG_EBX: case X86_REG_BX: case X86_REG_BL: return 3;
    case X86_REG_RSP: return 4; case X86_REG_RBP: return 5;
    case X86_REG_RSI: case X86_REG_ESI: case X86_REG_SI: case X86_REG_SIL: return 6;
    case X86_REG_RDI: case X86_REG_EDI: case X86_REG_DI: case X86_REG_DIL: return 7;
    case X86_REG_R8: case X86_REG_R8D: case X86_REG_R8W: case X86_REG_R8B: return 8;
    case X86_REG_R9: case X86_REG_R9D: case X86_REG_R9W: case X86_REG_R9B: return 9;
    case X86_REG_R10: case X86_REG_R10D: return 10; case X86_REG_R11: case X86_REG_R11D: return 11;
    case X86_REG_R12: case X86_REG_R12D: return 12; case X86_REG_R13: case X86_REG_R13D: return 13;
    case X86_REG_R14: case X86_REG_R14D: return 14; case X86_REG_R15: case X86_REG_R15D: return 15;
    default: return -1; }
}

inline bool Emulate(const Input& I, size_t f, EmuOut& o, size_t maxBytes = 0x180) {
    o = EmuOut(); uint32_t n = I.size(f); if (n > maxBytes) n = (uint32_t)maxBytes;
    std::vector<uint8_t> code(n); if (!I.rd(I.fb[f], code.data(), n)) return false;
    csh h = 0; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return false;
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON); cs_insn* in = cs_malloc(h); V reg[16]; reg[1].sym = 1;
    const uint8_t* p = code.data(); size_t left = n; uint64_t addr = I.base + I.fb[f]; std::map<int, V> stk;
    auto setImm = [&](int r, uint64_t v) { if (r >= 0) { reg[r] = V(); reg[r].k = true; reg[r].v = v; } };
    while (left && cs_disasm_iter(h, &p, &left, &addr, in)) {
        const cs_x86& x = in->detail->x86; auto& op = x.operands;
        if (in->id == X86_INS_RET) { o.rax = reg[0]; o.ok = true; break; }
        if (in->id == X86_INS_LEA && x.op_count == 2 && op[0].type == X86_OP_REG && op[1].type == X86_OP_MEM && op[1].mem.base == X86_REG_RIP)
            setImm(Canon(op[0].reg), in->address + in->size + op[1].mem.disp);
        else if (in->id == X86_INS_LEA && x.op_count == 2 && op[0].type == X86_OP_REG && op[1].type == X86_OP_MEM && op[1].mem.index == X86_REG_INVALID &&
                 Canon(op[1].mem.base) >= 0 && reg[Canon(op[1].mem.base)].k) setImm(Canon(op[0].reg), reg[Canon(op[1].mem.base)].v + op[1].mem.disp);
        else if (in->id == X86_INS_LEA && x.op_count == 2 && op[0].type == X86_OP_REG && op[1].type == X86_OP_MEM && op[1].mem.index == X86_REG_INVALID &&
                 Canon(op[1].mem.base) >= 0 && reg[Canon(op[1].mem.base)].sym && Canon(op[0].reg) >= 0) {
            V t; t.sym = 1; t.off = reg[Canon(op[1].mem.base)].off + op[1].mem.disp; reg[Canon(op[0].reg)] = t; }
        else if (in->id == X86_INS_XOR && x.op_count == 2 && op[0].type == X86_OP_REG && op[1].type == X86_OP_REG && op[0].reg == op[1].reg) setImm(Canon(op[0].reg), 0);
        else if (in->id == X86_INS_AND && x.op_count == 2 && op[0].type == X86_OP_MEM && op[1].type == X86_OP_IMM && op[1].imm == 0 &&
                 op[0].mem.base == X86_REG_RSP && op[0].mem.index == X86_REG_INVALID) { V z; z.k = true; stk[(int)op[0].mem.disp] = z; }
        else if (in->id == X86_INS_MOV && x.op_count == 2) {
            int d = op[0].type == X86_OP_REG ? Canon(op[0].reg) : -1; V s;
            if (op[1].type == X86_OP_IMM) { s.k = true; s.v = (uint64_t)op[1].imm; }
            else if (op[1].type == X86_OP_REG && Canon(op[1].reg) >= 0) s = reg[Canon(op[1].reg)];
            if (op[0].type == X86_OP_REG) { if (d >= 0) { if (op[1].type == X86_OP_MEM) reg[d] = V(); else reg[d] = s; } }
            else if (op[0].type == X86_OP_MEM) {
                if (op[0].mem.base == X86_REG_RSP && op[0].mem.index == X86_REG_INVALID) stk[(int)op[0].mem.disp] = s;
                else if (Canon(op[0].mem.base) >= 0 && reg[Canon(op[0].mem.base)].sym) o.thisStores.push_back({ reg[Canon(op[0].mem.base)].off + op[0].mem.disp, s });
                else if (op[0].mem.base == X86_REG_RIP) o.stores.push_back({ in->address + in->size + op[0].mem.disp, s }); }
        } else if ((in->id == X86_INS_CALL || in->id == X86_INS_JMP) && x.op_count == 1 && op[0].type == X86_OP_IMM) {
            CallEv c; c.site = in->address; c.target = (uint64_t)op[0].imm; c.reg[0] = reg[1]; c.reg[1] = reg[2]; c.reg[2] = reg[8]; c.reg[3] = reg[9]; c.stk = stk;
            o.calls.push_back(c);
            if (in->id == X86_INS_JMP) { o.ok = true; break; }
            for (int r : { 0, 1, 2, 8, 9, 10, 11 }) reg[r] = V(); reg[0].callRet = c.target;
        } else if (in->id == X86_INS_JMP || in->id == X86_INS_JE || in->id == X86_INS_JNE) { if (in->id == X86_INS_JMP) break; }
    }
    cs_free(in, 1); cs_close(&h); return o.ok;
}

} // namespace sdk
