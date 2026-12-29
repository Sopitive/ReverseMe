#pragma once
// pex/Disasm.h -- a small, capstone-backed x64 instruction view for the pattern analyses (driver dispatch tables, IOCTL switches,
// WDF calls, callback registration). It keeps only what those need: general-purpose registers numbered 0..15 (RAX..R15), immediates,
// memory operands (base / index / scale / disp, RIP-relative resolved to an rva) and the direct branch target.
#include "pex/CodeIdx.h"

namespace pex {

enum Reg : int { RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14, R15, RNONE = -1, RIP = 100, ROTHER = 101 };

struct Op {
    enum K : uint8_t { None, R, Imm, Mem } k = None;
    int reg = RNONE;                      // R: the register; Mem: the base register (RIP for rip-relative; RNONE if absent)
    int index = RNONE; int scale = 1;     // Mem
    int64_t imm = 0;                      // Imm: value;  Mem: displacement
    uint8_t size = 0;                     // access size in bytes
    uint32_t ripTarget = 0;               // Mem with RIP base: the rva addressed
};

enum Mn : uint8_t { M_OTHER, M_MOV, M_LEA, M_ADD, M_SUB, M_CMP, M_TEST, M_AND, M_OR, M_XOR, M_CALL, M_JMP, M_JCC, M_RET, M_PUSH, M_POP, M_MOVZX, M_MOVSX,
                    M_MOVSXD, M_NOP, M_INT3, M_INC, M_DEC, M_XCHG, M_SHL, M_SHR, M_IMUL, M_NEG, M_NOT, M_STOS, M_UD2, M_INT, M_MOVS };
enum Cc : uint8_t { C_NONE, C_E, C_NE, C_A, C_AE, C_B, C_BE, C_G, C_GE, C_L, C_LE, C_S, C_NS, C_OTHER };

struct Ins {
    uint32_t rva = 0; uint8_t len = 0; Mn mn = M_OTHER; Cc cc = C_NONE; uint8_t nops = 0; Op op[3];
    uint32_t target = 0;                  // direct call/jmp/jcc target rva (0: indirect or none)
    bool indirect = false;                // call/jmp through a register or memory
    bool rep = false; uint8_t elem = 0;   // M_MOVS / M_STOS: rep prefix and element size
};

// Decode [begin, end) of the image (linear sweep; stops at the end). Returns the instruction count.
size_t Decode(const CodeIdx& ci, uint32_t begin, uint32_t end, std::vector<Ins>& out);

} // namespace pex
