// LiveDisplace.h — displaced execution of the one instruction a software breakpoint covers.
//
// The old way to continue past an int3 was: put the original byte back, single-step, put
// the 0xCC back. While the byte is restored every OTHER running thread passes the address
// without trapping, so a function called from several threads loses hits. Instead each
// breakpoint gets a "slot" in a small executable block in the target (allocated once with
// VirtualAlloc through the agent's call machinery) holding
//
//     <the original instruction, relocated>   jmp qword [rip+0]   dq <addr + len>
//
// and the trapped thread simply continues at the slot: the int3 never leaves memory.
// Relative branches, calls and returns are not copied but emulated by the agent (Kind::
// Emulate*). An instruction with a RIP-relative operand is copied with its displacement
// re-based, which needs the slot within +-2 GB of the original (the block is allocated near
// the module); when that is impossible Plan() says Unsupported and the caller falls back to
// the old restore-and-step.
#pragma once
#include <cstdint>
#include <cstring>
#include <vector>
#include <capstone/capstone.h>

namespace displace {

static const size_t kSlotSize = 32;   // <= 15-byte insn + 6-byte jmp [rip+0] + 8-byte target

enum class Kind { Copy, Jmp, Call, Jcc, Ret, Unsupported };

struct Plan {
    Kind kind = Kind::Unsupported;
    uint32_t len = 0;                 // original instruction length
    uint64_t target = 0;              // Jmp / Call / Jcc: branch target
    unsigned cc = 0;                  // Jcc: capstone instruction id
    uint32_t retPop = 0;              // Ret: extra bytes popped (ret imm16)
    std::vector<uint8_t> slot;        // Copy: the slot bytes to write (kSlotSize)
    const char* why = "";             // Unsupported: reason
};

// Evaluate a Jcc condition (capstone id) against RFLAGS.
inline bool JccTaken(unsigned id, uint64_t fl) {
    bool CF = fl & 1, PF = fl & 4, ZF = fl & 0x40, SF = fl & 0x80, OF = fl & 0x800;
    switch (id) {
    case X86_INS_JO: return OF;   case X86_INS_JNO: return !OF;
    case X86_INS_JB: return CF;   case X86_INS_JAE: return !CF;
    case X86_INS_JE: return ZF;   case X86_INS_JNE: return !ZF;
    case X86_INS_JBE: return CF || ZF;  case X86_INS_JA: return !CF && !ZF;
    case X86_INS_JS: return SF;   case X86_INS_JNS: return !SF;
    case X86_INS_JP: return PF;   case X86_INS_JNP: return !PF;
    case X86_INS_JL: return SF != OF;   case X86_INS_JGE: return SF == OF;
    case X86_INS_JLE: return ZF || SF != OF;  case X86_INS_JG: return !ZF && SF == OF;
    default: return false;
    }
}
inline bool IsJcc(unsigned id) {
    switch (id) {
    case X86_INS_JO: case X86_INS_JNO: case X86_INS_JB: case X86_INS_JAE: case X86_INS_JE:
    case X86_INS_JNE: case X86_INS_JBE: case X86_INS_JA: case X86_INS_JS: case X86_INS_JNS:
    case X86_INS_JP: case X86_INS_JNP: case X86_INS_JL: case X86_INS_JGE: case X86_INS_JLE:
    case X86_INS_JG: return true;
    default: return false;
    }
}

// Decide how to execute the instruction at `addr` (original bytes `code`, n >= 15 if the
// mapping allows) from `slot`. Pure: no process access.
inline Plan Make(const uint8_t* code, size_t n, uint64_t addr, uint64_t slot) {
    Plan p;
    static csh h = 0; static bool init = false;
    if (!init) { init = true; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) == CS_ERR_OK) cs_option(h, CS_OPT_DETAIL, CS_OPT_ON); else h = 0; }
    if (!h) { p.why = "capstone unavailable"; return p; }
    cs_insn* in = nullptr;
    if (cs_disasm(h, code, n, addr, 1, &in) != 1) { p.why = "undecodable instruction"; return p; }
    const cs_insn& I = in[0]; const cs_x86& X = I.detail->x86;
    p.len = I.size;
    unsigned id = I.id;
    bool relImm = X.op_count == 1 && X.operands[0].type == X86_OP_IMM;
    if ((id == X86_INS_JMP || id == X86_INS_CALL) && relImm) {
        p.kind = id == X86_INS_JMP ? Kind::Jmp : Kind::Call; p.target = (uint64_t)X.operands[0].imm;
    } else if (IsJcc(id) && relImm) {
        p.kind = Kind::Jcc; p.cc = id; p.target = (uint64_t)X.operands[0].imm;
    } else if (id == X86_INS_RET) {
        p.kind = Kind::Ret; p.retPop = (X.op_count == 1 && X.operands[0].type == X86_OP_IMM) ? (uint32_t)X.operands[0].imm : 0;
    } else if (id == X86_INS_JRCXZ || id == X86_INS_JECXZ || id == X86_INS_LOOP || id == X86_INS_LOOPE ||
               id == X86_INS_LOOPNE || id == X86_INS_SYSCALL || id == X86_INS_INT3) {
        p.why = "instruction cannot run displaced";
    } else {
        p.kind = Kind::Copy;
        p.slot.assign(kSlotSize, 0xCC);
        memcpy(p.slot.data(), code, I.size);
        bool ripRel = false;
        for (int i = 0; i < X.op_count; ++i)
            if (X.operands[i].type == X86_OP_MEM && X.operands[i].mem.base == X86_REG_RIP) ripRel = true;
        if (ripRel) {
            const cs_x86_encoding& E = X.encoding;
            if (E.disp_offset == 0 || E.disp_size != 4) { p.kind = Kind::Unsupported; p.why = "rip-relative operand without disp32"; }
            else {
                int64_t abs = (int64_t)(addr + I.size) + X.disp;          // the operand's absolute address
                int64_t nd = abs - (int64_t)(slot + I.size);
                if (nd < INT32_MIN || nd > INT32_MAX) { p.kind = Kind::Unsupported; p.why = "slot out of rip-relative range"; }
                else { int32_t d32 = (int32_t)nd; memcpy(p.slot.data() + E.disp_offset, &d32, 4); }
            }
        }
        if (p.kind == Kind::Copy) {
            static const uint8_t jmp[6] = { 0xFF, 0x25, 0, 0, 0, 0 };   // jmp qword [rip+0]
            uint64_t back = addr + I.size;
            memcpy(p.slot.data() + I.size, jmp, 6);
            memcpy(p.slot.data() + I.size + 6, &back, 8);
        } else p.slot.clear();
    }
    cs_free(in, 1);
    return p;
}

} // namespace displace
