#pragma once
#include "platform_compat.h"
// ---------------------------------------------------------------------------
// MemAccess.h  --  does this memory operand READ, WRITE, or both?
//
// Split out of FieldIo.h so every verb that classifies a memory access answers
// the question the SAME way. fieldwrite, fieldread/fieldio and `digest --where`
// all depend on it, and a verb that disagrees with another about whether an
// instruction writes a field is a verb that will eventually lie about who
// produces that field.
//
// Requires capstone to be included first.
// ---------------------------------------------------------------------------

#include <map>
#include <string>
#include <vector>
#include <algorithm>
#include <cstdio>
#include <cstdlib>

namespace fieldpp {

// Canonical 0..15 index for any width alias of a general-purpose register.
// al/ax/eax/rax all fold to 0. The high-byte regs (ah/ch/dh/bh) fold to their
// containing 64-bit register too: that OVER-approximates the taint set, which is
// the safe direction (we may follow a value we should have dropped, and the
// consumer we then print is still a real instruction we show bytes for).
inline int gpIndex(unsigned r) {
    switch (r) {
    case X86_REG_RAX: case X86_REG_EAX: case X86_REG_AX:  case X86_REG_AL:  case X86_REG_AH:  return 0;
    case X86_REG_RCX: case X86_REG_ECX: case X86_REG_CX:  case X86_REG_CL:  case X86_REG_CH:  return 1;
    case X86_REG_RDX: case X86_REG_EDX: case X86_REG_DX:  case X86_REG_DL:  case X86_REG_DH:  return 2;
    case X86_REG_RBX: case X86_REG_EBX: case X86_REG_BX:  case X86_REG_BL:  case X86_REG_BH:  return 3;
    case X86_REG_RSP: case X86_REG_ESP: case X86_REG_SP:  case X86_REG_SPL: return 4;
    case X86_REG_RBP: case X86_REG_EBP: case X86_REG_BP:  case X86_REG_BPL: return 5;
    case X86_REG_RSI: case X86_REG_ESI: case X86_REG_SI:  case X86_REG_SIL: return 6;
    case X86_REG_RDI: case X86_REG_EDI: case X86_REG_DI:  case X86_REG_DIL: return 7;
    case X86_REG_R8:  case X86_REG_R8D: case X86_REG_R8W: case X86_REG_R8B:  return 8;
    case X86_REG_R9:  case X86_REG_R9D: case X86_REG_R9W: case X86_REG_R9B:  return 9;
    case X86_REG_R10: case X86_REG_R10D:case X86_REG_R10W:case X86_REG_R10B: return 10;
    case X86_REG_R11: case X86_REG_R11D:case X86_REG_R11W:case X86_REG_R11B: return 11;
    case X86_REG_R12: case X86_REG_R12D:case X86_REG_R12W:case X86_REG_R12B: return 12;
    case X86_REG_R13: case X86_REG_R13D:case X86_REG_R13W:case X86_REG_R13B: return 13;
    case X86_REG_R14: case X86_REG_R14D:case X86_REG_R14W:case X86_REG_R14B: return 14;
    case X86_REG_R15: case X86_REG_R15D:case X86_REG_R15W:case X86_REG_R15B: return 15;
    default: return -1;
    }
}
inline const char* gpName(int i) {
    static const char* n[16] = { "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
                                 "r8","r9","r10","r11","r12","r13","r14","r15" };
    return (i >= 0 && i < 16) ? n[i] : "?";
}
// Windows x64 integer argument registers, in order. Index -> arg number (1-based).
inline int argSlotOf(int gp) {
    switch (gp) { case 1: return 1; case 2: return 2; case 8: return 3; case 9: return 4; default: return 0; }
}
// Volatile (caller-saved) integer registers: destroyed across a call.
inline bool isVolatileGp(int gp) {
    return gp == 0 || gp == 1 || gp == 2 || gp == 8 || gp == 9 || gp == 10 || gp == 11;
}
// rsp / rbp. CAUTION: this is a SYNTACTIC test, not "this is a frame local". x64 MSVC omits
// the frame pointer by default, so in optimised code rbp is an ordinary callee-saved pointer
// register and `[rbp+disp]` is a real struct field. Anything that REPORTS a base as a frame
// local must consult fieldpp::unwindFrameRegister() (UNWIND_INFO.FrameRegister) instead —
// this predicate alone produced "FRAME LOCAL" labels on genuine field accesses.
inline bool isStackBase(int gp) { return gp == 4 || gp == 5; }

inline bool isJcc(unsigned id) {
    // The conditional-jump block of the capstone x86 enum, minus the unconditional JMP.
    // JCXZ/JECXZ/JRCXZ live inside this range and are genuinely conditional, so they stay.
    return id >= X86_INS_JAE && id <= X86_INS_JS && id != X86_INS_JMP;
}
inline bool isSetcc(unsigned id) { return id >= X86_INS_SETAE && id <= X86_INS_SETS; }
inline bool isCmovcc(unsigned id) { return id >= X86_INS_CMOVA && id <= X86_INS_CMOVS; }

// Instructions whose first operand is READ-ONLY even though it sits in the
// destination slot: they publish their result in EFLAGS, not in memory. Without
// this list the `access == 0` fallback below turns `test dword [rsi+0x57368], eax`
// into a "read-modify-write ... rewrites the field in place" claim, which is
// simply false -- the field is never written. A confidently wrong writer is worse
// than a missing one, so these are classified as pure reads.
inline bool isFlagsOnlyDest(unsigned int id) {
    switch (id) {
        case X86_INS_TEST: case X86_INS_CMP:
        case X86_INS_BT:                          // bts/btr/btc DO write; plain bt does not
        case X86_INS_CMPSB: case X86_INS_CMPSW: case X86_INS_CMPSD: case X86_INS_CMPSQ:
        case X86_INS_UCOMISS: case X86_INS_UCOMISD: case X86_INS_COMISS: case X86_INS_COMISD:
        case X86_INS_PTEST:
            return true;
        default: return false;
    }
}

// True for the MOV family, legacy and VEX/EVEX alike: mov, movups/movaps, movdqu/movdqa,
// movss/movsd, movd/movq, movnt*, movbe, and every v-prefixed form of the same. Tested on
// the MNEMONIC rather than the instruction id so a capstone build that lacks a particular
// AVX-512 enum still classifies correctly instead of silently falling through.
inline bool isMoveFamily(const char* m) {
    if (!m) return false;
    if (m[0] == 'v') ++m;                       // vmovups -> movups
    return m[0] == 'm' && m[1] == 'o' && m[2] == 'v';
}

// READ-MODIFY-WRITE instructions: the destination operand is BOTH read and written.
// Distinguishing these from pure moves is what makes `rmw` vs `write` meaningful in
// fieldwrite output, and what makes `bts/btr` on a field readable as "this is a bitmask".
inline bool isRmwDest(unsigned int id) {
    switch (id) {
        case X86_INS_ADD: case X86_INS_ADC: case X86_INS_SUB: case X86_INS_SBB:
        case X86_INS_AND: case X86_INS_OR:  case X86_INS_XOR:
        case X86_INS_INC: case X86_INS_DEC: case X86_INS_NEG: case X86_INS_NOT:
        case X86_INS_SHL: case X86_INS_SHR: case X86_INS_SAR:
        case X86_INS_ROL: case X86_INS_ROR: case X86_INS_RCL: case X86_INS_RCR:
        case X86_INS_SHLD: case X86_INS_SHRD:
        case X86_INS_BTS: case X86_INS_BTR: case X86_INS_BTC:
        case X86_INS_XADD: case X86_INS_XCHG: case X86_INS_CMPXCHG:
            return true;
        default: return false;
    }
}

// AUDIT: how often does capstone's own `access` disagree with the encoding-shape model?
// This exists because a single such disagreement (VEX stores) silently produced "nothing
// writes this field" across three verbs. Guessing at the scope of a metadata bug is how
// you fix one instance and leave ten. Enable with REVERSEME_ACCESS_AUDIT=1; the counters
// are only touched when it is on, so the normal path pays one bool check.
struct AccessAudit {
    bool on = false; bool init = false;
    unsigned long long total = 0, disagree = 0;
    std::map<std::string, unsigned long long> byMnem;
};
inline AccessAudit& accessAuditRaw() { static AccessAudit a; return a; }
inline void printAccessAudit() {
    AccessAudit& a = accessAuditRaw();
    if (!a.on || !a.total) return;
    printf("// ACCESS AUDIT: %llu modelled memory-dest operand(s); %llu disagreed with capstone's"
           " own access flags (%.2f%%)\n",
           (unsigned long long)a.total, (unsigned long long)a.disagree,
           100.0 * (double)a.disagree / (double)a.total);
    std::vector<std::pair<unsigned long long, std::string>> v;
    for (auto& kv : a.byMnem) v.push_back({ kv.second, kv.first });
    std::sort(v.rbegin(), v.rend());
    for (size_t i = 0; i < v.size() && i < 25; ++i)
        printf("//   %-16s %llu\n", v[i].second.c_str(), (unsigned long long)v[i].first);
    if (v.size() > 25) printf("//   … and %zu more mnemonic(s)\n", v.size() - 25);
}
inline AccessAudit& accessAudit() {
    AccessAudit& a = accessAuditRaw();
    if (!a.init) { a.init = true; const char* e = std::getenv("REVERSEME_ACCESS_AUDIT"); a.on = (e && e[0]);
                   if (a.on) atexit(&printAccessAudit); }   // one report per process, whatever the verb
    return a;
}

// Handles the case where capstone leaves `access` unset by falling back to an
// opcode-shape rule rather than dropping the operand.
inline bool memAccessFlags(const cs_insn& in, const cs_x86_op& op, int opIndex, bool& reads, bool& writes) {
    reads = (op.access & CS_AC_READ) != 0;
    writes = (op.access & CS_AC_WRITE) != 0;
    if (op.access == 0) {
        // Conservative fallback: operand 0 of a two-operand data-movement insn is
        // a write; anything else that touches memory is at least a read. Marking
        // both is the non-omitting choice -- EXCEPT for compare-style instructions,
        // where claiming a write is not conservative, it is wrong.
        if (opIndex == 0 && in.detail->x86.op_count >= 2 && !isFlagsOnlyDest(in.id)) {
            writes = true; reads = (in.id != X86_INS_MOV && in.id != X86_INS_MOVZX && in.id != X86_INS_MOVSX && in.id != X86_INS_MOVSXD);
        }
        else reads = true;
    }
    // AVX/SSE STORE MISCLASSIFICATION -- trust the ENCODING over capstone's flag.
    // capstone reports the memory DESTINATION of a VEX-encoded store as READ-only:
    // `vmovups ymmword ptr [r13 + 0x4584], ymm0` (c4 c1 7c 11 ..., VEX opcode 0x11 = store)
    // comes back CS_AC_READ with no CS_AC_WRITE. Because access != 0 the fallback above
    // never fired, so every verb built on this agreed that NOTHING writes the field:
    // `fieldwrite 0x4584` -> 0 sites and `digest --where writes:0x4584` -> 0 of 14674
    // functions, for a field written by four consecutive ymm stores in sub_18055C720.
    // Worse than a missing answer, that consistency reads as corroboration -- an RE pass
    // concluded the machine tier "is only ever bulk-copied" and shipped it as fact.
    // For the MOV family the encoding alone settles it: memory in operand 0 is the
    // destination, and a pure move does not read what it overwrites.
    // The MODEL: for instruction classes whose semantics the ENCODING already settles, derive
    // access from the class and let capstone's table be the fallback, not the authority.
    //   - flags-only dest (cmp/test/bt/ucomis*)  -> operand 0 reads, never writes
    //   - MOV family                             -> operand 0 is written, not read
    //   - read-modify-write (add/or/bts/xadd/..) -> operand 0 is read AND written
    // Anything outside these classes keeps capstone's answer.
    bool csR = reads, csW = writes; bool modelled = false;
    if (opIndex == 0 && in.detail->x86.op_count >= 1 && !isFlagsOnlyDest(in.id)) {
        if (isMoveFamily(in.mnemonic) && in.detail->x86.op_count >= 2) { writes = true; reads = false; modelled = true; }
        else if (isRmwDest(in.id)) { writes = true; reads = true; modelled = true; }
    }
    if (modelled) {
        AccessAudit& aa = accessAudit();
        if (aa.on) { ++aa.total; if (csR != reads || csW != writes) { ++aa.disagree; ++aa.byMnem[in.mnemonic]; } }
    }
    // Same guard on capstone's own flags: some builds mark cmp/test operand 0 as
    // WRITE because it is the "destination" slot in the encoding.
    if (writes && isFlagsOnlyDest(in.id)) { writes = false; reads = true; }
    return reads || writes;
}

} // namespace fieldpp
