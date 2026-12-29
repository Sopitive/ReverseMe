#pragma once
// cls/Walk.h -- the per-function linear walker behind the constructor scan (internal to cls/*.cpp).
//
// It follows `this` (the incoming rcx) through a function's instructions and records what the class layer needs:
//   * stores of a vtable address (`lea r,[rip+V]` ... `mov [this+off], r`)          -> constructors / destructors
//   * direct calls, with whether rcx held `this` (and at which delta) at the call   -> base-ctor chains, method calls
//   * the scalar-deleting-destructor shape (`test dl,1` on the incoming edx + calls) -> deleting dtors
//   * a this-adjusting thunk (`sub rcx, N ; jmp F`)                                  -> secondary-vtable thunks
// Linear, not flow-sensitive: state resets after `ret` / unconditional `jmp`. Good enough for compiler-shaped ctors.
#include "dc/Image.h"
#include <capstone/capstone.h>
#include <climits>

namespace rmcls {

constexpr int64_t kNoThis = INT64_MIN;
struct StoreEv { uint32_t site = 0; int64_t base = 0; int32_t disp = 0; uint32_t vt = 0; bool isThis = false; int reg = -1; };
// An object a register can hold, as a tag: a global (kind 1, rva), a stack slot (2, frame offset), the result of a call (3, call site). 0 = none.
inline int64_t ObjTag(int kind, int64_t id) { return ((int64_t)kind << 40) | (id & 0xFFFFFFFFFFll); }
inline int ObjKind(int64_t t) { return (int)(t >> 40); }
inline int64_t ObjId(int64_t t) { return t & 0xFFFFFFFFFFll; }
struct CallEv { uint32_t site = 0, target = 0; bool thisArg = false; int64_t delta = 0; int64_t obj = 0; /* tag of rcx when it is a known object (not `this`) */ };
struct Acc { uint32_t site = 0; int32_t off = 0; uint8_t size = 0; char kind = 'r'; };   // a [this+off] access: r, w, m (read-modify-write), a (address taken)
struct FnScan {
    uint32_t fn = 0, end = 0, insns = 0;
    std::vector<StoreEv> stores; std::vector<CallEv> calls;
    bool delFlag = false;              // test <edx-derived reg8>, 1|2
    uint32_t tail = 0; int64_t adjust = 0; bool adjThunk = false;
    std::vector<Acc> acc;              // only when asked for (layout)
    bool ok = false;
};

inline int Gpr(unsigned r) {
    switch (r) {
    case X86_REG_RAX: case X86_REG_EAX: case X86_REG_AX: case X86_REG_AL: return 0;
    case X86_REG_RCX: case X86_REG_ECX: case X86_REG_CX: case X86_REG_CL: return 1;
    case X86_REG_RDX: case X86_REG_EDX: case X86_REG_DX: case X86_REG_DL: return 2;
    case X86_REG_RBX: case X86_REG_EBX: case X86_REG_BX: case X86_REG_BL: return 3;
    case X86_REG_RSP: case X86_REG_ESP: case X86_REG_SP: case X86_REG_SPL: return 4;
    case X86_REG_RBP: case X86_REG_EBP: case X86_REG_BP: case X86_REG_BPL: return 5;
    case X86_REG_RSI: case X86_REG_ESI: case X86_REG_SI: case X86_REG_SIL: return 6;
    case X86_REG_RDI: case X86_REG_EDI: case X86_REG_DI: case X86_REG_DIL: return 7;
    case X86_REG_R8: case X86_REG_R8D: case X86_REG_R8W: case X86_REG_R8B: return 8;
    case X86_REG_R9: case X86_REG_R9D: case X86_REG_R9W: case X86_REG_R9B: return 9;
    case X86_REG_R10: case X86_REG_R10D: case X86_REG_R10W: case X86_REG_R10B: return 10;
    case X86_REG_R11: case X86_REG_R11D: case X86_REG_R11W: case X86_REG_R11B: return 11;
    case X86_REG_R12: case X86_REG_R12D: case X86_REG_R12W: case X86_REG_R12B: return 12;
    case X86_REG_R13: case X86_REG_R13D: case X86_REG_R13W: case X86_REG_R13B: return 13;
    case X86_REG_R14: case X86_REG_R14D: case X86_REG_R14W: case X86_REG_R14B: return 14;
    case X86_REG_R15: case X86_REG_R15D: case X86_REG_R15W: case X86_REG_R15B: return 15;
    default: return -1;
    }
}
inline bool Is64(unsigned r) { return Gpr(r) >= 0 && (r == X86_REG_RAX || r == X86_REG_RCX || r == X86_REG_RDX || r == X86_REG_RBX || r == X86_REG_RSP || r == X86_REG_RBP
    || r == X86_REG_RSI || r == X86_REG_RDI || (r >= X86_REG_R8 && r <= X86_REG_R15)); }

}  // namespace rmcls
