// dc/Lift.cpp — x86-64 decode + lift to the dc IR.
//
// Decoding follows reachable control flow from the entry, bounded by the owning
// function's .pdata fragments (or, for a leaf without unwind data, by the next
// .pdata begin). A jmp/jcc that leaves the function is a TAIL CALL. `jmp reg`
// is resolved through MSVC jump-table patterns when possible.
//
// Lifting keeps a small abstract state per block: the stack-pointer offset from
// the entry rsp, which registers currently hold a frame address (frame pointer,
// `lea rcx,[rsp+40h]`), and a constant for rax (for __chkstk). Every rsp/frame
// memory operand becomes an address of the form StackAddr(off)[+index], which
// Ssa.cpp later turns into stack-slot variables when the slot never escapes.
#include "dc/Lift.h"
#include "dc/Detour.h"
#include "dc/RetUse.h"
#include "dc/Passes.h"
#include "dc/GoAbi.h"
#include "dc/SysvAbi.h"
#include "capstone/capstone.h"
#include <optional>
#include <array>
#include <algorithm>
#include <deque>
#include <cstring>
#include <cmath>
#include <cstdio>
#include <cstdlib>

namespace dc {

// An import that never returns: the CRT / Win32 exits and throws, the MSVC STL's [[noreturn]] error helpers
// (std::_Xlength_error, std::_Xout_of_range, std::_Throw_C_error, ... -- `?_X...@std@@` / `?_Throw_...@std@@`), and the
// `name!:` entries of the import prototype table.
bool IsNoReturnImportName(const std::string& n) {
    static const std::set<std::string> s = { "exit", "_exit", "abort", "ExitProcess", "ExitThread", "_CxxThrowException",
        "__report_rangecheckfailure", "_invalid_parameter_noinfo_noreturn", "__std_terminate", "terminate", "_amsg_exit",
        "longjmp", "FatalExit", "_invoke_watson", "RaiseFailFastException", "quick_exit", "__fastfail" };
    if (s.count(n) != 0) return true;
    if ((n.compare(0, 3, "?_X") == 0 || n.compare(0, 8, "?_Throw_") == 0) && n.find("@std@@") != std::string::npos) return true;
    const ImportProto* ip = LookupImportProto(n);   // ImportProtos.cpp: `name!:` entries
    return ip && ip->noreturn;
}


const char* const kChkstkWhy = "__chkstk: takes its size in rax, preserves every register; the CRT provides it";

bool IsChkstk(const Image& im, uint32_t rva) {
    // MSVC __chkstk: sub rsp,0x10; mov [rsp],r10; mov [rsp+8],r11; ... (probes, preserves every reg).
    static const uint8_t msvc[] = { 0x48, 0x83, 0xEC, 0x10, 0x4C, 0x89, 0x14, 0x24, 0x4C, 0x89, 0x5C, 0x24, 0x08 };
    // clang-cl / LLVM ___chkstk_ms: push rcx; push rax; cmp rax,0x1000; lea rcx,[rsp+0x18]; ... Same
    // contract (size in rax, probes, preserves every register), so a frame built with it is fixed, not an
    // alloca -- recognising it keeps a recompiled (clang-built) DLL's large frames out of the _alloca path.
    static const uint8_t llvm[] = { 0x51, 0x50, 0x48, 0x3D, 0x00, 0x10, 0x00, 0x00, 0x48, 0x8D, 0x4C, 0x24, 0x18 };
    if (!im.valid(rva, sizeof msvc)) return false;
    const uint8_t* p = im.ptr(rva);
    return memcmp(p, msvc, sizeof msvc) == 0 || memcmp(p, llvm, sizeof llvm) == 0;
}

// MSVC __security_check_cookie: `cmp rcx, [rip+cookie]; jne ...` (preserves every
// register the caller cares about, so it is not modelled as a call at all).
bool IsCookieCheck(const Image& im, uint32_t rva) {
    if (!im.valid(rva, 10)) return false;
    const uint8_t* p = im.ptr(rva);
    // MSVC: cmp rcx, [rip+cookie]; jne __report_gsfailure
    if (p[0] == 0x48 && p[1] == 0x3B && p[2] == 0x0D)
        return p[7] == 0x75 || (p[7] == 0x0F && p[8] == 0x85) || (p[7] == 0xF2 && p[8] == 0x75);
    // clang-cl / newer MSVC: mov rax,rcx; shr rax,0x30; jne fail; cmp rcx,[rip+cookie]; jne fail; ret
    // (the extra check rejects a cookie whose top 16 bits are set). Same contract -- not a real call.
    static const uint8_t clang[] = { 0x48, 0x89, 0xC8, 0x48, 0xC1, 0xE8, 0x30, 0x0F, 0x85 };
    if (im.valid(rva, 16) && memcmp(p, clang, sizeof clang) == 0)
        return p[13] == 0x48 && p[14] == 0x3B && p[15] == 0x0D;
    return false;
}

bool IsGuardDispatch(const Image& im, uint32_t rva) {
    // The CFG dispatch stub is `jmp rax` (FF E0). MSVC may route the __guard_dispatch_icall_fptr cell through a
    // `jmp rel32` thunk first (cell -> `jmp stub` -> `jmp rax`), so follow a short chain of direct jumps to the
    // terminal `jmp rax`. Without this, `call [__guard_dispatch_icall_fptr]` is not recognized as a CFG dispatch,
    // dc emits the literal cell call instead of `call rax`, and the rebuilt binary calls the dispatcher with no
    // target in rax (faults at load). A plain function-pointer cell points to a real function, not a jmp chain.
    // Follow a short chain of direct jumps to the terminal `jmp rax`: MSVC routes the __guard_dispatch_icall_fptr
    // cell through a `jmp rel32` thunk (cell -> `jmp stub` -> `jmp rax`). Without this the direct-dispatch form
    // `call [__guard_dispatch_icall_fptr]` is not recognized, dc emits the literal cell call instead of `call rax`,
    // and the rebuilt binary calls the dispatcher with no target in rax (faults at load).
    // NB: a FURTHER `jmp [mem]` hop (cell -> stub -> `jmp [another_cell]` -> jmp rax) is the XFG dispatch and is
    // deliberately NOT followed here -- recognizing those call sites as plain CFG dispatch made dc mis-resolve
    // the XFG target/args (it passed the dispatch cell as an argument), which recursed at load. That needs real
    // XFG-aware target+arg resolution; see docs/DECOMPILER.md.
    for (int hop = 0; hop < 8; ++hop) {
        if (!im.valid(rva, 2) || !im.isExec(rva)) return false;
        const uint8_t* p = im.ptr(rva);
        if (p[0] == 0xFF && p[1] == 0xE0) return true;                  // jmp rax
        if (p[0] == 0xE9 && im.valid(rva, 5)) { rva = rva + 5 + (int32_t)im.u32(rva + 1); continue; }   // jmp rel32: follow
        return false;
    }
    return false;
}
bool IsGuardDispatchSlot(const Image& im, uint32_t slotRva) {
    if (!im.isReadOnlyData(slotRva)) return false;
    uint32_t t = im.vaToRva(im.u64(slotRva));
    return t != 0xFFFFFFFFu && IsGuardDispatch(im, t);
}

namespace {

struct RegInfo { int kind = 0; int idx = -1; uint8_t size = 0; bool hi8 = false; };   // kind: 1 gpr, 2 xmm, 3 rip, 4 seg
static RegInfo g_reg[X86_REG_ENDING];
static bool g_regInit = false;
static void InitRegs() {
    if (g_regInit) return;
    const x86_reg r64[16] = { X86_REG_RAX, X86_REG_RCX, X86_REG_RDX, X86_REG_RBX, X86_REG_RSP, X86_REG_RBP, X86_REG_RSI, X86_REG_RDI,
                              X86_REG_R8, X86_REG_R9, X86_REG_R10, X86_REG_R11, X86_REG_R12, X86_REG_R13, X86_REG_R14, X86_REG_R15 };
    const x86_reg r32[16] = { X86_REG_EAX, X86_REG_ECX, X86_REG_EDX, X86_REG_EBX, X86_REG_ESP, X86_REG_EBP, X86_REG_ESI, X86_REG_EDI,
                              X86_REG_R8D, X86_REG_R9D, X86_REG_R10D, X86_REG_R11D, X86_REG_R12D, X86_REG_R13D, X86_REG_R14D, X86_REG_R15D };
    const x86_reg r16[16] = { X86_REG_AX, X86_REG_CX, X86_REG_DX, X86_REG_BX, X86_REG_SP, X86_REG_BP, X86_REG_SI, X86_REG_DI,
                              X86_REG_R8W, X86_REG_R9W, X86_REG_R10W, X86_REG_R11W, X86_REG_R12W, X86_REG_R13W, X86_REG_R14W, X86_REG_R15W };
    const x86_reg r8[16]  = { X86_REG_AL, X86_REG_CL, X86_REG_DL, X86_REG_BL, X86_REG_SPL, X86_REG_BPL, X86_REG_SIL, X86_REG_DIL,
                              X86_REG_R8B, X86_REG_R9B, X86_REG_R10B, X86_REG_R11B, X86_REG_R12B, X86_REG_R13B, X86_REG_R14B, X86_REG_R15B };
    for (int i = 0; i < 16; ++i) {
        g_reg[r64[i]] = { 1, i, 8, false }; g_reg[r32[i]] = { 1, i, 4, false };
        g_reg[r16[i]] = { 1, i, 2, false }; g_reg[r8[i]] = { 1, i, 1, false };
    }
    g_reg[X86_REG_AH] = { 1, 0, 1, true }; g_reg[X86_REG_CH] = { 1, 1, 1, true };
    g_reg[X86_REG_DH] = { 1, 2, 1, true }; g_reg[X86_REG_BH] = { 1, 3, 1, true };
    for (int i = 0; i < 16; ++i) { g_reg[X86_REG_XMM0 + i] = { 2, i, 16, false }; g_reg[X86_REG_YMM0 + i] = { 2, i, 32, false }; }
    g_reg[X86_REG_RIP] = { 3, 0, 8, false };
    for (x86_reg s : { X86_REG_CS, X86_REG_DS, X86_REG_ES, X86_REG_FS, X86_REG_GS, X86_REG_SS }) g_reg[s] = { 4, (int)s, 2, false };
    g_regInit = true;
}
static inline RegInfo RI(unsigned r) { return r < X86_REG_ENDING ? g_reg[r] : RegInfo{}; }
} // namespace
bool RegIndex(unsigned r, int& kind, int& idx, int& size) {
    static const bool once = (InitRegs(), true); (void)once;
    RegInfo i = RI(r); kind = i.kind; idx = i.idx; size = i.size; return kind == 1 || kind == 2;
}
namespace {

struct Insn {
    uint64_t addr = 0; uint16_t size = 0; unsigned id = 0;
    cs_x86 x{};
    std::string mnem, ops;
    uint8_t bytes[16] = {};
};

struct FState {
    bool valid = false;
    int64_t sp = 0;
    // after a dynamic stack allocation (`call __chkstk; sub rsp, rax` with a run-time size): the variable
    // holding the _alloca'd block and the allocation site (its block starts at the first `lea r, [rsp+X]`)
    int dynT = -1; uint64_t dynSite = 0;
    std::optional<int64_t> fr[16];
    std::optional<uint64_t> rax;
    uint64_t cont = 0;   // in a catch block: the address in the parent last put in rax
};

static CondCode CcOf(unsigned id, bool& ok) {
    ok = true;
    switch (id) {
    case X86_INS_JO: case X86_INS_SETO: case X86_INS_CMOVO: return CC_O;
    case X86_INS_JNO: case X86_INS_SETNO: case X86_INS_CMOVNO: return CC_NO;
    case X86_INS_JB: case X86_INS_SETB: case X86_INS_CMOVB: return CC_B;
    case X86_INS_JAE: case X86_INS_SETAE: case X86_INS_CMOVAE: return CC_AE;
    case X86_INS_JE: case X86_INS_SETE: case X86_INS_CMOVE: return CC_E;
    case X86_INS_JNE: case X86_INS_SETNE: case X86_INS_CMOVNE: return CC_NE;
    case X86_INS_JBE: case X86_INS_SETBE: case X86_INS_CMOVBE: return CC_BE;
    case X86_INS_JA: case X86_INS_SETA: case X86_INS_CMOVA: return CC_A;
    case X86_INS_JS: case X86_INS_SETS: case X86_INS_CMOVS: return CC_S;
    case X86_INS_JNS: case X86_INS_SETNS: case X86_INS_CMOVNS: return CC_NS;
    case X86_INS_JP: case X86_INS_SETP: case X86_INS_CMOVP: return CC_P;
    case X86_INS_JNP: case X86_INS_SETNP: case X86_INS_CMOVNP: return CC_NP;
    case X86_INS_JL: case X86_INS_SETL: case X86_INS_CMOVL: return CC_L;
    case X86_INS_JGE: case X86_INS_SETGE: case X86_INS_CMOVGE: return CC_GE;
    case X86_INS_JLE: case X86_INS_SETLE: case X86_INS_CMOVLE: return CC_LE;
    case X86_INS_JG: case X86_INS_SETG: case X86_INS_CMOVG: return CC_G;
    default: ok = false; return CC_E;
    }
}
static bool IsJcc(unsigned id) {
    bool ok; CcOf(id, ok);
    if (!ok) return id == X86_INS_JRCXZ || id == X86_INS_JECXZ;
    switch (id) { case X86_INS_JO: case X86_INS_JNO: case X86_INS_JB: case X86_INS_JAE: case X86_INS_JE: case X86_INS_JNE:
                  case X86_INS_JBE: case X86_INS_JA: case X86_INS_JS: case X86_INS_JNS: case X86_INS_JP: case X86_INS_JNP:
                  case X86_INS_JL: case X86_INS_JGE: case X86_INS_JLE: case X86_INS_JG: return true; default: return false; }
}

struct JumpTable {
    bool ok = false;
    unsigned idxReg = 0;            // capstone reg read as the switch index at the jmp
    std::vector<uint64_t> targets;  // per index value (0: a value that never comes)
    uint64_t defaultVa = 0;
    uint64_t count = 0;
    uint64_t idxAt = 0;             // instruction before which the index register is read (0 = at the jmp)
};

class Lifter {
public:
    const LiftEnv& env; const Image& im; Function& fn;
    csh cs = 0;
    uint32_t root = 0;
    std::vector<std::pair<uint32_t, uint32_t>> frags;
    uint32_t leafEnd = 0;
    int64_t est = 0;                          // the frame a catch block gets in rdx
    const TryRegion::Catch* catchAt(uint32_t rva) const {   // the catch block (a funclet) this address is in
        for (auto& T : fn.tries) for (auto& C : T.catches) if (rva >= C.funclet && rva < C.end) return &C;
        return nullptr;
    }
    std::map<uint64_t, Insn> insns;
    std::vector<Detour> detours;              // added code that is part of this function (Detour.h)
    std::map<uint64_t, uint64_t> goesTo;      // a jmp / ret that always goes to this address
    std::map<uint64_t, uint64_t> backFrom;    // a ret of called added code -> the instruction after the call
    std::set<uint64_t> ownSwap;               // xchg with a slot of the own stack
    std::set<uint64_t> noDetour;              // targets looked at: ordinary code
    bool added(uint32_t rva) const { for (auto& d : detours) for (auto& c : d.code) if (rva >= c.first && rva < c.second) return true; return false; }
    std::set<uint64_t> leaders;
    std::map<uint64_t, JumpTable> tables;     // jmp insn addr -> table
    std::set<uint64_t> tailJcc;               // external jcc targets (synthetic tail-call blocks)
    std::map<uint64_t, int64_t> allocaO;      // alloca site -> rsp offset of the block (first `lea r, [rsp+X]` after it)
    bool allocaRelift = false;                // an alloca's block offset was learnt during this lifting pass
    std::set<uint64_t> noRetCalls;            // call insn addrs that never return
    std::map<int, int> placeholder;           // loc -> placeholder var
    std::map<uint64_t, int> switchIdx;
    uint64_t lastRaxIp = 0, lastXmm0Ip = 0;   // last write to rax / xmm0 in the current block        // jmp addr -> tmp var holding the index read at JumpTable::idxAt
    uint64_t base = 0;

    Lifter(const LiftEnv& e, Function& f) : env(e), im(*e.im), fn(f) { base = im.base; }
    ~Lifter() { if (cs) cs_close(&cs); }

    // ---- extent ------------------------------------------------------------
    bool inFn(uint64_t va) const {
        uint32_t rva = im.vaToRva(va); if (rva == 0xFFFFFFFFu) return false;
        if (!im.isExec(rva)) return false;
        if (!fn.tries.empty() && catchAt(rva)) return true;
        if (!detours.empty() && added(rva)) return true;
        if (rva != root && im.isFunctionStart(rva)) return false;
        if (!frags.empty()) { for (auto& f : frags) if (rva >= f.first && rva < f.second) return true; return false; }
        return rva >= root && rva < leafEnd;
    }

    // A leaf (no .pdata) spans up to the next .pdata function, which can hold other leaf functions: a forward jmp whose
    // target lies past int3 padding to an aligned start is a tail call into another function, not more of this one (the
    // thunk sub_14117AD70 `add rcx, 20h; jmp sub_14117ADD0` printed its target's body as its own)
    bool pastPadding(uint64_t from, uint64_t to) {
        if (!frags.empty() || to <= from) return false;
        uint32_t a = im.vaToRva(from), b = im.vaToRva(to);
        if (!detours.empty() && (added(b) || added(im.vaToRva(from - 1)))) return false;
        if (a == 0xFFFFFFFFu || b == 0xFFFFFFFFu || b - a > 0x10000 || !im.valid(a, b - a)) return false;
        bool sync = true;   // (0xCC is also an operand byte -- `movss xmm1, xmm4` -- so int3 counts where an instruction starts)
        for (uint32_t r = a; r + 1 < b;) {
            if (im.img[r] == 0xCC) {   // a run of int3 up to an aligned boundary, then code
                uint32_t e = r; while (e < b && im.img[e] == 0xCC) ++e;
                if ((e & 0xF) == 0 && e <= b) return true;
                r = e; continue;
            }
            Insn in;
            if (sync && !decodeOne(base + r, in)) sync = false;   // data in the code (a jump table): byte by byte from here
            r += sync ? in.size : 1;
        }
        return false;
    }

    // Where the jmp / ret just decoded always goes, when that takes more than reading its operand.
    uint64_t constTarget(const Insn& in) {
        if (in.id == X86_INS_JMP && in.x.operands[0].type == X86_OP_IMM) return (uint64_t)in.x.operands[0].imm;
        auto before = backSlice(in.addr, 12);
        return ConstTarget(cs, im, im.vaToRva(before.empty() ? in.addr : before.back()->addr), im.vaToRva(in.addr));
    }
    // `va` is outside the function: take it in when it is code a patch added to it.
    bool follow(const Insn& in, uint64_t va) {
        const uint32_t to = im.vaToRva(va), at = im.vaToRva(in.addr);
        if (to == 0xFFFFFFFFu || env.go || im.be) return false;
        if (added(to)) return true;
        if (noDetour.count(va)) return false;
        Detour d;
        bool ok = FindDetour(cs, im, to, [&](uint32_t r) {
            if (r == root || im.isFunctionStart(r)) return false;
            if (!frags.empty()) { for (auto& f : frags) if (r >= f.first && r < f.second) return true; return false; }
            return insns.count(base + r) || (r >= at + in.size && r < at + 32);   // (no unwind data: its end is not known)
        }, d);
        // the jump at the end of a hook's trampoline: into the function whose start the hook replaced
        uint32_t hook = 0, h = !ok && frags.empty() && insns.size() < 24 ? HookedOwner(cs, im, to, &hook) : 0;
        if (h && h != root) { ok = true; d = Detour(); d.to = to; d.code = im.fragmentsOf(h); original = h; }
        if (!ok) { noDetour.insert(va); return false; }
        d.at = at; detours.push_back(std::move(d));
        return true;
    }
    uint32_t original = 0;   // this is the trampoline of that function

    // What to say about them in the C.
    void tellPatches() {
        auto H = [&](uint32_t r) { return Hex(base + r); };
        for (auto& d : detours) {
            if (original && d.code == im.fragmentsOf(original)) { fn.patches.push_back("the original code of " + H(original) + ", whose first instructions were replaced by a jump (a hook)"); continue; }
            std::string where; for (size_t i = 0; i < d.code.size() && i < 4; ++i) where += (i ? ", " : "") + H(d.code[i].first) + "-" + H(d.code[i].second);
            fn.patches.push_back(std::string("patched: ") + H(d.at) + (d.call ? " calls" : " jumps to") + " added code at " + where + (d.call ? "" : ", which goes on at " + H(d.back)) + "; it is shown in place");
        }
        if (frags.empty() || frags[0].first != root) return;
        uint32_t hook = 0, a = root;   // the function's start jumps away: the rest of it is not reached from here
        for (auto it = insns.find(base + root); it != insns.end() && a - root < 24; ++it) {
            if (it->first != base + a) break;
            a += it->second.size;
            if (it->second.id != X86_INS_JMP && it->second.id != X86_INS_RET) continue;
            if (a + 4 < frags[0].second && HookedOwner(cs, im, a, &hook) == root && insns.size() < 7 && detours.empty())
                fn.patches.push_back("hooked: it starts with a jump to " + (hook == 0xFFFFFFFFu ? std::string("code outside this file") : H(hook)) + "; its own code after the jump is not shown");
            break;
        }
    }

    bool decodeOne(uint64_t va, Insn& out) {
        uint32_t rva = im.vaToRva(va); if (rva == 0xFFFFFFFFu || !im.valid(rva, 1)) return false;
        size_t avail = std::min<size_t>(16, im.img.size() - rva);
        cs_insn* ci = nullptr;
        size_t n = cs_disasm(cs, im.ptr(rva), avail, va, 1, &ci);
        if (n != 1) { if (ci) cs_free(ci, n); return false; }
        out.addr = ci->address; out.size = ci->size; out.id = ci->id; out.x = ci->detail->x86;
        out.mnem = ci->mnemonic; out.ops = ci->op_str; memcpy(out.bytes, ci->bytes, std::min<size_t>(16, ci->size));
        cs_free(ci, n);
        return true;
    }

    // ---- jump tables -------------------------------------------------------
    // Walk back over the contiguous instructions preceding `at`.
    std::vector<const Insn*> backSlice(uint64_t at, int maxN) {
        std::vector<const Insn*> v;
        auto it = insns.find(at);
        while (it != insns.begin() && (int)v.size() < maxN) {
            auto p = std::prev(it);
            if (p->second.addr + p->second.size != it->second.addr) break;
            v.push_back(&p->second); it = p;
        }
        return v;
    }
    static unsigned Canon(unsigned r) { RegInfo ri = RI(r); return ri.kind == 1 ? (unsigned)ri.idx : 999; }

    JumpTable recoverTable(const Insn& jmp) {
        JumpTable jt;
        if (jmp.x.op_count != 1) return jt;
        const cs_x86_op& op0 = jmp.x.operands[0];
        auto slice = backSlice(jmp.addr, 24);
        unsigned R = 999, B = 999, I = 999, Jr = 999, TB = 999; uint32_t tableRva = 0, mapRva = 0; int entKind = 0;  // 1 = rva32, 2 = abs64
        uint64_t idxAt = 0, mapAt = 0;
        size_t k = 0;
        uint64_t tb = base;               // what the entries are relative to: the image base (MSVC), the table itself (GCC, Clang)
        auto isImageBaseLea = [&](const Insn& in, unsigned reg) {
            if (in.id != X86_INS_LEA || in.x.op_count != 2) return false;
            if (Canon(in.x.operands[0].reg) != reg) return false;
            const auto& m = in.x.operands[1].mem;
            if (m.base != X86_REG_RIP || m.index != X86_REG_INVALID) return false;
            uint64_t t = in.addr + in.size + m.disp;
            if (env.sysv) { if (im.vaToRva(t) == 0xFFFFFFFFu || in.addr > jmp.addr + 0x10000) return false; tb = t; return true; }
            return t == base;
        };
        auto anyLea = [&](unsigned reg) {   // set up elsewhere in the function; the nearest one before the jump when they can differ
            if (!env.sysv) { for (auto& kv : insns) if (isImageBaseLea(kv.second, reg)) return true; return false; }
            for (auto i = insns.find(jmp.addr); i != insns.begin();) if (isImageBaseLea((--i)->second, reg)) return true;
            return false;
        };
        if (op0.type == X86_OP_MEM) {
            // jmp qword [B + I*8 + T]  (B = image base)  or  jmp [T + I*8] absolute disp
            const auto& m = op0.mem; if (m.scale != 8 || m.index == X86_REG_INVALID) return jt;
            I = Canon(m.index);
            if (m.base == X86_REG_INVALID) { tableRva = im.vaToRva((uint64_t)m.disp); entKind = 2; }
            else { B = Canon(m.base); tableRva = (uint32_t)m.disp; entKind = 2;
                bool found = false; for (auto* in : slice) if (isImageBaseLea(*in, B)) { found = true; break; }
                if (!found) found = anyLea(B);
                if (!found) return jt; }
        } else if (op0.type == X86_OP_REG) {
            R = Canon(op0.reg);
            // add R, B
            for (; k < slice.size(); ++k) {
                const Insn& in = *slice[k];
                if (in.id == X86_INS_ADD && in.x.op_count == 2 && in.x.operands[0].type == X86_OP_REG && in.x.operands[1].type == X86_OP_REG
                    && Canon(in.x.operands[0].reg) == R) { B = Canon(in.x.operands[1].reg); ++k;
                    // (`add base, entry; jmp base`: the other way round)
                    if (env.sysv) for (size_t q = k; q < slice.size(); ++q) { const Insn& l = *slice[q]; if (l.id != X86_INS_MOVSXD || l.x.op_count != 2 || l.x.operands[1].type != X86_OP_MEM || l.x.operands[1].mem.scale != 4) continue; if (Canon(l.x.operands[0].reg) == B) std::swap(R, B); break; }
                    break; }
                if (in.x.op_count >= 1 && in.x.operands[0].type == X86_OP_REG && Canon(in.x.operands[0].reg) == R) break;
            }
            if (B == 999) {
                // R itself loaded from an absolute table: mov R, [B + I*8 + T]
                for (k = 0; k < slice.size(); ++k) {
                    const Insn& in = *slice[k];
                    if (in.id == X86_INS_MOV && in.x.op_count == 2 && in.x.operands[0].type == X86_OP_REG && Canon(in.x.operands[0].reg) == R
                        && in.x.operands[1].type == X86_OP_MEM && in.x.operands[1].mem.scale == 8) {
                        const auto& m = in.x.operands[1].mem; I = Canon(m.index);
                        if (m.base == X86_REG_INVALID) { tableRva = im.vaToRva((uint64_t)m.disp); entKind = 2; }
                        else { B = Canon(m.base); tableRva = (uint32_t)m.disp; entKind = 2; }
                        idxAt = in.addr; ++k; break;
                    }
                }
                if (!entKind) return jt;
            } else {
                // mov/movsxd R32, dword [B + I*4 + T]
                for (; k < slice.size(); ++k) {
                    const Insn& in = *slice[k];
                    if ((in.id == X86_INS_MOV || in.id == X86_INS_MOVSXD) && in.x.op_count == 2 && in.x.operands[0].type == X86_OP_REG
                        && Canon(in.x.operands[0].reg) == R && in.x.operands[1].type == X86_OP_MEM) {
                        const auto& m = in.x.operands[1].mem;
                        // GCC without optimization: `lea rdx, [idx*4]; lea rax, [table]; mov eax, [rdx+rax]`
                        if (env.sysv && m.scale == 1 && !m.disp && m.base != X86_REG_INVALID && m.index != X86_REG_INVALID) {
                            uint64_t from = 0; const Insn* idx = nullptr; unsigned P[2] = { Canon(m.base), Canon(m.index) }; bool set[2] = {};
                            for (size_t q = k + 1; q < slice.size() && !(set[0] && set[1]); ++q) {
                                const Insn& l = *slice[q]; if (!l.x.op_count || l.x.operands[0].type != X86_OP_REG) continue;
                                for (int i = 0; i < 2; ++i) {
                                    if (set[i] || Canon(l.x.operands[0].reg) != P[i]) continue;
                                    set[i] = true;
                                    if (isImageBaseLea(l, P[i])) { from = tb; continue; }
                                    if (l.id != X86_INS_LEA) continue;
                                    const auto& s = l.x.operands[1].mem;
                                    if (s.base == X86_REG_INVALID && s.scale == 4 && s.index != X86_REG_INVALID && !s.disp) idx = &l;
                                }
                            }
                            if (!from || !idx) return jt;
                            bool same = false;      // the table the entries are added to has to be the one they are read from
                            for (auto* l : slice) if (isImageBaseLea(*l, B)) { same = tb == from; break; }
                            if (!same) return jt;
                            I = Canon(idx->x.operands[1].mem.index); TB = B; tableRva = 0; entKind = 1; idxAt = idx->addr;
                            while (k < slice.size() && slice[k] != idx) ++k;
                            ++k; break;
                        }
                        if (m.scale != 4 || m.base == X86_REG_INVALID) return jt;
                        // the table may be read through another register holding the image base, set
                        // up before the loop (`lea rcx,[base]` ... `mov ecx,[rcx+rax*4+T]; lea rax,[base];
                        // add rcx,rax; jmp rcx`)
                        if (Canon(m.base) != B) {
                            unsigned B2 = Canon(m.base); bool f2 = false;
                            for (size_t q = k + 1; q < slice.size() && !f2; ++q) if (isImageBaseLea(*slice[q], B2)) f2 = true;
                            if (!f2) f2 = anyLea(B2);
                            if (!f2) return jt;
                        }
                        I = Canon(m.index); TB = Canon(m.base); tableRva = (uint32_t)m.disp; entKind = 1; idxAt = in.addr; ++k; break;
                    }
                }
                if (!entKind) return jt;
                bool found = false; for (auto* in : slice) if (isImageBaseLea(*in, B)) { found = true; break; }
                if (!found) found = anyLea(B);
                if (!found) return jt;
            }
        } else return jt;
        if (env.sysv) {                   // the displacement is from the table's own address
            if (B == 999) { if (entKind != 2) return jt; }
            else if (entKind == 2) { bool found = false; for (auto* in : slice) if (isImageBaseLea(*in, B)) { found = true; break; } if (!found) return jt; tableRva += im.vaToRva(tb); }
            else tableRva += im.vaToRva(tb);
        }
        // optional byte map: movzx I32, byte [B + Jr + map]
        for (size_t q = k; q < slice.size(); ++q) {
            const Insn& in = *slice[q];
            if (in.x.op_count >= 1 && in.x.operands[0].type == X86_OP_REG && Canon(in.x.operands[0].reg) == I) {
                if (in.id == X86_INS_MOVZX && in.x.operands[1].type == X86_OP_MEM && in.x.operands[1].size == 1) {
                    const auto& m = in.x.operands[1].mem;
                    if (m.base != X86_REG_INVALID && (Canon(m.base) == B || Canon(m.base) == TB) && m.scale == 1) { Jr = Canon(m.index); mapRva = (uint32_t)m.disp; mapAt = in.addr; }
                    else if (m.base != X86_REG_INVALID && (Canon(m.index) == B || Canon(m.index) == TB) && m.scale == 1) { Jr = Canon(m.base); mapRva = (uint32_t)m.disp; mapAt = in.addr; }
                }
                break;
            }
        }
        unsigned idxCanon = mapRva ? Jr : I;
        // registers holding the same index: `movsxd rax, ecx` / `mov eax, ecx` copies in the slice
        // (`cmp ecx, 7; ja default; ... movsxd rax, ecx; mov ecx, [rdx+rax*4+T]`)
        std::set<unsigned> idxAlias = { idxCanon };
        for (size_t q = 0; q < slice.size(); ++q) {   // slice runs backwards from the jmp
            const Insn& in = *slice[q];
            if ((in.id == X86_INS_MOVSXD || in.id == X86_INS_MOV || in.id == X86_INS_MOVZX) && in.x.op_count == 2 &&
                in.x.operands[0].type == X86_OP_REG && in.x.operands[1].type == X86_OP_REG && idxAlias.count(Canon(in.x.operands[0].reg)))
                idxAlias.insert(Canon(in.x.operands[1].reg));
        }
        // bound: cmp idx, N ; ja default   (search the slice; also allow the cmp on a 32-bit alias)
        int64_t bound = -1; uint64_t def = 0;
        for (size_t q = 0; q + 1 < slice.size() + 1 && q < slice.size(); ++q) {
            const Insn& in = *slice[q];
            if (in.id == X86_INS_JA && in.x.operands[0].type == X86_OP_IMM) {
                // the cmp is the instruction just before (allowing for nothing in between)
                if (q + 1 < slice.size()) {
                    const Insn& c = *slice[q + 1];
                    if (c.id == X86_INS_CMP && c.x.operands[0].type == X86_OP_REG && c.x.operands[1].type == X86_OP_IMM
                        && idxAlias.count(Canon(c.x.operands[0].reg))) { bound = c.x.operands[1].imm; def = (uint64_t)in.x.operands[0].imm; break; }
                }
            }
        }
        if (bound < 0) {
            // bound in a predecessor block: look for `ja` whose fallthrough reaches our slice start
            uint64_t start = slice.empty() ? jmp.addr : slice.back()->addr;
            for (auto& kv : insns) {
                const Insn& in = kv.second;
                if (in.id != X86_INS_JA) continue;
                if (in.addr + in.size != start) continue;
                auto sl2 = backSlice(in.addr, 4);
                if (!sl2.empty() && sl2[0]->id == X86_INS_CMP && sl2[0]->x.operands[1].type == X86_OP_IMM) {
                    bound = sl2[0]->x.operands[1].imm; def = (uint64_t)in.x.operands[0].imm; }
            }
        }
        uint64_t count = bound >= 0 ? (uint64_t)bound + 1 : 0;
        if (count > 4096) return jt;
        auto entry = [&](uint64_t i, uint64_t& tgt) -> bool {
            uint64_t ti = i;
            if (mapRva) { if (!im.valid(mapRva + (uint32_t)i, 1)) return false; ti = im.u8(mapRva + (uint32_t)i); }
            if (entKind == 1) { uint32_t r = im.u32(tableRva + (uint32_t)ti * 4); tgt = env.sysv ? tb + (int64_t)(int32_t)r : base + r; }
            else { tgt = im.u64(tableRva + (uint32_t)ti * 8); }
            return inFn(tgt);
        };
        // a zero entry: a value the source rules out (`default: __assume(0)`), jumped to by nobody
        auto gap = [&](uint64_t i) { return !mapRva && (entKind == 1 ? im.valid(tableRva + (uint32_t)i * 4, 4) && !im.u32(tableRva + (uint32_t)i * 4)
                                                                     : im.valid(tableRva + (uint32_t)i * 8, 8) && !im.u64(tableRva + (uint32_t)i * 8)); };
        if (!count) {   // unbounded: read while entries look like code inside the function (past a gap when more follow it: sub_1802D6F48's
            for (uint64_t i = 0; i < 512; ++i) {   // 30 cases, 12 zeros, 9 cases -- its last nine were lost)
                if (i && env.sysv && !mapRva && env.sysv->pointedAt(tableRva + (uint32_t)i * (entKind == 1 ? 4 : 8))) break;   // another table starts here
                uint64_t t; if (entry(i, t)) { count = i + 1; continue; }
                if (!count || !gap(i)) break;
            }
            if (!count) return jt;
        }
        for (uint64_t i = 0; i < count; ++i) { uint64_t t = 0; if (!entry(i, t)) { if (!gap(i)) return jt; t = 0; } jt.targets.push_back(t); }
        // the switch index register as read at the jmp
        static const x86_reg r64[16] = { X86_REG_RAX, X86_REG_RCX, X86_REG_RDX, X86_REG_RBX, X86_REG_RSP, X86_REG_RBP, X86_REG_RSI, X86_REG_RDI,
                                         X86_REG_R8, X86_REG_R9, X86_REG_R10, X86_REG_R11, X86_REG_R12, X86_REG_R13, X86_REG_R14, X86_REG_R15 };
        if (idxCanon >= 16) return jt;
        jt.idxReg = r64[idxCanon];
        // if the byte map / table load overwrote the index register, use the value BEFORE that load:
        // we record the canonical reg; Lift reads it at the cmp site instead (see liftSwitch).
        jt.count = count; jt.defaultVa = def; jt.ok = true;
        jt.idxAt = mapRva ? mapAt : idxAt;
        return jt;
    }

    // ---- decoding ----------------------------------------------------------
    bool decode(std::string& err) {
        std::deque<uint64_t> work; work.push_back(base + root); leaders.insert(base + root);
        for (auto& T : fn.tries) {
            for (auto& C : T.catches) { work.push_back(base + C.funclet); leaders.insert(base + C.funclet); }
            for (auto& r : T.ranges) { leaders.insert(base + r.first); leaders.insert(base + r.second); }
        }
        size_t budget = env.maxInsns;
        for (int pass = 0; pass < 8; ++pass) {
        if (pass > 0) {   // jump tables whose base register was set up in code decoded later
            for (auto& kv : insns) {
                const Insn& in = kv.second;
                if (in.id != X86_INS_JMP || tables.count(kv.first)) continue;
                const cs_x86_op& o = in.x.operands[0];
                if (!(o.type == X86_OP_REG || (o.type == X86_OP_MEM && o.mem.base != X86_REG_RIP))) continue;
                JumpTable jt = recoverTable(in);
                if (!jt.ok) continue;
                tables[kv.first] = jt;
                for (auto t : jt.targets) if (t) { leaders.insert(t); work.push_back(t); }
                if (jt.defaultVa && inFn(jt.defaultVa)) { leaders.insert(jt.defaultVa); work.push_back(jt.defaultVa); }
            }
            if (work.empty()) break;
        }
        while (!work.empty()) {
            uint64_t va = work.front(); work.pop_front();
            while (true) {
                if (insns.count(va)) break;
                if (!inFn(va) && va != base + root) break;
                Insn in; if (!decodeOne(va, in)) { fn.warnings.push_back("undecodable bytes at " + Hex(va)); break; }
                if (budget-- == 0) { err = "instruction budget exceeded"; return false; }
                insns[va] = in;
                uint64_t next = va + in.size;
                unsigned id = in.id;
                if (id == X86_INS_LEA && !fn.tries.empty()) if (uint64_t t = contOf(in)) { leaders.insert(t); work.push_back(t); }
                if (id == X86_INS_RET || id == X86_INS_JMP) if (uint64_t t = env.go || im.be ? 0 : constTarget(in)) {
                    if (id == X86_INS_RET || in.x.operands[0].type != X86_OP_IMM) goesTo[va] = t;
                    // `push rax; mov rax, X; xchg [rsp], rax; ret`: the swap on the function's own stack is no atomic operation
                    if (id == X86_INS_RET) for (auto* b : backSlice(va, 12)) if (b->id == X86_INS_XCHG) for (int i = 0; i < 2; ++i)
                        if (b->x.operands[i].type == X86_OP_MEM && b->x.operands[i].mem.base == X86_REG_RSP) ownSwap.insert(b->addr);
                    const bool own = inFn(t) && !pastPadding(next, t);
                    if (own || follow(in, t)) { leaders.insert(next); leaders.insert(t); work.push_back(t); break; }
                    if (id == X86_INS_RET || goesTo.count(va)) { leaders.insert(next); break; }
                }
                if (id == X86_INS_RET || id == X86_INS_RETF || id == X86_INS_INT3 || id == X86_INS_UD2 || id == X86_INS_HLT) { leaders.insert(next); break; }
                if (id == X86_INS_INT && in.x.op_count == 1 && in.x.operands[0].imm == 0x29) { leaders.insert(next); break; }
                if (id == X86_INS_JMP) {
                    leaders.insert(next);
                    const cs_x86_op& o = in.x.operands[0];
                    if (o.type == X86_OP_IMM) { uint64_t t = (uint64_t)o.imm; if (inFn(t) && !pastPadding(next, t)) { leaders.insert(t); work.push_back(t); } }
                    else if (o.type == X86_OP_REG || (o.type == X86_OP_MEM && o.mem.base != X86_REG_RIP)) {
                        JumpTable jt = recoverTable(in);
                        if (jt.ok) { tables[va] = jt; for (auto t : jt.targets) if (t) { leaders.insert(t); work.push_back(t); }
                                     if (jt.defaultVa && inFn(jt.defaultVa)) { leaders.insert(jt.defaultVa); work.push_back(jt.defaultVa); } }
                    }
                    break;
                }
                if (IsJcc(id)) {
                    uint64_t t = (uint64_t)in.x.operands[0].imm;
                    // A leaf can end with Jcc to the next callable leaf and RET
                    // on fallthrough. Without .pdata its extent spans both.
                    uint32_t target = im.vaToRva(t);
                    bool tail = !inFn(t) || (im.u8(im.vaToRva(next)) == 0xC3 && pastPadding(next, t) &&
                                             (im.exports.count(target) || HasDirectCallers(im, target)));
                    if (tail && follow(in, t)) tail = false;
                    if (tail) tailJcc.insert(t);
                    else { leaders.insert(t); work.push_back(t); }
                    leaders.insert(next); va = next; continue;
                }
                if (id == X86_INS_CALL) {
                    const cs_x86_op& o = in.x.operands[0];
                    bool nr = false;
                    if (o.type == X86_OP_IMM) {
                        uint32_t t = im.vaToRva((uint64_t)o.imm);
                        Detour d;
                        if (t != 0xFFFFFFFFu && !env.go && !im.be && inFn(next) && !added(t) && !noDetour.count((uint64_t)o.imm)) {
                            if (!IsChkstk(im, t) && FindCalledDetour(cs, im, t, d) && DirectCallSites(im, t) == 1) {   // (a helper with a convention of its own has more callers)
                                d.at = im.vaToRva(va); for (uint32_t r : d.rets) backFrom[base + r] = next;
                                detours.push_back(std::move(d)); goesTo[va] = (uint64_t)o.imm; fn.ownCalls.insert(va);
                                leaders.insert(next); leaders.insert((uint64_t)o.imm); work.push_back((uint64_t)o.imm); work.push_back(next); break;
                            }
                            noDetour.insert((uint64_t)o.imm);
                        }
                        // (a callee that never returns by its summary, but whose caller goes on -- `call lua_error; ret`
                        // in luaL_error -- is not cut: the compiler did not know, and the code after it returns the
                        // callee's rax like any call. The int3 / end-of-function tests below are what cut.)
                        if (t != 0xFFFFFFFFu && env.noReturn && env.noReturn(t)) {
                            nr = true;
                            uint64_t q = next;
                            for (int k = 0; k < 16 && nr; ++k) {   // straight-line epilogue code up to a ret: the caller returns
                                Insn nx; if (!inFn(q) || !decodeOne(q, nx)) break;
                                if (nx.id == X86_INS_RET) { nr = false; break; }
                                if (nx.id == X86_INS_INT3 || nx.id == X86_INS_JMP || IsJcc(nx.id) || nx.id == X86_INS_CALL) break;
                                q += nx.size;
                            }
                        }
                    } else if (o.type == X86_OP_MEM && o.mem.base == X86_REG_RIP) {
                        uint32_t slot = im.vaToRva(in.addr + in.size + o.mem.disp);
                        auto it = im.iat.find(slot);
                        if (it != im.iat.end() && IsNoReturnImport(it->second)) nr = true;
                    }
                    // a call followed by int3 / out-of-function bytes never returns
                    if (!nr && !inFn(next)) nr = true;
                    if (!nr) { Insn nx; if (decodeOne(next, nx) && nx.id == X86_INS_INT3) nr = true; }
                    if (nr) { noRetCalls.insert(va); leaders.insert(next); break; }
                }
                va = next;
            }
        }
        }
        if (insns.empty()) { err = "no instructions decoded"; return false; }
        return true;
    }

    // `lea rax, [parent code]` in a catch block: where the parent goes on once it returns
    uint64_t contOf(const Insn& in) const {
        if (in.id != X86_INS_LEA || in.x.op_count != 2 || in.x.operands[0].reg != X86_REG_RAX || in.x.operands[1].mem.base != X86_REG_RIP) return 0;
        if (!catchAt(im.vaToRva(in.addr))) return 0;
        uint64_t t = in.addr + in.size + (uint64_t)in.x.operands[1].mem.disp;
        return inFn(t) && !catchAt(im.vaToRva(t)) ? t : 0;
    }

    static bool IsNoReturnImport(const std::string& n) { return IsNoReturnImportName(n); }
    static std::string Hex(uint64_t v) { char b[32]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }

    // ---- IR helpers --------------------------------------------------------
    int ph(LocKind k, int64_t idx, uint8_t size) {
        Loc l; l.kind = k; l.idx = idx; l.size = size;
        int li = fn.locOf(l);
        auto it = placeholder.find(li); if (it != placeholder.end()) return it->second;
        int v = fn.newVar(li, -1, size); placeholder[li] = v; return v;
    }
    int gprPh(int i) { return ph(LocKind::Reg, i, 8); }
    int xmmPh(int i) { return ph(LocKind::Xmm, i, 16); }
    int flagsPh() { return ph(LocKind::Flags, 0, 1); }

    static std::optional<int64_t> AsFrame(const EP& e) {
        if (!e) return std::nullopt;
        if (e->op == Op::StackAddr) return (int64_t)e->k;
        if ((e->op == Op::Add || e->op == Op::Sub) && e->a.size() == 2 && e->a[0]->op == Op::StackAddr && e->a[1]->op == Op::Const) {
            int64_t c = SignExt(e->a[1]->k, e->a[1]->size);
            return (int64_t)e->a[0]->k + (e->op == Op::Add ? c : -c);
        }
        return std::nullopt;
    }
    static EP Sized(const EP& e, uint8_t size) {
        if (e->size == size) return e;
        if (e->size > size) return Mk(Op::Low, size, { e });
        return Mk(Op::ZExt, size, { e });
    }

    // block-local lifting context
    std::vector<Stmt>* out = nullptr;
    FState st;
    const Insn* cur = nullptr;

    void emit(Stmt s) { s.ip = cur ? cur->addr : 0; out->push_back(std::move(s)); }
    void assign(int var, EP v, uint8_t lowRaxWrite = 0) { Stmt s; s.k = SK::Assign; s.lowRaxWrite = lowRaxWrite; s.dst = var; s.val = std::move(v); emit(std::move(s)); }
    void store(EP addr, EP v, uint8_t size) { Stmt s; s.k = SK::Store; s.addr = std::move(addr); s.val = Sized(v, size); s.size = size;
        if (size == 16 && curUnaligned()) s.text = "u";
        // the instruction's domain: movdqu / movdqa / movntdq store an integer vector. MSVC picks it for a store through a
        // non-__m128 type (a struct copy, `_mm_storeu_si128`), movups for an __m128 one -- the C must say which (EmitStmt)
        if (size == 16 && cur) { const std::string& m = cur->mnem; if (m == "movdqu" || m == "movdqa" || m == "movntdq" || m == "vmovdqu" || m == "vmovdqa" || m == "vmovntdq") s.text += "i";
                             // ... and movups / movaps (movupd / movapd) a float (double) vector: a 16-byte COPY stored that way is
                             // an __m128 copy in the source -- MSVC stores every struct copy with movdqu / movdqa
                             else if (m == "movups" || m == "movaps" || m == "movntps" || m == "vmovups" || m == "vmovaps" || m == "vmovntps") s.text += "p";
                             else if (m == "movupd" || m == "movapd" || m == "movntpd" || m == "vmovupd" || m == "vmovapd" || m == "vmovntpd") s.text += "d"; }
        // a scalar SSE store (movsd / movss): an 8 / 4-byte COPY stored that way went through an xmm register -- a double / float
        // in the source (MSVC copies a 12-byte vec3 as `movsd` + `mov`; an integer copy is `mov rax`)
        if ((size == 8 || size == 4) && cur) { const std::string& m = cur->mnem;
            if ((size == 8 && (m == "movsd" || m == "vmovsd")) || (size == 4 && (m == "movss" || m == "vmovss"))) s.text += "f"; }
        // an integer store FROM A REGISTER (`mov [rcx], al`): the `memset` variant prints a zero stored that way as memset
        // (Emit zeroRun; off by default: -1,151 on reach as a general rule -- MSVC keeps a zero in a register for many reasons)
        if (size <= 8 && cur && cur->mnem == "mov" && cur->x.op_count == 2 && cur->x.operands[0].type == X86_OP_MEM && cur->x.operands[1].type == X86_OP_REG)
            s.text += "r";
        emit(std::move(s)); }
    // The current instruction accesses 16-byte memory without an alignment requirement: movups/movupd/
    // movdqu/lddqu, or any VEX form except the aligned moves. The C must then not assume 16-byte alignment
    // (`*(__m128 *)p` is an aligned access to clang and MSVC): it prints _mm_loadu_* / _mm_storeu_*.
    bool curUnaligned() const {
        if (!cur) return false;
        const std::string& m = cur->mnem;
        if (m == "movups" || m == "movupd" || m == "movdqu" || m == "lddqu") return true;
        if (m.size() > 1 && m[0] == 'v')
            return !(m == "vmovaps" || m == "vmovapd" || m == "vmovdqa" || m == "vmovntps" || m == "vmovntpd" || m == "vmovntdq" || m == "vmovntdqa");
        return false;
    }
    EP tagLoad(EP e) {
        if (e && e->op == Op::Load && e->size == 16 && curUnaligned()) { auto m = std::make_shared<Expr>(*e); m->name = "u"; return m; }
        return e;
    }

    EP regRead(unsigned r) {
        RegInfo ri = RI(r);
        if (ri.kind == 1) {
            EP v;
            if (ri.idx == RSP) v = StackAddrE(st.sp);
            else if (st.fr[ri.idx]) v = StackAddrE(*st.fr[ri.idx]);
            else v = VarE(gprPh(ri.idx), 8);
            if (ri.hi8) return Mk(Op::High8, 1, { v });
            return Sized(v, ri.size);
        }
        if (ri.kind == 2) return VarE(xmmPh(ri.idx), 16);
        if (ri.kind == 3) return Cst(cur->addr + cur->size, 8);
        return IntrinE(std::string("__seg_") + cs_reg_name(cs, r), 2, {});
    }
    void regWrite(unsigned r, EP v) {
        RegInfo ri = RI(r);
        if (ri.kind == 1) {
            int i = ri.idx;
            if (i == RSP) {
                auto f = AsFrame(v);
                if (f) { st.sp = *f; st.dynT = -1; }   // rsp back on the fixed frame (`lea rsp, [rbp+X]`)
                else { fn.warnings.push_back("rsp set to a non-frame value at " + Hex(cur->addr)); st.sp -= 0x1000000; }
                return;
            }
            EP full;
            if (ri.size == 8) full = Sized(v, 8);
            else if (ri.size == 4) full = Mk(Op::ZExt, 8, { Sized(v, 4) });
            else {
                EP old = regRead64(i);
                uint64_t m = ri.hi8 ? 0xFF00ull : MaskOf(ri.size);
                EP nv = Mk(Op::ZExt, 8, { Sized(v, ri.size) });
                if (ri.hi8) nv = Mk(Op::Shl, 8, { nv, Cst(8, 1) });
                full = Mk(Op::Or, 8, { Mk(Op::And, 8, { old, Cst(~m, 8) }), nv });
            }
            st.fr[i] = (ri.size == 8) ? AsFrame(v) : std::nullopt;
            if (i == RAX && cur) lastRaxIp = cur->addr;
            if (i == RAX) { uint64_t c; if ((ri.size == 8 || ri.size == 4) && IsConst(v, &c)) st.rax = c & MaskOf(ri.size); else st.rax.reset(); }
            assign(gprPh(i), full, i == RAX && !ri.hi8 && ri.size < 4 ? ri.size : 0);
            return;
        }
        if (ri.kind == 2) { if (ri.idx == 0 && cur) lastXmm0Ip = cur->addr; assign(xmmPh(ri.idx), v); return; }
        fn.warnings.push_back("write to unsupported register " + std::string(cs_reg_name(cs, r)) + " at " + Hex(cur->addr));
    }
    EP regRead64(int i) {
        if (i == RSP) return StackAddrE(st.sp);
        if (st.fr[i]) return StackAddrE(*st.fr[i]);
        return VarE(gprPh(i), 8);
    }

    EP memAddr(const cs_x86_op& o) {
        const x86_op_mem& m = o.mem;
        if (m.base == X86_REG_RIP) {
            uint64_t t = cur->addr + cur->size + m.disp;
            uint32_t rva = im.vaToRva(t);
            EP g = rva != 0xFFFFFFFFu ? GlobalE(rva) : Cst(t, 8);
            if (m.index != X86_REG_INVALID) g = Mk(Op::Add, 8, { g, scaled(m.index, m.scale) });
            return g;
        }
        EP e;
        if (m.base != X86_REG_INVALID) {
            RegInfo bi = RI(m.base);
            if (bi.kind == 1 && bi.idx == RSP && st.dynT >= 0) {
                if (cur && cur->id == X86_INS_LEA && !allocaO.count(st.dynSite)) { allocaO[st.dynSite] = m.disp; allocaRelift = true; }
                int64_t o = allocaO.count(st.dynSite) ? allocaO[st.dynSite] : 0x20;
                if (m.disp >= o) {
                    e = m.disp == o ? VarE(st.dynT, 8) : Mk(Op::Add, 8, { VarE(st.dynT, 8), Cst((uint64_t)(m.disp - o), 8) });
                    if (m.index != X86_REG_INVALID) e = Mk(Op::Add, 8, { e, scaled(m.index, m.scale) });
                    return e;
                }
            }
            if (bi.kind == 1 && (bi.idx == RSP || st.fr[bi.idx])) {
                int64_t off = (bi.idx == RSP ? st.sp : *st.fr[bi.idx]) + m.disp;
                e = StackAddrE(off);
                if (m.index != X86_REG_INVALID) e = Mk(Op::Add, 8, { e, scaled(m.index, m.scale) });
                return e;
            }
            e = Sized(regRead(m.base), 8);
            if (bi.kind == 1 && bi.size == 4) e = Mk(Op::ZExt, 8, { regRead(m.base) });
        }
        if (m.index != X86_REG_INVALID) { EP ix = scaled(m.index, m.scale); e = e ? Mk(Op::Add, 8, { e, ix }) : ix; }
        if (m.disp || !e) {
            // absolute addresses inside the image become globals
            if (!e) { uint32_t rva = im.vaToRva((uint64_t)m.disp); return rva != 0xFFFFFFFFu ? GlobalE(rva) : Cst((uint64_t)m.disp, 8); }
            e = Mk(Op::Add, 8, { e, Cst((uint64_t)m.disp, 8) });
        }
        return e;
    }
    EP scaled(unsigned idx, int scale) {
        EP i = regRead(idx); RegInfo ri = RI(idx);
        if (ri.size == 4) i = Mk(Op::ZExt, 8, { i });
        if (scale <= 1) return i;
        return Mk(Op::Mul, 8, { i, Cst((uint64_t)scale, 8) });
    }
    bool isGsFs(const cs_x86_op& o) { return o.type == X86_OP_MEM && (o.mem.segment == X86_REG_GS || o.mem.segment == X86_REG_FS); }

    EP opRead(int i, uint8_t sizeOverride = 0) {
        const cs_x86_op& o = cur->x.operands[i];
        uint8_t sz = sizeOverride ? sizeOverride : o.size;
        switch (o.type) {
        case X86_OP_REG: { EP r = regRead(o.reg); if (RI(o.reg).kind == 2 && sz && sz < 16) return Mk(Op::Low, sz, { r }); return r; }
        case X86_OP_IMM: return Cst((uint64_t)o.imm, sz ? sz : 8);
        case X86_OP_MEM: {
            if (isGsFs(o)) {
                const char* nm = sz == 8 ? "__readgsqword" : sz == 4 ? "__readgsdword" : sz == 2 ? "__readgsword" : "__readgsbyte";
                if (o.mem.segment == X86_REG_FS) nm = sz == 8 ? "__readfsqword" : "__readfsdword";
                return IntrinE(nm, sz, { Cst((uint64_t)o.mem.disp, 4) });
            }
            return tagLoad(Mk(Op::Load, sz, { memAddr(o) }));
        }
        default: return UndefE(sz ? sz : 8);
        }
    }
    void opWrite(int i, EP v) {
        const cs_x86_op& o = cur->x.operands[i];
        if (o.type == X86_OP_REG) { regWrite(o.reg, v); return; }
        if (o.type == X86_OP_MEM) {
            if (isGsFs(o)) { Stmt s; s.k = SK::Asm; s.text = "__writegs"; s.uses = { Cst((uint64_t)o.mem.disp, 4), v }; s.val = IntrinE("!__writegsqword", 0, { Cst((uint64_t)o.mem.disp, 4), v }); emit(s); return; }
            store(memAddr(o), v, o.size); return;
        }
    }
    // Flags are emitted after the instruction's own writes (`sub rcx, r14` writes
    // rcx first). An operand that reads a register this instruction already
    // redefined, or memory it already stored to, would see the NEW value: snapshot
    // it into a temp placed before the instruction's first statement.
    size_t insnStart = 0;
    EP snapOperand(const EP& e) {
        if (!e || !out || insnStart > out->size()) return e;
        std::set<int> defs; bool stored = false;
        for (size_t i = insnStart; i < out->size(); ++i) {
            const Stmt& s = (*out)[i];
            if (s.dst >= 0) defs.insert(s.dst);
            for (int d : s.defs) defs.insert(d);
            if (s.k == SK::Store || s.k == SK::Call || s.k == SK::Asm) stored = true;
        }
        // a temp defined by this instruction is read where it was built (and must not be
        // hoisted above its own definition); registers and memory were read at the start
        bool usesOwnTmp = false;
        ForEachVar(e, [&](int v) { if (defs.count(v) && fn.locs[fn.vars[v].loc].kind == LocKind::Tmp) usesOwnTmp = true; });
        if (usesOwnTmp) return e;
        bool stale = stored && HasLoad(e);
        if (!stale) ForEachVar(e, [&](int v) { if (defs.count(v)) stale = true; });
        if (!stale) return e;
        Loc l; l.kind = LocKind::Tmp; l.idx = (int64_t)((1ull << 60) + fn.vars.size()); l.size = e->size;
        int t = fn.newVar(fn.locOf(l), -1, e->size);
        Stmt a; a.k = SK::Assign; a.dst = t; a.val = e; a.ip = cur ? cur->addr : 0;
        out->insert(out->begin() + (std::ptrdiff_t)insnStart, std::move(a));
        ++insnStart;
        return VarE(t, e->size);
    }
    void setFlags(FK k, uint8_t size, EP r, EP a, EP b, EP extra = nullptr) {
        a = snapOperand(a); b = snapOperand(b);
        std::vector<EP> kids = { r ? r : Cst(0, size), a ? a : Cst(0, size), b ? b : Cst(0, size) };
        if (k == FK::Inc || k == FK::Dec || k == FK::Adc || k == FK::Sbb) kids.push_back(VarE(flagsPh(), 1));
        if (extra) kids.push_back(extra);   // FK::Shift: direction (0 = left, 1 = right)
        assign(flagsPh(), Mk(Op::Flags, size, kids, (uint64_t)k));
    }
    EP cc(CondCode c) { return Mk(Op::CC, 1, { VarE(flagsPh(), 1) }, (uint64_t)c); }
    void clobberFlags() { setFlags(FK::Unknown, 8, nullptr, nullptr, nullptr); }

    // float constant from read-only data
    EP floatLoad(int i, uint8_t sz) {
        const cs_x86_op& o = cur->x.operands[i];
        if (o.type == X86_OP_MEM && o.mem.base == X86_REG_RIP && o.mem.index == X86_REG_INVALID && (sz == 4 || sz == 8)) {
            uint32_t rva = im.vaToRva(cur->addr + cur->size + o.mem.disp);
            if (rva != 0xFFFFFFFFu && im.isReadOnlyData(rva)) {
                if (sz == 4) { float f; uint32_t u = im.u32(rva); memcpy(&f, &u, 4); if (std::isfinite(f)) return FCst(f, 4); }
                else { double d; uint64_t u = im.u64(rva); memcpy(&d, &u, 8);
                       if (getenv("REVERSEME_DC_TRACE")) fprintf(stderr, "[dc] floatLoad8 0x%X bits %016llX = %.17g\n", rva, (unsigned long long)u, d);
                       if (std::isfinite(d)) return FCst(d, 8); }
            }
        }
        EP v = opRead(i, sz);
        if (o.type == X86_OP_REG && RI(o.reg).kind == 2) return Mk(Op::Low, sz, { regRead(o.reg) });
        return v;
    }
    // 16-byte constant mask at a rip-relative operand (for xorps/andps sign/abs idioms)
    bool maskConst(int i, uint64_t& lo, uint64_t& hi) {
        const cs_x86_op& o = cur->x.operands[i];
        if (o.type != X86_OP_MEM || o.mem.base != X86_REG_RIP) return false;
        uint32_t rva = im.vaToRva(cur->addr + cur->size + o.mem.disp);
        if (rva == 0xFFFFFFFFu || !im.isReadOnlyData(rva)) return false;
        lo = im.u64(rva); hi = im.u64(rva + 8); return true;
    }

    void liftRows(Term& t) { if (env.retPair) { t.retRows[0] = VarE(gprPh(RDX), 8); return; } for (int k = 1; k < env.retRows && k <= 3; ++k) t.retRows[k - 1] = VarE(xmmPh(k), 16); }

    // Outgoing stack argument slots ([rsp+20h] up) the function writes, counted without a gap. Also through a copy of the stack
    // pointer the prologue made (`mov r11, rsp; ...; mov [r11-180h], rax`, sub_180101180). Too many only costs dead candidates.
    int outSlotCount = -1;
    int outSlots() {
        if (outSlotCount >= 0) return outSlotCount;
        std::map<unsigned, int64_t> at;   // frame registers: offset from the entry's rsp
        at[X86_REG_RSP] = 0;
        std::vector<int64_t> stores;
        bool prologue = true; int64_t eaxImm = 0;
        for (auto& [va, in] : insns) {
            const int n = in.x.op_count; const cs_x86_op* o = in.x.operands;
            if (n && o[0].type == X86_OP_MEM && (o[0].access & CS_AC_WRITE) && o[0].mem.index == X86_REG_INVALID) {
                auto it = at.find(o[0].mem.base);
                if (it != at.end()) stores.push_back(it->second + o[0].mem.disp);
            }
            if (in.id == X86_INS_CALL || in.mnem[0] == 'j') { if (!(in.id == X86_INS_CALL && eaxImm)) prologue = false; at.erase(X86_REG_RAX); at.erase(X86_REG_R11); continue; }
            if (prologue && in.id == X86_INS_PUSH) { at[X86_REG_RSP] -= 8; continue; }
            if (n != 2 || o[0].type != X86_OP_REG) continue;
            if (in.id == X86_INS_MOV && o[0].reg == X86_REG_EAX && o[1].type == X86_OP_IMM) eaxImm = o[1].imm;
            if (o[0].reg == X86_REG_RSP) {
                if (prologue && in.id == X86_INS_SUB) at[X86_REG_RSP] -= o[1].type == X86_OP_IMM ? o[1].imm : eaxImm;
                continue;
            }
            if (prologue && in.id == X86_INS_MOV && o[1].type == X86_OP_REG && at.count(o[1].reg)) { at[o[0].reg] = at[o[1].reg]; continue; }
            if (prologue && in.id == X86_INS_LEA && o[1].mem.index == X86_REG_INVALID && at.count(o[1].mem.base)) { at[o[0].reg] = at[o[1].mem.base] + o[1].mem.disp; continue; }
            if (o[0].access & CS_AC_WRITE) { at.erase(o[0].reg); if (o[0].reg == X86_REG_EAX) at.erase(X86_REG_RAX); if (o[0].reg == X86_REG_R11D) at.erase(X86_REG_R11); }
        }
        std::set<int64_t> w;
        for (int64_t s : stores) w.insert(s - at[X86_REG_RSP] - 0x20);
        outSlotCount = 0;
        while (outSlotCount < kMaxStackParams && w.count(8 * (int64_t)outSlotCount)) ++outSlotCount;
        return outSlotCount;
    }

    // Go: arguments in its own registers, everything volatile (resolved after SSA: GoAbi.cpp ResolveGoCalls)
    void emitGoCall(EP target, uint32_t targetRva, const std::string& importName, bool tail, bool noRet) {
        const GoSig* g = targetRva ? &env.go->sig(targetRva) : nullptr;
        int disp = 0, bytes = 0;
        if (g && (g->kind == GoSig::DuffZero || g->kind == GoSig::DuffCopy) && env.go->duff(targetRva, disp, bytes)) {   // clear / copy a block, entered part way in
            const bool zero = g->kind == GoSig::DuffZero;
            int t = ph(LocKind::Tmp, (int64_t)(cur ? cur->addr : 0) * 4 + 2, 8);
            EP to = disp ? Mk(Op::Add, 8, { regRead64(RDI), Cst((uint64_t)disp, 8) }) : regRead64(RDI);
            assign(t, zero ? IntrinE("!memset", 8, { to, Cst(0, 4), Cst((uint64_t)bytes, 8) }) : IntrinE("!memcpy", 8, { to, regRead64(RSI), Cst((uint64_t)bytes, 8) }));
            for (int r : { RDI, RSI }) if (r == RDI || !zero) { st.fr[r].reset(); assign(gprPh(r), UndefE(8)); }
            clobberFlags(); return;
        }
        auto ci = std::make_shared<CallInfo>();
        ci->target = target; ci->targetRva = targetRva; ci->importName = importName; ci->tail = tail; ci->noReturn = noRet; ci->spAtCall = tail ? st.sp + 8 : st.sp;
        for (int r : kGoInt) ci->candArgs.push_back(regRead64(r));
        for (int x = 0; x < 15; ++x) ci->candArgs.push_back(VarE(xmmPh(x), 16));
        int stack = 0;
        if (g) { for (auto& p : g->params) if (p.reg < 0) stack = std::max(stack, p.off / 8 + 1); if (g->kind == GoSig::StackAbi) stack = std::clamp((g->argBytes + 7) / 8, 0, kMaxStackParams); }
        auto width = [&](int k) { const int left = g && g->kind == GoSig::StackAbi ? g->argBytes - 8 * k : 8; return (uint8_t)(left == 1 || left == 2 || left == 4 ? left : 8); };   // (a last result can be an int32)
        for (int k = 0; k < stack; ++k) ci->candArgs.push_back(Mk(Op::Load, width(k), { StackAddrE(ci->spAtCall + 8 * k) }));
        Stmt s; s.k = SK::Call; s.call = ci;
        for (int r : kGoInt) s.defs.push_back(gprPh(r));
        for (int x = 0; x < 15; ++x) s.defs.push_back(xmmPh(x));
        for (int r : { RDX, R12, R13, R15 }) s.defs.push_back(gprPh(r));
        s.defs.push_back(flagsPh());
        emit(std::move(s));
        for (int r = 0; r < 16; ++r) if (r != RSP && r != RBP && r != R14) st.fr[r].reset();
        st.rax.reset();
        if (g && g->kind == GoSig::StackAbi) for (int k = 0; k < stack; ++k) store(StackAddrE(ci->spAtCall + 8 * k), IntrinE("__stack_result", width(k), { Cst((uint64_t)k * 8, 4), Cst((uint64_t)(cur ? cur->addr : 0), 8) }), width(k));
    }

    // System V: six integer and eight float registers, the stack from rsp; results in rax, rdx, xmm0, xmm1 (resolved after SSA: SysvAbi.cpp)
    void emitSysvCall(EP target, uint32_t targetRva, std::string importName, bool tail, bool noRet) {
        if (targetRva) if (const uint32_t t = env.sysv->real(targetRva); t != targetRva) { targetRva = t; target = GlobalE(t); }   // (the name printed comes from `target`)
        if (targetRva) if (const std::string* n = env.sysv->stub(targetRva)) { importName = *n; targetRva = 0; }
        auto ci = std::make_shared<CallInfo>();
        ci->target = target; ci->targetRva = targetRva; ci->importName = importName; ci->tail = tail; ci->noReturn = noRet; ci->spAtCall = tail ? st.sp + 8 : st.sp;
        ci->raxAtCall = regRead64(RAX);
        for (int r : kSysvInt) ci->candArgs.push_back(regRead64(r));
        for (int x = 0; x < 8; ++x) ci->candArgs.push_back(VarE(xmmPh(x), 16));
        const int stack = targetRva ? std::min<int>(env.sysv->sig(targetRva).stack, kMaxStackParams) : 8;
        for (int k = 0; k < stack; ++k) ci->candArgs.push_back(Mk(Op::Load, 8, { StackAddrE(ci->spAtCall + 8 * k) }));
        Stmt s; s.k = SK::Call; s.call = ci;
        s.defs = { gprPh(RAX), gprPh(RDX), xmmPh(0), xmmPh(1) };                 // (the order ResolveSysvCalls expects)
        for (int r : { RCX, RSI, RDI, R8, R9, R10, R11 }) s.defs.push_back(gprPh(r));
        for (int x = 2; x < 16; ++x) s.defs.push_back(xmmPh(x));
        s.defs.push_back(flagsPh());
        emit(std::move(s));
        if (cur) lastRaxIp = lastXmm0Ip = cur->addr;
        for (int r : { RAX, RCX, RDX, RSI, RDI, R8, R9, R10, R11 }) st.fr[r].reset();
        st.rax.reset();
    }

    void emitCall(EP target, uint32_t targetRva, const std::string& importName, bool tail, bool noRet) {
        if (env.go) return emitGoCall(target, targetRva, importName, tail, noRet);
        if (env.sysv) return emitSysvCall(target, targetRva, importName, tail, noRet);
        auto ci = std::make_shared<CallInfo>();
        ci->target = target; ci->targetRva = targetRva; ci->importName = importName; ci->tail = tail; ci->noReturn = noRet;
        ci->spAtCall = tail ? st.sp + 8 : st.sp;
        if (!targetRva && importName.empty() && target->op != Op::Global) ci->raxAtCall = regRead64(RAX);
        static const int argRegs[4] = { RCX, RDX, R8, R9 };
        for (int k = 0; k < 4; ++k) ci->candArgs.push_back(regRead64(argRegs[k]));
        for (int k = 0; k < 4; ++k) ci->candArgs.push_back(VarE(xmmPh(k), 16));
        // 12 stack candidates (16 arguments), more when the callee's summary takes more (up to kMaxStackParams + 4)
        // ... or when this function writes more outgoing slots in a row and the callee does not say how many it takes: 16 arguments
        // were passed at most, and pn_string_addf lost the last two bytes of a UUID (sub_1800F7A40)
        int nStack = targetRva && env.stackArgs ? env.stackArgs(targetRva) : -1;
        nStack = std::clamp(nStack < 0 ? outSlots() : nStack, 12, kMaxStackParams);
        for (int k = 0; k < nStack; ++k) ci->candArgs.push_back(Mk(Op::Load, 8, { StackAddrE(ci->spAtCall + 0x20 + 8 * k) }));
        Stmt s; s.k = SK::Call; s.call = ci;
        uint32_t m = (targetRva && env.clobbers) ? env.clobbers(targetRva) : 0xFFFFFFFFu;
        if (getenv("REVERSEME_DC_TRACE_CLOB")) fprintf(stderr, "[dc] call 0x%X -> 0x%X clobbers %08X\n", cur ? (unsigned)(cur->addr - im.base) : 0, targetRva, m);
        // A callee that never writes rax / xmm0 (its summary's clobber mask) leaves them as they were:
        // LTCG callers rely on that (`mov rax,[rbx+0xD0]; call leaf_returning_xmm0; mulss xmm4,[rax]`).
        // The call's def positions 0/1 still carry the return value; the old value is copied back after.
        // A tail jump to such a callee returns what rax/xmm0 held before it (`xor ecx, ecx; jmp set_flag` after
        // a vcall returns the vcall's result): the same copy-back, so the return reads the old value.
        const bool keepRax = !(m & 1u), keepXmm0 = !(m & (1u << 16));
        ci->keptRax = keepRax; ci->keptXmm0 = keepXmm0;
        int saveRax = -1, saveXmm0 = -1;
        std::optional<int64_t> raxFrame = st.fr[RAX];
        if (keepRax) { saveRax = ph(LocKind::Tmp, (int64_t)(cur ? cur->addr : 0) * 4 + 2, 8); assign(saveRax, regRead64(RAX)); }
        if (keepXmm0) { saveXmm0 = ph(LocKind::Tmp, (int64_t)(cur ? cur->addr : 0) * 4 + 3, 16); assign(saveXmm0, VarE(xmmPh(0), 16)); }
        s.defs.push_back(gprPh(RAX)); s.defs.push_back(xmmPh(0));   // always: positions 0/1 carry the return value
        for (int r : { RCX, RDX, R8, R9, R10, R11 }) if (m & (1u << r)) s.defs.push_back(gprPh(r));
        for (int x = 1; x <= 5; ++x) if (m & (1u << (16 + x))) s.defs.push_back(xmmPh(x));
        s.defs.push_back(flagsPh());
        emit(std::move(s));
        if (cur) lastRaxIp = lastXmm0Ip = cur->addr;
        for (int r : { RAX, RCX, RDX, R8, R9, R10, R11 }) if (r == RAX || (m & (1u << r))) st.fr[r].reset();
        st.rax.reset();
        // (the copy-backs are tagged "keep": ClobberMask does not count them -- the function does not change the register there)
        if (keepRax) { assign(gprPh(RAX), VarE(saveRax, 8)); if (out && !out->empty()) out->back().text = "keep"; st.fr[RAX] = raxFrame; }
        if (keepXmm0) { assign(xmmPh(0), VarE(saveXmm0, 16)); if (out && !out->empty()) out->back().text = "keep"; }
    }

    // Replace the instructions of `site` by a call of its template: the arguments are the caller registers the template's inputs
    // were bound to, the result goes to the register the template's rax / xmm0 was bound to; every other register the region
    // wrote was proved dead after it (Inline.cpp, PlanCollapse). Returns false (nothing emitted) when the callee's summary
    // does not fit what the region leaves live.
    bool emitCollapsed(const InlineSite& site) {
        const InlineCollapse& c = site.col;
        const int rk = env.retKind ? env.retKind(site.tmpl) : -1;
        if (rk < 0 || (c.intLive && rk != 1) || (c.fltLive && rk != 2)) return false;
        auto ci = std::make_shared<CallInfo>();
        ci->target = GlobalE(site.tmpl); ci->targetRva = site.tmpl; ci->collapsed = true;
        ci->spAtCall = st.sp;
        static const int argRegs[4] = { RCX, RDX, R8, R9 };
        for (int k = 0; k < 4; ++k) ci->candArgs.push_back(regRead64(c.arg[k] >= 0 ? c.arg[k] : argRegs[k]));
        for (int k = 0; k < 4; ++k) ci->candArgs.push_back(VarE(xmmPh(c.arg[4 + k] >= 16 ? c.arg[4 + k] - 16 : k), 16));
        for (int k = 0; k < 12; ++k) ci->candArgs.push_back(Mk(Op::Load, 8, { StackAddrE(ci->spAtCall + 0x20 + 8 * k) }));
        const int64_t key = (int64_t)(cur ? cur->addr : 0) * 4;
        int saveRax = ph(LocKind::Tmp, key + 2, 8), saveX = ph(LocKind::Tmp, key + 3, 16);
        std::optional<int64_t> raxFrame = st.fr[RAX];
        assign(saveRax, regRead64(RAX)); assign(saveX, VarE(xmmPh(0), 16));
        Stmt s; s.k = SK::Call; s.call = ci;
        s.defs.push_back(gprPh(RAX)); s.defs.push_back(xmmPh(0));
        if (c.flagsWritten) s.defs.push_back(flagsPh());
        emit(std::move(s));
        if (cur) lastRaxIp = lastXmm0Ip = cur->addr;
        st.fr[RAX].reset(); st.rax.reset();
        int retI = ph(LocKind::Tmp, key + 1, 8);
        assign(retI, VarE(gprPh(RAX), 8));
        int retX = ph(LocKind::Tmp, key + 0, 16);
        assign(retX, VarE(xmmPh(0), 16));
        assign(gprPh(RAX), VarE(saveRax, 8)); st.fr[RAX] = raxFrame;
        assign(xmmPh(0), VarE(saveX, 16));
        if (rk == 1 && c.retIntReg) regWrite(c.retIntReg, c.retIntSize && c.retIntSize < 8 ? Mk(Op::Low, c.retIntSize, { VarE(retI, 8) }) : VarE(retI, 8));
        if (rk == 2 && c.retFltReg) regWrite(c.retFltReg, VarE(retX, 16));
        return true;
    }

    void unsupported() {
        Stmt s; s.k = SK::Asm; s.text = cur->mnem + (cur->ops.empty() ? "" : " " + cur->ops);
        for (int i = 0; i < cur->x.op_count; ++i) {
            const cs_x86_op& o = cur->x.operands[i];
            if (o.access & CS_AC_READ) s.uses.push_back(opRead(i));
        }
        emit(s);
        for (int i = 0; i < cur->x.op_count; ++i) {
            const cs_x86_op& o = cur->x.operands[i];
            if ((o.access & CS_AC_WRITE) && o.type == X86_OP_REG) regWrite(o.reg, RI(o.reg).kind == 2 ? IntrinE("__asm_out_xmm", 16, {}, Ty::Vec) : IntrinE("__asm_out", RI(o.reg).size ? RI(o.reg).size : 8, {}));
        }
        if (cur->x.eflags) clobberFlags();
    }

    // ---- the instruction semantics ------------------------------------------
    void liftInsn(const Insn& in) {
        struct IpScope { IpScope(uint64_t a) { SetLiftIp(a); } ~IpScope() { SetLiftIp(0); } } ipScope(in.addr);   // node provenance (Ir.h Expr::ip)
        cur = &in;
        insnStart = out ? out->size() : 0;
        const cs_x86& x = in.x;
        unsigned id = in.id;
        auto O = [&](int i) -> const cs_x86_op& { return x.operands[i]; };
        uint8_t s0 = x.op_count ? O(0).size : 8;
        bool lock = x.prefix[0] == X86_PREFIX_LOCK;
        bool rep = x.prefix[0] == X86_PREFIX_REP || x.prefix[0] == X86_PREFIX_REPNE;
        bool ok; CondCode c = CcOf(id, ok);
        if (ok && x.op_count == 2 && (id == X86_INS_CMOVO || id == X86_INS_CMOVNO || id == X86_INS_CMOVB || id == X86_INS_CMOVAE ||
            id == X86_INS_CMOVE || id == X86_INS_CMOVNE || id == X86_INS_CMOVBE || id == X86_INS_CMOVA || id == X86_INS_CMOVS ||
            id == X86_INS_CMOVNS || id == X86_INS_CMOVP || id == X86_INS_CMOVNP || id == X86_INS_CMOVL || id == X86_INS_CMOVGE ||
            id == X86_INS_CMOVLE || id == X86_INS_CMOVG)) {
            opWrite(0, Mk(Op::Ite, s0, { cc(c), opRead(1), opRead(0) })); return;
        }
        if (ok && x.op_count == 1 && !IsJcc(id)) { opWrite(0, Mk(Op::ZExt, 1, { cc(c) })); return; }   // setcc
        switch (id) {
        case X86_INS_NOP: case X86_INS_ENDBR64: case X86_INS_PAUSE: case X86_INS_LFENCE: case X86_INS_MFENCE: case X86_INS_SFENCE:
        case X86_INS_PREFETCH: case X86_INS_PREFETCHW: case X86_INS_PREFETCHT0: case X86_INS_PREFETCHT1: case X86_INS_PREFETCHT2: case X86_INS_PREFETCHNTA:
            return;
        case X86_INS_MOV: {
            if (O(0).type == X86_OP_REG && RI(O(0).reg).kind == 1 && RI(O(0).reg).idx == RSP) { regWrite(O(0).reg, opRead(1)); return; }
            opWrite(0, opRead(1)); return; }
        case X86_INS_MOVABS: opWrite(0, opRead(1)); return;
        case X86_INS_MOVZX: opWrite(0, Mk(Op::ZExt, s0, { opRead(1) })); return;
        case X86_INS_MOVSX: case X86_INS_MOVSXD: opWrite(0, Mk(Op::SExt, s0, { opRead(1) })); return;
        case X86_INS_LEA: { EP a = memAddr(O(1)); opWrite(0, s0 == 8 ? a : Mk(Op::Low, s0, { a })); return; }
        case X86_INS_ADD: case X86_INS_SUB: case X86_INS_AND: case X86_INS_OR: case X86_INS_XOR: case X86_INS_ADC: case X86_INS_SBB: {
            // stack pointer arithmetic is tracked, not lifted
            if (O(0).type == X86_OP_REG && RI(O(0).reg).kind == 1 && RI(O(0).reg).idx == RSP) {
                if (O(1).type == X86_OP_IMM) { if (id == X86_INS_ADD) st.sp += O(1).imm; else if (id == X86_INS_SUB) st.sp -= O(1).imm;
                                               else if (id == X86_INS_AND) { st.sp -= 0x1000000; fn.notes.push_back("stack realigned (and rsp)"); } return; }
                if (O(1).type == X86_OP_REG && RI(O(1).reg).idx == RAX && st.rax) {
                    if (id == X86_INS_SUB) st.sp -= (int64_t)*st.rax; else st.sp += (int64_t)*st.rax;
                    return;
                }
                if (id == X86_INS_SUB && O(1).type == X86_OP_REG && RI(O(1).reg).kind == 1 && RI(O(1).reg).size == 8) {
                    // a run-time sized allocation (alloca): the block is `_alloca(size)`; the fixed frame and the
                    // outgoing-argument area below it stay apart (rsp moves 16 MiB down in frame offsets)
                    int t = ph(LocKind::Tmp, (int64_t)in.addr * 4 + 1, 8);
                    int64_t o = allocaO.count(in.addr) ? allocaO[in.addr] : 0x20;
                    assign(t, IntrinE("!_alloca", 8, { regRead64(RI(O(1).reg).idx), Cst((uint64_t)o, 8), Cst((uint64_t)st.sp, 8) }));
                    st.sp -= 0x1000000; st.dynT = t; st.dynSite = in.addr;
                    return;
                }
                fn.warnings.push_back("untracked rsp arithmetic at " + Hex(in.addr)); return;
            }
            // `lock or dword ptr [rsp], 0`: a full store fence on nobody's data -- MemoryBarrier() / __faststorefence(), not an
            // atomic or on a frame slot (`_InterlockedOr(&v2, 0)` compiled to `lock or [rsp+8], 0`: sub_140063690)
            if (lock && id == X86_INS_OR && O(0).type == X86_OP_MEM && O(0).mem.base == X86_REG_RSP && O(0).mem.index == X86_REG_INVALID &&
                O(0).mem.disp == 0 && O(1).type == X86_OP_IMM && O(1).imm == 0) {
                int t = ph(LocKind::Tmp, (int64_t)in.addr, 4); assign(t, IntrinE("!__faststorefence", 4, {}));
                clobberFlags(); return;
            }
            if (lock && O(0).type == X86_OP_MEM) {
                const char* nm = id == X86_INS_ADD ? "_InterlockedExchangeAdd" : id == X86_INS_SUB ? "_InterlockedExchangeAdd" :
                                 id == X86_INS_AND ? "_InterlockedAnd" : id == X86_INS_OR ? "_InterlockedOr" : "_InterlockedXor";
                EP v = opRead(1); if (id == X86_INS_SUB) v = Mk(Op::Neg, s0, { v });
                std::string n = nm; if (s0 == 8) n += "64"; else if (s0 == 2) n += "16"; else if (s0 == 1) n += "8";
                EP old = IntrinE("!" + n, s0, { memAddr(O(0)), v });
                int t = ph(LocKind::Tmp, (int64_t)in.addr, s0); assign(t, old);
                EP ov = VarE(t, s0);
                EP r = id == X86_INS_ADD ? Mk(Op::Add, s0, { ov, opRead(1) }) : id == X86_INS_SUB ? Mk(Op::Sub, s0, { ov, opRead(1) }) :
                       id == X86_INS_AND ? Mk(Op::And, s0, { ov, opRead(1) }) : id == X86_INS_OR ? Mk(Op::Or, s0, { ov, opRead(1) }) : Mk(Op::Xor, s0, { ov, opRead(1) });
                setFlags(id == X86_INS_ADD ? FK::Add : id == X86_INS_SUB ? FK::Sub : FK::Logic, s0, r, ov, opRead(1));
                return;
            }
            bool sameReg = O(0).type == X86_OP_REG && O(1).type == X86_OP_REG && O(0).reg == O(1).reg;
            if (sameReg && (id == X86_INS_XOR || id == X86_INS_SUB)) { opWrite(0, Cst(0, s0)); setFlags(FK::Logic, s0, Cst(0, s0), nullptr, nullptr); return; }
            // xor reg, rsp / xor reg, rbp (the frame pointer): the /GS cookie -> opaque. Not another register that
            // holds a frame address: __security_init_cookie mixes a local's address into the cookie (`xor rax, rcx`)
            if (id == X86_INS_XOR && O(1).type == X86_OP_REG && RI(O(1).reg).kind == 1 && RI(O(1).reg).size == 8 &&
                (RI(O(1).reg).idx == RSP || (RI(O(1).reg).idx == RBP && st.fr[RBP]))) {
                opWrite(0, IntrinE("__cookie", s0, { opRead(0) })); clobberFlags(); return; }
            EP a = opRead(0), b = opRead(1);
            if (b->size != s0) b = (O(1).type == X86_OP_IMM) ? Cst(b->k, s0) : Mk(Op::SExt, s0, { b });
            EP r;
            switch (id) {
            case X86_INS_ADD: r = Mk(Op::Add, s0, { a, b }); break;
            case X86_INS_SUB: r = Mk(Op::Sub, s0, { a, b }); break;
            case X86_INS_AND: r = Mk(Op::And, s0, { a, b }); break;
            case X86_INS_OR:  r = Mk(Op::Or, s0, { a, b }); break;
            case X86_INS_XOR: r = Mk(Op::Xor, s0, { a, b }); break;
            case X86_INS_ADC: r = Mk(Op::Add, s0, { Mk(Op::Add, s0, { a, b }), Mk(Op::ZExt, s0, { cc(CC_B) }) }); break;
            case X86_INS_SBB:
                if (sameReg) { r = Mk(Op::Neg, s0, { Mk(Op::ZExt, s0, { cc(CC_B) }) }); break; }
                r = Mk(Op::Sub, s0, { Mk(Op::Sub, s0, { a, b }), Mk(Op::ZExt, s0, { cc(CC_B) }) }); break;
            }
            int t = ph(LocKind::Tmp, (int64_t)in.addr, s0);   // result once, used by store + flags
            assign(t, r);
            EP rv = VarE(t, s0);
            opWrite(0, rv);
            FK k = id == X86_INS_ADD ? FK::Add : id == X86_INS_SUB ? FK::Sub : id == X86_INS_ADC ? FK::Adc : id == X86_INS_SBB ? FK::Sbb : FK::Logic;
            setFlags(k, s0, rv, a, b);
            return;
        }
        case X86_INS_CMP: { EP a = opRead(0), b = opRead(1); if (b->size != a->size) b = (O(1).type == X86_OP_IMM) ? Cst(b->k, a->size) : Mk(Op::SExt, a->size, { b });
                            setFlags(FK::Cmp, a->size, nullptr, a, b); return; }
        case X86_INS_TEST: { EP a = opRead(0), b = opRead(1); if (b->size != a->size) b = Cst(b->k, a->size); setFlags(FK::Test, a->size, nullptr, a, b); return; }
        case X86_INS_INC: case X86_INS_DEC: {
            if (lock && O(0).type == X86_OP_MEM) {
                std::string n = id == X86_INS_INC ? "_InterlockedIncrement" : "_InterlockedDecrement"; if (s0 == 8) n += "64"; else if (s0 == 2) n += "16";
                int t = ph(LocKind::Tmp, (int64_t)in.addr, s0); assign(t, IntrinE("!" + n, s0, { memAddr(O(0)) }));
                setFlags(id == X86_INS_INC ? FK::Inc : FK::Dec, s0, VarE(t, s0), nullptr, nullptr); return; }
            EP a = opRead(0);
            int t = ph(LocKind::Tmp, (int64_t)in.addr, s0);
            assign(t, Mk(id == X86_INS_INC ? Op::Add : Op::Sub, s0, { a, Cst(1, s0) }));
            opWrite(0, VarE(t, s0));
            setFlags(id == X86_INS_INC ? FK::Inc : FK::Dec, s0, VarE(t, s0), a, nullptr); return;
        }
        case X86_INS_NEG: { EP a = opRead(0); int t = ph(LocKind::Tmp, (int64_t)in.addr, s0); assign(t, Mk(Op::Neg, s0, { a }));
                            opWrite(0, VarE(t, s0)); setFlags(FK::Neg, s0, VarE(t, s0), a, nullptr); return; }
        case X86_INS_NOT: opWrite(0, Mk(Op::Not, s0, { opRead(0) })); return;
        case X86_INS_IMUL: case X86_INS_MUL: {
            bool sgn = id == X86_INS_IMUL;
            if (x.op_count == 1) {
                EP a = Sized(regRead(s0 == 8 ? X86_REG_RAX : s0 == 4 ? X86_REG_EAX : s0 == 2 ? X86_REG_AX : X86_REG_AL), s0), b = opRead(0);
                int t = ph(LocKind::Tmp, (int64_t)in.addr, s0);
                assign(t, a);
                EP av = VarE(t, s0);
                if (s0 != 1) {   // `mul rdx`: the high half overwrites the operand before the low half (and the flags) read it
                    int tb = ph(LocKind::Tmp, (int64_t)in.addr + 1, s0); assign(tb, b); b = VarE(tb, s0);
                }
                if (s0 == 1) { regWrite(X86_REG_AX, Mk(Op::Mul, 2, { Mk(sgn ? Op::SExt : Op::ZExt, 2, { av }), Mk(sgn ? Op::SExt : Op::ZExt, 2, { b }) })); clobberFlags(); return; }
                unsigned lo = s0 == 8 ? X86_REG_RAX : s0 == 4 ? X86_REG_EAX : X86_REG_AX, hi = s0 == 8 ? X86_REG_RDX : s0 == 4 ? X86_REG_EDX : X86_REG_DX;
                regWrite(hi, Mk(sgn ? Op::SMulHi : Op::UMulHi, s0, { av, b }));
                regWrite(lo, Mk(Op::Mul, s0, { av, b }));
                setFlags(sgn ? FK::Mul : FK::UMul, s0, nullptr, av, b); return;
            }
            EP a = x.op_count == 3 ? opRead(1) : opRead(0), b = x.op_count == 3 ? opRead(2) : opRead(1);
            if (b->size != s0) b = O(x.op_count - 1).type == X86_OP_IMM ? Cst(b->k, s0) : Mk(Op::SExt, s0, { b });
            opWrite(0, Mk(Op::Mul, s0, { a, b })); setFlags(FK::Mul, s0, nullptr, a, b); return;
        }
        case X86_INS_DIV: case X86_INS_IDIV: {
            bool sgn = id == X86_INS_IDIV;
            if (s0 == 1) { unsupported(); return; }
            unsigned lo = s0 == 8 ? X86_REG_RAX : s0 == 4 ? X86_REG_EAX : X86_REG_AX, hi = s0 == 8 ? X86_REG_RDX : s0 == 4 ? X86_REG_EDX : X86_REG_DX;
            uint8_t w = s0 * 2;
            EP dividend = Mk(Op::Concat, w, { regRead(hi), regRead(lo) });
            EP d = opRead(0);
            EP dw = Mk(sgn ? Op::SExt : Op::ZExt, w, { d });
            int tq = ph(LocKind::Tmp, (int64_t)in.addr, s0), tr = ph(LocKind::Tmp, (int64_t)in.addr + 1, s0);
            assign(tq, Mk(Op::Low, s0, { Mk(sgn ? Op::SDiv : Op::UDiv, w, { dividend, dw }) }));
            assign(tr, Mk(Op::Low, s0, { Mk(sgn ? Op::SRem : Op::URem, w, { dividend, dw }) }));
            regWrite(lo, VarE(tq, s0)); regWrite(hi, VarE(tr, s0)); clobberFlags(); return;
        }
        case X86_INS_CDQ: regWrite(X86_REG_EDX, Mk(Op::Sar, 4, { regRead(X86_REG_EAX), Cst(31, 1) })); return;
        case X86_INS_CQO: regWrite(X86_REG_RDX, Mk(Op::Sar, 8, { regRead(X86_REG_RAX), Cst(63, 1) })); return;
        case X86_INS_CWD: regWrite(X86_REG_DX, Mk(Op::Sar, 2, { regRead(X86_REG_AX), Cst(15, 1) })); return;
        case X86_INS_CDQE: regWrite(X86_REG_RAX, Mk(Op::SExt, 8, { regRead(X86_REG_EAX) })); return;
        case X86_INS_CWDE: regWrite(X86_REG_EAX, Mk(Op::SExt, 4, { regRead(X86_REG_AX) })); return;
        case X86_INS_CBW: regWrite(X86_REG_AX, Mk(Op::SExt, 2, { regRead(X86_REG_AL) })); return;
        case X86_INS_SHL: case X86_INS_SAL: case X86_INS_SHR: case X86_INS_SAR: case X86_INS_ROL: case X86_INS_ROR: {
            EP a = opRead(0); EP n = x.op_count >= 2 ? opRead(1) : Cst(1, 1);
            if (n->op == Op::Const) n = Cst(n->k & (s0 == 8 ? 63 : 31), 1);
            Op op = (id == X86_INS_SHL || id == X86_INS_SAL) ? Op::Shl : id == X86_INS_SHR ? Op::Shr : id == X86_INS_SAR ? Op::Sar : id == X86_INS_ROL ? Op::Rol : Op::Ror;
            int t = ph(LocKind::Tmp, (int64_t)in.addr, s0); assign(t, Mk(op, s0, { a, n }));
            opWrite(0, VarE(t, s0));
            if (op == Op::Rol || op == Op::Ror) clobberFlags(); else setFlags(FK::Shift, s0, VarE(t, s0), a, n, Cst(op == Op::Shl ? 0 : 1, 1));
            return;
        }
        case X86_INS_SHLD: case X86_INS_SHRD: {
            EP r = IntrinE(id == X86_INS_SHLD ? "__shld" : "__shrd", s0, { opRead(0), opRead(1), opRead(2) });
            opWrite(0, r); clobberFlags(); return;
        }
        case X86_INS_BT: case X86_INS_BTS: case X86_INS_BTR: case X86_INS_BTC: {
            EP index = opRead(1), addr;
            if (O(0).type == X86_OP_MEM && O(1).type == X86_OP_REG && !isGsFs(O(0))) {
                // A signed register index addresses a bit string in memory. Arithmetic
                // shift selects the preceding word too when the bit number is negative.
                EP wide = s0 == 8 ? index : Mk(Op::SExt, 8, { index });
                EP word = Mk(Op::Sar, 8, { wide, Cst(s0 == 8 ? 6 : s0 == 4 ? 5 : 4, 1) });
                addr = Mk(Op::Add, 8, { memAddr(O(0)), Mk(Op::Mul, 8, { word, Cst(s0, 8) }) });
            }
            EP value = addr ? tagLoad(Mk(Op::Load, s0, { addr })) : opRead(0);
            EP lane = Mk(Op::And, index->size, { index, Cst(s0 * 8 - 1, index->size) });
            if (id != X86_INS_BT) {
                EP mask = Mk(Op::Shl, s0, { Cst(1, s0), lane });
                if (id == X86_INS_BTR) mask = Mk(Op::Not, s0, { mask });
                Op op = id == X86_INS_BTS ? Op::Or : id == X86_INS_BTR ? Op::And : Op::Xor;
                if (lock && O(0).type == X86_OP_MEM && !isGsFs(O(0))) {
                    std::string name = op == Op::Or ? "_InterlockedOr" : op == Op::And ? "_InterlockedAnd" : "_InterlockedXor";
                    if (s0 != 4) name += s0 == 8 ? "64" : "16";
                    int t = ph(LocKind::Tmp, (int64_t)in.addr, s0);
                    assign(t, IntrinE("!" + name, s0, { addr ? addr : memAddr(O(0)), mask }));
                    value = VarE(t, s0);
                } else {
                    EP updated = Mk(op, s0, { value, mask });
                    if (addr) store(addr, updated, s0);
                    else opWrite(0, updated);
                }
            }
            setFlags(FK::Bt, s0, nullptr, value, lane);
            return;
        }
        case X86_INS_XCHG: {
            if (O(0).type == X86_OP_REG && O(1).type == X86_OP_REG) {
                if (O(0).reg == O(1).reg) return;
                EP a = opRead(0), b = opRead(1);
                int t = ph(LocKind::Tmp, (int64_t)in.addr, s0); assign(t, a);
                opWrite(0, b); opWrite(1, VarE(t, s0)); return;
            }
            int mi = O(0).type == X86_OP_MEM ? 0 : 1, ri = 1 - mi;
            if (ownSwap.count(in.addr)) {
                int t = ph(LocKind::Tmp, (int64_t)in.addr, s0); assign(t, opRead(mi));
                opWrite(mi, opRead(ri)); opWrite(ri, VarE(t, s0)); return;
            }
            std::string n = s0 == 8 ? "_InterlockedExchange64" : s0 == 2 ? "_InterlockedExchange16" : s0 == 1 ? "_InterlockedExchange8" : "_InterlockedExchange";
            opWrite(ri, IntrinE("!" + n, s0, { memAddr(O(mi)), opRead(ri) })); return;
        }
        case X86_INS_CMPXCHG: {
            unsigned acc = s0 == 8 ? X86_REG_RAX : s0 == 4 ? X86_REG_EAX : s0 == 2 ? X86_REG_AX : X86_REG_AL;
            EP expected = regRead(acc);
            int t0 = ph(LocKind::Tmp, (int64_t)in.addr + 1, s0); assign(t0, expected);
            std::string n = s0 == 8 ? "_InterlockedCompareExchange64" : s0 == 2 ? "_InterlockedCompareExchange16" : s0 == 1 ? "_InterlockedCompareExchange8" : "_InterlockedCompareExchange";
            EP addr = O(0).type == X86_OP_MEM ? memAddr(O(0)) : opRead(0);
            int t = ph(LocKind::Tmp, (int64_t)in.addr, s0); assign(t, IntrinE("!" + n, s0, { addr, opRead(1), VarE(t0, s0) }));
            setFlags(FK::Cmp, s0, nullptr, VarE(t0, s0), VarE(t, s0));
            regWrite(acc, VarE(t, s0)); return;
        }
        case X86_INS_XADD: {
            std::string n = s0 == 8 ? "_InterlockedExchangeAdd64" : s0 == 2 ? "_InterlockedExchangeAdd16" : s0 == 1 ? "_InterlockedExchangeAdd8" : "_InterlockedExchangeAdd";
            if (O(0).type == X86_OP_MEM) {
                int t = ph(LocKind::Tmp, (int64_t)in.addr, s0); assign(t, IntrinE("!" + n, s0, { memAddr(O(0)), opRead(1) }));
                EP src = opRead(1);
                setFlags(FK::Add, s0, Mk(Op::Add, s0, { VarE(t, s0), src }), VarE(t, s0), src);
                opWrite(1, VarE(t, s0)); return; }
            unsupported(); return;
        }
        case X86_INS_SHLX: case X86_INS_SHRX: case X86_INS_SARX:          // BMI2: no flags, the count in any register
            opWrite(0, Mk(id == X86_INS_SHLX ? Op::Shl : id == X86_INS_SHRX ? Op::Shr : Op::Sar, s0, { opRead(1), Mk(Op::Low, 1, { opRead(2) }) })); return;
        case X86_INS_RORX: { const uint64_t n = (uint64_t)O(2).imm & (s0 == 8 ? 63 : 31); opWrite(0, n ? Mk(Op::Ror, s0, { opRead(1), Cst(n, 1) }) : opRead(1)); return; }
        case X86_INS_ANDN: {
            int t = ph(LocKind::Tmp, (int64_t)in.addr, s0); assign(t, Mk(Op::And, s0, { Mk(Op::Not, s0, { opRead(1) }), opRead(2) }));
            opWrite(0, VarE(t, s0)); setFlags(FK::Logic, s0, VarE(t, s0), nullptr, nullptr); return; }
        case X86_INS_BLSR: case X86_INS_BLSMSK: case X86_INS_BLSI: {
            int ta = ph(LocKind::Tmp, (int64_t)in.addr, s0), t = ph(LocKind::Tmp, (int64_t)in.addr + 1, s0); assign(ta, opRead(1));
            EP a = VarE(ta, s0), less = Mk(Op::Sub, s0, { a, Cst(1, s0) });
            assign(t, id == X86_INS_BLSR ? Mk(Op::And, s0, { a, less }) : id == X86_INS_BLSMSK ? Mk(Op::Xor, s0, { a, less }) : Mk(Op::And, s0, { a, Mk(Op::Neg, s0, { a }) }));
            opWrite(0, VarE(t, s0)); setFlags(id == X86_INS_BLSI ? FK::Neg : FK::Blsr, s0, VarE(t, s0), a, nullptr); return; }
        case X86_INS_BZHI: {
            int tn = ph(LocKind::Tmp, (int64_t)in.addr, 1), ta = ph(LocKind::Tmp, (int64_t)in.addr + 1, s0); assign(tn, Mk(Op::Low, 1, { opRead(2) })); assign(ta, opRead(1));
            EP n = VarE(tn, 1), a = VarE(ta, s0);
            opWrite(0, Mk(Op::Ite, s0, { Mk(Op::Ult, 1, { n, Cst(s0 * 8, 1) }), Mk(Op::And, s0, { a, Mk(Op::Sub, s0, { Mk(Op::Shl, s0, { Cst(1, s0), n }), Cst(1, s0) }) }), a }));
            clobberFlags(); return; }
        case X86_INS_MULX: {             // high, low = rdx * source (the high half wins when both are one register)
            int ta = ph(LocKind::Tmp, (int64_t)in.addr, s0), tb = ph(LocKind::Tmp, (int64_t)in.addr + 1, s0);
            assign(ta, regRead(s0 == 8 ? X86_REG_RDX : X86_REG_EDX)); assign(tb, opRead(2));
            opWrite(1, Mk(Op::Mul, s0, { VarE(ta, s0), VarE(tb, s0) })); opWrite(0, Mk(Op::UMulHi, s0, { VarE(ta, s0), VarE(tb, s0) })); return; }
        case X86_INS_MOVBE: if (s0 == 2) break; opWrite(0, IntrinE(s0 == 8 ? "_byteswap_uint64" : "_byteswap_ulong", s0, { opRead(1) })); return;
        case X86_INS_CLD: return;        // the direction flag is clear at every entry; nothing lifted here sets it
        case X86_INS_BSWAP: opWrite(0, IntrinE(s0 == 8 ? "_byteswap_uint64" : "_byteswap_ulong", s0, { opRead(0) })); return;
        case X86_INS_BSF: case X86_INS_BSR: case X86_INS_TZCNT: case X86_INS_LZCNT: case X86_INS_POPCNT: {
            EP src = opRead(1);
            if (id == X86_INS_BSF || id == X86_INS_BSR) {
                setFlags(FK::Test, s0, nullptr, src, src);
                opWrite(0, IntrinE(id == X86_INS_BSF ? "__bsf" : "__bsr", s0, { src }));
                return;
            }
            const char* nm;
            if (id == X86_INS_TZCNT) nm = s0 == 2 ? "_tzcnt_u16" : s0 == 4 ? "_tzcnt_u32" : "_tzcnt_u64";
            else if (id == X86_INS_LZCNT) nm = s0 == 2 ? "__lzcnt16" : s0 == 4 ? "__lzcnt" : "__lzcnt64";
            else nm = s0 == 2 ? "__popcnt16" : s0 == 4 ? "__popcnt" : "__popcnt64";
            int t = ph(LocKind::Tmp, (int64_t)in.addr, s0);
            assign(t, IntrinE(nm, s0, { src }));
            EP count = VarE(t, s0);
            opWrite(0, count);
            setFlags(id == X86_INS_POPCNT ? FK::PopCount : FK::ZeroCount, s0, count, nullptr, nullptr);
            return;
        }
        case X86_INS_PUSH: {
            EP v = opRead(0); if (v->size != 8) v = O(0).type == X86_OP_IMM ? Cst(v->k, 8) : Mk(Op::SExt, 8, { v });
            st.sp -= 8; store(StackAddrE(st.sp), v, 8); out->back().text = "push"; return; }
        case X86_INS_POP: {
            EP v = Mk(Op::Load, 8, { StackAddrE(st.sp) }); st.sp += 8;
            if (O(0).type == X86_OP_REG && RI(O(0).reg).idx == RSP) { fn.warnings.push_back("pop rsp at " + Hex(in.addr)); return; }
            opWrite(0, v); return; }
        case X86_INS_PUSHFQ: st.sp -= 8; store(StackAddrE(st.sp), IntrinE("__readeflags", 8, {}), 8); return;
        case X86_INS_POPFQ: st.sp += 8; { Stmt s; s.k = SK::Asm; s.text = "popfq"; emit(s); } clobberFlags(); return;
        case X86_INS_LEAVE: {
            if (st.fr[RBP]) st.sp = *st.fr[RBP]; else fn.warnings.push_back("leave without a known frame pointer at " + Hex(in.addr));
            EP v = Mk(Op::Load, 8, { StackAddrE(st.sp) }); st.sp += 8; regWrite(X86_REG_RBP, v); return; }
        case X86_INS_STOSB: case X86_INS_STOSW: case X86_INS_STOSD: case X86_INS_STOSQ: {
            uint8_t w = id == X86_INS_STOSB ? 1 : id == X86_INS_STOSW ? 2 : id == X86_INS_STOSD ? 4 : 8;
            unsigned acc = w == 1 ? X86_REG_AL : w == 2 ? X86_REG_AX : w == 4 ? X86_REG_EAX : X86_REG_RAX;
            if (rep) {
                const char* nm = w == 1 ? "memset" : w == 2 ? "__stosw" : w == 4 ? "__stosd" : "__stosq";
                Stmt s; s.k = SK::Asm; s.text = "rep stos";
                s.val = IntrinE(std::string("!") + nm, 0, { regRead64(RDI), Sized(regRead(acc), w), regRead64(RCX) });
                emit(s);
                regWrite(X86_REG_RDI, Mk(Op::Add, 8, { regRead64(RDI), Mk(Op::Mul, 8, { regRead64(RCX), Cst(w, 8) }) }));
                regWrite(X86_REG_RCX, Cst(0, 8));
                return;
            }
            store(regRead64(RDI), regRead(acc), w); regWrite(X86_REG_RDI, Mk(Op::Add, 8, { regRead64(RDI), Cst(w, 8) })); return;
        }
        case X86_INS_MOVSB: case X86_INS_MOVSW: case X86_INS_MOVSQ: case X86_INS_MOVSD: {
            if (id == X86_INS_MOVSD && x.op_count == 2 && (RI(O(0).reg).kind == 2 || RI(O(1).reg).kind == 2 || O(0).type == X86_OP_REG || O(1).type == X86_OP_REG)) {
                bool sse = (O(0).type == X86_OP_REG && RI(O(0).reg).kind == 2) || (O(1).type == X86_OP_REG && RI(O(1).reg).kind == 2);
                if (sse) { liftSse(in); return; }
            }
            uint8_t w = id == X86_INS_MOVSB ? 1 : id == X86_INS_MOVSW ? 2 : id == X86_INS_MOVSD ? 4 : 8;
            if (rep) {
                // (rep movsb is a FORWARD byte copy: MSVC replicates a pattern with it, `lea rdi, [rsi+3]; rep movsb` -- as
                // memcpy the overlap is undefined and the rebuilt CRT copy read past its buffer at startup)
                const char* nm = w == 1 ? "__movsb" : w == 2 ? "__movsw" : w == 4 ? "__movsd" : "__movsq";
                Stmt s; s.k = SK::Asm; s.text = "rep movs";
                s.val = IntrinE(std::string("!") + nm, 0, { regRead64(RDI), regRead64(RSI), regRead64(RCX) });
                emit(s);
                regWrite(X86_REG_RDI, Mk(Op::Add, 8, { regRead64(RDI), Mk(Op::Mul, 8, { regRead64(RCX), Cst(w, 8) }) }));
                regWrite(X86_REG_RSI, Mk(Op::Add, 8, { regRead64(RSI), Mk(Op::Mul, 8, { regRead64(RCX), Cst(w, 8) }) }));
                regWrite(X86_REG_RCX, Cst(0, 8));
                return;
            }
            store(regRead64(RDI), Mk(Op::Load, w, { regRead64(RSI) }), w);
            regWrite(X86_REG_RDI, Mk(Op::Add, 8, { regRead64(RDI), Cst(w, 8) }));
            regWrite(X86_REG_RSI, Mk(Op::Add, 8, { regRead64(RSI), Cst(w, 8) }));
            return;
        }
        case X86_INS_RDTSC: { EP t = IntrinE("!__rdtsc", 8, {}); int v = ph(LocKind::Tmp, (int64_t)in.addr, 8); assign(v, t);
                              regWrite(X86_REG_EAX, Mk(Op::Low, 4, { VarE(v, 8) })); regWrite(X86_REG_EDX, Mk(Op::Low, 4, { Mk(Op::Shr, 8, { VarE(v, 8), Cst(32, 1) }) })); return; }
        case X86_INS_CPUID: {
            // each output register is a pure function of (leaf, subleaf): `v = __cpuid_ebx(7, 0)`
            EP leaf = regRead(X86_REG_EAX), sub = regRead(X86_REG_ECX);
            int t[4]; const char* nm[4] = { "__cpuid_eax", "__cpuid_ebx", "__cpuid_ecx", "__cpuid_edx" };
            for (int k = 0; k < 4; ++k) { t[k] = ph(LocKind::Tmp, (int64_t)in.addr * 4 + k, 4); assign(t[k], IntrinE(nm[k], 4, { leaf, sub })); }
            const unsigned rr[4] = { X86_REG_EAX, X86_REG_EBX, X86_REG_ECX, X86_REG_EDX };
            for (int k = 0; k < 4; ++k) regWrite(rr[k], VarE(t[k], 4));
            return; }
        case X86_INS_VZEROUPPER: for (int k = 0; k < 16; ++k) upperWrite(k, Cst(0, 16)); return;
        case X86_INS_LDMXCSR: case X86_INS_VLDMXCSR: { Stmt s; s.k = SK::Asm; s.text = in.mnem; s.val = IntrinE("!_mm_setcsr", 0, { Mk(Op::Load, 4, { memAddr(O(0)) }) }); emit(s); return; }
        case X86_INS_STMXCSR: case X86_INS_VSTMXCSR: { int v = ph(LocKind::Tmp, (int64_t)in.addr, 4); assign(v, IntrinE("!_mm_getcsr", 4, {})); store(memAddr(O(0)), VarE(v, 4), 4); return; }
        case X86_INS_FXSAVE: case X86_INS_FXSAVE64: case X86_INS_FXRSTOR: case X86_INS_FXRSTOR64: {
            Stmt s; s.k = SK::Asm; s.text = in.mnem; s.val = IntrinE("!_" + in.mnem, 0, { memAddr(O(0)) }); emit(s); return; }
        case X86_INS_XGETBV: { regWrite(X86_REG_EAX, IntrinE("_xgetbv_lo", 4, { regRead(X86_REG_ECX) })); regWrite(X86_REG_EDX, IntrinE("_xgetbv_hi", 4, { regRead(X86_REG_ECX) })); return; }
        default: break;
        }
        if (liftSse(in)) {   // a VEX instruction that writes an xmm register clears the upper half
            if (ymmFn && in.mnem[0] == 'v' && x.op_count && x.operands[0].type == X86_OP_REG && RI(x.operands[0].reg).kind == 2 && RI(x.operands[0].reg).size == 16
                && !std::any_of(x.operands, x.operands + x.op_count, [](const cs_x86_op& o) { return o.size == 32; })) upperWrite(RI(x.operands[0].reg).idx, Cst(0, 16));
            return;
        }
        unsupported();
    }

    // capstone reports eflags for many SSE ops that leave them alone (cmpss, ...)
    static bool SseSetsFlags(const std::string& m) {
        return m.rfind("ptest", 0) == 0 || m.rfind("test", 0) == 0 || m.rfind("pcmpestr", 0) == 0 || m.rfind("pcmpistr", 0) == 0;
    }
    // 256-bit AVX as pairs of 128-bit operations: ymm k is xmm k plus its upper half, a register of its own (Xmm 16 + k) that
    // only functions with ymm operands have. A lane-wise instruction is the same operation on each half, a 32-byte access two
    // 16-byte ones, and the lane-crossing ones pick halves. What is not listed prints as __asm (its outputs are opaque).
    bool ymmFn = false;   // the function has a ymm operand
    EP upperOf(unsigned r) { return VarE(ph(LocKind::Xmm, 16 + RI(r).idx, 16), 16); }
    void upperWrite(int idx, EP v) { if (ymmFn) assign(ph(LocKind::Xmm, 16 + idx, 16), std::move(v)); }
    bool liftYmm(const Insn& in, const std::string& m) {
        const cs_x86& x = in.x;
        auto O = [&](int i) -> const cs_x86_op& { return x.operands[i]; };
        const int n = x.op_count;
        const uint64_t imm = O(n - 1).type == X86_OP_IMM ? (uint64_t)O(n - 1).imm : 0;
        auto isMem = [&](int i) { return O(i).type == X86_OP_MEM; };
        auto isVec = [&](int i) { return O(i).type == X86_OP_REG && RI(O(i).reg).kind == 2; };
        auto wide = [&](int i) { return O(i).size == 32; };
        auto at = [&](int i, int off) { EP a = memAddr(O(i)); return off ? Mk(Op::Add, 8, { a, Cst(off, 8) }) : a; };
        auto low = [&](int i) -> EP {   // the low 128 bits of operand i (all of a 16-byte one)
            if (isMem(i)) return tagLoad(Mk(Op::Load, std::min<uint8_t>(O(i).size ? O(i).size : 16, 16), { at(i, 0) }));
            if (O(i).type == X86_OP_IMM) return Cst((uint64_t)O(i).imm, 1);
            return regRead(O(i).reg);
        };
        auto high = [&](int i) -> EP {
            if (O(i).type == X86_OP_IMM || !wide(i)) return low(i);   // a shift count or control both halves share
            return isMem(i) ? tagLoad(Mk(Op::Load, 16, { at(i, 16) })) : upperOf(O(i).reg);
        };
        auto vec = [&](const char* op, std::vector<EP> a) { return IntrinE(std::string("_mm_") + op, 16, std::move(a), Ty::Vec); };
        auto put = [&](EP lo, EP hi) {   // both halves are computed before either is written
            if (isMem(0)) { store(at(0, 0), lo, 16); store(at(0, 16), hi, 16); return true; }
            const int k = RI(O(0).reg).idx;
            if (hi->op == Op::Const) { regWrite(O(0).reg, lo); upperWrite(k, hi); return true; }
            int t = ph(LocKind::Tmp, (int64_t)in.addr * 4 + 1, 16);
            assign(t, hi); regWrite(O(0).reg, lo); upperWrite(k, VarE(t, 16)); return true;
        };
        auto put128 = [&](EP v) {   // a 128-bit result; VEX clears the upper half
            if (isMem(0)) { store(at(0, 0), v, 16); return true; }
            regWrite(O(0).reg, v); upperWrite(RI(O(0).reg).idx, Cst(0, 16)); return true;
        };
        auto starts = [&](const char* const* l) { for (; *l; ++l) if (m.rfind(*l, 0) == 0) return true; return false; };

        if (m == "ptest") {              // ZF = no common bit, CF = nothing of b outside a: each half compared with zero, byte by byte
            auto zero = [&](const char* op, EP a, EP b) { return IntrinE("_mm_pmovmskb", 4, { vec("pcmpeqb", { vec(op, { a, b }), Cst(0, 16) }) }); };
            const bool same = isVec(0) && isVec(1) && O(0).reg == O(1).reg, two = wide(0);
            EP a = low(0), b = low(1), ah = two ? high(0) : nullptr, bh = two ? high(1) : nullptr;
            EP z = same ? IntrinE("_mm_pmovmskb", 4, { vec("pcmpeqb", { a, Cst(0, 16) }) }) : zero("pand", a, b), c = same ? Cst(0xFFFF, 4) : zero("pandn", a, b);
            if (two) { z = Mk(Op::And, 4, { z, same ? IntrinE("_mm_pmovmskb", 4, { vec("pcmpeqb", { ah, Cst(0, 16) }) }) : zero("pand", ah, bh) }); if (!same) c = Mk(Op::And, 4, { c, zero("pandn", ah, bh) }); }
            int tz = ph(LocKind::Tmp, (int64_t)in.addr * 4 + 1, 4), tc = ph(LocKind::Tmp, (int64_t)in.addr * 4 + 2, 4); assign(tz, z); assign(tc, c);
            setFlags(FK::PTest, 4, VarE(tz, 4), VarE(tc, 4), nullptr); return true;
        }
        if ((m == "pblendvb" || m == "blendvps" || m == "blendvpd") && (n == 4 || n == 3 || n == 2)) {   // each element from b where the mask's top bit is set
            const bool vex = n == 4; const int ia = vex ? 1 : 0, ib = vex ? 2 : 1;
            auto half = [&](bool up, int slot) {
                EP a = up ? high(ia) : low(ia), b = up ? high(ib) : low(ib), k = vex ? up ? high(3) : low(3) : regRead(X86_REG_XMM0);
                k = m == "pblendvb" ? vec("pcmpgtb", { Cst(0, 16), k }) : vec("psrad", { m == "blendvps" ? k : vec("pshufd", { k, Cst(0xF5, 1) }), Cst(31, 1) });
                int t = ph(LocKind::Tmp, (int64_t)in.addr * 4 + slot, 16); assign(t, k); EP s = VarE(t, 16);
                return vec("por", { vec("pand", { s, b }), vec("pandn", { s, a }) });
            };
            if (wide(0)) { EP lo = half(false, 2); return put(lo, half(true, 3)); }
            return put128(half(false, 2));
        }
        static const char* moves[] = { "movaps", "movups", "movapd", "movupd", "movdqa", "movdqu", "lddqu", "movntps", "movntpd", "movntdq", nullptr };
        if (starts(moves) && n == 2) return put(low(1), high(1));
        if (m == "broadcastf128" || m == "broadcasti128") return put(low(1), low(1));
        if (m == "pbroadcastb" || m == "pbroadcastw") {
            const bool b = m == "pbroadcastb"; const uint8_t w = b ? 1 : 2;
            EP v = Mk(Op::ZExt, 16, { isMem(1) ? Mk(Op::Load, w, { at(1, 0) }) : Mk(Op::Low, w, { regRead(O(1).reg) }) });
            v = b ? vec("pshufb", { v, Cst(0, 16) }) : vec("pshufd", { vec("pshuflw", { v, Cst(0, 1) }), Cst(0, 1) });
            return wide(0) ? put(v, v) : put128(v);
        }
        if (m == "broadcastss" || m == "pbroadcastd" || m == "broadcastsd" || m == "pbroadcastq") {
            const bool d = m == "broadcastss" || m == "pbroadcastd"; const uint8_t w = d ? 4 : 8;
            EP v = Mk(Op::ZExt, 16, { isMem(1) ? Mk(Op::Load, w, { at(1, 0) }) : Mk(Op::Low, w, { regRead(O(1).reg) }) });
            v = d ? vec("shufps", { v, v, Cst(0, 1) }) : vec("unpcklpd", { v, v });
            return wide(0) ? put(v, v) : put128(v);
        }
        if ((m == "insertf128" || m == "inserti128") && n == 4) return (imm & 1) ? put(low(1), low(2)) : put(low(2), high(1));
        if (m == "extractf128" || m == "extracti128") return put128((imm & 1) ? high(1) : low(1));
        if ((m == "perm2f128" || m == "perm2i128") && n == 4) {
            auto pick = [&](unsigned c) { return c & 8 ? Cst(0, 16) : (c & 1) ? high(c & 2 ? 2 : 1) : low(c & 2 ? 2 : 1); };
            return put(pick(imm & 15), pick((imm >> 4) & 15));
        }
        if ((m == "permq" || m == "permpd") && n == 3 && O(2).type == X86_OP_IMM) {   // each half: two of the four qwords
            auto pair = [&](unsigned a, unsigned b) {
                EP p = a & 2 ? high(1) : low(1);
                if ((a & 2) == (b & 2) && (a & 1) == 0 && (b & 1) == 1) return p;
                return vec("shufpd", { p, b & 2 ? high(1) : low(1), Cst((a & 1) | ((b & 1) << 1), 1) });
            };
            return put(pair(imm & 3, (imm >> 2) & 3), pair((imm >> 4) & 3, (imm >> 6) & 3));
        }
        if ((m == "maskmovps" || m == "maskmovpd" || m == "pmaskmovd" || m == "pmaskmovq") && n == 3) {   // only the lanes the mask selects are touched
            const std::string sfx = m == "maskmovps" ? "ps" : m == "maskmovpd" ? "pd" : m == "pmaskmovd" ? "epi32" : "epi64";
            const bool two = isMem(0) ? wide(2) : wide(0);
            if (isMem(0)) {
                EP mh = two ? upperOf(O(1).reg) : nullptr, vh = two ? upperOf(O(2).reg) : nullptr;
                for (int h = 0; h < (two ? 2 : 1); ++h) {
                    Stmt s; s.k = SK::Asm; s.text = m;
                    s.val = IntrinE("!__rm_maskstore_" + sfx, 0, { at(0, 16 * h), h ? mh : regRead(O(1).reg), h ? vh : regRead(O(2).reg) });
                    emit(s);
                }
                return true;
            }
            auto part = [&](int h, EP mask) { int t = ph(LocKind::Tmp, (int64_t)in.addr * 4 + 2 + h, 16);
                                              assign(t, IntrinE("!__rm_maskload_" + sfx, 16, { at(2, 16 * h), mask }, Ty::Vec)); return VarE(t, 16); };
            EP lo = part(0, regRead(O(1).reg));
            return two ? put(lo, part(1, upperOf(O(1).reg))) : put128(lo);
        }
        if ((m == "cvtps2pd" || m == "cvtdq2pd") && wide(0) && isVec(1)) { EP s = low(1); return put(vec(m.c_str(), { s }), vec(m.c_str(), { vec("pshufd", { s, Cst(0xEE, 1) }) })); }
        if ((m == "cvtpd2ps" || m == "cvtpd2dq" || m == "cvttpd2dq") && wide(1)) return put128(vec("movlhps", { vec(m.c_str(), { low(1) }), vec(m.c_str(), { high(1) }) }));
        if ((m.rfind("pmovzx", 0) == 0 || m.rfind("pmovsx", 0) == 0) && wide(0) && isVec(1)) {   // the upper half widens the source's next elements
            const char from = m[6], to = m[7]; auto sz = [](char c) { return c == 'b' ? 1 : c == 'w' ? 2 : c == 'd' ? 4 : 8; };
            EP s = low(1); return put(vec(m.c_str(), { s }), vec(m.c_str(), { vec("psrldq", { s, Cst(16 * sz(from) / sz(to), 1) }) }));
        }
        if ((m == "movmskps" || m == "movmskpd" || m == "pmovmskb") && O(0).type == X86_OP_REG && RI(O(0).reg).kind == 1) {
            EP lo = IntrinE("_mm_" + m, 4, { low(1) }), hi = IntrinE("_mm_" + m, 4, { high(1) });
            regWrite(O(0).reg, Sized(Mk(Op::Or, 4, { lo, Mk(Op::Shl, 4, { hi, Cst(m == "movmskps" ? 4 : m == "movmskpd" ? 2 : 16, 1) }) }), RI(O(0).reg).size)); return true;
        }

        // the same operation on each half
        static const char* laneWise[] = { "addp", "subp", "mulp", "divp", "minp", "maxp", "andp", "andnp", "orp", "xorp", "unpcklp", "unpckhp",
                                          "shufp", "blendps", "blendpd", "dpps", "cmp", "sqrtp", "rsqrtps", "rcpps", "haddp", "hsubp", "addsubp",
                                          "cvtdq2ps", "cvtps2dq", "cvttps2dq", "roundp", "movshdup", "movsldup", "movddup", "permilp",
                                          "padd", "psub", "pmul", "pmadd", "pand", "por", "pxor", "pcmpeq", "pcmpgt", "pmin", "pmax", "pavg", "pabs", "psadbw",
                                          "pshufd", "pshufb", "pshuflw", "pshufhw", "punpck", "pack", "psllw", "pslld", "psllq", "psrlw", "psrld", "psrlq", "psraw", "psrad",
                                          "palignr", "pblendw", "pblendd", nullptr };
        if (!isVec(0) || !wide(0) || !starts(laneWise) || (m.rfind("cmp", 0) == 0 && m.back() != 's' && m.back() != 'd')) { unsupported(); return true; }
        if (m == "xorps" || m == "xorpd" || m == "pxor" || m.rfind("pcmpeq", 0) == 0) if (isVec(1) && isVec(2) && O(1).reg == O(2).reg) {   // zero / all ones, whatever the register held
            EP v = m[0] == 'x' || m == "pxor" ? Cst(0, 16) : vec("pcmpeqd", { Cst(0, 16), Cst(0, 16) });
            return put(v, v);
        }
        std::vector<EP> lo, hi;
        for (int i = 1; i < n; ++i) { lo.push_back(low(i)); hi.push_back(high(i)); }
        std::string nm = m;
        // an immediate with a field per element: the upper half's fields are the next ones
        const int fields = m == "blendps" || m == "pblendd" ? 4 : m == "blendpd" || m == "shufpd" || m == "permilpd" ? 2 : 0;
        if (fields && O(n - 1).type == X86_OP_IMM) { lo.back() = Cst(imm & ((1u << fields) - 1), 1); hi.back() = Cst((imm >> fields) & ((1u << fields) - 1), 1); }
        if (m == "pblendd") nm = "blendps";
        if (m == "permilps" || m == "permilpd") {
            if (O(n - 1).type != X86_OP_IMM) { unsupported(); return true; }
            nm = m == "permilps" ? "shufps" : "shufpd"; lo.insert(lo.begin(), lo[0]); hi.insert(hi.begin(), hi[0]);
        }
        return put(vec(nm.c_str(), lo), vec(nm.c_str(), hi));
    }

    // SSE / AVX scalar + common packed forms. Returns false when not handled.
    bool liftSse(const Insn& in) {
        const cs_x86& x = in.x;
        auto O = [&](int i) -> const cs_x86_op& { return x.operands[i]; };
        if (x.op_count < 2) return false;
        bool avx3 = x.op_count == 3 && in.mnem.size() > 1 && in.mnem[0] == 'v';
        int sa = avx3 ? 1 : 0, sb = avx3 ? 2 : 1;      // source operands
        auto isXmm = [&](int i) { return O(i).type == X86_OP_REG && RI(O(i).reg).kind == 2; };
        std::string m = in.mnem; if (avx3 || (m.size() > 1 && m[0] == 'v' && m != "vzeroupper")) m = m.substr(1);
        // A scalar SSE result replaces lane 0 (or the low double) and KEEPS the rest of the destination register (the VEX
        // three-operand form keeps its first source's). Written as just the scalar, a later whole-register use read zeros:
        // `shufps xmm1, xmm1, 0AAh; addss xmm1, xmm0; movups [rcx], xmm1` stores {dot, z, z, z} (sub_1808EEEC0), the
        // rebuild stored {dot, 0, 0, 0}. The merge is the same `_mm_movss` movss reg,reg lifts to; a Low read of it folds
        // back to the scalar (Simplify.cpp), so scalar-only code prints as before.
        auto scalarMerge = [&](EP v, uint8_t w) {
            if (!(cur->x.op_count >= 1 && O(0).type == X86_OP_REG && isXmm(0))) { opWrite(0, v); return; }
            unsigned keepReg = (avx3 && cur->x.op_count == 3 && O(1).type == X86_OP_REG) ? O(1).reg : O(0).reg;
            opWrite(0, IntrinE(w == 4 ? "_mm_movss" : "_mm_movsd", 16, { regRead(keepReg), Mk(Op::ZExt, 16, { v }) }, Ty::Vec));
        };
        auto scalarOp = [&](Op op, uint8_t w) {
            EP a = floatLoad(sa, w), b = floatLoad(sb, w);
            scalarMerge(Mk(op, w, { a, b }), w); return true; };
        if (std::any_of(x.operands, x.operands + x.op_count, [&](const cs_x86_op& o) {
                return (o.type == X86_OP_REG && RI(o.reg).kind == 2 && RI(o.reg).size == 32) || (o.type == X86_OP_MEM && o.size == 32); }))
            return liftYmm(in, m);
        if (m == "ptest" || m == "pblendvb" || m == "blendvps" || m == "blendvpd" || m == "broadcastss" || m == "broadcastsd" || m.rfind("pbroadcast", 0) == 0 || m == "maskmovps" || m == "maskmovpd") return liftYmm(in, m);
        // movlps/movlpd/movhps/movhpd: one 64-bit half from memory, the other kept (VEX: from the first source)
        if ((m == "movlps" || m == "movlpd" || m == "movhps" || m == "movhpd") && isXmm(0) && O(x.op_count - 1).type == X86_OP_MEM) {
            EP keep = regRead(O(x.op_count == 3 ? 1 : 0).reg);
            EP half = Mk(Op::ZExt, 16, { Mk(Op::Load, 8, { memAddr(O(x.op_count - 1)) }) });
            opWrite(0, IntrinE(m[3] == 'l' ? "_mm_movlpd" : "_mm_movhpd", 16, { keep, half }, Ty::Vec)); return true;
        }
        if ((m == "movlps" || m == "movlpd" || m == "movhps" || m == "movhpd") && O(0).type == X86_OP_MEM && isXmm(1)) {
            EP v = regRead(O(1).reg);
            if (m[3] == 'h') v = IntrinE("_mm_psrldq", 16, { v, Cst(8, 1) }, Ty::Vec);
            store(memAddr(O(0)), Mk(Op::Low, 8, { v }), 8); return true;
        }
        if (m == "addss") return scalarOp(Op::FAdd, 4); if (m == "addsd") return scalarOp(Op::FAdd, 8);
        if (m == "subss") return scalarOp(Op::FSub, 4); if (m == "subsd") return scalarOp(Op::FSub, 8);
        if (m == "mulss") return scalarOp(Op::FMul, 4); if (m == "mulsd") return scalarOp(Op::FMul, 8);
        if (m == "divss") return scalarOp(Op::FDiv, 4); if (m == "divsd") return scalarOp(Op::FDiv, 8);
        if (m == "minss") return scalarOp(Op::FMin, 4); if (m == "minsd") return scalarOp(Op::FMin, 8);
        if (m == "maxss") return scalarOp(Op::FMax, 4); if (m == "maxsd") return scalarOp(Op::FMax, 8);
        if (m == "sqrtss" || m == "sqrtsd") { uint8_t w = m == "sqrtss" ? 4 : 8; scalarMerge(Mk(Op::FSqrt, w, { floatLoad(sb, w) }), w); return true; }
        if (m == "movss" || m == "movsd") {
            uint8_t w = m == "movss" ? 4 : 8;
            if (O(0).type == X86_OP_MEM) { store(memAddr(O(0)), Mk(Op::Low, w, { regRead(O(x.op_count - 1).reg) }), w); return true; }
            if (avx3) { scalarMerge(floatLoad(sb, w), w); return true; }
            // register to register MERGES: lane 0 (or the low double) is replaced, the rest of the destination kept --
            // the lane-insert idiom (`shufps 93h; movss xmm0, xmm1; shufps 39h` puts xmm1 in lane 3). Written as just the
            // scalar, the upper lanes were dropped and a later shuffle read zeros (sub_1808C0110). A Low read of the
            // merge folds back to the source (Simplify.cpp), so scalar code reads as before.
            if (O(1).type == X86_OP_REG && isXmm(0) && isXmm(1)) {
                opWrite(0, IntrinE(w == 4 ? "_mm_movss" : "_mm_movsd", 16, { regRead(O(0).reg), regRead(O(1).reg) }, Ty::Vec)); return true;
            }
            opWrite(0, floatLoad(1, w)); return true;
        }
        if (m == "movaps" || m == "movups" || m == "movapd" || m == "movupd" || m == "movdqa" || m == "movdqu" || m == "lddqu" || m == "movntdq" || m == "movntps") {
            uint8_t w = O(0).size ? O(0).size : 16;
            if (O(0).type == X86_OP_MEM) { store(memAddr(O(0)), regRead(O(1).reg), w); return true; }
            if (O(1).type == X86_OP_MEM) { opWrite(0, tagLoad(Mk(Op::Load, w, { memAddr(O(1)) }))); return true; }
            opWrite(0, regRead(O(1).reg)); return true;
        }
        if (m == "movd" || m == "movq") {
            if (isXmm(0) && !isXmm(1)) { uint8_t w = O(1).size ? O(1).size : (m == "movd" ? 4 : 8); opWrite(0, Mk(Op::Bitcast, w, { opRead(1) })); return true; }
            if (!isXmm(0) && isXmm(1)) { uint8_t w = O(0).size ? O(0).size : (m == "movd" ? 4 : 8);
                if (O(0).type == X86_OP_MEM) { store(memAddr(O(0)), Mk(Op::Low, w, { regRead(O(1).reg) }), w); return true; }
                opWrite(0, Mk(Op::Bitcast, w, { Mk(Op::Low, w, { regRead(O(1).reg) }) })); return true; }
            if (isXmm(0) && isXmm(1)) { opWrite(0, Mk(Op::Low, 8, { regRead(O(1).reg) })); return true; }
            return false;
        }
        if (m == "comiss" || m == "ucomiss" || m == "comisd" || m == "ucomisd") {
            uint8_t w = (m == "comiss" || m == "ucomiss") ? 4 : 8;
            setFlags(FK::FCmp, w, nullptr, floatLoad(0, w), floatLoad(1, w)); return true;
        }
        if (m == "cvtsi2ss" || m == "cvtsi2sd") { uint8_t w = m == "cvtsi2ss" ? 4 : 8; scalarMerge(Mk(Op::IToF, w, { opRead(sb) }), w); return true; }
        if (m == "cvttss2si" || m == "cvttsd2si" || m == "cvtss2si" || m == "cvtsd2si") {
            uint8_t w = (m == "cvttss2si" || m == "cvtss2si") ? 4 : 8;
            opWrite(0, Mk(m[3] == 't' ? Op::FToI : Op::FToIRound, O(0).size, { floatLoad(1, w) })); return true; }
        if (m == "cvtss2sd") { scalarMerge(Mk(Op::FConv, 8, { floatLoad(sb, 4) }), 8); return true; }
        if (m == "cvtsd2ss") { scalarMerge(Mk(Op::FConv, 4, { floatLoad(sb, 8) }), 4); return true; }
        // Packed integer equality with identical inputs makes an all-ones mask.
        // Preserve the vector shape without treating an uninitialized XMM as a parameter.
        if ((m == "pcmpeqb" || m == "pcmpeqw" || m == "pcmpeqd" || m == "pcmpeqq") &&
            (x.op_count == 2 || avx3) && isXmm(0) && O(0).size == 16 &&
            isXmm(sa) && isXmm(sb) && O(sa).reg == O(sb).reg) {
            opWrite(0, IntrinE("_mm_pcmpeqd", 16, { Cst(0, 16), Cst(0, 16) }, Ty::Vec));
            return true;
        }
        if (m == "xorps" || m == "xorpd" || m == "pxor") {
            if (!avx3 && isXmm(0) && isXmm(1) && O(0).reg == O(1).reg) { opWrite(0, Cst(0, 16)); return true; }
            if (avx3 && isXmm(1) && isXmm(2) && O(1).reg == O(2).reg) { opWrite(0, Cst(0, 16)); return true; }
            // a scalar sign mask folds to `-x` here; a packed one (MSVC's usual __xmm@8000000080000000...)
            // negates every lane, so it stays a vector xor and Simplify folds only its lane-0 reads to `-x`
            uint64_t lo, hi;
            if (maskConst(sb, lo, hi) && hi == 0) {
                if (lo == 0x80000000ull) { scalarMerge(Mk(Op::FNeg, 4, { Mk(Op::Low, 4, { opRead(sa) }) }), 4); return true; }
                if (lo == 0x8000000000000000ull) { scalarMerge(Mk(Op::FNeg, 8, { Mk(Op::Low, 8, { opRead(sa) }) }), 8); return true; }
            }
        }
        if (m == "andps" || m == "andpd") {
            uint64_t lo, hi;   // as for xorps: only a scalar mask folds here (packed: Simplify, lane 0 only)
            if (maskConst(sb, lo, hi) && hi == 0) {
                if (lo == 0x7FFFFFFFull) { opWrite(0, Mk(Op::FAbs, 4, { Mk(Op::Low, 4, { opRead(sa) }) })); return true; }
                if (lo == 0x7FFFFFFFFFFFFFFFull) { opWrite(0, Mk(Op::FAbs, 8, { Mk(Op::Low, 8, { opRead(sa) }) })); return true; }
            }
        }
        // generic vector op with an xmm destination -> _mm_<op>(a, b)
        if (isXmm(0)) {
            std::vector<EP> args;
            // two-operand forms whose destination is write-only (conversions, shuffles of the source, ...)
            static const char* wo[] = { "cvt", "pshufd", "pshuflw", "pshufhw", "sqrtp", "rsqrtp", "rcpp", "movshdup", "movsldup",
                                        "movddup", "pmovzx", "pmovsx", "roundp", "pabs", "phminpos", "lddqu", "movntdqa", nullptr };
            bool readsDst = !avx3 && !(in.mnem[0] == 'v' && (x.op_count == 2 || x.op_count == 4));
            for (int k = 0; wo[k] && readsDst; ++k) if (m.rfind(wo[k], 0) == 0) readsDst = false;
            for (int i = (avx3 || !readsDst) ? 1 : 0; i < x.op_count; ++i) {
                const cs_x86_op& o = O(i);
                if (o.type == X86_OP_REG) args.push_back(regRead(o.reg));
                else if (o.type == X86_OP_IMM) args.push_back(Cst((uint64_t)o.imm, 1));
                else args.push_back(tagLoad(Mk(Op::Load, o.size ? o.size : 16, { memAddr(o) })));
            }
            opWrite(0, IntrinE("_mm_" + m, 16, args, Ty::Vec));
            if (SseSetsFlags(m)) clobberFlags();
            return true;
        }
        if (O(0).type == X86_OP_MEM && x.op_count >= 2 && isXmm(1)) {   // e.g. movhps/movlps/extractps to memory
            std::vector<EP> args; for (int i = 1; i < x.op_count; ++i) args.push_back(opRead(i));
            store(memAddr(O(0)), IntrinE("_mm_" + m, O(0).size ? O(0).size : 8, args, Ty::Vec), O(0).size ? O(0).size : 8);
            return true;
        }
        if (O(0).type == X86_OP_REG && RI(O(0).reg).kind == 1 && x.op_count >= 2 && isXmm(1)) {  // movmskps, pextrw, ...
            std::vector<EP> args; for (int i = 1; i < x.op_count; ++i) args.push_back(opRead(i));
            opWrite(0, IntrinE("_mm_" + m, O(0).size, args)); if (SseSetsFlags(m)) clobberFlags(); return true;
        }
        return false;
    }

    // ---- block construction --------------------------------------------------
    bool build(std::string& err) {
        for (auto& kv : insns) for (int i = 0; i < kv.second.x.op_count; ++i) if (kv.second.x.operands[i].type == X86_OP_REG && RI(kv.second.x.operands[i].reg).size == 32) ymmFn = true;
        // leaders -> blocks
        std::vector<uint64_t> starts;
        {
            uint64_t prevEnd = 0; bool open = false;
            for (auto& kv : insns) {
                uint64_t a = kv.first;
                bool lead = leaders.count(a) || !open || a != prevEnd;
                if (lead) starts.push_back(a);
                const Insn& in = kv.second;
                prevEnd = a + in.size;
                unsigned id = in.id;
                bool ends = id == X86_INS_RET || (id == X86_INS_CALL && goesTo.count(a)) || id == X86_INS_JMP || IsJcc(id) || id == X86_INS_INT3 || id == X86_INS_UD2 || id == X86_INS_HLT
                         || noRetCalls.count(a) || (id == X86_INS_INT && in.x.op_count == 1 && in.x.operands[0].imm == 0x29);
                open = !ends;
                if (ends) leaders.insert(prevEnd);
            }
        }
        std::map<uint64_t, int> blockAt;
        for (auto s : starts) { blockAt[s] = (int)fn.b.size(); Block b; b.start = s; fn.b.push_back(b); }
        // synthetic tail-call stubs for external jcc targets
        std::map<uint64_t, int> stubAt;
        for (auto t : tailJcc) { stubAt[t] = (int)fn.b.size(); Block b; b.start = t; b.end = t; fn.b.push_back(b); }
        auto blockOf = [&](uint64_t va) -> int { auto it = blockAt.find(va); return it == blockAt.end() ? -1 : it->second; };

        // stack/frame state propagation in a worklist (entry state: sp=0).
        // A register holds a frame address (or rax a constant) at a block entry only
        // when EVERY predecessor agrees: a fact one predecessor contradicts (a pointer
        // walking a stack buffer, `lea rdi,[rbp+30h]` ... `add rdi,8` around a loop)
        // is killed for that block and the function re-lifted until no new kill
        // appears (kills only grow, so this terminates).
        fn.entry = blockOf(base + root);
        if (fn.entry < 0) { err = "entry block missing"; return false; }
        std::vector<std::array<bool, 17>> kill(fn.b.size());
        for (auto& k : kill) k.fill(false);
        const std::vector<Block> pristine = fn.b;
        const size_t warn0 = fn.warnings.size(), ninsns0 = fn.ninsns;
        std::vector<bool> done;
        for (int pass = 0; ; ++pass) {
        fn.b = pristine; fn.warnings.resize(warn0); fn.ninsns = ninsns0; fn.spAt.clear(); fn.repAt.clear();
        bool newKill = false;
        allocaRelift = false;
        std::vector<FState> entryState(fn.b.size());
        entryState[fn.entry].valid = true;
        std::deque<int> work; work.push_back(fn.entry);
        done.assign(fn.b.size(), false);
        auto ensureEntry = [&](int b, const FState& s0) {
            if (b < 0) return;
            FState s = s0;
            for (int r = 0; r < 16; ++r) if (kill[b][r]) s.fr[r].reset();
            if (kill[b][16]) s.rax.reset();
            if (!entryState[b].valid) { entryState[b] = s; entryState[b].valid = true; work.push_back(b); return; }
            if (entryState[b].sp != s.sp) fn.warnings.push_back("inconsistent stack depth at " + Hex(fn.b[b].start));
            // a block still waiting in the worklist just loses the fact; one already
            // lifted with it forces another pass
            for (int r = 0; r < 16; ++r) if (entryState[b].fr[r] != s.fr[r]) { kill[b][r] = true; entryState[b].fr[r].reset(); if (done[b]) newKill = true; }
            if (entryState[b].cont != s.cont && !fn.tries.empty() && catchAt(im.vaToRva(fn.b[b].start))) fn.tryWhy = "a catch block that goes on at two places from one return";
            if (entryState[b].rax != s.rax) { kill[b][16] = true; entryState[b].rax.reset(); if (done[b]) newKill = true; }
        };
        bool seeded = fn.tries.empty();
        std::map<int, std::pair<int64_t, bool>> excObj;   // catch block -> the frame slot the runtime puts the exception object's address (or its value) in
        for (;;) {
            if (work.empty()) {   // the function itself is through: its catch blocks, which get its frame in rdx
                if (seeded) break;
                seeded = true; int k = 0;
                for (auto& T : fn.tries) for (auto& C : T.catches) {
                    C.block = blockOf(base + C.funclet); if (C.block < 0) continue;
                    FState s; s.valid = true; s.sp = est - 0x10000 * ++k; s.fr[RDX] = est;
                    if (C.obj) excObj[C.block] = { est + C.obj, C.byValue };
                    ensureEntry(C.block, s);
                }
                continue;
            }
            int bi = work.front(); work.pop_front();
            if (done[bi]) continue; done[bi] = true;
            Block& B = fn.b[bi];
            st = entryState[bi];
            lastRaxIp = lastXmm0Ip = 0;
            std::vector<Stmt> stmts; out = &stmts;
            if (auto xo = excObj.find(bi); xo != excObj.end()) store(StackAddrE(xo->second.first), IntrinE(xo->second.second ? "!__rm_exception_value" : "!__rm_exception", 8, {}), 8);
            if (stubAt.count(B.start) && stubAt[B.start] == bi) {
                // conditional tail call stub
                cur = nullptr;
                uint32_t rva = im.vaToRva(B.start);
                Insn fake; fake.addr = B.start; cur = &fake;
                st.sp -= 8;   // pretend the jcc site == call with return address pushed (same arg layout as a tail jmp)
                st.sp += 8;
                emitCall(GlobalE(rva), rva, "", true, false);
                B.st = std::move(stmts);
                B.t.k = TK::Ret; B.t.retVal = VarE(gprPh(RAX), 8); B.t.retXmm = VarE(xmmPh(0), 16); liftRows(B.t); B.t.raxIp = lastRaxIp; B.t.xmm0Ip = lastXmm0Ip; B.t.ip = B.start;
                continue;
            }
            auto it = insns.find(B.start);
            const Insn* last = nullptr;
            for (; it != insns.end(); ++it) {
                if (it->first != B.start && blockOf(it->first) >= 0) break;
                const Insn& in = it->second; last = &in; cur = &in;
                fn.ninsns++;
                if (fn.wantSp) {
                    fn.spAt[in.addr] = st.sp;
                    if (in.mnem.rfind("rep", 0) == 0 && in.mnem.find("ret") == std::string::npos) fn.repAt.insert(in.addr);
                }
                if (env.collapse) {   // collapse mode: the region starting here becomes a call of its template (Inline.h)
                    auto cs = env.collapse->find(in.addr);
                    if (cs != env.collapse->end()) {
                        const uint64_t endVa = base + cs->second.end;
                        auto jt = it; bool fits = true; size_t n = 0;
                        for (; jt != insns.end() && jt->first < endVa; ++jt, ++n)
                            if (jt != it && (blockOf(jt->first) >= 0 || jt->second.id == X86_INS_RET)) { fits = false; break; }
                        if (fits && (jt == insns.end() || jt->first == endVa) && n >= 2 && emitCollapsed(cs->second)) {
                            fn.ninsns += n - 1;
                            for (size_t k = 1; k < n; ++k) ++it;
                            last = &it->second;
                            continue;
                        }
                    }
                }
                unsigned id = in.id;
                const TryRegion::Catch* inCatch = fn.tries.empty() ? nullptr : catchAt(im.vaToRva(in.addr));
                if (inCatch && id == X86_INS_RET) {   // the EH runtime goes on in the parent, with the parent's frame and saved registers
                    int nb = st.cont ? blockOf(st.cont) : -1;
                    if (nb < 0) { fn.tryWhy = "a catch block that does not say where it goes on"; return false; }
                    FState s; s.valid = true; s.sp = est;
                    for (auto& T : fn.tries) for (auto& C : T.catches) if (&C == inCatch) {
                        int tb = blockOf(base + T.ranges[0].first);
                        if (tb >= 0 && entryState[tb].valid) for (int r : { (int)RBX, (int)RBP, (int)RSI, (int)RDI, (int)R12, (int)R13, (int)R14, (int)R15 }) s.fr[r] = entryState[tb].fr[r];
                    }
                    regWrite(X86_REG_RAX, Cst(0, 8));   // it held the address to go on at: the runtime's, no value of the program
                    B.t.k = TK::Jmp; B.t.ip = in.addr; B.succ.push_back(nb); ensureEntry(nb, s);
                    ++it; break;
                }
                if (inCatch && id == X86_INS_MOV && in.x.op_count == 2 && in.x.operands[0].type == X86_OP_MEM && in.x.operands[0].mem.base == X86_REG_RSP &&
                    in.x.operands[1].type == X86_OP_REG && in.x.operands[1].reg == X86_REG_RDX && st.fr[RDX] == est) continue;   // rdx into its home slot
                if (auto gt = goesTo.find(in.addr); gt != goesTo.end() || backFrom.count(in.addr)) {   // (Detour.h)
                    const uint64_t t = gt != goesTo.end() ? gt->second : backFrom[in.addr];
                    if (id == X86_INS_RET) st.sp += 8; else if (id == X86_INS_CALL) st.sp -= 8;
                    B.t.ip = in.addr;
                    const int nb = inFn(t) ? blockOf(t) : -1;
                    if (nb >= 0) { B.t.k = TK::Jmp; B.succ.push_back(nb); ensureEntry(nb, st); ++it; break; }
                    const uint32_t r = im.vaToRva(t);
                    if (r != 0xFFFFFFFFu) emitCall(GlobalE(r), r, "", true, false); else emitCall(Cst(t, 8), 0, "", true, false);
                    B.t.k = TK::Ret; B.t.retVal = VarE(gprPh(RAX), 8); B.t.retXmm = VarE(xmmPh(0), 16); liftRows(B.t); B.t.raxIp = lastRaxIp; B.t.xmm0Ip = lastXmm0Ip;
                    ++it; break;
                }
                if (id == X86_INS_RET || id == X86_INS_RETF) {
                    if (in.x.op_count == 1 && in.x.operands[0].type == X86_OP_IMM) st.sp += in.x.operands[0].imm;
                    B.t.k = TK::Ret; B.t.retVal = VarE(gprPh(RAX), 8); B.t.retXmm = VarE(xmmPh(0), 16); liftRows(B.t); B.t.raxIp = lastRaxIp; B.t.xmm0Ip = lastXmm0Ip; B.t.ip = in.addr; ++it; break;
                }
                if (id == X86_INS_INT3 || id == X86_INS_UD2 || id == X86_INS_HLT) { B.t.k = TK::Unreachable; B.t.ip = in.addr;
                    if (id != X86_INS_INT3) { Stmt s; s.k = SK::Asm; s.text = in.mnem; s.val = IntrinE(id == X86_INS_UD2 ? "!__ud2" : "!__halt", 0, {}); emit(s); }
                    else { Stmt s; s.k = SK::Asm; s.text = "int3"; s.val = IntrinE("!__debugbreak", 0, {}); emit(s); }
                    ++it; break; }
                if (id == X86_INS_INT && in.x.op_count == 1 && in.x.operands[0].imm == 0x29) {
                    Stmt s; s.k = SK::Asm; s.text = "int 29h"; s.val = IntrinE("!__fastfail", 0, { regRead(X86_REG_ECX) }); emit(s);
                    B.t.k = TK::Unreachable; B.t.ip = in.addr; ++it; break; }
                if (id == X86_INS_CALL) {
                    const cs_x86_op& o = in.x.operands[0];
                    bool nr = noRetCalls.count(in.addr) != 0;
                    if (o.type == X86_OP_IMM) {
                        uint32_t t = im.vaToRva((uint64_t)o.imm);
                        if (t != 0xFFFFFFFFu && IsChkstk(im, t)) { /* stack probe: no-op; the following sub rsp,rax uses st.rax */ }
                        else if (t != 0xFFFFFFFFu && IsCookieCheck(im, t)) { if (env.keepCookie) emitCall(GlobalE(t), t, "__security_check_cookie", false, nr); /* else /GS check: no visible effect */ }
                        else if (t != 0xFFFFFFFFu && IsGuardDispatch(im, t)) emitCall(regRead64(RAX), 0, "", false, nr);   // CFG dispatch: calls rax
                        else emitCall(GlobalE(t), t, "", false, nr);
                    } else if (o.type == X86_OP_MEM && o.mem.base == X86_REG_RIP && IsGuardDispatchSlot(im, im.vaToRva(in.addr + in.size + o.mem.disp))) {
                        emitCall(regRead64(RAX), 0, "", false, nr);   // call [__guard_dispatch_icall_fptr]: calls rax
                    } else if (o.type == X86_OP_MEM && o.mem.base == X86_REG_RIP) {
                        uint32_t slot = im.vaToRva(in.addr + in.size + o.mem.disp);
                        auto ii = im.iat.find(slot);
                        emitCall(Mk(Op::Load, 8, { GlobalE(slot) }), 0, ii != im.iat.end() ? ii->second : "", false, nr);
                    } else {
                        emitCall(opRead(0, 8), 0, "", false, nr);
                    }
                    if (nr) {
                        B.t.k = TK::Unreachable;
                        B.t.ip = in.addr;
                        // A callee may lack a noreturn declaration in the emitted
                        // tree. Preserve the original trap if that call returns.
                        uint64_t next = in.addr + in.size;
                        if (inFn(next) && im.u8(im.vaToRva(next)) == 0xCC) {
                            Stmt trap; trap.k = SK::Asm; trap.ip = next; trap.text = "int3";
                            trap.val = IntrinE("!__debugbreak", 0, {});
                            out->push_back(std::move(trap));
                            B.t.ip = next;
                        }
                        ++it; break;
                    }
                    continue;
                }
                if (id == X86_INS_JMP) {
                    const cs_x86_op& o = in.x.operands[0];
                    B.t.ip = in.addr;
                    if (o.type == X86_OP_IMM) {
                        uint64_t t = (uint64_t)o.imm;
                        if (inFn(t) && !pastPadding(in.addr + in.size, t) && (detours.empty() || blockOf(t) >= 0)) { B.t.k = TK::Jmp; B.succ.push_back(blockOf(t)); ensureEntry(blockOf(t), st); }
                        else { uint32_t r = im.vaToRva(t);
                               if (r != 0xFFFFFFFFu && IsGuardDispatch(im, r)) emitCall(regRead64(RAX), 0, "", true, false);
                               else emitCall(GlobalE(r), r, "", true, false);
                               B.t.k = TK::Ret; B.t.retVal = VarE(gprPh(RAX), 8); B.t.retXmm = VarE(xmmPh(0), 16); liftRows(B.t); B.t.raxIp = lastRaxIp; B.t.xmm0Ip = lastXmm0Ip; }
                    } else if (tables.count(in.addr)) {
                        const JumpTable& jt = tables[in.addr];
                        B.t.k = TK::Switch;
                        B.t.idx = switchIdx.count(in.addr) ? VarE(switchIdx[in.addr], 8) : regRead(jt.idxReg);
                        std::map<uint64_t, int> succIdx;
                        auto addSucc = [&](uint64_t va) { auto f = succIdx.find(va); if (f != succIdx.end()) return f->second;
                            int bi2 = blockOf(va); int k = (int)B.succ.size(); B.succ.push_back(bi2); succIdx[va] = k; ensureEntry(bi2, st); return k; };
                        int defK = -1;
                        if (jt.defaultVa && inFn(jt.defaultVa) && blockOf(jt.defaultVa) >= 0) { defK = addSucc(jt.defaultVa); }
                        std::map<int, std::vector<int64_t>> byK;
                        for (size_t k = 0; k < jt.targets.size(); ++k) {
                            if (!jt.targets[k] || jt.targets[k] == jt.defaultVa) continue;
                            if (blockOf(jt.targets[k]) < 0) continue;
                            byK[addSucc(jt.targets[k])].push_back((int64_t)k);
                        }
                        for (auto& kv : byK) B.t.cases.push_back({ kv.second, kv.first });
                        B.t.defaultSucc = defK;
                    } else if (o.type == X86_OP_MEM && o.mem.base == X86_REG_RIP && IsGuardDispatchSlot(im, im.vaToRva(in.addr + in.size + o.mem.disp))) {
                        emitCall(regRead64(RAX), 0, "", true, false);   // jmp [__guard_dispatch_icall_fptr]: tail call through rax
                        B.t.k = TK::Ret; B.t.retVal = VarE(gprPh(RAX), 8); B.t.retXmm = VarE(xmmPh(0), 16); liftRows(B.t); B.t.raxIp = lastRaxIp; B.t.xmm0Ip = lastXmm0Ip;
                    } else if (o.type == X86_OP_MEM && o.mem.base == X86_REG_RIP) {
                        uint32_t slot = im.vaToRva(in.addr + in.size + o.mem.disp);
                        auto ii = im.iat.find(slot);
                        bool nrImp = ii != im.iat.end() && IsNoReturnImport(ii->second);   // `jmp [__imp__CxxThrowException]` thunk
                        emitCall(Mk(Op::Load, 8, { GlobalE(slot) }), 0, ii != im.iat.end() ? ii->second : "", true, nrImp);
                        if (nrImp) { B.t.k = TK::Unreachable; ++it; break; }
                        B.t.k = TK::Ret; B.t.retVal = VarE(gprPh(RAX), 8); B.t.retXmm = VarE(xmmPh(0), 16); liftRows(B.t); B.t.raxIp = lastRaxIp; B.t.xmm0Ip = lastXmm0Ip;
                    } else {
                        // indirect jump without a recovered table: an indirect tail call when the stack is balanced
                        if (st.sp == 0) {
                            emitCall(opRead(0, 8), 0, "", true, false);
                            B.t.k = TK::Ret; B.t.retVal = VarE(gprPh(RAX), 8); B.t.retXmm = VarE(xmmPh(0), 16); liftRows(B.t); B.t.raxIp = lastRaxIp; B.t.xmm0Ip = lastXmm0Ip;
                        } else {
                            Stmt s; s.k = SK::Asm; s.text = "jmp " + in.ops; s.uses.push_back(opRead(0, 8));
                            s.val = IntrinE("!__indirect_jump", 0, { opRead(0, 8) }); emit(s);
                            B.t.k = TK::IndirJmp;
                            fn.warnings.push_back("unresolved indirect jump at " + Hex(in.addr));
                        }
                    }
                    ++it; break;
                }
                if (IsJcc(id)) {
                    uint64_t t = (uint64_t)in.x.operands[0].imm;
                    bool ok; CondCode c = CcOf(id, ok);
                    EP cond;
                    if (id == X86_INS_JRCXZ) cond = Mk(Op::Eq, 1, { regRead64(RCX), Cst(0, 8) });
                    else if (id == X86_INS_JECXZ) cond = Mk(Op::Eq, 1, { regRead(X86_REG_ECX), Cst(0, 4) });
                    else cond = cc(c);
                    B.t.k = TK::Br; B.t.cond = cond; B.t.ip = in.addr;
                    int tb = stubAt.count(t) ? stubAt[t] : blockOf(t);
                    int fb = blockOf(in.addr + in.size);
                    B.succ.push_back(tb); B.succ.push_back(fb);
                    ensureEntry(tb, st); ensureEntry(fb, st);
                    ++it; break;
                }
                for (auto& tk : tables) {
                    if (tk.second.idxAt != in.addr || tk.first == in.addr) continue;
                    int t = ph(LocKind::Tmp, (int64_t)(tk.first | (1ull << 62)), 8);
                    assign(t, regRead64(Canon(tk.second.idxReg)));
                    switchIdx[tk.first] = t;
                }
                liftInsn(in);
                if (inCatch && id == X86_INS_LEA) if (uint64_t t = contOf(in)) st.cont = t;
            }
            if (last) B.end = last->addr + last->size;
            if (B.t.k == TK::None) {
                // fell through into the next block
                int nb = blockOf(B.end);
                if (nb >= 0) { B.t.k = TK::Jmp; B.succ.push_back(nb); ensureEntry(nb, st); }
                else { B.t.k = TK::Unreachable; fn.warnings.push_back("execution falls off the decoded extent at " + Hex(B.end)); }
            }
            B.st.insert(B.st.end(), stmts.begin(), stmts.end());
            // unknown successors (shouldn't happen) -> unreachable
            for (auto& s : B.succ) if (s < 0) { fn.warnings.push_back("branch to undecoded code from " + Hex(B.start)); }
        }
        if (getenv("REVERSEME_DC_TRACE")) fprintf(stderr, "[dc] lift 0x%X pass %d newKill=%d\n", root, pass, (int)newKill);
        if ((!newKill && !allocaRelift) || pass > 17 * (int)fn.b.size()) break;   // kills only grow: bounded
        }
        // drop never-reached blocks; fix succ/pred
        for (size_t i = 0; i < fn.b.size(); ++i) if (!done[i]) fn.b[i].dead = true;
        for (size_t i = 0; i < fn.b.size(); ++i) {
            auto& B = fn.b[i]; if (B.dead) continue;
            for (auto& s : B.succ) if (s < 0) { s = -1; }
        }
        // replace -1 succs with a fresh unreachable block
        int unreach = -1;
        for (size_t i = 0; i < fn.b.size(); ++i) for (auto& s : fn.b[i].succ) if (s < 0) {
            if (unreach < 0) { unreach = (int)fn.b.size(); Block u; u.t.k = TK::Unreachable; fn.b.push_back(u); }
            s = unreach; }
        for (auto& B : fn.b) B.pred.clear();
        for (size_t i = 0; i < fn.b.size(); ++i) if (!fn.b[i].dead) for (int s : fn.b[i].succ) fn.b[s].pred.push_back((int)i);
        return true;
    }
};

} // namespace

static bool LiftOnce(const LiftEnv& env, uint32_t rva, Function& fn, std::string& err);
bool Lift(const LiftEnv& env, uint32_t rva, Function& fn, std::string& err) {
    if (!env.tries) return LiftOnce(env, rva, fn, err);
    Function t = fn;
    bool ok = LiftOnce(env, rva, t, err);
    if (ok && t.tryWhy.empty()) { fn = std::move(t); return true; }
    LiftEnv plain = env; plain.tries = false;   // its try blocks are not understood: without them
    err.clear();
    ok = LiftOnce(plain, rva, fn, err);
    fn.tryWhy = t.tryWhy;
    return ok;
}
static bool LiftOnce(const LiftEnv& env, uint32_t rva, Function& fn, std::string& err) {
    InitRegs();
    Lifter L(env, fn);
    const Image& im = *env.im;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &L.cs) != CS_ERR_OK) { err = "capstone open failed"; return false; }
    cs_option(L.cs, CS_OPT_DETAIL, CS_OPT_ON);
    L.root = im.ownerOf(rva);
    if (L.root != rva) fn.notes.push_back("requested address is inside the function; decompiling the owner");
    L.frags = im.fragmentsOf(L.root);
    if (L.frags.empty()) {
        uint32_t nb = im.nextPdataBegin(L.root);
        L.leafEnd = (nb == 0xFFFFFFFFu || nb <= L.root) ? L.root + 0x10000 : nb;
    }
    if (env.go) { uint32_t b, e; if (env.go->bounds(rva, b, e)) { L.root = b; L.frags = { { b, e } }; } }   // (its own function table)
    fn.rva = L.root; fn.base = im.base;
    if (env.tries && !L.frags.empty() && HasTries(im, L.root) && !ReadTries(im, L.root, fn.tries, L.est, fn.tryWhy)) return false;
    if (!L.decode(err)) return false;
    if (!L.build(err)) return false;
    L.tellPatches();
    if (!fn.tries.empty() && SyncEh(im, L.root))
        for (auto& B : fn.b) for (auto& s : B.st) if (s.k == SK::Call && s.ip && !CallMayThrow(im, im.vaToRva(s.ip))) fn.quiet.insert(s.ip);
    if (!fn.tries.empty() && (!fn.tryWhy.empty() || !InsertTries(fn, fn.tryWhy))) return false;
    fn.ndecoded = L.insns.size();
    for (auto& b : fn.b) if (!b.dead && b.end > b.start) fn.liftRanges.push_back({ b.start, b.end });
    std::sort(fn.liftRanges.begin(), fn.liftRanges.end());
    fn.noRetCallSites = L.noRetCalls;
    uint32_t hi = 0; for (auto& b : fn.b) if (!b.dead && b.end) hi = std::max<uint32_t>(hi, im.vaToRva(b.end));
    fn.extentEnd = hi;
    return true;
}

} // namespace dc
