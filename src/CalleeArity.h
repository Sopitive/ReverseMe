#pragma once
// CalleeArity.h -- Win64 parameter recovery from a function's own code.
//
// A register argument slot (rcx/rdx/r8/r9 or xmm0..3) is a parameter when SOME path from the
// entry reads it before writing it. A stack argument is a read of [entry rsp + 0x28 + 8*i].
// Calls are summarised recursively: a direct call reads the slots its callee reads (so a
// wrapper that passes rcx straight through still has rcx as a parameter), then clobbers the
// volatile registers. A `jmp` to another function start is a tail call (same rule, path ends).
//
// This is the callee side of the call-site arity problem: the caller's walk-back cannot see
// argument setup across calls and joins, but the callee's prologue says exactly what it reads.
#include <capstone/capstone.h>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <vector>

namespace rmarity {

struct Summary {
    bool ok = false;            // analysis ran (bytes readable, entry decodes)
    int nargs = 0;              // positional arity (highest used slot + 1)
    char kind[20] = {};         // per slot: 'i' int reg, 'f' xmm, 's' stack, 0 = unused gap
    bool partial = false;       // instruction budget ran out or an indirect jump was not followed
    bool variadic = false;      // entry spills rdx, r8 AND r9 to their home slots: the MSVC `...` prologue
    bool truncated = false;     // some callee summary was cut by the depth limit / a call cycle
    int depth = 0;              // depth this summary was computed at (a truncated one is redone shallower)
    int ret = 1;                // return kind: 0 void, 1 int/pointer (rax), 2 float (xmm0)
    bool noreturn = false;      // no path reaches a RET (or a tail call that returns)
};

struct Image {
    const void* id = nullptr;                                         // cache key (one per PE)
    std::function<bool(uint64_t va, uint8_t* buf, size_t n)> read;    // read code bytes at a VA
    const std::set<uint64_t>* fnStarts = nullptr;                     // .pdata function starts (VAs)
};

namespace detail {
inline int Slot(unsigned reg) {   // 0..3 int arg regs, 4..7 xmm0..3, -1 other
    switch (reg) {
    case X86_REG_RCX: case X86_REG_ECX: case X86_REG_CX: case X86_REG_CL: case X86_REG_CH: return 0;
    case X86_REG_RDX: case X86_REG_EDX: case X86_REG_DX: case X86_REG_DL: case X86_REG_DH: return 1;
    case X86_REG_R8: case X86_REG_R8D: case X86_REG_R8W: case X86_REG_R8B: return 2;
    case X86_REG_R9: case X86_REG_R9D: case X86_REG_R9W: case X86_REG_R9B: return 3;
    case X86_REG_XMM0: case X86_REG_YMM0: return 4;
    case X86_REG_XMM1: case X86_REG_YMM1: return 5;
    case X86_REG_XMM2: case X86_REG_YMM2: return 6;
    case X86_REG_XMM3: case X86_REG_YMM3: return 7;
    default: return -1;
    }
}
inline std::mutex& Mu() { static std::mutex m; return m; }
inline std::map<std::pair<const void*, uint64_t>, Summary>& Cache() { static std::map<std::pair<const void*, uint64_t>, Summary> c; return c; }
inline thread_local std::set<uint64_t> t_inProgress;
} // namespace detail

inline Summary Analyze(const Image& img, uint64_t entry, int depth = 0) {
    using namespace detail;
    {
        std::lock_guard<std::mutex> lk(Mu());
        auto it = Cache().find({ img.id, entry });
        if (it != Cache().end() && (!it->second.truncated || it->second.depth <= depth)) return it->second;
    }
    Summary S; S.depth = depth;
    if (depth > 10 || t_inProgress.count(entry) || !img.read) { S.truncated = true; return S; }   // cycle / too deep: unknown
    t_inProgress.insert(entry);

    csh h = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) { t_inProgress.erase(entry); return S; }
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    cs_insn* ins = cs_malloc(h);

    // Worklist state: undefined-slot mask (bits 0..7) + entry-relative stack offset of rsp
    // and of up to two frame registers copied from rsp (rbp / rax / r11 style frames).
    struct St { uint64_t a; uint32_t undef; int64_t rsp; bool rspOk; unsigned fpReg[2]; int64_t fpOff[2]; uint32_t defd; };
    std::map<uint64_t, uint32_t> seen;
    std::vector<St> work;
    // Return tracking rides in the same mask (so a new rax state re-explores a block):
    // RI = rax holds a value, RV = rax undefined / a void call's leftovers, XF = xmm0 holds a value.
    const uint32_t RI = 1u << 8, RV = 1u << 9, XF = 1u << 10, RMASK = RI | RV | XF;
    // Votes from the function's own RETs decide; tail-call votes only matter when it has no RET
    // (`__security_check_cookie` returns void but tail-jumps to __report_gsfailure on failure).
    int votes[3] = { 0, 0, 0 }, tvotes[3] = { 0, 0, 0 }; bool returns = false;
    auto vote = [&](uint32_t st) { returns = true; if (st & RI) ++votes[1]; else if (st & XF) ++votes[2]; else ++votes[0]; };
    auto tvote = [&](uint32_t st) { returns = true; if (st & RI) ++tvotes[1]; else if (st & XF) ++tvotes[2]; else ++tvotes[0]; };
    auto callRet = [&](const Summary& cs, bool known, uint32_t st) -> uint32_t {   // rax/xmm0 state after a call
        int k = known && cs.ok ? cs.ret : 1;
        return (st & ~RMASK) | (k == 1 ? RI : k == 2 ? (RV | XF) : RV); };
    work.push_back({ entry, 0xFFu | RV, 0, true, { 0, 0 }, { 0, 0 }, 0 });
    bool importThunk = false; uint32_t used = 0, homeSpills = 0; int maxStack = -1; int budget = 20000;
    auto useSummary = [&](const Summary& cs, uint32_t undef) {
        if (!cs.ok || cs.variadic) return;    // a `...` callee reads all four homes whatever the caller passed
        for (int i = 0; i < 4 && i < cs.nargs; ++i) {
            if (cs.kind[i] == 'i' && (undef & (1u << i))) used |= 1u << i;
            if (cs.kind[i] == 'f' && (undef & (1u << (4 + i)))) used |= 1u << (4 + i);
        }
    };
    while (!work.empty() && budget > 0) {
        St s = work.back(); work.pop_back();
        for (;;) {
            if (--budget <= 0) { S.partial = true; break; }
            auto sv = seen.find(s.a);
            if (sv != seen.end()) {
                if ((s.undef & ~sv->second) == 0) break;     // nothing new reaches here
                sv->second |= s.undef;
            } else seen[s.a] = s.undef;
            uint8_t buf[16]; if (!img.read(s.a, buf, sizeof buf)) break;
            const uint8_t* p = buf; size_t n = sizeof buf; uint64_t a = s.a;
            if (!cs_disasm_iter(h, &p, &n, &a, ins)) break;
            if (s.a == entry) S.ok = true;
            const cs_x86& x = ins->detail->x86;
            uint64_t next = s.a + ins->size;
            unsigned id = ins->id;
            // stack-argument reads: [rsp + d] (or a frame register copied from rsp)
            for (int k = 0; k < x.op_count; ++k) {
                const cs_x86_op& op = x.operands[k];
                if (op.type != X86_OP_MEM || op.mem.index != X86_REG_INVALID) continue;
                int64_t off = 0; bool known = false;
                if (op.mem.base == X86_REG_RSP && s.rspOk) { off = s.rsp + op.mem.disp; known = true; }
                for (int f = 0; f < 2; ++f) if (s.fpReg[f] && op.mem.base == s.fpReg[f]) { off = s.fpOff[f] + op.mem.disp; known = true; }
                if (!known || off < 0x28) continue;
                if (!(op.access & CS_AC_READ) && id != X86_INS_LEA) continue;
                int idx = (int)((off - 0x28) / 8);
                if (idx < 12 && idx > maxStack) maxStack = idx;
            }
            // variadic prologue: home-slot spills of rdx/r8/r9 while rsp is still the entry rsp
            if (id == X86_INS_MOV && s.rspOk && s.rsp == 0 && x.op_count == 2 && x.operands[0].type == X86_OP_MEM
                && x.operands[0].mem.base == X86_REG_RSP && x.operands[1].type == X86_OP_REG) {
                unsigned r = x.operands[1].reg; int64_t d = x.operands[0].mem.disp;
                if ((r == X86_REG_RDX && d == 0x10) || (r == X86_REG_R8 && d == 0x18) || (r == X86_REG_R9 && d == 0x20)) homeSpills |= 1u << (d / 8);
                if (homeSpills == 0x1Cu) S.variadic = true;
            }
            // register reads / writes
            bool zeroIdiom = (id == X86_INS_XOR || id == X86_INS_SUB || id == X86_INS_SBB || id == X86_INS_PXOR
                              || id == X86_INS_XORPS || id == X86_INS_XORPD || id == X86_INS_VXORPS || id == X86_INS_VPXOR)
                             && x.op_count >= 2 && x.operands[0].type == X86_OP_REG && x.operands[1].type == X86_OP_REG
                             && x.operands[0].reg == x.operands[x.op_count - 1].reg;
            cs_regs rd, wr; uint8_t nr = 0, nw = 0;
            if (cs_regs_access(h, ins, rd, &nr, wr, &nw) == CS_ERR_OK) {
                if (!zeroIdiom) for (uint8_t k = 0; k < nr; ++k) { int g = Slot(rd[k]); if (g >= 0 && (s.undef & (1u << g))) {
                    if (!(used & (1u << g)) && getenv("RM_ARITY_DEBUG")) fprintf(stderr, "[arity] %llx d%d slot %d read at %llx %s %s\n", (unsigned long long)entry, depth, g, (unsigned long long)s.a, ins->mnemonic, ins->op_str);
                    used |= 1u << g; } }
                for (uint8_t k = 0; k < nw; ++k) {
                    int g = Slot(wr[k]); if (g >= 0) { s.undef &= ~(1u << g); s.defd |= 1u << (g & 3); }
                    if (id != X86_INS_CALL) {
                        if (wr[k] == X86_REG_RAX || wr[k] == X86_REG_EAX || wr[k] == X86_REG_AX || wr[k] == X86_REG_AL) s.undef = (s.undef & ~(RI | RV)) | RI;
                        if (g == 4) s.undef |= XF;
                    }
                    for (int f = 0; f < 2; ++f) if (s.fpReg[f] && wr[k] == s.fpReg[f]) s.fpReg[f] = 0;
                    if (wr[k] == X86_REG_RSP) {
                        if ((id == X86_INS_SUB || id == X86_INS_ADD) && x.op_count == 2 && x.operands[1].type == X86_OP_IMM)
                            s.rsp += (id == X86_INS_SUB ? -1 : 1) * x.operands[1].imm;
                        else if (id == X86_INS_PUSH) s.rsp -= 8;
                        else if (id == X86_INS_POP) s.rsp += 8;
                        else if (id == X86_INS_CALL || id == X86_INS_RET) {}
                        else s.rspOk = false;
                    }
                }
            }
            // frame register := rsp (+d)
            if (s.rspOk && x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[0].reg != X86_REG_RSP) {
                const cs_x86_op& src = x.operands[1]; int64_t off = 0; bool fr = false;
                if (id == X86_INS_MOV && src.type == X86_OP_REG && src.reg == X86_REG_RSP) { off = s.rsp; fr = true; }
                if (id == X86_INS_LEA && src.type == X86_OP_MEM && src.mem.base == X86_REG_RSP && src.mem.index == X86_REG_INVALID) { off = s.rsp + src.mem.disp; fr = true; }
                if (fr) { int f = (s.fpReg[0] == 0 || s.fpReg[0] == x.operands[0].reg) ? 0 : 1; s.fpReg[f] = x.operands[0].reg; s.fpOff[f] = off; }
            }
            // control flow
            if (id == X86_INS_RET) { vote(s.undef); break; }
            if (id == X86_INS_INT3 || id == X86_INS_UD2 || id == X86_INS_HLT) break;
            if (id == X86_INS_INT && x.op_count == 1 && x.operands[0].type == X86_OP_IMM && x.operands[0].imm == 0x29) break;   // __fastfail
            if (id == X86_INS_CALL) {
                bool direct = x.op_count == 1 && x.operands[0].type == X86_OP_IMM;
                Summary cs; if (direct) { cs = Analyze(img, (uint64_t)x.operands[0].imm, depth + 1); if (cs.truncated) S.truncated = true; }
                if (direct && cs.ok && !cs.variadic) useSummary(cs, s.undef);
                else {
                    // Unknown / indirect / variadic callee: an argument set up at the call site in
                    // position k implies positions below k are passed too (from this function's regs).
                    int top = -1; for (int k = 0; k < 4; ++k) if (s.defd & (1u << k)) top = k;
                    for (int k = 0; k < top; ++k) if (!(s.defd & (1u << k)) && (s.undef & (1u << k))) used |= 1u << k;
                }
                s.defd = 0;
                s.undef = callRet(cs, direct, s.undef) & RMASK;   // volatile arg regs now hold call results
                if (direct && cs.ok && cs.noreturn) break;         // abort()/__report_gsfailure: the path ends
                s.a = next; continue;
            }
            if (id == X86_INS_JMP) {
                if (x.op_count == 1 && x.operands[0].type == X86_OP_IMM) {
                    uint64_t t = (uint64_t)x.operands[0].imm;
                    if (t != entry && img.fnStarts && img.fnStarts->count(t)) {          // tail call
                        Summary cs = Analyze(img, t, depth + 1); if (cs.truncated) S.truncated = true;
                        useSummary(cs, s.undef); if (!(cs.ok && cs.noreturn)) tvote(callRet(cs, true, s.undef)); break; }
                    s.a = t; continue;
                }
                if (!(x.op_count == 1 && x.operands[0].type == X86_OP_MEM && x.operands[0].mem.base == X86_REG_RIP)) S.partial = true;
                else { if (s.a == entry) importThunk = true;   // `jmp [__imp_X]`: the import's arity is unknown here
                       tvote(RI); }
                break;
            }
            if (id >= X86_INS_JAE && id <= X86_INS_JS && id != X86_INS_JMP && x.op_count == 1 && x.operands[0].type == X86_OP_IMM) {
                St b = s; b.a = (uint64_t)x.operands[0].imm; work.push_back(b);
            }
            s.a = next;
        }
    }
    cs_free(ins, 1); cs_close(&h);
    t_inProgress.erase(entry);
    if (importThunk) S.ok = false;
    int V[3]; for (int i = 0; i < 3; ++i) V[i] = votes[i] + tvotes[i];
    S.ret = V[1] ? 1 : V[2] ? 2 : 0;
    S.noreturn = !returns && !S.partial && !S.truncated;
    for (int i = 0; i < 4; ++i) {
        if (used & (1u << i)) S.kind[i] = 'i';
        else if (used & (1u << (4 + i))) S.kind[i] = 'f';
        if (S.kind[i]) S.nargs = i + 1;
    }
    if (maxStack >= 0) { for (int i = 0; i <= maxStack; ++i) S.kind[4 + i] = 's'; S.nargs = 4 + maxStack + 1; }
    if (S.ok) { std::lock_guard<std::mutex> lk(Mu()); Cache()[{ img.id, entry }] = S; }
    return S;
}

}  // namespace rmarity
