//
// dc/Inline.cpp — module-wide detection of inlined functions (Inline.h).
//
#include "Inline.h"
#include "Par.h"
#include "Image.h"
#include "capstone/capstone.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>

namespace dc {
namespace {

// ---- decoded instruction ---------------------------------------------------------------------
enum : uint8_t { K_NONE, K_REG, K_IMM, K_MEM, K_STACK, K_GLOB, K_BR, K_CALL };
constexpr uint8_t kNoReg = 0xFF, kOtherReg = 0xFE;   // reg families: 0..15 gpr, 16..31 xmm, kOtherReg: fixed (v = capstone id)

struct Op {
    uint8_t kind = K_NONE, size = 0, reg = kNoReg, base = kNoReg, index = kNoReg, scale = 0, acc = 0, pad = 0;
    int64_t v = 0;     // imm / disp / global rva / call target rva / branch target rva
};
struct Ins {
    uint32_t rva = 0, shape = 0, rshape = 0;   // rshape: the relaxed shape (operand kinds only, add~sub, cmp~test, any jcc)
    uint16_t id = 0;
    uint8_t len = 0, nop = 0, tail = 0, fl = 0;   // fl: bit 0 reads the arithmetic flags, 1 writes them all, 2 writes some
    uint32_t rd = 0, wr = 0, wrFull = 0;          // registers read / written / written whole (bit f: gpr f, bit 16+x: xmm x)
    Op op[3];
};

uint8_t RegFam(unsigned r, uint8_t* size) {
    auto g = [&](int f, int sz) { *size = (uint8_t)sz; return (uint8_t)f; };
    switch (r) {
#define G4(F, A, B, C, D) case A: return g(F, 8); case B: return g(F, 4); case C: return g(F, 2); case D: return g(F, 1);
    G4(0, X86_REG_RAX, X86_REG_EAX, X86_REG_AX, X86_REG_AL) G4(1, X86_REG_RCX, X86_REG_ECX, X86_REG_CX, X86_REG_CL)
    G4(2, X86_REG_RDX, X86_REG_EDX, X86_REG_DX, X86_REG_DL) G4(3, X86_REG_RBX, X86_REG_EBX, X86_REG_BX, X86_REG_BL)
    G4(4, X86_REG_RSP, X86_REG_ESP, X86_REG_SP, X86_REG_SPL) G4(5, X86_REG_RBP, X86_REG_EBP, X86_REG_BP, X86_REG_BPL)
    G4(6, X86_REG_RSI, X86_REG_ESI, X86_REG_SI, X86_REG_SIL) G4(7, X86_REG_RDI, X86_REG_EDI, X86_REG_DI, X86_REG_DIL)
    G4(8, X86_REG_R8, X86_REG_R8D, X86_REG_R8W, X86_REG_R8B) G4(9, X86_REG_R9, X86_REG_R9D, X86_REG_R9W, X86_REG_R9B)
    G4(10, X86_REG_R10, X86_REG_R10D, X86_REG_R10W, X86_REG_R10B) G4(11, X86_REG_R11, X86_REG_R11D, X86_REG_R11W, X86_REG_R11B)
    G4(12, X86_REG_R12, X86_REG_R12D, X86_REG_R12W, X86_REG_R12B) G4(13, X86_REG_R13, X86_REG_R13D, X86_REG_R13W, X86_REG_R13B)
    G4(14, X86_REG_R14, X86_REG_R14D, X86_REG_R14W, X86_REG_R14B) G4(15, X86_REG_R15, X86_REG_R15D, X86_REG_R15W, X86_REG_R15B)
#undef G4
    default: break;
    }
    if (r >= X86_REG_XMM0 && r <= X86_REG_XMM15) { *size = 16; return (uint8_t)(16 + r - X86_REG_XMM0); }
    if (r >= X86_REG_YMM0 && r <= X86_REG_YMM15) { *size = 32; return (uint8_t)(16 + r - X86_REG_YMM0); }
    *size = 0;
    return r == X86_REG_INVALID ? kNoReg : kOtherReg;
}

uint32_t Mix(uint32_t h, uint32_t v) { h ^= v + 0x9E3779B9u + (h << 6) + (h >> 2); return h * 0x85EBCA6Bu; }


// Relaxed shape: what survives constant folding, CSE and a different choice of registers and widths.
uint32_t Relaxed(const Ins& r) {
    uint32_t id = r.id;
    switch (id) {
    case X86_INS_ADD: case X86_INS_SUB: case X86_INS_INC: case X86_INS_DEC: id = 1; break;
    case X86_INS_CMP: case X86_INS_TEST: id = 2; break;
    case X86_INS_MOV: case X86_INS_MOVZX: case X86_INS_MOVSX: case X86_INS_MOVSXD: case X86_INS_MOVABS: id = 3; break;
    default: id += 100; break;
    }
    if (r.op[0].kind == K_BR && r.id != X86_INS_JMP) id = 4;   // any conditional jump
    uint32_t h = id;
    for (const Op& q : r.op) {
        uint32_t k = q.kind == K_REG ? (q.reg >= 16 && q.reg < 32 ? 2 : 1) : q.kind == K_IMM ? 3 : q.kind == K_NONE ? 0 :
                     q.kind == K_BR ? 5 : q.kind == K_CALL ? 6 + (uint32_t)q.v : 4;
        h = Mix(h, k);
    }
    return h;
}

// What the instruction does to memory the function does not own: a field / array / global access, a call. 0 = nothing.
uint32_t EventKey(const Ins& r) {
    for (const Op& q : r.op) {
        switch (q.kind) {
        case K_MEM: return Mix(Mix(Mix(1, (q.size << 8) | q.scale), (uint32_t)q.v), r.id == X86_INS_LEA ? 7 : q.acc);
        case K_GLOB: return Mix(2, (uint32_t)q.v);
        case K_CALL: return Mix(3, (uint32_t)q.v);
        default: break;
        }
    }
    return 0;
}

class Dec {
public:
    Dec() { cs_open(CS_ARCH_X86, CS_MODE_64, &cs_); cs_option(cs_, CS_OPT_DETAIL, CS_OPT_ON); in_ = cs_malloc(cs_); }
    ~Dec() { cs_free(in_, 1); cs_close(&cs_); }
    // linear decode of [b, e)
    void run(const Image& im, uint32_t b, uint32_t e, std::vector<Ins>& out) {
        const uint8_t* code = im.ptr(b);
        if (!code || e <= b || !im.valid(b, e - b)) return;
        size_t n = e - b; uint64_t va = im.base + b; base_ = im.base;
        while (n && cs_disasm_iter(cs_, &code, &n, &va, in_)) fill(*in_, out);
    }
    static uint32_t shape(const Ins& r, uint8_t prefix) {
        uint32_t h = Mix(r.id, prefix);
        for (const Op& q : r.op) {
            h = Mix(h, q.kind);
            switch (q.kind) {
            case K_REG: h = Mix(h, q.size | (q.reg == kOtherReg ? 0x100 + (uint32_t)q.v : 0)); break;
            case K_MEM: h = Mix(h, (q.size << 8) | (q.base != kNoReg) | ((q.index != kNoReg) << 1) | (q.scale << 2)); h = Mix(h, (uint32_t)q.v); break;
            case K_STACK: h = Mix(h, q.size); break;
            case K_GLOB: case K_CALL: h = Mix(h, (uint32_t)q.v); break;
            default: break;
            }
        }
        return h;
    }
private:
    static bool isBranch(const cs_insn& in) {
        if (in.id == X86_INS_CALL || in.id == X86_INS_JMP) return true;
        for (int i = 0; i < in.detail->groups_count; ++i) if (in.detail->groups[i] == X86_GRP_JUMP) return true;
        return false;
    }
    void fill(const cs_insn& in, std::vector<Ins>& out) {
        const cs_x86& x = in.detail->x86;
        Ins r; r.rva = (uint32_t)(in.address - base_); r.id = (uint16_t)in.id; r.len = (uint8_t)in.size;
        r.nop = in.id == X86_INS_NOP || in.id == X86_INS_INT3 || in.id == X86_INS_FNOP;
        uint32_t end = r.rva + r.len;
        bool br = isBranch(in);
        cs_regs rrd, rwr; uint8_t nr = 0, nw = 0;
        if (cs_regs_access(cs_, &in, rrd, &nr, rwr, &nw) == CS_ERR_OK) {
            for (int i = 0; i < nr; ++i) { uint8_t sz; uint8_t f = RegFam(rrd[i], &sz); if (f < 32) r.rd |= 1u << f; }
            for (int i = 0; i < nw; ++i) {
                uint8_t sz; uint8_t f = RegFam(rwr[i], &sz);
                if (f >= 32) continue;
                r.wr |= 1u << f;
                bool whole = f < 16 ? sz >= 4 : (in.id == X86_INS_MOVAPS || in.id == X86_INS_MOVUPS || in.id == X86_INS_MOVAPD || in.id == X86_INS_MOVUPD ||
                                                 in.id == X86_INS_MOVDQA || in.id == X86_INS_MOVDQU || in.id == X86_INS_MOVD || in.id == X86_INS_MOVQ);
                if (whole) r.wrFull |= 1u << f;
            }
        }
        if (in.id == X86_INS_CALL) { r.rd &= ~(1u << 4); r.wr &= ~(1u << 4); r.wrFull &= ~(1u << 4); }
        {
            const uint64_t t = x.eflags;
            const uint64_t tests = X86_EFLAGS_TEST_OF | X86_EFLAGS_TEST_SF | X86_EFLAGS_TEST_ZF | X86_EFLAGS_TEST_PF | X86_EFLAGS_TEST_CF;
            if (t & tests) r.fl |= 1;
            auto w = [&](uint64_t m, uint64_t rs, uint64_t se, uint64_t un) { return (t & (m | rs | se | un)) != 0; };
            if (w(X86_EFLAGS_MODIFY_OF, X86_EFLAGS_RESET_OF, X86_EFLAGS_SET_OF, X86_EFLAGS_UNDEFINED_OF) && w(X86_EFLAGS_MODIFY_SF, X86_EFLAGS_RESET_SF, X86_EFLAGS_SET_SF, X86_EFLAGS_UNDEFINED_SF) &&
                w(X86_EFLAGS_MODIFY_ZF, X86_EFLAGS_RESET_ZF, X86_EFLAGS_SET_ZF, X86_EFLAGS_UNDEFINED_ZF) && w(X86_EFLAGS_MODIFY_CF, X86_EFLAGS_RESET_CF, X86_EFLAGS_SET_CF, X86_EFLAGS_UNDEFINED_CF) &&
                w(X86_EFLAGS_MODIFY_PF, X86_EFLAGS_RESET_PF, X86_EFLAGS_SET_PF, X86_EFLAGS_UNDEFINED_PF)) r.fl |= 2;
            if (t & (X86_EFLAGS_MODIFY_OF | X86_EFLAGS_MODIFY_SF | X86_EFLAGS_MODIFY_ZF | X86_EFLAGS_MODIFY_CF | X86_EFLAGS_MODIFY_PF | X86_EFLAGS_MODIFY_AF |
                      X86_EFLAGS_RESET_OF | X86_EFLAGS_RESET_CF | X86_EFLAGS_SET_CF | X86_EFLAGS_SET_ZF | X86_EFLAGS_UNDEFINED_OF)) r.fl |= 4;   // writes some flag
        }
        for (int i = 0; i < std::min<int>(x.op_count, 3); ++i) {
            const cs_x86_op& o = x.operands[i]; Op& q = r.op[i];
            q.acc = o.access & 3;
            if (o.type == X86_OP_REG) {
                q.kind = K_REG; uint8_t sz; q.reg = RegFam(o.reg, &sz); q.size = sz; q.v = o.reg;
            } else if (o.type == X86_OP_IMM) {
                q.size = o.size;
                if (br) { q.kind = in.id == X86_INS_CALL ? K_CALL : K_BR; q.v = o.imm - (int64_t)base_; }
                else { q.kind = K_IMM; q.v = o.imm; }
            } else if (o.type == X86_OP_MEM) {
                q.size = o.size;
                if (o.mem.base == X86_REG_RIP) { q.kind = K_GLOB; q.v = (int64_t)end + o.mem.disp; }
                else {
                    uint8_t sz; q.base = RegFam(o.mem.base, &sz); q.index = RegFam(o.mem.index, &sz);
                    q.scale = (uint8_t)o.mem.scale; q.v = o.mem.disp;
                    q.kind = (q.base == 4 && q.index == kNoReg) ? K_STACK : K_MEM;
                    if (q.base == kOtherReg || q.index == kOtherReg) q.v = (int64_t)o.mem.segment * 1000003 + o.mem.disp;
                }
            }
        }
        r.shape = shape(r, x.prefix[0]); r.rshape = Relaxed(r);
        out.push_back(r);
    }
    csh cs_ = 0; cs_insn* in_ = nullptr; uint64_t base_ = 0;
};

// ---- functions and templates -------------------------------------------------------------------
struct Fn {
    uint32_t begin = 0, end = 0;
    std::vector<Ins> in;        // normalised: a tail `jmp` out of the function is a call
    std::vector<int> tgt;       // per instruction: index of a branch target inside the function, -1 none, in.size() = past the end
    size_t off = 0;             // index of in[0] in the module-wide stream
    std::vector<std::pair<uint32_t, int>> ev;   // (EventKey, instruction index) of the instructions with an event
};

bool IsFrame(const Ins& i) {
    if (i.nop || i.id == X86_INS_RET) return true;
    if ((i.id == X86_INS_PUSH || i.id == X86_INS_POP) && i.op[0].kind == K_REG) return true;
    if ((i.id == X86_INS_SUB || i.id == X86_INS_ADD) && i.op[0].kind == K_REG && i.op[0].reg == 4 && i.op[1].kind == K_IMM) return true;
    if (i.id == X86_INS_LEA && i.op[0].kind == K_REG && i.op[0].reg == 4) return true;
    return false;
}

void Normalise(Fn& f) {
    const size_t n = f.in.size();
    std::unordered_map<uint32_t, int> at;
    for (size_t i = 0; i < n; ++i) at[f.in[i].rva] = (int)i;
    f.tgt.assign(n, -1);
    for (size_t i = 0; i < n; ++i) {
        Ins& r = f.in[i];
        if (r.op[0].kind != K_BR && r.op[0].kind != K_CALL) continue;
        uint32_t t = (uint32_t)r.op[0].v;
        bool inside = t >= f.begin && t < f.end;
        if (r.op[0].kind == K_BR && !inside && r.id == X86_INS_JMP) {   // tail call
            r.id = X86_INS_CALL; r.op[0].kind = K_CALL; r.tail = 1; r.shape = Dec::shape(r, 0); r.rshape = Relaxed(r);
        } else if (r.op[0].kind == K_BR) {
            auto it = at.find(t); f.tgt[i] = it == at.end() ? -1 : it->second;
        }
    }
    // jmp-over-jmp padding aside, the instruction after the last one is the exit
}

// A template: a function body without its frame set-up and returns.
struct Tmpl {
    const Fn* fn = nullptr;
    std::vector<int> idx;       // indices into fn->in of the kept instructions
    std::vector<int> pos;       // fn index -> template index of the first kept instruction at or after it (idx.size() = exit)
    char kind = 't';
    uint32_t cls = 0;
    int lo = -1, hi = -1;        // a clone template: the function-index range of the region it was taken from
    size_t n() const { return idx.size(); }
};

void FinishTemplate(Tmpl& t);
bool MakeTemplate(const Fn& f, Tmpl& t) {
    t.fn = &f; t.idx.clear();
    bool lead = true;
    for (size_t i = 0; i < f.in.size(); ++i) {
        const Ins& r = f.in[i];
        bool fr = IsFrame(r);
        if (lead && !fr && r.id == X86_INS_MOV && r.op[0].kind == K_STACK && r.op[1].kind == K_REG) fr = true;   // home-slot spills
        if (lead && !fr && r.id == X86_INS_MOV && r.op[0].kind == K_REG && r.op[1].kind == K_REG && r.op[1].reg == 4) fr = true;
        if (!fr) lead = false;
        if (!fr) t.idx.push_back((int)i);
    }
    FinishTemplate(t);
    return true;
}

void FinishTemplate(Tmpl& t) {
    const Fn& f = *t.fn;
    t.pos.assign(f.in.size() + 1, 0);
    size_t k = t.idx.size();
    for (size_t i = f.in.size(); i-- > 0;) {
        if (k > 0 && t.idx[k - 1] == (int)i) --k;
        t.pos[i] = (int)k;
    }
    t.pos[f.in.size()] = (int)t.idx.size();
}

// ---- unification -------------------------------------------------------------------------------
struct Bind {
    int8_t fwd[32], rev[32];
    int64_t ts[16], cs[16]; int ns = 0;
    Bind() { memset(fwd, -1, sizeof fwd); memset(rev, -1, sizeof rev); }
};

bool UReg(Bind& b, uint8_t t, uint8_t c, int64_t tv, int64_t cv) {
    if (t == kOtherReg || c == kOtherReg) return t == c && tv == cv;
    if (t == kNoReg || c == kNoReg) return t == c;
    if (t == 4 || c == 4) return t == c;
    if (b.fwd[t] < 0 && b.rev[c] < 0) { b.fwd[t] = (int8_t)c; b.rev[c] = (int8_t)t; return true; }
    return b.fwd[t] == (int8_t)c && b.rev[c] == (int8_t)t;
}
bool USlot(Bind& b, int64_t t, int64_t c) {
    for (int i = 0; i < b.ns; ++i) {
        if (b.ts[i] == t) return b.cs[i] == c;
        if (b.cs[i] == c) return false;
    }
    if (b.ns >= 16) return false;
    b.ts[b.ns] = t; b.cs[b.ns] = c; ++b.ns;
    return true;
}
bool UOp(Bind& b, const Op& t, const Op& c, int* imms, int* immsEq) {
    if (t.kind != c.kind) return false;
    switch (t.kind) {
    case K_NONE: return true;
    case K_REG: return t.size == c.size && UReg(b, t.reg, c.reg, t.v, c.v);
    case K_IMM: ++*imms; if (t.v == c.v) ++*immsEq; return true;
    case K_MEM: return t.size == c.size && t.scale == c.scale && t.v == c.v && UReg(b, t.base, c.base, 0, 0) && UReg(b, t.index, c.index, 0, 0);
    case K_STACK: return t.size == c.size && USlot(b, t.v, c.v);
    case K_GLOB: case K_CALL: return t.v == c.v && t.size == c.size;
    case K_BR: return true;   // targets are checked once the whole template is placed
    }
    return false;
}
bool UIns(Bind& b, const Ins& t, const Ins& c, int* imms, int* immsEq) {
    if (t.shape != c.shape) return false;
    Bind save = b; int i0 = *imms, e0 = *immsEq;
    for (int k = 0; k < 3; ++k)
        if (!UOp(b, t.op[k], c.op[k], imms, immsEq)) { b = save; *imms = i0; *immsEq = e0; return false; }
    return true;
}

// ---- matching ----------------------------------------------------------------------------------
constexpr int kWin = 8;   // caller instructions skipped between two matched ones, at most

struct Match {
    std::vector<int> at;      // template index -> caller index (-1 unmatched)
    Bind b;
    int matched = 0, imms = 0, immsEq = 0, calls = 0;
    int lo = 0, hi = 0;       // caller index range
};

// Place template `t` in caller `c` with t[i0] <-> c[j0] fixed; greedy in both directions.
bool Place(const Tmpl& t, const Fn& c, int i0, int j0, Match& m) {
    const int n = (int)t.n();
    m.at.assign(n, -1);
    auto ins = [&](int i) -> const Ins& { return t.fn->in[t.idx[i]]; };
    if (!UIns(m.b, ins(i0), c.in[j0], &m.imms, &m.immsEq)) return false;
    m.at[i0] = j0; m.matched = 1; m.lo = m.hi = j0;
    int j = j0;
    for (int i = i0 + 1; i < n; ++i) {
        for (int k = j + 1; k <= j + kWin && k < (int)c.in.size(); ++k)
            if (UIns(m.b, ins(i), c.in[k], &m.imms, &m.immsEq)) { m.at[i] = k; j = k; ++m.matched; break; }
    }
    m.hi = j; j = j0;
    for (int i = i0 - 1; i >= 0; --i) {
        for (int k = j - 1; k >= j - kWin && k >= 0; --k)
            if (UIns(m.b, ins(i), c.in[k], &m.imms, &m.immsEq)) { m.at[i] = k; j = k; ++m.matched; break; }
    }
    m.lo = j;
    // the matched positions must keep the template's order (a later template instruction never lands before an earlier one)
    int last = -1;
    for (int i = 0; i < n; ++i) if (m.at[i] >= 0) { if (m.at[i] <= last) return false; last = m.at[i]; }
    return true;
}

// Branches: a matched template branch whose target is matched too must land on that instruction.
bool BranchesOk(const Tmpl& t, const Fn& c, const Match& m) {
    const int n = (int)t.n();
    for (int i = 0; i < n; ++i) {
        if (m.at[i] < 0) continue;
        int fi = t.idx[i];
        const Ins& ti = t.fn->in[fi];
        if (ti.op[0].kind != K_BR) continue;
        int tf = t.fn->tgt[fi];
        const Ins& ci = c.in[m.at[i]];
        int cf = c.tgt[m.at[i]];
        if (tf < 0 || cf < 0) { if ((tf < 0) != (cf < 0) && tf >= 0) return false; continue; }
        if (t.lo >= 0 && (tf < t.lo || tf > t.hi)) continue;   // a clone template: outside its region is the exit
        int tt = t.pos[tf];                       // template index the target lands on
        if (tt >= n) continue;                    // to the exit: the continuation, anything outside the region goes
        if (m.at[tt] >= 0 && m.at[tt] != cf) {    // the caller may have a nop / dropped instruction between: allow the next matched one
            return false;
        }
        (void)ci;
    }
    return true;
}


// ---- fuzzy matching: the template's memory / call events in order, then an alignment of the relaxed shapes ---------
constexpr int kEvWin = 6;   // caller events skipped between two matched events, at most

struct Fuzzy {
    std::vector<std::pair<int, int>> pairs;   // (template index, caller index), increasing in both
    int events = 0;
};

// t[i] -> its position in the kept list is t.idx; tev: (key, kept index) of the template's events.
bool FuzzyPlace(const Tmpl& t, const std::vector<std::pair<uint32_t, int>>& tev, const Fn& c, int a, int ac, Fuzzy& z, double minEvFrac,
                double minCov) {
    const int n = (int)t.n();
    std::vector<int> cEv(tev.size(), -1);
    cEv[a] = ac;
    int cj = ac;
    for (size_t i = a + 1; i < tev.size(); ++i)
        for (int k = cj + 1; k <= cj + kEvWin && k < (int)c.ev.size(); ++k)
            if (c.ev[k].first == tev[i].first) { cEv[i] = k; cj = k; break; }
    cj = ac;
    for (int i = a - 1; i >= 0; --i)
        for (int k = cj - 1; k >= cj - kEvWin && k >= 0; --k)
            if (c.ev[k].first == tev[i].first) { cEv[i] = k; cj = k; break; }
    int got = 0, first = -1, last = -1;
    for (size_t i = 0; i < tev.size(); ++i) if (cEv[i] >= 0) { ++got; if (first < 0) first = c.ev[cEv[i]].second; last = c.ev[cEv[i]].second; }
    z.events = got;
    if (got < 2 || got < minEvFrac * tev.size() || last < first) return false;
    int slack = std::max(2, n / 4);
    int wlo = std::max(0, first - slack), whi = std::min((int)c.in.size() - 1, last + slack);
    int m = whi - wlo + 1;
    if (m > 3 * n + 8) return false;
    // LCS of the relaxed shapes
    std::vector<uint16_t> L((size_t)(n + 1) * (m + 1), 0);
    auto at = [&](int i, int j) -> uint16_t& { return L[(size_t)i * (m + 1) + j]; };
    for (int i = n - 1; i >= 0; --i)
        for (int j = m - 1; j >= 0; --j)
            at(i, j) = t.fn->in[t.idx[i]].rshape == c.in[wlo + j].rshape ? at(i + 1, j + 1) + 1 : std::max(at(i + 1, j), at(i, j + 1));
    // the more of its memory / call events the template repeats in order, the less the instructions in between have to agree
    if (got == (int)tev.size() && got >= 4) minCov -= 0.2; else if (got >= 3 && got >= 0.85 * tev.size()) minCov -= 0.1;
    if (at(0, 0) < minCov * n) return false;
    z.pairs.clear();
    for (int i = 0, j = 0; i < n && j < m;) {
        if (t.fn->in[t.idx[i]].rshape == c.in[wlo + j].rshape && at(i, j) == at(i + 1, j + 1) + 1) { z.pairs.push_back({i, wlo + j}); ++i; ++j; }
        else if (at(i + 1, j) >= at(i, j + 1)) ++i;
        else ++j;
    }
    return !z.pairs.empty();
}


// ---- clone mining: regions repeated across the module are inline bodies too -----------------------------------------
// (an inlined function with no out-of-line copy has no template function: its copies are the template)
std::vector<Tmpl> MineClones(const std::vector<Fn>& F, const std::vector<Tmpl>& base, const InlineOptions& o) {
    const int K = o.cloneK;
    struct Win { uint64_t h; uint32_t fi, j; };
    std::vector<Win> w;
    for (size_t fi = 0; fi < F.size(); ++fi) {
        const Tmpl& b = base[fi];
        for (int j = 0; j + K <= (int)b.n(); ++j) {
            uint64_t h = 1469598103934665603ull; int ev = 0;
            for (int k = 0; k < K; ++k) {
                const Ins& r = F[fi].in[b.idx[j + k]];
                h = (h ^ r.rshape) * 1099511628211ull;
                ev += EventKey(r) != 0;
            }
            if (ev) w.push_back({h, (uint32_t)fi, (uint32_t)j});
        }
    }
    std::sort(w.begin(), w.end(), [](const Win& a, const Win& b) { return a.h < b.h; });
    std::vector<std::vector<char>> rep(F.size());
    for (size_t fi = 0; fi < F.size(); ++fi) rep[fi].assign(base[fi].n(), 0);
    for (size_t i = 0; i < w.size();) {
        size_t j = i; while (j < w.size() && w[j].h == w[i].h) ++j;
        if ((int)(j - i) >= o.cloneMin && (int)(j - i) <= o.cloneMax)
            for (size_t k = i; k < j; ++k) for (int q = 0; q < K; ++q) rep[w[k].fi][w[k].j + q] = 1;
        i = j;
    }
    struct Run { uint64_t h; uint32_t fi; int lo, hi; };
    std::vector<Run> runs;
    for (size_t fi = 0; fi < F.size(); ++fi) {
        const auto& r = rep[fi];
        for (int j = 0; j < (int)r.size();) {
            if (!r[j]) { ++j; continue; }
            int e = j; while (e < (int)r.size() && r[e]) ++e;
            if (e - j >= o.minLen && e - j <= o.maxLen) {
                uint64_t h = 1469598103934665603ull;
                for (int k = j; k < e; ++k) h = (h ^ F[fi].in[base[fi].idx[k]].rshape) * 1099511628211ull;
                runs.push_back({h, (uint32_t)fi, j, e - 1});
            }
            j = e;
        }
    }
    std::sort(runs.begin(), runs.end(), [](const Run& a, const Run& b) { return a.h != b.h ? a.h < b.h : a.fi < b.fi; });
    std::vector<Tmpl> out;
    for (size_t i = 0; i < runs.size();) {
        size_t j = i; while (j < runs.size() && runs[j].h == runs[i].h) ++j;
        if ((int)(j - i) >= o.cloneMin) {
            const Run& r = runs[i];
            Tmpl t; t.fn = &F[r.fi]; t.kind = 'c';
            t.idx.assign(base[r.fi].idx.begin() + r.lo, base[r.fi].idx.begin() + r.hi + 1);
            t.lo = t.idx.front(); t.hi = t.idx.back();
            t.cls = 1; for (int ix : t.idx) t.cls = Mix(t.cls, F[r.fi].in[ix].shape);
            FinishTemplate(t);
            out.push_back(std::move(t));
        }
        i = j;
    }
    return out;
}

// The same by memory / call events: the repeated skeleton survives register choice, constant folding and scheduling.
std::vector<Tmpl> MineEventClones(const std::vector<Fn>& F, const std::vector<Tmpl>& base, const InlineOptions& o) {
    const int K = o.cloneEvK;
    struct Win { uint64_t h; uint32_t fi, j; };
    std::vector<Win> w;
    for (size_t fi = 0; fi < F.size(); ++fi)
        for (int j = 0; j + K <= (int)F[fi].ev.size(); ++j) {
            uint64_t h = 1469598103934665603ull;
            for (int k = 0; k < K; ++k) h = (h ^ F[fi].ev[j + k].first) * 1099511628211ull;
            w.push_back({h, (uint32_t)fi, (uint32_t)j});
        }
    std::sort(w.begin(), w.end(), [](const Win& a, const Win& b) { return a.h < b.h; });
    std::vector<std::vector<char>> rep(F.size());
    for (size_t fi = 0; fi < F.size(); ++fi) rep[fi].assign(F[fi].ev.size(), 0);
    for (size_t i = 0; i < w.size();) {
        size_t j = i; while (j < w.size() && w[j].h == w[i].h) ++j;
        if ((int)(j - i) >= o.cloneMin && (int)(j - i) <= o.cloneMax)
            for (size_t k = i; k < j; ++k) for (int q = 0; q < K; ++q) rep[w[k].fi][w[k].j + q] = 1;
        i = j;
    }
    struct Run { uint64_t h; uint32_t fi; int lo, hi; };   // lo / hi: instruction indices
    std::vector<Run> runs;
    for (size_t fi = 0; fi < F.size(); ++fi) {
        const auto& r = rep[fi]; const Fn& f = F[fi];
        for (int j = 0; j < (int)r.size();) {
            if (!r[j]) { ++j; continue; }
            int e = j; while (e < (int)r.size() && r[e]) ++e;
            int lo = f.ev[j].second, hi = f.ev[e - 1].second;
            int kept = 0; for (int x : base[fi].idx) kept += x >= lo && x <= hi;
            if (kept >= o.minLen && kept <= o.maxLen) {
                uint64_t h = 1469598103934665603ull;
                for (int k = j; k < e; ++k) h = (h ^ f.ev[k].first) * 1099511628211ull;
                runs.push_back({h, (uint32_t)fi, lo, hi});
            }
            j = e;
        }
    }
    std::sort(runs.begin(), runs.end(), [](const Run& a, const Run& b) { return a.h != b.h ? a.h < b.h : a.fi < b.fi; });
    std::vector<Tmpl> out;
    for (size_t i = 0; i < runs.size();) {
        size_t j = i; while (j < runs.size() && runs[j].h == runs[i].h) ++j;
        if ((int)(j - i) >= o.cloneMin) {
            const Run& r = runs[i];
            Tmpl t; t.fn = &F[r.fi]; t.kind = 'c';
            for (int x : base[r.fi].idx) if (x >= r.lo && x <= r.hi) t.idx.push_back(x);
            t.lo = t.idx.front(); t.hi = t.idx.back();
            t.cls = 1; for (int ix : t.idx) t.cls = Mix(t.cls, F[r.fi].in[ix].shape);
            FinishTemplate(t);
            out.push_back(std::move(t));
        }
        i = j;
    }
    return out;
}

constexpr uint32_t kVolatileBits = (1u << 0) | (1u << 1) | (1u << 2) | (1u << 8) | (1u << 9) | (1u << 10) | (1u << 11) | (0x3Fu << 16);
// ---- collapse planning ---------------------------------------------------------------------------------------------
// Is register bit `bit` (or the flags) read after caller instruction `from` before it is written whole? Conservative: true when unsure.
bool LiveAfter(const Fn& c, int from, uint32_t bit, bool flags) {
    std::vector<char> seen(c.in.size(), 0);
    std::vector<int> todo{from};
    int steps = 0;
    const uint32_t kArgs = (1u << 1) | (1u << 2) | (1u << 8) | (1u << 9) | (0xFu << 16);
    const uint32_t kVolatile = (1u << 0) | (1u << 1) | (1u << 2) | (1u << 8) | (1u << 9) | (1u << 10) | (1u << 11) | (0x3Fu << 16);
    while (!todo.empty()) {
        int i = todo.back(); todo.pop_back();
        for (;;) {
            if (i < 0 || i >= (int)c.in.size()) return true;
            if (seen[i]) break;
            seen[i] = 1;
            if (++steps > 600) return true;
            const Ins& r = c.in[i];
            const bool call = r.id == X86_INS_CALL, ret = r.id == X86_INS_RET;
            if (flags) {
                if (r.fl & 1) return true;
                if (call || (r.fl & 2)) { if (ret) break; if (call && r.tail) break; if (r.fl & 2) break; }
                if (call) break;   // a call clobbers the flags
            } else {
                uint32_t rd = call ? kArgs : ret ? ((1u << 0) | (1u << 16)) : r.rd;
                if (rd & bit) return true;
                uint32_t kill = call ? kVolatile : r.wrFull;
                if (kill & bit) { if (call && !r.tail) break; if (!call) break; }
                if (call && r.tail) break;
            }
            if (ret) break;
            if (r.op[0].kind == K_BR) {
                int t = c.tgt[i];
                if (t < 0) return true;
                if (r.id == X86_INS_JMP) { i = t; continue; }
                todo.push_back(t);
            } else if (r.id == X86_INS_JMP) return true;   // indirect
            ++i;
        }
    }
    return false;
}

// Fill `out` for the region of caller `c` that template `t` matched (contiguous, identical shapes).
void Why(int k) { static const bool on = getenv("RM_INL_DEBUG") != nullptr; if (on) fprintf(stderr, "[collapse-reject] %d\n", k); }
void PlanCollapse(const Tmpl& t, const Fn& c, const Match& m, InlineCollapse& out) {
    const int n = (int)t.n();
    uint32_t written = 0, liveIn = 0, regsW = 0;
    bool flagsW = false;
    int lastI = -1, lastX = -1;
    for (int i = 0; i < n; ++i) {
        const Ins& r = t.fn->in[t.idx[i]];
        for (const Op& q : r.op) if (q.kind == K_STACK || q.kind == K_BR || q.kind == K_NONE + 99) { Why(1); return; }
        if (r.id == X86_INS_PUSH || r.id == X86_INS_POP || r.id == X86_INS_RET || (r.rd | r.wr) & (1u << 4)) { Why(2); return; }   // rsp
        const bool call = r.id == X86_INS_CALL;
        if (call) liveIn |= ((1u << 1) | (1u << 2) | (1u << 8) | (1u << 9) | (0xFu << 16)) & ~written;   // the callee may read any argument register
        liveIn |= r.rd & ~written;
        written |= r.wr | (call ? kVolatileBits : 0);
        if ((r.wr & 1u) || call) lastI = i;
        if ((r.wr & (1u << 16)) || call) lastX = i;
        if ((r.fl & 4) || call) flagsW = true;
    }
    const uint32_t okIn = (1u << 1) | (1u << 2) | (1u << 8) | (1u << 9) | (0xFu << 16);
    if (liveIn & ~okIn) { Why(3); return; }
    static const int slotOf[4] = {1, 2, 8, 9};
    for (int k = 0; k < 4; ++k) {
        if (liveIn & (1u << slotOf[k])) { if (m.b.fwd[slotOf[k]] < 0) { Why(4); return; } out.arg[k] = m.b.fwd[slotOf[k]]; }
        if (liveIn & (1u << (16 + k))) { if (m.b.fwd[16 + k] < 0) { Why(5); return; } out.arg[4 + k] = m.b.fwd[16 + k]; }
    }
    // the registers the region writes in the caller
    for (int i = 0; i < n; ++i) regsW |= c.in[m.at[i]].wr | (c.in[m.at[i]].id == X86_INS_CALL ? kVolatileBits : 0);
    if (regsW & (1u << 4)) { Why(6); return; }
    auto resultOf = [&](int ti, int tfam, uint16_t& cs, uint8_t& sz) {
        const Ins& r = t.fn->in[t.idx[ti]];
        if (r.id == X86_INS_CALL) { cs = tfam == 0 ? (uint16_t)X86_REG_RAX : (uint16_t)X86_REG_XMM0; sz = tfam == 0 ? 8 : 16; return true; }
        for (int k = 0; k < 3; ++k) {
            const Op& q = r.op[k];
            if (q.kind == K_REG && q.reg == tfam && (q.acc & 2)) { const Op& cq = c.in[m.at[ti]].op[k]; cs = (uint16_t)cq.v; sz = cq.size; return true; }
            if (q.kind != K_NONE && q.kind != K_REG && q.kind != K_IMM && q.kind != K_MEM && q.kind != K_GLOB && q.kind != K_CALL) return false;
        }
        return false;
    };
    uint32_t resBits = 0;
    if (lastI >= 0) {
        if (!resultOf(lastI, 0, out.retIntReg, out.retIntSize)) { Why(7); return; }
        int cf = m.b.fwd[0]; if (cf < 0) { Why(8); return; }
        resBits |= 1u << cf;
        out.intLive = LiveAfter(c, m.at[n - 1] + 1, 1u << cf, false);
    }
    if (lastX >= 0) {
        if (!resultOf(lastX, 16, out.retFltReg, out.retFltSize)) { Why(9); return; }
        int cf = m.b.fwd[16]; if (cf < 0) { Why(10); return; }
        resBits |= 1u << cf;
        out.fltLive = LiveAfter(c, m.at[n - 1] + 1, 1u << cf, false);
        if (out.fltLive && (t.fn->in[t.idx[lastX]].wrFull & (1u << 16)) && t.fn->in[t.idx[lastX]].id != X86_INS_CALL) { Why(13); return; }   // a whole vector is no scalar result
    }
    for (int f = 0; f < 32; ++f)
        if ((regsW & (1u << f)) && !(resBits & (1u << f)) && LiveAfter(c, m.at[n - 1] + 1, 1u << f, false)) { Why(11); return; }
    if (flagsW && LiveAfter(c, m.at[n - 1] + 1, 0, true)) { Why(12); return; }
    out.flagsWritten = flagsW;
    out.ok = true;
}

const char* RegName(int f, int sz) {
    static const char* n64[] = {"rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi","r8","r9","r10","r11","r12","r13","r14","r15"};
    static const char* n32[] = {"eax","ecx","edx","ebx","esp","ebp","esi","edi","r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d"};
    static const char* n16[] = {"ax","cx","dx","bx","sp","bp","si","di","r8w","r9w","r10w","r11w","r12w","r13w","r14w","r15w"};
    static const char* n8[] = {"al","cl","dl","bl","spl","bpl","sil","dil","r8b","r9b","r10b","r11b","r12b","r13b","r14b","r15b"};
    static const char* x[] = {"xmm0","xmm1","xmm2","xmm3","xmm4","xmm5","xmm6","xmm7","xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15"};
    if (f >= 16 && f < 32) return x[f - 16];
    if (f < 0 || f > 15) return "?";
    return sz == 8 ? n64[f] : sz == 4 ? n32[f] : sz == 2 ? n16[f] : n8[f];
}

// "rcx<-rsi rdx<-r8d | rax->eax": registers the template reads before writing (inputs), and its result register.
std::string Bindings(const Tmpl& t, const Fn& c, const Match& m) {
    uint8_t seen[32] = {0}; int8_t csz[32]; memset(csz, 0, sizeof csz);
    std::string in, out;
    int resFam = -1, resSize = 0;
    for (size_t i = 0; i < t.n(); ++i) {
        const Ins& r = t.fn->in[t.idx[i]];
        const Ins* cr = m.at[i] >= 0 ? &c.in[m.at[i]] : nullptr;
        for (int k = 0; k < 3; ++k) {
            const Op& q = r.op[k];
            std::vector<std::pair<uint8_t, int>> rds, wrs;
            if (q.kind == K_REG && q.reg < 32) {
                bool zero = k == 0 && (r.id == X86_INS_XOR || r.id == X86_INS_SUB || r.id == X86_INS_PXOR || r.id == X86_INS_XORPS) &&
                            r.op[1].kind == K_REG && r.op[1].reg == q.reg;
                if ((q.acc & 1) && !zero) rds.push_back({q.reg, k});
                if (q.acc & 2) wrs.push_back({q.reg, k});
            } else if ((q.kind == K_MEM) ) {
                if (q.base < 32 && q.base != 4) rds.push_back({q.base, k});
                if (q.index < 32) rds.push_back({q.index, k});
            }
            for (auto& rd : rds) {
                if (seen[rd.first]) continue;
                seen[rd.first] = 1;
                int tf = rd.first;
                if (m.b.fwd[tf] >= 0 && cr) {
                    int sz = r.op[rd.second].kind == K_REG ? r.op[rd.second].size : 8;
                    if (!in.empty()) in += ' ';
                    in += std::string(RegName(tf, sz)) + "<-" + RegName(m.b.fwd[tf], sz);
                }
            }
            for (auto& w : wrs) {
                if (!seen[w.first]) seen[w.first] = 2;
                if (w.first == 0 || w.first == 16) { resFam = w.first; resSize = r.op[w.second].size; }
            }
        }
    }
    if (resFam >= 0 && m.b.fwd[resFam] >= 0) out = std::string(RegName(resFam, resSize)) + "->" + RegName(m.b.fwd[resFam], resSize);
    return in + (out.empty() ? "" : " | " + out);
}

} // namespace

static int g_collapse = -1;
bool CollapseInlines() { if (g_collapse < 0) g_collapse = getenv("REVERSEME_DC_COLLAPSE_INLINES") ? 1 : 0; return g_collapse != 0; }
void SetCollapseInlines(bool on) { g_collapse = on ? 1 : 0; }

std::vector<std::pair<uint32_t, uint32_t>> PdataExtents(const Image& im) {
    std::vector<std::pair<uint32_t, uint32_t>> v;
    for (auto& p : im.pdata) if (p.root == p.begin) v.push_back({p.begin, p.end});
    return v;
}

InlineScan ScanInlines(const Image& im, const std::vector<std::pair<uint32_t, uint32_t>>& fns, const InlineOptions& o) {
    InlineScan R;
    static const bool progress = getenv("REVERSEME_DEVIRT_PROGRESS") != nullptr;
    auto say = [&](const char* what) { if (progress) fprintf(stderr, "[inlines] %s: %zu instructions, %.0f MB\n", what, (size_t)R.insns, mem::Own() / 1048576.0); };
    say("start");
    std::vector<Fn> F(fns.size());
    {
        for (size_t i = 0; i < fns.size(); ++i) { F[i].begin = fns[i].first; F[i].end = fns[i].second; }
        // decoding is per function: each worker has its own capstone handle
        ParallelChunks(fns.size(), 256, [&](size_t lo, size_t hi) {
            Dec d; std::vector<Ins> one;   // (decoded here, then kept at its exact size: a big program has over ten million instructions)
            for (size_t i = lo; i < hi; ++i) {
                one.clear();
                d.run(im, F[i].begin, F[i].end, one);
                while (!one.empty() && one.back().nop) one.pop_back();
                F[i].in.assign(one.begin(), one.end());
                Normalise(F[i]);
                for (size_t k = 0; k < F[i].in.size(); ++k)
                    if (uint32_t e = EventKey(F[i].in[k])) F[i].ev.push_back({e, (int)k});
                F[i].ev.shrink_to_fit();
            }
        });
        size_t off = 0;
        for (size_t i = 0; i < fns.size(); ++i) { F[i].off = off; off += F[i].in.size(); }
        R.insns = off;
        say("decoded");
    }
    R.functions = F.size();
    // bigram index over the whole stream: (hash << 32 | stream index of the first instruction)
    std::vector<uint64_t> bi;
    bi.reserve(R.insns);
    for (auto& f : F)
        for (size_t i = 0; i + 1 < f.in.size(); ++i)
            bi.push_back(((uint64_t)Mix(f.in[i].shape, f.in[i + 1].shape) << 32) | (uint32_t)(f.off + i));
    std::sort(bi.begin(), bi.end());
    auto range = [&](uint32_t h) {
        auto lo = std::lower_bound(bi.begin(), bi.end(), (uint64_t)h << 32);
        auto hi = std::lower_bound(bi.begin(), bi.end(), ((uint64_t)h + 1) << 32);
        return std::make_pair(lo, hi);
    };
    // stream index -> function (binary search over F[].off)
    auto fnOf = [&](uint32_t g) {
        size_t lo = 0, hi = F.size();
        while (lo + 1 < hi) { size_t mid = (lo + hi) / 2; if (F[mid].off <= g) lo = mid; else hi = mid; }
        return lo;
    };
    std::vector<Tmpl> base(F.size()), T;
    for (size_t i = 0; i < F.size(); ++i) {
        MakeTemplate(F[i], base[i]);
        if ((int)base[i].n() >= o.minLen && (int)base[i].n() <= o.maxLen) T.push_back(base[i]);
    }
    R.templates = T.size();
    say("templates");
    if (o.clones) { std::vector<Tmpl> C = o.cloneEvents ? MineEventClones(F, base, o) : MineClones(F, base, o); R.cloneTemplates = C.size(); for (auto& c : C) T.push_back(std::move(c)); }
    for (auto& t : T) {
        if (t.kind != 't') continue;
        uint32_t a = 1, b = 1;
        for (int i : t.idx) { a = Mix(a, t.fn->in[i].shape); b = Mix(b, t.fn->in[i].rshape); }
        t.cls = a; R.classes.push_back({t.fn->begin, a, b});
    }
    // memory / call event index
    std::vector<uint64_t> ei; std::vector<uint32_t> evFn, evPos;
    for (size_t fi = 0; fi < F.size(); ++fi)
        for (size_t k = 0; k < F[fi].ev.size(); ++k) {
            ei.push_back(((uint64_t)F[fi].ev[k].first << 32) | (uint32_t)evFn.size());
            evFn.push_back((uint32_t)fi); evPos.push_back((uint32_t)k);
        }
    std::sort(ei.begin(), ei.end());
    auto erange = [&](uint32_t h) {
        return std::make_pair(std::lower_bound(ei.begin(), ei.end(), (uint64_t)h << 32), std::lower_bound(ei.begin(), ei.end(), ((uint64_t)h + 1) << 32));
    };
    std::unordered_map<uint32_t, int> callersOf;   // function begin -> direct call / tail-jump sites, and `lea reg, [rip+fn]` (a code pointer taken by code)
    for (auto& f : F)
        for (auto& r : f.in) {
            if (r.op[0].kind == K_CALL) ++callersOf[(uint32_t)r.op[0].v];
            else if (r.id == X86_INS_LEA && r.op[1].kind == K_GLOB) ++callersOf[(uint32_t)r.op[1].v];
        }
    std::vector<int> cleanLen(F.size());
    for (size_t i = 0; i < F.size(); ++i) { int cn = 0; for (auto& q : F[i].in) if (!IsFrame(q)) ++cn; cleanLen[i] = cn; }
    auto record = [&](std::vector<InlineSite>& sink, const Tmpl& t, size_t fi, Match& m, bool fuzzy, bool self = false) {
        const Fn& c = F[fi]; const int n = (int)t.n();
        int calls = 0, exact = 0, lo = 1 << 30, hi = -1, evT = 0, evM = 0;
        for (int i = 0; i < n; ++i) if (m.at[i] >= 0) {
            const Ins& ti = t.fn->in[t.idx[i]];
            if (ti.op[0].kind == K_CALL) ++calls;
            if (ti.shape == c.in[m.at[i]].shape) ++exact;
            if (uint32_t ek = EventKey(ti)) { ++evT; evM += EventKey(c.in[m.at[i]]) == ek; }
            lo = std::min(lo, m.at[i]); hi = std::max(hi, m.at[i]);
        }
        if (hi < 0 || (!self && m.matched >= 0.75 * cleanLen[fi])) return;
        if (!self && t.kind == 'c' && c.begin == t.fn->begin && lo <= t.hi && hi >= t.lo) return;   // the clone's own region   // a copy of the whole function is a clone of it, not an inlined body
        InlineSite s;
        s.func = c.begin; s.start = c.in[lo].rva; s.end = c.in[hi].rva + c.in[hi].len;
        s.tmpl = t.fn->begin; s.tstart = t.kind == 'c' ? t.fn->in[t.lo].rva : 0; s.tmplLen = n; s.matched = m.matched; s.skipped = hi - lo + 1 - m.matched;
        s.imms = m.imms; s.immsEq = m.immsEq; s.calls = calls; s.kind = t.kind; s.exact = exact; s.fuzzy = fuzzy; s.cls = t.cls; s.evMatched = evM; s.evTotal = evT; s.callerRule = o.needCallers; { auto ci = callersOf.find(t.fn->begin); s.tcallers = ci == callersOf.end() ? 0 : ci->second; }
        for (int i = 0; i < n; ++i) if (m.at[i] < 0 && EventKey(t.fn->in[t.idx[i]])) ++s.evTotal;
        s.bindings = Bindings(t, c, m);
        if (!fuzzy && t.kind == 't' && m.matched == n && exact == n && hi - lo + 1 == n && m.imms == m.immsEq) PlanCollapse(t, c, m, s.col);   // same constants too: a sibling with another constant is another function
        for (int i = 0; i < n; ++i) s.insns.push_back(m.at[i] >= 0 ? c.in[m.at[i]].rva : 0);
        sink.push_back(std::move(s));
    };
    // every template is matched independently of the others: the per-template site lists are joined in template order,
    // which is the order the serial loop produced
    // one site per (function, template, overlapping region) of a list sorted by function, template and start: the one with most exact
    // instructions, then most matched
    auto oneEach = [](std::vector<InlineSite>& v) {
        size_t n = 0;   // (in place: the whole list is over a gigabyte on a big program)
        for (auto& s : v) {
            if (n && v[n - 1].func == s.func && v[n - 1].tmpl == s.tmpl && s.start < v[n - 1].end) {
                InlineSite& k = v[n - 1];
                if (std::make_pair(s.exact, s.matched) > std::make_pair(k.exact, k.matched)) k = std::move(s);
                else { k.start = std::min(k.start, s.start); }
                continue;
            }
            if (&v[n] != &s) v[n] = std::move(s);
            ++n;
        }
        v.erase(v.begin() + (std::ptrdiff_t)n, v.end());
    };
    std::vector<std::vector<InlineSite>> perT(T.size()); std::vector<char> genT(T.size(), 0);
    auto matchOne = [&](size_t ti) {
        const Tmpl& t = T[ti]; std::vector<InlineSite>& sink = perT[ti];
        const int n = (int)t.n();
        if (t.kind == 'c') {   // the region the clone template was taken from is its first instance
            Match m; m.at.assign(n, -1); m.matched = n;
            for (int i = 0; i < n; ++i) m.at[i] = t.idx[i];
            record(sink, t, t.fn - &F[0], m, false, true);
        }
        // strict: the two rarest bigrams of the template are its anchors; the matched instructions must be the same up to renaming
        std::vector<std::pair<size_t, int>> cand;
        for (int i = 0; i + 1 < n; ++i) {
            const Ins& a = t.fn->in[t.idx[i]]; const Ins& b = t.fn->in[t.idx[i + 1]];
            auto r = range(Mix(a.shape, b.shape));
            cand.push_back({(size_t)(r.second - r.first), i});
        }
        std::sort(cand.begin(), cand.end());
        bool generic = cand.empty() || (int)cand[0].first > o.maxAnchor;
        std::unordered_set<uint64_t> done;
        for (size_t a = 0; !generic && a < std::min<size_t>(2, cand.size()); ++a) {
            int i0 = cand[a].second;
            const Ins& x0 = t.fn->in[t.idx[i0]]; const Ins& x1 = t.fn->in[t.idx[i0 + 1]];
            auto r = range(Mix(x0.shape, x1.shape));
            if ((int)(r.second - r.first) > o.maxAnchor) break;
            for (auto it = r.first; it != r.second; ++it) {
                uint32_t g = (uint32_t)*it;
                size_t fi = fnOf(g);
                const Fn& c = F[fi];
                if (c.begin == t.fn->begin && t.kind == 't') continue;
                Match m;
                if (!Place(t, c, i0, (int)(g - c.off), m)) continue;
                if (m.matched < o.minLen || m.matched < o.minFrac * n) continue;
                if (m.hi - m.lo + 1 - m.matched > m.matched / 2 + 1) continue;
                if (!BranchesOk(t, c, m)) continue;
                if (!done.insert(((uint64_t)fi << 32) | (uint32_t)m.lo).second) continue;
                record(sink, t, fi, m, false);
            }
        }
        // fuzzy: anchored on the template's rarest memory / call event
        std::vector<std::pair<uint32_t, int>> tev;
        for (int i = 0; i < n; ++i) if (uint32_t e = EventKey(t.fn->in[t.idx[i]])) tev.push_back({e, i});
        if (!o.fuzzy || tev.size() < 2) { if (generic) genT[ti] = 1; return; }
        size_t best = 0, bc = ~(size_t)0;
        for (size_t i = 0; i < tev.size(); ++i) { auto r = erange(tev[i].first); size_t c = (size_t)(r.second - r.first); if (c < bc) { bc = c; best = i; } }
        if ((int)bc > o.maxAnchor) { if (generic) genT[ti] = 1; return; }
        auto r = erange(tev[best].first);
        for (size_t a = 0; a < tev.size(); ++a) {
            if (tev[a].first != tev[best].first) continue;
            for (auto it = r.first; it != r.second; ++it) {
                uint32_t gev = (uint32_t)*it; size_t fi = evFn[gev];
                const Fn& c = F[fi];
                if (c.begin == t.fn->begin && t.kind == 't') continue;
                Fuzzy z;
                if (!FuzzyPlace(t, tev, c, (int)a, (int)evPos[gev], z, o.minEvFrac, o.minFrac)) continue;
                Match m; m.at.assign(n, -1);
                for (auto& pr : z.pairs) { m.at[pr.first] = pr.second; ++m.matched; UIns(m.b, t.fn->in[t.idx[pr.first]], c.in[pr.second], &m.imms, &m.immsEq); }
                if (m.matched < o.minLen) continue;
                record(sink, t, fi, m, true);
            }
        }
    };
    say("indexed");
    ParallelFor(T.size(), [&](size_t ti) { matchOne(ti); perT[ti].shrink_to_fit(); });
    say("matched");
    if (progress) { size_t n = 0, by = 0; for (auto& v : perT) for (auto& s : v) { ++n; by += sizeof s + s.insns.capacity() * 4 + (s.bindings.capacity() > 15 ? s.bindings.capacity() + 1 : 0); } fprintf(stderr, "[inlines] %zu templates, %zu sites found, %.0f MB\n", T.size(), n, by / 1048576.0); }
    // the instructions, templates and indexes are done with
    auto free = [](auto& v) { std::remove_reference_t<decltype(v)>().swap(v); };
    free(T); free(base); free(F); free(bi); free(ei); free(evFn); free(evPos); free(cleanLen); free(callersOf);
    mem::GiveBack();
    {
        size_t n = 0; for (auto& v : perT) n += v.size();
        R.sites.reserve(n);
        for (size_t ti = 0; ti < perT.size(); ++ti) {
            R.generic += genT[ti];
            for (auto& x : perT[ti]) R.sites.push_back(std::move(x));
            free(perT[ti]);
        }
    }
    say("joined");
    std::sort(R.sites.begin(), R.sites.end(), [](const InlineSite& a, const InlineSite& b) {
        return a.func != b.func ? a.func < b.func : a.tmpl != b.tmpl ? a.tmpl < b.tmpl : a.start < b.start; });
    oneEach(R.sites);
    say("one each");
    // exclusive cover: the better-fitting template owns the instructions it matched; one that mostly re-uses owned instructions is
    // the bigger body around the real inlinee (or a sibling sharing a nested body), not another inlined function
    {
        std::vector<size_t> ord(R.sites.size());
        for (size_t i = 0; i < ord.size(); ++i) ord[i] = i;
        std::sort(ord.begin(), ord.end(), [&](size_t a, size_t b) {
            const InlineSite &x = R.sites[a], &y = R.sites[b];
            bool fx = x.kind == 't' && x.score() >= 0.8, fy = y.kind == 't' && y.score() >= 0.8;   // a real function beats a repeated region
            if (fx != fy) return fx;
            if (x.score() != y.score()) return x.score() > y.score();
            if (x.matched != y.matched) return x.matched > y.matched;
            if (x.kind != y.kind) return x.kind == 't';
            int dx = x.imms - x.immsEq, dy = y.imms - y.immsEq;   // a family differing in a constant: the member whose constants agree
            return dx != dy ? dx < dy : x.tmpl < y.tmpl; });
        std::unordered_map<uint32_t, uint32_t> own;   // caller instruction rva -> owning site's template
        std::vector<char> drop(R.sites.size(), 0);
        for (size_t oi : ord) {
            const InlineSite& x = R.sites[oi];
            int owned = 0, mine = 0;
            for (uint32_t r : x.insns) if (r) { ++mine; auto it = own.find(r); if (it != own.end() && it->second != 0) ++owned; }
            if (owned > o.ownFrac * mine) { drop[oi] = 1; continue; }
            for (uint32_t r : x.insns) if (r) own[r] = x.tmpl;
        }
        size_t n = 0;
        for (size_t a = 0; a < R.sites.size(); ++a) if (!drop[a]) { if (n != a) R.sites[n] = std::move(R.sites[a]); ++n; }
        R.sites.erase(R.sites.begin() + (std::ptrdiff_t)n, R.sites.end());
        R.sites.shrink_to_fit();
    }
    std::sort(R.sites.begin(), R.sites.end(), [](const InlineSite& a, const InlineSite& b) {
        return a.func != b.func ? a.func < b.func : a.start != b.start ? a.start < b.start : a.tmpl < b.tmpl; });
    mem::GiveBack();
    if (progress) fprintf(stderr, "[inlines] %zu sites\n", R.sites.size());
    say("done");
    return R;
}

} // namespace dc
