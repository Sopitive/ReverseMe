// EmitManifest.cpp — what the machine code says about each function, for a per-function rebuild
// (docs/EMIT.md, "manifest.jsonl"): the stack probe, volatile registers kept across a direct call
// (an LTCG custom convention), a tail jump, the return width dc printed and the region's compile flags.
#include "EmitLayout.h"
#include "dc/Dc.h"
#include "dc/Image.h"
#include "dc/Lift.h"
#include "dc/RetUse.h"
#include <capstone/capstone.h>
#include <algorithm>
#include <fstream>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace emitall {

namespace {

// register bits: 0..15 rax..r15, 16..31 xmm0..xmm15
constexpr uint32_t kRcx = 1u << 1, kRdx = 1u << 2, kR8 = 1u << 8, kR9 = 1u << 9;   // the integer argument registers
constexpr uint32_t kVolGpr = 1u << 0 | kRcx | kRdx | kR8 | kR9 | 1u << 10 | 1u << 11;   // rax rcx rdx r8-r11
constexpr uint32_t kVolXmm = 0x3Fu << 16;                                                // xmm0-5
constexpr uint32_t kVol = kVolGpr | kVolXmm;
constexpr uint32_t kCandidates = kVol & ~1u;                                             // all but rax (the result)

int RegBit(unsigned r) {
    static int map[X86_REG_ENDING];
    static bool init = false;
    if (!init) {
        for (int& v : map) v = -1;
        const x86_reg r64[16] = { X86_REG_RAX, X86_REG_RCX, X86_REG_RDX, X86_REG_RBX, X86_REG_RSP, X86_REG_RBP, X86_REG_RSI, X86_REG_RDI,
                                  X86_REG_R8, X86_REG_R9, X86_REG_R10, X86_REG_R11, X86_REG_R12, X86_REG_R13, X86_REG_R14, X86_REG_R15 };
        const x86_reg r32[16] = { X86_REG_EAX, X86_REG_ECX, X86_REG_EDX, X86_REG_EBX, X86_REG_ESP, X86_REG_EBP, X86_REG_ESI, X86_REG_EDI,
                                  X86_REG_R8D, X86_REG_R9D, X86_REG_R10D, X86_REG_R11D, X86_REG_R12D, X86_REG_R13D, X86_REG_R14D, X86_REG_R15D };
        const x86_reg r16[16] = { X86_REG_AX, X86_REG_CX, X86_REG_DX, X86_REG_BX, X86_REG_SP, X86_REG_BP, X86_REG_SI, X86_REG_DI,
                                  X86_REG_R8W, X86_REG_R9W, X86_REG_R10W, X86_REG_R11W, X86_REG_R12W, X86_REG_R13W, X86_REG_R14W, X86_REG_R15W };
        const x86_reg r8[16] = { X86_REG_AL, X86_REG_CL, X86_REG_DL, X86_REG_BL, X86_REG_SPL, X86_REG_BPL, X86_REG_SIL, X86_REG_DIL,
                                 X86_REG_R8B, X86_REG_R9B, X86_REG_R10B, X86_REG_R11B, X86_REG_R12B, X86_REG_R13B, X86_REG_R14B, X86_REG_R15B };
        for (int i = 0; i < 16; ++i) map[r64[i]] = map[r32[i]] = map[r16[i]] = map[r8[i]] = i;
        map[X86_REG_AH] = 0; map[X86_REG_CH] = 1; map[X86_REG_DH] = 2; map[X86_REG_BH] = 3;
        for (int i = 0; i < 16; ++i) map[X86_REG_XMM0 + i] = map[X86_REG_YMM0 + i] = 16 + i;
        init = true;
    }
    return r < X86_REG_ENDING ? map[r] : -1;
}

enum Kind : uint8_t { Plain, CallDirect, CallIndirect, Ret, JmpDirect, Jcc, JmpMem, JmpReg, Stop };

struct Insn {
    uint32_t rva = 0;
    uint8_t size = 0;
    Kind kind = Plain;
    uint32_t use = 0, def = 0;
    uint32_t target = 0;               // direct call / jump target rva
    unsigned id = 0;
    int64_t imm = 0;                   // `mov eax, imm` / `sub rsp, imm`
    bool movEaxImm = false, subRspImm = false, subRspRax = false;
    uint8_t raxRd = 0;                 // widest read of rax/eax/ax/al/ah (bytes; 8 = as an address or implicitly)
    uint8_t raxDef = 0;                // widest write of it (4 or 8: the whole register is new)
    // frame / cookie prologue patterns (docs/EMIT.md, `eha` and `gs`)
    bool sizeConstantStore = false;
    bool storeM2 = false;              // `mov qword ptr [rsp|rbp + X], -2`: the /EHa unwind-state slot
    bool loadGlobal = false;           // `mov r64, [rip + d]`: ripRva = the cell
    bool xorFrame = false;             // `xor r64, rsp|rbp`
    bool storeFrame = false;           // `mov [rsp|rbp + X], r64`
    int reg0 = -1;                     // RegBit of the first operand (register), or of the stored register
    uint32_t ripRva = 0;
};

// SSE ops whose destination xmm is only "read" to keep its upper lanes: not a use of the old value
bool MergeOnlyDest(unsigned id) {
    switch (id) {
    case X86_INS_MOVSS: case X86_INS_MOVSD: case X86_INS_CVTSI2SS: case X86_INS_CVTSI2SD: case X86_INS_CVTSS2SD:
    case X86_INS_CVTSD2SS: case X86_INS_SQRTSS: case X86_INS_SQRTSD: case X86_INS_RCPSS: case X86_INS_RSQRTSS:
    case X86_INS_ROUNDSS: case X86_INS_ROUNDSD: case X86_INS_PINSRB: case X86_INS_PINSRW: case X86_INS_PINSRD:
    case X86_INS_PINSRQ: case X86_INS_INSERTPS: case X86_INS_MOVLPS: case X86_INS_MOVHPS: case X86_INS_MOVLPD: case X86_INS_MOVHPD:
        return true;
    default: return false;
    }
}

// `xor r, r` / `sub r, r` / `sbb r, r` / `pxor x, x` ...: writes the register without reading it
bool ZeroIdiom(unsigned id) {
    switch (id) {
    case X86_INS_XOR: case X86_INS_SUB: case X86_INS_SBB: case X86_INS_PXOR: case X86_INS_XORPS: case X86_INS_XORPD:
    case X86_INS_VXORPS: case X86_INS_VXORPD: case X86_INS_VPXOR: case X86_INS_PCMPEQD: case X86_INS_PCMPEQB:
        return true;
    default: return false;
    }
}

} // namespace

namespace {

class Analyzer {
public:
    struct Sum { uint32_t writes = kVol, liveIn = 0; bool noReturn = false; };
    Analyzer(const dc::Image& im, const std::unordered_set<uint32_t>& starts) : im_(im), starts_(starts) {
        if (cs_open(CS_ARCH_X86, CS_MODE_64, &h_) == CS_ERR_OK) cs_option(h_, CS_OPT_DETAIL, CS_OPT_ON); else h_ = 0;
    }
    ~Analyzer() { if (h_) cs_close(&h_); }
    const Sum& summary(uint32_t rva);
    FnFacts facts(uint32_t rva);

private:
    struct Body { std::vector<Insn> insns; std::unordered_map<uint32_t, size_t> at; std::vector<uint32_t> liveIn; };
    bool decode(uint32_t entry, Body& b);
    void liveness(Body& b);
    void useDef(Insn& in);
    bool internal(uint32_t entry, uint32_t t) const { return t != entry && !starts_.count(t) && im_.isExec(t); }
    const dc::Image& im_;
    const std::unordered_set<uint32_t>& starts_;
    csh h_ = 0;
    std::unordered_map<uint32_t, Sum> sums_;
    std::unordered_set<uint32_t> busy_;
    std::unordered_map<uint32_t, uint32_t> xmmW_;
    uint32_t xmmWrites(uint32_t root);
};

bool Analyzer::decode(uint32_t entry, Body& b) {
    if (!h_ || !im_.isExec(entry)) return false;
    std::vector<uint32_t> work{ entry };
    cs_insn* ci = cs_malloc(h_);
    while (!work.empty() && b.insns.size() < 60000) {
        uint32_t pc = work.back(); work.pop_back();
        while (!b.at.count(pc) && im_.isExec(pc) && im_.valid(pc, 1)) {
            const uint8_t* p = im_.ptr(pc);
            size_t n = std::min<size_t>(16, im_.img.size() - pc);
            uint64_t addr = pc;
            if (!cs_disasm_iter(h_, &p, &n, &addr, ci)) break;
            Insn in; in.rva = pc; in.size = (uint8_t)ci->size; in.id = ci->id;
            const cs_x86& x = ci->detail->x86;
            bool imm0 = x.op_count >= 1 && x.operands[0].type == X86_OP_IMM;
            switch (ci->id) {
            case X86_INS_CALL: in.kind = imm0 ? CallDirect : CallIndirect; break;
            case X86_INS_RET: case X86_INS_RETF: in.kind = Ret; break;
            case X86_INS_JMP: in.kind = imm0 ? JmpDirect : x.operands[0].type == X86_OP_MEM ? JmpMem : JmpReg; break;
            case X86_INS_INT3: case X86_INS_UD2: case X86_INS_HLT: case X86_INS_INT: in.kind = Stop; break;
            default:
                if (imm0 && cs_insn_group(h_, ci, CS_GRP_JUMP)) in.kind = Jcc;
            }
            if ((in.kind == CallDirect || in.kind == JmpDirect || in.kind == Jcc) && imm0) in.target = (uint32_t)x.operands[0].imm;
            if (ci->id == X86_INS_MOV && x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[0].reg == X86_REG_EAX &&
                x.operands[1].type == X86_OP_IMM) { in.movEaxImm = true; in.imm = x.operands[1].imm; }
            if (ci->id == X86_INS_SUB && x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[0].reg == X86_REG_RSP) {
                if (x.operands[1].type == X86_OP_IMM) { in.subRspImm = true; in.imm = x.operands[1].imm; }
                else if (x.operands[1].type == X86_OP_REG && x.operands[1].reg == X86_REG_RAX) in.subRspRax = true;
            }
            if (x.op_count == 2 && x.opcode[0] == 0x83 && x.operands[0].type == X86_OP_MEM &&
                x.operands[1].type == X86_OP_IMM) {
                const uint8_t imm = static_cast<uint8_t>(x.operands[1].imm);
                in.sizeConstantStore = (ci->id == X86_INS_AND && imm == 0) || (ci->id == X86_INS_OR && imm == 0xff);
            }
            if (ci->id == X86_INS_MOV && x.op_count == 2) {
                const cs_x86_op &o0 = x.operands[0], &o1 = x.operands[1];
                bool frameBase = o0.type == X86_OP_MEM && (o0.mem.base == X86_REG_RSP || o0.mem.base == X86_REG_RBP) && o0.mem.index == X86_REG_INVALID;
                if (frameBase && o0.size == 8 && o1.type == X86_OP_IMM && o1.imm == -2) in.storeM2 = true;
                if (frameBase && o0.size == 8 && o1.type == X86_OP_REG) { in.storeFrame = true; in.reg0 = RegBit(o1.reg); }
                if (o0.type == X86_OP_REG && o0.size == 8 && o1.type == X86_OP_MEM && o1.mem.base == X86_REG_RIP) {
                    in.loadGlobal = true; in.reg0 = RegBit(o0.reg); in.ripRva = (uint32_t)(pc + ci->size + o1.mem.disp);
                }
            }
            if (ci->id == X86_INS_XOR && x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[0].size == 8 &&
                x.operands[1].type == X86_OP_REG && (x.operands[1].reg == X86_REG_RSP || x.operands[1].reg == X86_REG_RBP)) {
                in.xorFrame = true; in.reg0 = RegBit(x.operands[0].reg);
            }
            cs_regs rr, ww; uint8_t nr = 0, nw = 0;
            if (cs_regs_access(h_, ci, rr, &nr, ww, &nw) == CS_ERR_OK) {
                for (uint8_t k = 0; k < nr; ++k) { int bit = RegBit(rr[k]); if (bit >= 0) in.use |= 1u << bit; }
                for (uint8_t k = 0; k < nw; ++k) { int bit = RegBit(ww[k]); if (bit >= 0) in.def |= 1u << bit; }
            }
            {   // rax by width: how much of a callee's result the code after a call reads (ContractCallees)
                auto w = [](unsigned r) -> uint8_t {
                    switch (r) { case X86_REG_AL: return 1; case X86_REG_AH: case X86_REG_AX: return 2; case X86_REG_EAX: return 4;
                                 case X86_REG_RAX: return 8; default: return 0; } };
                bool zero = x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[1].type == X86_OP_REG &&
                            x.operands[0].reg == x.operands[1].reg && ZeroIdiom(ci->id);
                bool explicitRd = false;
                for (uint8_t k = 0; k < x.op_count; ++k) {
                    const cs_x86_op& o = x.operands[k];
                    if (o.type == X86_OP_REG && w(o.reg)) {
                        if ((o.access & CS_AC_READ) && !zero) { in.raxRd = std::max(in.raxRd, w(o.reg)); explicitRd = true; }
                        if (o.access & CS_AC_WRITE) in.raxDef = std::max(in.raxDef, w(o.reg));
                    }
                    if (o.type == X86_OP_MEM && (w(o.mem.base) || w(o.mem.index))) { in.raxRd = 8; explicitRd = true; }
                }
                if ((in.use & 1u) && !explicitRd && !zero && in.kind == Plain) in.raxRd = 8;   // implicit (cdqe, cqo, stos, xchg ...)
            }
            if (x.op_count >= 1 && x.operands[0].type == X86_OP_REG) {
                int d = RegBit(x.operands[0].reg);
                bool same = x.op_count >= 2 && x.operands[1].type == X86_OP_REG && RegBit(x.operands[1].reg) == d &&
                            (x.op_count == 2 || (x.operands[2].type == X86_OP_REG && RegBit(x.operands[2].reg) == d));
                if (d >= 0 && ((same && ZeroIdiom(ci->id)) || (d >= 16 && MergeOnlyDest(ci->id) && x.op_count == 2 && !same)))
                    in.use &= ~(1u << d);
            }
            b.at[pc] = b.insns.size();
            b.insns.push_back(in);
            if (in.kind == Jcc || (in.kind == JmpDirect && internal(entry, in.target))) work.push_back(in.target);
            if (in.kind == Ret || in.kind == JmpDirect || in.kind == JmpMem || in.kind == JmpReg || in.kind == Stop) break;
            if (in.kind == CallDirect && in.target != entry && summary(in.target).noReturn) break;
            pc += in.size;
        }
    }
    cs_free(ci, 1);
    return !b.insns.empty();
}

// The use/def a call or a jump that leaves the function has, from what its target's code does.
void Analyzer::useDef(Insn& in) {
    switch (in.kind) {
    case CallDirect:
        if (dc::IsChkstk(im_, in.target)) { in.use |= 1u; in.def &= ~kVol; break; }   // size in rax, preserves everything
        { const Sum& s = summary(in.target); in.use |= s.liveIn & kVol; in.def = (in.def & ~kVol) | (s.writes & kVol); }
        break;
    // an unknown target's arguments are unknown: taking all four would make every register an
    // indirect call might read look live across the calls before it
    case CallIndirect: in.def |= kVol; break;
    case Ret: in.use |= 1u; break;                                                   // rax (a float result is not tracked)
    default: break;
    }
}

void Analyzer::liveness(Body& b) {
    size_t n = b.insns.size();
    std::vector<int> fall(n, -1), jump(n, -1);
    for (size_t i = 0; i < n; ++i) {
        Insn& in = b.insns[i];
        useDef(in);
        if (in.kind == JmpDirect && !internal(b.insns[0].rva, in.target) && in.target != b.insns[0].rva)
            in.use |= summary(in.target).liveIn & kVol;                             // tail jump: the target's arguments
        bool falls = in.kind == Plain || in.kind == Jcc || in.kind == CallIndirect ||
                     (in.kind == CallDirect && (in.target == b.insns[0].rva || !summary(in.target).noReturn));
        if (falls) { auto it = b.at.find(in.rva + in.size); if (it != b.at.end()) fall[i] = (int)it->second; }
        if (in.kind == Jcc || in.kind == JmpDirect) { auto it = b.at.find(in.target); if (it != b.at.end()) jump[i] = (int)it->second; }
    }
    b.liveIn.assign(n, 0);
    for (bool changed = true; changed;) {
        changed = false;
        for (size_t k = n; k-- > 0;) {
            uint32_t out = (fall[k] >= 0 ? b.liveIn[fall[k]] : 0) | (jump[k] >= 0 ? b.liveIn[jump[k]] : 0);
            uint32_t li = b.insns[k].use | (out & ~b.insns[k].def);
            if (li != b.liveIn[k]) { b.liveIn[k] = li; changed = true; }
        }
    }
}

const Analyzer::Sum& Analyzer::summary(uint32_t rva) {
    auto it = sums_.find(rva);
    if (it != sums_.end()) return it->second;
    static const Sum kUnknown{ kVol, 0, false };   // writes what the ABI allows; reads nothing we can name
    if (busy_.count(rva)) return kUnknown;                       // recursion: what the ABI allows
    busy_.insert(rva);
    Sum s;
    Body b;
    if (decode(rva, b)) {
        liveness(b);
        s.writes = 0; s.noReturn = true;
        for (auto& in : b.insns) {
            s.writes |= in.def;
            if (in.kind == Ret || in.kind == JmpMem || in.kind == JmpReg || (in.kind == JmpDirect && !b.at.count(in.target))) s.noReturn = false;
            if (in.kind == JmpDirect && !b.at.count(in.target)) s.writes |= summary(in.target).writes;
            if (in.kind == JmpMem || in.kind == JmpReg) s.writes |= kVol;   // an import thunk, a vtable slot: unknown code
        }
        s.liveIn = b.liveIn[0] & kVol;
    }
    busy_.erase(rva);
    return sums_[rva] = s;
}

// The volatile xmm registers a function can write, its callees included: a function met again on the way (recursion) adds
// nothing, so what is left is what some instruction of the cycle really writes -- which is what MSVC's /GL counts with.
uint32_t Analyzer::xmmWrites(uint32_t root) {
    auto it = xmmW_.find(root); if (it != xmmW_.end()) return it->second;
    uint32_t w = 0;
    std::vector<uint32_t> todo{ root }; std::unordered_set<uint32_t> seen{ root };
    while (!todo.empty() && (w & kVolXmm) != kVolXmm) {
        uint32_t f = todo.back(); todo.pop_back();
        Body b;
        if (!decode(f, b) || seen.size() > 4000) { w |= kVolXmm; break; }
        for (auto& in : b.insns) {
            uint32_t t = 0;
            if (in.kind == CallDirect) t = in.target;
            else if (in.kind == JmpDirect && !b.at.count(in.target)) t = in.target;
            else if (in.kind == CallIndirect || in.kind == JmpMem || in.kind == JmpReg) w |= kVolXmm;
            else w |= in.def & kVolXmm;
            if (t && dc::IsCookieCheck(im_, t)) continue;   // (preserves every register; only its failure path does not)
            if (t && seen.insert(t).second) todo.push_back(t);
        }
    }
    return xmmW_[root] = w;
}

FnFacts Analyzer::facts(uint32_t rva) {
    FnFacts f;
    Body b;
    if (!decode(rva, b)) return f;
    liveness(b);
    // MSVC can lower the same conditional bit update two ways. Favor size when the
    // original computes both alternatives before testing the selector, then uses cmove.
    const auto& ops = b.insns;
    f.calledRecursively = std::any_of(ops.begin(), ops.end(), [rva](const Insn& in) {
        return in.kind == CallDirect && in.target == rva;
    }) && std::none_of(ops.begin(), ops.end(), [rva](const Insn& in) {
        return (in.kind == JmpDirect || in.kind == Jcc) && in.target == rva;
    });
    f.sizeConstantStore = std::any_of(ops.begin(), ops.end(), [](const Insn& in) { return in.sizeConstantStore; });
    if (ops.size() == 8 && ops[0].id == X86_INS_MOV && ops[1].id == X86_INS_MOV &&
        ops[4].id == X86_INS_TEST && ops[6].id == X86_INS_MOV && ops[7].id == X86_INS_RET) {
        const bool clearFirst = (ops[2].id == X86_INS_AND && ops[3].id == X86_INS_OR) ||
                                (ops[2].id == X86_INS_BTR && ops[3].id == X86_INS_BTS);
        const bool setFirst = (ops[2].id == X86_INS_OR && ops[3].id == X86_INS_AND) ||
                              (ops[2].id == X86_INS_BTS && ops[3].id == X86_INS_BTR);
        f.sizeLeafSelect = (clearFirst && ops[5].id == X86_INS_CMOVE) || (setFirst && ops[5].id == X86_INS_CMOVNE);
    }
    // A nullable field address can also be formed with a mask in a short leaf.
    if (ops.size() == 6 && ops[0].id == X86_INS_MOV && ops[1].id == X86_INS_ADD &&
        ops[2].id == X86_INS_NEG && ops[3].id == X86_INS_SBB &&
        ops[4].id == X86_INS_AND && ops[5].id == X86_INS_RET)
        f.sizeLeafSelect = true;
    {   // /EHa slot and /GS cookie: straight-line prologue up to the first call (a stack probe is passed over)
        size_t i = 0;
        uint32_t cell = 0;
        int cookieReg = -1;
        bool xored = false;
        for (int k = 0; k < 48 && i < b.insns.size(); ++k) {
            const Insn& in = b.insns[i];
            if (in.storeM2) f.eha = true;
            if (in.loadGlobal && !cell) { cell = in.ripRva; cookieReg = in.reg0; }
            else if (in.xorFrame && cell && in.reg0 == cookieReg) xored = true;
            else if (in.storeFrame && xored && in.reg0 == cookieReg) { f.gsCell = cell; }
            auto nx = b.at.find(in.rva + in.size);
            bool probeCall = in.kind == CallDirect && nx != b.at.end() && b.insns[nx->second].subRspRax;   // `call <probe>; sub rsp, rax`
            if (probeCall || (in.kind == CallDirect && dc::IsChkstk(im_, in.target))) { }
            else if (in.kind != Plain && in.kind != Jcc) break;   // a guard branch before the prologue proper falls through
            auto it = b.at.find(in.rva + in.size);
            if (it == b.at.end()) break;
            i = it->second;
        }
        if (f.gsCell)   // the epilogue's call to the cookie check (the decode may end before it; the module-wide pass below then fills it)
            for (const Insn& in : b.insns)
                if ((in.kind == CallDirect || in.kind == JmpDirect) && dc::IsCookieCheck(im_, in.target)) { f.gsCheck = in.target; break; }
    }
    // prologue, in straight-line order: `mov eax, N; call __chkstk; sub rsp, rax` / `sub rsp, N`
    size_t i = 0;
    for (int k = 0; k < 16 && i < b.insns.size(); ++k) {
        const Insn& in = b.insns[i];
        if (in.subRspImm && !f.frame) f.frame = (uint32_t)in.imm;
        if (in.movEaxImm && i + 2 < b.insns.size() && b.insns[i + 1].kind == CallDirect && dc::IsChkstk(im_, b.insns[i + 1].target) &&
            b.insns[i + 2].subRspRax) {
            f.probe = f.frame = (uint32_t)in.imm;
            f.probeTarget = b.insns[i + 1].target;
            break;
        }
        if (in.kind != Plain) break;
        auto it = b.at.find(in.rva + in.size);
        if (it == b.at.end()) break;
        i = it->second;
    }
    for (size_t k = 0; k < b.insns.size(); ++k) {
        const Insn& in = b.insns[k];
        if (in.kind == JmpDirect && !b.at.count(in.target) && !f.tail) { f.tail = 1; f.tailTo = in.target; }
        if (in.kind == JmpMem && f.tail != 1) f.tail = 2;
        if ((in.kind == CallDirect || (in.kind == JmpDirect && !b.at.count(in.target))) && in.target != rva && starts_.count(in.target) &&
            !dc::IsChkstk(im_, in.target) && !dc::IsCookieCheck(im_, in.target))
            f.direct.push_back(in.target);
        if (in.kind != CallDirect || in.target == rva || dc::IsChkstk(im_, in.target)) continue;
        const Sum& s = summary(in.target);
        auto it = b.at.find(in.rva + in.size);
        if (s.noReturn || it == b.at.end()) continue;
        // (rax too when the callee never writes it: MSVC's /GS epilogue holds the result in rax across
        // __security_check_cookie, which touches only rcx -- a contract like any other kept register)
        // xmm1-xmm3 read after the call and written by the callee: its result is wider than xmm0 (a __vectorcall HVA,
        // XMMatrixMultiply's four rows), which no C return type the model writes can carry
        if (uint32_t wide = b.liveIn[it->second] & s.writes & xmmWrites(in.target) & (0x7u << 17)) f.xmmRet.push_back({ in.rva, in.target, wide });
        if (b.liveIn[it->second] & 1u) {   // the result is read: how wide (0xFF = handed on through this function's `ret`)
            // per path: `cov` = low bytes of rax written since the call (`mov al, dil` before a `ret`): a read of w bytes
            // takes only what lies above cov from the callee -- so it counts when w > cov
            uint8_t rd = 0; bool toRet = false, unknown = false; uint8_t retCov = 8;
            std::vector<std::pair<size_t, uint8_t>> st{ { it->second, 0 } }; std::set<std::pair<size_t, uint8_t>> seen; int budget = 400;
            while (!st.empty() && !unknown) {
                auto [j, cov] = st.back(); st.pop_back();
                while (!unknown) {
                    if (!seen.insert({ j, cov }).second) break;
                    if (--budget < 0) { unknown = true; break; }
                    const Insn& q = b.insns[j];
                    if (q.kind == Ret) { toRet = true; retCov = std::min(retCov, cov); if (getenv("REVERSEME_EMIT_RAXTRACE")) fprintf(stderr, "[raxread] call 0x%X -> 0x%X: ret at 0x%X (cov %d)\n", in.rva, in.target, q.rva, cov); break; }
                    if (q.kind == JmpDirect && !b.at.count(q.target)) {   // a tail call: its target's own use of rax
                        const Sum& ts = summary(q.target);
                        if (ts.liveIn & 1u) { unknown = true; break; }              // reads rax on entry
                        if (!(ts.writes & 1u)) { toRet = true; retCov = std::min(retCov, cov); }   // hands it back untouched
                        break;                                                      // else: computes its own result
                    }
                    if (q.kind == JmpMem || q.kind == JmpReg) { unknown = true; break; }
                    if (q.raxRd > cov) { rd = std::max(rd, q.raxRd); if (q.raxRd >= 4 && getenv("REVERSEME_EMIT_RAXTRACE")) fprintf(stderr, "[raxread] call 0x%X -> 0x%X: read %d at 0x%X (cov %d)\n", in.rva, in.target, q.raxRd, q.rva, cov); }
                    if (q.kind == CallDirect || q.kind == CallIndirect || q.raxDef >= 4) break;
                    if (q.raxDef) cov = std::max(cov, q.raxDef);
                    if (q.kind == Jcc || q.kind == JmpDirect) { auto t = b.at.find(q.target); if (t != b.at.end()) { if (q.kind == JmpDirect) { j = t->second; continue; } st.push_back({ t->second, cov }); } }
                    if (q.kind == JmpDirect || q.kind == Stop) break;
                    auto nx = b.at.find(q.rva + q.size);
                    if (nx == b.at.end()) break;
                    j = nx->second;
                }
            }
            f.raxSites.push_back({ in.rva, in.target, unknown ? 8u : (uint32_t)rd | (toRet ? 0x100u | ((uint32_t)retCov << 12) : 0u) });
        }
        uint32_t kept = b.liveIn[it->second] & (kCandidates | ((s.writes & 1u) ? 0u : 1u)) & ~s.writes;
        if (!kept) continue;
        f.calleeRegs |= kept;
        f.calleeSites.push_back({ in.rva, in.target, kept });
    }
    f.xmmIn = b.liveIn.empty() ? 0 : b.liveIn[0] & kVolXmm;
    std::sort(f.direct.begin(), f.direct.end());
    f.direct.erase(std::unique(f.direct.begin(), f.direct.end()), f.direct.end());
    return f;
}

} // namespace

std::string RegListOf(uint32_t regs) {
    static const char* g[16] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };
    std::string o;
    for (int b = 0; b < 32; ++b) {
        if (!(regs >> b & 1)) continue;
        if (!o.empty()) o += ",";
        o += b < 16 ? std::string(g[b]) : "xmm" + std::to_string(b - 16);
    }
    return o;
}

std::string Model::flagsFor(uint32_t rva) const {
    const FlagRegion* best = nullptr;
    for (auto& r : regions)
        if (rva >= r.start && rva < r.end && (!best || r.end - r.start < best->end - best->start)) best = &r;
    return best ? best->flags : std::string();
}

// language and tag come from the smallest region that sets them, whatever the flags of a smaller one say
static const std::string& RegionField(const std::vector<FlagRegion>& regions, uint32_t rva, std::string FlagRegion::*f) {
    static const std::string none;
    const FlagRegion* best = nullptr;
    for (auto& r : regions)
        if (rva >= r.start && rva < r.end && !(r.*f).empty() && (!best || r.end - r.start < best->end - best->start)) best = &r;
    return best ? best->*f : none;
}
std::string Model::langFor(uint32_t rva) const { return RegionField(regions, rva, &FlagRegion::lang); }
std::string Model::tagFor(uint32_t rva) const { return RegionField(regions, rva, &FlagRegion::tag); }

// A file holds one language and one tag (the Makefile gives a file one compiler): functions whose
// region says otherwise than the rest of their group move to `<group>__<lang>_<tag>`.
void Model::splitGroupsByRegion() {
    auto key = [&](uint32_t r) { return langFor(r) + "|" + tagFor(r); };
    std::map<std::string, std::map<std::string, int>> count;   // group -> key -> functions
    for (auto& [r, f] : fns) ++count[group[r]][key(r)];
    for (auto& [r, f] : fns) {
        auto& kc = count[group[r]];
        if (kc.size() < 2) continue;
        auto best = std::max_element(kc.begin(), kc.end(), [](auto& a, auto& b) { return a.second < b.second; });
        std::string k = key(r);
        if (k == best->first) continue;
        std::string suf;
        for (char ch : (k == "|" ? std::string("default") : k)) suf += isalnum((unsigned char)ch) ? ch : '_';
        group[r] += "__" + suf;
    }
}

// A function that never returns (every path ends in a noreturn call: Lua's lua_error -> luaG_errormsg) but whose callers in
// the original call it like any other (no `int3` after the call): the original compiled it out of their sight, in another
// source file. MSVC infers noreturn from a definition in the SAME file and ends its callers' calls with int3 -- emit's
// address-range files put lapi.c's lua_error next to lauxlib.c's callers, and once the throw path was declared
// __declspec(noreturn) (the original's callers show it) every luaL_error caller lost its epilogue (truthbench: 15 functions).
// Such a function gets a file of its own: the callers see its declaration only, as they did.
void Model::isolateHiddenNoReturn() {
    if (!dec || !im) return;
    size_t n = 0;
    for (auto& [r, f] : fns) {
        const dc::Summary* s = nullptr;
        dc::OnBigStack([&] { s = dec->summary(r, dec->maxDepth); });
        if (!s || !s->known || !s->noReturn) continue;
        if (!dc::HasDirectCallers(*im, r) || dc::CallersEndWithInt3(*im, r)) continue;
        char b[24]; snprintf(b, sizeof b, "__nr_%X", r);
        group[r] += b; ++n;
    }
    if (n) printf("  groups: %zu never-returning function(s) their callers call normally: each in its own file\n", n);
}

// Functions whose whole body is a constant result (`ret`, `xor eax, eax; ret`, `mov al, 1; ret`, `mov rax, rcx; ret`): MSVC
// sees such a body in the caller's file and folds the call away (sub_1405C2EC0's `jmp sub_1405C4110`, an empty function,
// became `ret`), which the original -- callee in another object -- could not. One shared file keeps them out of sight.
void Model::isolateTrivialCallees() {
    if (!im) return;
    static const std::vector<std::vector<int>> pats = {   // -1: any byte
        { 0xC3 }, { 0xC2, 0x00, 0x00 }, { 0x33, 0xC0, 0xC3 }, { 0x32, 0xC0, 0xC3 }, { 0xB0, -1, 0xC3 }, { 0x0F, 0x57, 0xC0, 0xC3 },
        { 0xB8, -1, -1, -1, -1, 0xC3 }, { 0x48, 0x8B, 0xC1, 0xC3 }, { 0x83, 0xC8, 0xFF, 0xC3 }, { 0x48, 0x83, 0xC8, 0xFF, 0xC3 } };
    size_t n = 0;
    for (auto& [r, f] : fns) {
        if (!im->valid(r, 8)) continue;
        bool hit = false;
        for (auto& p : pats) {
            bool ok = true;
            for (size_t i = 0; i < p.size() && ok; ++i) if (p[i] >= 0 && im->img[r + i] != (uint8_t)p[i]) ok = false;
            if (ok) { hit = true; break; }
        }
        if (!hit || !dc::HasDirectCallers(*im, r)) continue;
        group[r] = "__trivial"; ++n;
    }
    if (n) printf("  groups: %zu trivial function(s) with callers: one file of their own (callers may not fold their calls away)\n", n);
}

static std::string TrimWs(std::string s) {
    s.erase(0, s.find_first_not_of(" \t"));
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.pop_back();
    return s;
}

// start,end,flags[,lang[,tag]] per line (RVAs or VAs, end exclusive; `#` comments and a header line are skipped)
bool LoadFlagsMap(Model& m, const std::string& path) {
    std::ifstream f(path);
    if (!f) { fprintf(stderr, "[ERROR] --flags-map: cannot read %s\n", path.c_str()); return false; }
    std::string l;
    int line = 0;
    while (std::getline(f, l)) {
        ++line;
        if (!l.empty() && l.back() == '\r') l.pop_back();
        size_t a = l.find_first_not_of(" \t");
        if (a == std::string::npos || l[a] == '#') continue;
        std::vector<std::string> col;   // 5 columns at most: the tag keeps any further commas
        for (size_t b = a; col.size() < 5;) {
            size_t c = col.size() == 4 ? std::string::npos : l.find(',', b);
            col.push_back(TrimWs(l.substr(b, c == std::string::npos ? std::string::npos : c - b)));
            if (c == std::string::npos) break;
            b = c + 1;
        }
        if (col.size() < 3) { fprintf(stderr, "[ERROR] %s:%d: expected start,end,flags[,lang[,tag]]\n", path.c_str(), line); return false; }
        auto num = [&](const std::string& s, uint64_t& v) {
            char* e = nullptr; v = strtoull(s.c_str(), &e, 0);
            while (e && (*e == ' ' || *e == '\t')) ++e;
            return e && *e == 0 && !s.empty();
        };
        uint64_t s0, e0;
        if (!num(col[0], s0) || !num(col[1], e0)) {
            if (!isdigit((unsigned char)col[0][0])) continue;   // a header line
            fprintf(stderr, "[ERROR] %s:%d: bad address\n", path.c_str(), line); return false;
        }
        if (m.base && s0 >= m.base) s0 -= m.base;
        if (m.base && e0 >= m.base) e0 -= m.base;
        std::string lang = col.size() > 3 ? col[3] : "";
        for (char& ch : lang) ch = (char)tolower((unsigned char)ch);
        if (lang == "cpp" || lang == "cxx") lang = "c++";
        if (!lang.empty() && lang != "c" && lang != "c++") {
            fprintf(stderr, "[ERROR] %s:%d: lang must be c or c++ (or empty), not '%s'\n", path.c_str(), line, lang.c_str()); return false;
        }
        m.regions.push_back({ (uint32_t)s0, (uint32_t)e0, col[2], lang, col.size() > 4 ? col[4] : "" });
    }
    return true;
}

void ComputeFacts(Model& m, const Ctx& c) {
    if (!m.im) return;
    std::unordered_set<uint32_t> starts;
    for (auto& f : c.functions) starts.insert(f.begin);
    for (auto& [r, f] : m.fns) starts.insert(r);
    dc::OnBigStack([&] {   // summaries recurse along call chains
        Analyzer a(*m.im, starts);
        for (auto& [r, f] : m.fns) {
            FnFacts ff = a.facts(r);
            ff.opt = m.flagsFor(r); ff.lang = m.langFor(r); ff.tag = m.tagFor(r);
            m.facts[r] = std::move(ff);
        }
        for (auto& [r, why] : m.excluded) { FnFacts ff = a.facts(r); ff.opt = m.flagsFor(r); ff.lang = m.langFor(r); ff.tag = m.tagFor(r); m.facts[r] = std::move(ff); }
        std::unordered_map<uint32_t, int> callers;   // callee -> functions calling it directly
        for (auto& [r, ff] : m.facts) for (uint32_t t : ff.direct) ++callers[t];
        for (auto& [r, ff] : m.facts) {
            for (uint32_t t : ff.direct) if (callers[t] == 1) ff.helpers.push_back(t);
            ff.direct.clear(); ff.direct.shrink_to_fit();
        }
        std::map<uint32_t, uint32_t> checkOf;   // cookie cell -> its check function, as some epilogue calls it
        for (auto& [r, ff] : m.facts) if (ff.gsCell && ff.gsCheck) checkOf[ff.gsCell] = ff.gsCheck;
        for (auto& [r, ff] : m.facts) if (ff.gsCell && !ff.gsCheck && checkOf.count(ff.gsCell)) ff.gsCheck = checkOf[ff.gsCell];
    });
}

// Recompiled callees that one of `callers` (original machine code) relies on to keep a volatile register: the
// original callee never writes it and the caller reads it after the call (MSVC /GL custom conventions, the /GS
// cookie check). clang's code for the callee keeps only the x64 ABI, so such a callee must stay bytes as well.
std::map<uint32_t, std::string> ContractCallees(Model& m, const Ctx& c, const std::set<uint32_t>& callers) {
    std::map<uint32_t, std::string> out;
    if (!m.im) return out;
    std::unordered_set<uint32_t> starts;
    for (auto& f : c.functions) starts.insert(f.begin);
    for (auto& [r, f] : m.fns) starts.insert(r);
    dc::OnBigStack([&] {
        Analyzer a(*m.im, starts);
        for (uint32_t r : callers)
            for (auto& s : a.facts(r).calleeSites)
                if (m.fns.count(s.callee) && !out.count(s.callee)) {
                    char b[40]; snprintf(b, sizeof b, "contract:%llX", (unsigned long long)(c.base + r));
                    out[s.callee] = std::string(b) + "[" + RegListOf(s.regs) + "]";
                }
        // The RESULT is a contract too: original code reading more of rax than the recompiled callee's C return defines.
        // A `char` result is al with whatever clang left above it, a void one is nothing at all; a 32-bit write zeroes
        // the upper half, so int and wider define all of rax. (`ret` hands rax on: as wide as this function's own result.)
        auto width = [&](uint32_t f) -> uint32_t {   // bytes of rax the C prototype defines (8 when unknown / not dc's)
            const dc::Summary* sm = nullptr;
            if (m.dec) dc::OnBigStack([&] { sm = m.dec->summary(f, m.dec->maxDepth); });
            if (!sm || !sm->known) return 8;
            if (sm->retFloat) return 0;
            return sm->retSize >= 4 ? 8 : sm->retSize;
        };
        for (uint32_t r : callers) {
            uint32_t own = ~0u;
            for (auto& s : a.facts(r).raxSites) {
                if (!m.fns.count(s.callee) || out.count(s.callee)) continue;
                uint32_t rd = s.regs & 0xFF;
                if (s.regs & 0x100) { if (own == ~0u) { const dc::Summary* sm = nullptr; if (m.dec) dc::OnBigStack([&] { sm = m.dec->summary(r, m.dec->maxDepth); });
                                                         own = !sm || !sm->known ? 8 : sm->retFloat ? 0 : sm->retSize; }
                                      if (own > ((s.regs >> 12) & 0xF)) rd = std::max(rd, own); }   // what ret hands on, above the bytes written
                uint32_t def = width(s.callee);
                if (rd > def) {
                    char b[48]; snprintf(b, sizeof b, "contract:%llX[rax:%u>%u]", (unsigned long long)(c.base + r), rd, def);
                    out[s.callee] = b;
                }
            }
        }
    });
    return out;
}

// The parameter types of dc's signature line ("" for `void`); false when it has no parameter list.
static bool ParamTypes(const std::string& proto, std::vector<std::string>& out) {
    size_t open = std::string::npos; int depth = 0;
    for (size_t i = 0; i < proto.size(); ++i) {   // the parameter list: the LAST top-level (...) of the line
        if (proto[i] == '(') { if (depth++ == 0) open = i; }
        else if (proto[i] == ')') --depth;
    }
    if (open == std::string::npos) return false;
    size_t close = proto.rfind(')');
    if (close == std::string::npos || close < open) return false;
    std::string cur; depth = 0;
    for (size_t i = open + 1; i < close; ++i) {
        char ch = proto[i];
        if (ch == '(' || ch == '[') ++depth; else if (ch == ')' || ch == ']') --depth;
        if (ch == ',' && depth == 0) { out.push_back(cur); cur.clear(); continue; }
        cur += ch;
    }
    if (!cur.empty() || !out.empty()) out.push_back(cur);
    for (auto& t : out) { while (!t.empty() && t.front() == ' ') t.erase(0, 1); while (!t.empty() && t.back() == ' ') t.pop_back(); }
    if (out.size() == 1 && out[0] == "void") out.clear();
    return true;
}

std::map<uint32_t, std::string> HvaFunctions(Model& m, const Ctx& c) {
    std::map<uint32_t, std::string> out;
    if (!m.im) return out;
    std::unordered_set<uint32_t> starts;
    for (auto& f : c.functions) starts.insert(f.begin);
    for (auto& [r, f] : m.fns) starts.insert(r);
    auto add = [&](uint32_t r, const char* kind, uint32_t at, uint32_t regs) {
        if (!m.fns.count(r) || out.count(r)) return;
        char b[64]; snprintf(b, sizeof b, "%s:%llX", kind, (unsigned long long)(c.base + at));
        out[r] = std::string(b) + "[" + RegListOf(regs) + "]";
    };
    auto isVec = [](const std::string& t) {
        return t.find('*') == std::string::npos && (t.rfind("float", 0) == 0 || t.rfind("double", 0) == 0 || t.rfind("__m128", 0) == 0 ||
                                                     t.rfind("const float", 0) == 0 || t.rfind("const double", 0) == 0);
    };
    // dc types a __vectorcall HVA (src/dc Calls.cpp: ParamInfo::hva, Summary::retHva) as `__rm_hvaN __vectorcall`: that C IS the
    // machine interface (clang passes / returns the rows in the same xmm registers), so such a function and its C callers
    // stay C. What is left is what C cannot say: a /GL convention returning a float in xmm1 BESIDE rax (PropagateActionToChildren)
    auto cHva = [&](uint32_t r) { auto it = m.fns.find(r); return it != m.fns.end() && it->second.proto.find("__rm_hva") != std::string::npos; };
    // copied on entry (`movaps xmm8, xmm3`) but only ever handed to a parameter nothing reads: dc's summary says so
    auto unread = [&](uint32_t f, int k) {
        const dc::Summary* sm = m.dec ? m.dec->summary(f, m.dec->maxDepth) : nullptr;
        return sm && sm->known && k < (int)sm->params.size() && sm->params[k].unread;
    };
    dc::OnBigStack([&] {
        Analyzer a(*m.im, starts);
        std::map<uint32_t, std::vector<uint32_t>> callersOf;
        std::map<uint32_t, FnFacts> ff;
        for (auto& [r, f] : m.fns) { ff[r] = a.facts(r); for (uint32_t t : ff[r].direct) callersOf[t].push_back(r); }
        std::set<uint32_t> hva;
        for (auto& [r, f] : m.fns) {
            const FnFacts& x = ff[r];
            // an HVA result fills xmm0, xmm1, ... in order: a lone xmm2 / xmm3 read after a call is something else
            for (auto& s : x.xmmRet)
                if ((s.regs & (1u << 17)) && !cHva(s.callee)) { add(r, "hva-ret-use", s.call, s.regs); add(s.callee, "hva-ret", s.call, s.regs); hva.insert(s.callee); }
            // an xmm register read on entry where the C parameter in that position is not a float / vector: an HVA argument
            // (xmm1-3 after `__m128 a1`) or a float the parameter list lost. Positions 0-3 (fastcall) and 4-5 (vectorcall).
            std::vector<std::string> pt;
            if (!x.xmmIn || !ParamTypes(f.proto, pt)) continue;
            bool variadic = !pt.empty() && pt.back() == "...";
            // as many float / vector parameters as xmm registers read: the list only leaves out one nothing reads (its callers do too)
            if (!variadic && std::count_if(pt.begin(), pt.end(), isVec) >= __builtin_popcount(x.xmmIn)) continue;
            uint32_t bad = 0;
            for (int k = 0; k < 6; ++k)
                if (x.xmmIn & (1u << (16 + k)) && !unread(r, k) && !(variadic && k >= (int)pt.size() - 1) && (k >= (int)pt.size() || !isVec(pt[k]))) bad |= 1u << (16 + k);
            // an HVA argument is consecutive xmm registers right after a vector parameter (XMMatrixMultiply: `__m128 a1`
            // then xmm1-xmm3); a lone mismatch is not one (manifest xmm_in keeps it for the record)
            uint32_t hv = 0;
            for (int j = 0; j < 5 && !hv; ++j) {
                if (j >= (int)pt.size() || !isVec(pt[j]) || !(bad & (1u << (17 + j)))) continue;
                for (int k = j + 1; k < 6 && (bad & (1u << (16 + k))); ++k) hv |= 1u << (16 + k);
            }
            if (hv && !cHva(r)) { add(r, "hva-in", r, hv); hva.insert(r); }
        }
        // a C caller of one passes / takes only what its C prototype says
        for (uint32_t h : hva)
            for (uint32_t cr : callersOf[h]) add(cr, "hva-caller", h, 0);
    });
    return out;
}

static int TypeWidth(const std::string& t);
// The return type of dc's signature line, and its width in bytes (-1 = a struct or unknown).
static std::string RetType(const std::string& proto, int& width) {
    std::string t;
    size_t cc = std::string::npos;
    for (const char* k : { " __fastcall ", " __cdecl ", " __stdcall ", " __vectorcall " })
        if ((cc = proto.find(k)) != std::string::npos) break;
    if (cc != std::string::npos) t = proto.substr(0, cc);
    else { size_t p = proto.find('('); t = p == std::string::npos ? "" : proto.substr(0, p); size_t s = t.find_last_of(" *"); t = s == std::string::npos ? "" : t.substr(0, s + 1); }
    while (!t.empty() && t.back() == ' ') t.pop_back();
    width = TypeWidth(t);
    return t;
}

static int TypeWidth(const std::string& t) {
    int width;
    auto has = [&](const char* w) { return t == w || t.rfind(std::string(w) + " ", 0) == 0 || t.find(std::string(" ") + w) != std::string::npos; };
    if (t.empty()) width = -1;
    else if (t.find('*') != std::string::npos) width = 8;
    else if (t == "void") width = 0;
    else if (has("char") || has("bool") || has("_BYTE") || has("__int8") || has("_BOOL1")) width = 1;
    else if (has("__int16") || has("short") || has("_WORD") || has("_BOOL2")) width = 2;
    else if (has("__int64") || has("double") || has("_QWORD") || has("_BOOL8") || t.find("long long") != std::string::npos) width = 8;
    else if (has("int") || has("float") || has("_DWORD") || has("long") || has("_BOOL4")) width = 4;
    else if (has("__m128") || has("__m128i") || has("__m128d") || has("_OWORD") || has("__int128")) width = 16;
    else width = -1;
    return width;
}

// The parameter types of dc's signature line, as printed ("int", "s_x *", "float"), with their widths.
static std::vector<std::pair<std::string, int>> ParamTypes(const std::string& proto) {
    std::vector<std::pair<std::string, int>> out;
    size_t a = proto.find('(');
    if (a == std::string::npos) return out;
    size_t e = proto.rfind(')');
    std::string s = proto.substr(a + 1, e == std::string::npos || e < a ? std::string::npos : e - a - 1);
    int depth = 0; std::string cur;
    auto flush = [&]() {
        while (!cur.empty() && cur.front() == ' ') cur.erase(0, 1);
        while (!cur.empty() && cur.back() == ' ') cur.pop_back();
        if (cur.empty() || cur == "void" || cur == "...") { cur.clear(); return; }
        size_t k = cur.find_last_of(" *");   // drop the parameter name
        std::string t = k == std::string::npos ? cur : cur.substr(0, k + 1);
        while (!t.empty() && t.back() == ' ') t.pop_back();
        out.push_back({ t, cur.find('(') != std::string::npos ? 8 : TypeWidth(t) });
        cur.clear(); };
    for (char ch : s) {
        if (ch == '(') ++depth; else if (ch == ')') --depth;
        if (ch == ',' && depth == 0) flush(); else cur += ch;
    }
    flush();
    return out;
}

void WriteManifest(Model& m, const Options& o) {
    auto va = [&](uint32_t r) { char b[24]; snprintf(b, sizeof b, "\"0x%llX\"", (unsigned long long)(m.base + r)); return std::string(b); };
    std::string j;
    std::set<uint32_t> all;
    for (auto& [r, f] : m.fns) all.insert(r);
    for (auto& [r, w] : m.excluded) all.insert(r);
    for (uint32_t r : all) {
        auto fi = m.fns.find(r);
        const FnFacts& ff = m.facts[r];
        std::string why = m.excluded.count(r) ? m.excluded[r] : m.leftOut.count(r) ? m.leftOut[r] : "";
        bool emitted = fi != m.fns.end() && why.empty();
        char rb[16]; snprintf(rb, sizeof rb, "\"0x%X\"", r);
        j += std::string("{\"rva\":") + rb;
        j += ",\"va\":" + va(r) + ",\"name\":" + JsonStr(m.fnName.count(r) ? m.fnName[r] : "") +
             ",\"file\":" + (fi != m.fns.end() && emitted ? JsonStr("src/" + m.group[r] + ".c") : std::string("null")) +
             ",\"emitted\":" + (emitted ? "true" : "false");
        if (!why.empty()) j += ",\"why\":" + JsonStr(why);
        j += ",\"probe\":" + std::to_string(ff.probe) + ",\"frame\":" + std::to_string(ff.frame) + ",\"callee_regs\":[";
        std::string regs = RegListOf(ff.calleeRegs);
        for (size_t a = 0, k = 0; a < regs.size(); ++k) { size_t e = regs.find(',', a); if (e == std::string::npos) e = regs.size(); j += (k ? ",\"" : "\"") + regs.substr(a, e - a) + "\""; a = e + 1; }
        j += "]";
        if (!ff.calleeSites.empty()) {
            j += ",\"callee_sites\":[";
            for (size_t k = 0; k < ff.calleeSites.size(); ++k)
                j += std::string(k ? "," : "") + "[" + va(ff.calleeSites[k].call) + "," + va(ff.calleeSites[k].callee) + "," + JsonStr(RegListOf(ff.calleeSites[k].regs)) + "]";
            j += "]";
        }
        j += ",\"opt\":" + (ff.opt.empty() ? std::string("null") : JsonStr(ff.opt));
        j += ",\"lang\":" + JsonStr(!ff.lang.empty() ? ff.lang : m.msvc ? "c++" : "c") + ",\"region_tag\":" + (ff.tag.empty() ? std::string("null") : JsonStr(ff.tag));
        j += std::string(",\"eha\":") + (ff.eha ? "true" : "false") + ",\"gs\":" + (ff.gsCell ? "true" : "false");
        if (ff.gsCell) j += ",\"gs_cookie\":" + va(ff.gsCell) + ",\"gs_check\":" + va(ff.gsCheck);
        if (ff.xmmIn) j += ",\"xmm_in\":" + JsonStr(RegListOf(ff.xmmIn));
        if (m.hvaLeft.count(r)) j += ",\"hva_left\":" + JsonStr(m.hvaLeft[r]);
        if (!ff.xmmRet.empty()) {
            j += ",\"xmm_ret\":[";
            for (size_t k = 0; k < ff.xmmRet.size(); ++k)
                j += std::string(k ? "," : "") + "[" + va(ff.xmmRet[k].call) + "," + va(ff.xmmRet[k].callee) + "," + JsonStr(RegListOf(ff.xmmRet[k].regs)) + "]";
            j += "]";
        }
        if (!ff.helpers.empty()) {   // direct callees nothing else calls: static helpers of this function
            j += ",\"helpers\":[";
            for (size_t k = 0; k < ff.helpers.size(); ++k) j += (k ? "," : "") + va(ff.helpers[k]);
            j += "]";
        }
        if (auto tu = m.tlsUse.find(r); tu != m.tlsUse.end()) {   // --target msvc: the thread-local variables the text uses
            j += ",\"tls\":[";
            for (size_t k = 0; k < tu->second.size(); ++k) j += (k ? "," : "") + JsonStr(tu->second[k]);
            j += "]";
        }
        if (fi != m.fns.end()) {
            int w = -1; std::string t = RetType(fi->second.proto, w);
            j += ",\"ret_type\":" + JsonStr(t) + ",\"ret_width\":" + (w < 0 ? std::string("null") : std::to_string(w));
            // deliberate prototype changes (dc/RetUse.h: the module-wide "is the result read" scan)
            dc::RetUseInfo ru = m.im && dc::VoidUnreadReturns() ? dc::ReturnUse(*m.im, r) : dc::RetUseInfo();
            if (w == 0) {
                j += ",\"ret_void\":true,\"ret_void_reason\":" + std::string(!ru.intRead && !ru.fltRead ? "\"unread_by_callers\"" : "\"no_result_written\"");
            } else {
                j += ",\"ret_void\":false";
                if (w == 4 && ru.intRead && !ru.intWide) j += ",\"ret_narrowed\":\"int\",\"ret_narrowed_from\":\"__int64\",\"ret_narrowed_reason\":\"eax_only_callers\"";
            }
            std::string pn;
            auto pts = ParamTypes(fi->second.proto);
            for (size_t k = 0; k < pts.size(); ++k)
                if (pts[k].second > 0 && pts[k].second < 8 && pts[k].first.find('*') == std::string::npos)
                    pn += std::string(pn.empty() ? "" : ",") + "{\"index\":" + std::to_string(k + 1) + ",\"type\":" + JsonStr(pts[k].first) +
                          ",\"width\":" + std::to_string(pts[k].second) + ",\"reason\":\"body_reads_low_bits\"}";
            if (!pn.empty()) j += ",\"params_narrowed\":[" + pn + "]";
        }
        j += std::string(",\"tail\":") + (ff.tail == 1 ? "\"direct\"" : ff.tail == 2 ? "\"indirect\"" : "null");
        if (ff.tail == 1) j += ",\"tail_to\":" + va(ff.tailTo);
        j += "}\n";
    }
    WriteFile(o.out + "/manifest.jsonl", j);
}

} // namespace emitall
