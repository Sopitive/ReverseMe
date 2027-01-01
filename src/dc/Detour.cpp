#include "dc/Detour.h"
#include <deque>
#include <map>
#include <optional>

namespace dc {
namespace {

struct One {   // one decoded instruction
    cs_insn* p = nullptr;
    One(csh cs, const Image& im, uint32_t rva) {
        if (im.valid(rva, 1)) if (cs_disasm(cs, im.ptr(rva), std::min<size_t>(16, im.img.size() - rva), im.base + rva, 1, &p) != 1) p = nullptr;
    }
    ~One() { if (p) cs_free(p, 1); }
    One(const One&) = delete; One& operator=(const One&) = delete;
    const cs_x86& x() const { return p->detail->x86; }
};

int Gpr(unsigned r, int* size = nullptr) {   // 0-15 as encoded, -1: none
    static const x86_reg q[16] = { X86_REG_RAX, X86_REG_RCX, X86_REG_RDX, X86_REG_RBX, X86_REG_RSP, X86_REG_RBP, X86_REG_RSI, X86_REG_RDI,
                                   X86_REG_R8, X86_REG_R9, X86_REG_R10, X86_REG_R11, X86_REG_R12, X86_REG_R13, X86_REG_R14, X86_REG_R15 };
    static const x86_reg d[16] = { X86_REG_EAX, X86_REG_ECX, X86_REG_EDX, X86_REG_EBX, X86_REG_ESP, X86_REG_EBP, X86_REG_ESI, X86_REG_EDI,
                                   X86_REG_R8D, X86_REG_R9D, X86_REG_R10D, X86_REG_R11D, X86_REG_R12D, X86_REG_R13D, X86_REG_R14D, X86_REG_R15D };
    static const x86_reg w[16] = { X86_REG_AX, X86_REG_CX, X86_REG_DX, X86_REG_BX, X86_REG_SP, X86_REG_BP, X86_REG_SI, X86_REG_DI,
                                   X86_REG_R8W, X86_REG_R9W, X86_REG_R10W, X86_REG_R11W, X86_REG_R12W, X86_REG_R13W, X86_REG_R14W, X86_REG_R15W };
    static const x86_reg b[16] = { X86_REG_AL, X86_REG_CL, X86_REG_DL, X86_REG_BL, X86_REG_SPL, X86_REG_BPL, X86_REG_SIL, X86_REG_DIL,
                                   X86_REG_R8B, X86_REG_R9B, X86_REG_R10B, X86_REG_R11B, X86_REG_R12B, X86_REG_R13B, X86_REG_R14B, X86_REG_R15B };
    for (int i = 0; i < 16; ++i) {
        const int s = r == q[i] ? 8 : r == d[i] ? 4 : r == w[i] ? 2 : r == b[i] ? 1 : 0;
        if (s) { if (size) *size = s; return i; }
    }
    if (size) *size = 1;
    return r == X86_REG_AH ? 0 : r == X86_REG_CH ? 1 : r == X86_REG_DH ? 2 : r == X86_REG_BH ? 3 : -1;
}

// What is known of the registers and of the stack after a few instructions.
struct Known {
    std::optional<uint64_t> r[16];
    std::map<int64_t, uint32_t> st;   // dword at rsp-at-the-start + key
    int64_t sp = 0;
    bool ok = true;
    void put(int64_t at, std::optional<uint64_t> v, int n) {
        for (int i = 0; i < n; i += 4) if (v) st[at + i] = (uint32_t)(*v >> (8 * i)); else st.erase(at + i);
    }
    std::optional<uint64_t> get(int64_t at) const {
        auto a = st.find(at), b = st.find(at + 4);
        if (a == st.end() || b == st.end()) return std::nullopt;
        return a->second | (uint64_t)b->second << 32;
    }
    std::optional<uint64_t> val(const cs_x86_op& o) const {
        if (o.type == X86_OP_IMM) return (uint64_t)o.imm;
        int s, g = o.type == X86_OP_REG ? Gpr(o.reg, &s) : -1;
        if (g >= 0 && s >= 4 && r[g]) return s == 8 ? *r[g] : (uint32_t)*r[g];
        if (o.type == X86_OP_MEM && o.size == 8) if (auto a = slot(o)) return get(*a);
        return std::nullopt;
    }
    std::optional<int64_t> slot(const cs_x86_op& o) const {
        if (o.mem.base != X86_REG_RSP || o.mem.index != X86_REG_INVALID || o.mem.segment != X86_REG_INVALID) return std::nullopt;
        return sp + o.mem.disp;
    }
    void set(const cs_x86_op& o, std::optional<uint64_t> v) {
        if (o.type == X86_OP_REG) {
            int s, g = Gpr(o.reg, &s); if (g < 0) return;
            if (g == 4) { ok = false; return; }
            r[g] = s == 8 ? v : s == 4 && v ? std::optional<uint64_t>((uint32_t)*v) : std::nullopt;
        } else if (o.type == X86_OP_MEM) {
            if (auto a = slot(o)) { if (o.size == 4 || o.size == 8) put(*a, v, o.size); else st.clear(); }
        }
    }
    void step(const cs_insn* p) {
        const cs_x86& x = p->detail->x86; const cs_x86_op* o = x.operands;
        switch (p->id) {
        case X86_INS_NOP: case X86_INS_CMP: case X86_INS_TEST: case X86_INS_PUSHFQ: case X86_INS_POPFQ:
            if (p->id == X86_INS_PUSHFQ) { sp -= 8; put(sp, std::nullopt, 8); } else if (p->id == X86_INS_POPFQ) sp += 8;
            return;
        case X86_INS_PUSH: { auto v = val(o[0]); sp -= 8; put(sp, v, 8); return; }
        case X86_INS_POP: { auto v = get(sp); sp += 8; set(o[0], v); return; }
        case X86_INS_MOV: case X86_INS_MOVABS: set(o[0], val(o[1])); return;
        case X86_INS_XCHG: { auto a = val(o[0]), b = val(o[1]); set(o[0], b); set(o[1], a); return; }
        case X86_INS_LEA:
            if (o[1].mem.base == X86_REG_RSP && Gpr(o[0].reg) == 4 && o[1].mem.index == X86_REG_INVALID) { sp += o[1].mem.disp; return; }
            set(o[0], o[1].mem.base == X86_REG_RIP ? std::optional<uint64_t>(p->address + p->size + o[1].mem.disp) : std::nullopt); return;
        case X86_INS_ADD: case X86_INS_SUB:
            if (o[0].type == X86_OP_REG && o[0].reg == X86_REG_RSP && o[1].type == X86_OP_IMM) { sp += p->id == X86_INS_ADD ? o[1].imm : -o[1].imm; return; }
            break;
        default: break;
        }
        if (p->id == X86_INS_CALL || p->id == X86_INS_SYSCALL) { ok = false; return; }
        for (int i = 0; i < x.op_count; ++i) if (o[i].access & CS_AC_WRITE) set(o[i], std::nullopt);
        for (int i = 0; i < p->detail->regs_write_count; ++i) { int g = Gpr(p->detail->regs_write[i]); if (g == 4) ok = false; else if (g >= 0) r[g].reset(); }
    }
};

bool Jcc(unsigned id) { return id >= X86_INS_JAE && id <= X86_INS_JS && id != X86_INS_JMP; }
bool Stops(unsigned id) { return id == X86_INS_INT3 || id == X86_INS_UD2 || id == X86_INS_HLT; }

// All code reachable from `to` without going into a function with unwind data; false when that is no small closed piece.
bool Walk(csh cs, const Image& im, uint32_t to, const std::function<bool(uint32_t)>& inside, Detour& d) {
    constexpr size_t kMost = 600;
    std::map<uint32_t, uint32_t> seen;   // rva -> size
    std::deque<uint32_t> work{ to };
    d.to = to; d.back = 0; d.code.clear(); d.rets.clear();
    auto go = [&](uint64_t va) {
        const uint32_t r = im.vaToRva(va);
        if (r == 0xFFFFFFFFu || !im.isExec(r)) return;
        if (inside(r)) { if (!d.back) d.back = r; }
        else if (!im.pdataAt(r)) work.push_back(r);
    };
    while (!work.empty()) {
        uint32_t a = work.front(); work.pop_front();
        std::vector<uint32_t> run;
        while (!seen.count(a)) {
            if (im.pdataAt(a) || !im.isExec(a) || inside(a)) return false;   // runs on into a function
            One in(cs, im, a); if (!in.p || seen.size() >= kMost) return false;
            seen[a] = in.p->size; run.push_back(a);
            const unsigned id = in.p->id; const uint32_t next = a + in.p->size;
            if (Stops(id)) break;
            if (id == X86_INS_JMP || id == X86_INS_RET) {
                const uint32_t from = run[run.size() > 12 ? run.size() - 12 : 0];
                if (uint64_t t = ConstTarget(cs, im, from, a)) go(t);
                else if (id == X86_INS_RET) d.rets.push_back(a);
                break;
            }
            if ((Jcc(id) || id == X86_INS_JRCXZ || id == X86_INS_JECXZ) && in.x().operands[0].type == X86_OP_IMM) go((uint64_t)in.x().operands[0].imm);
            a = next;
        }
    }
    for (auto& s : seen) {
        if (!d.code.empty() && d.code.back().second == s.first) d.code.back().second = s.first + s.second;
        else d.code.push_back({ s.first, s.first + s.second });
    }
    return true;
}

} // namespace

uint64_t ConstTarget(csh cs, const Image& im, uint32_t from, uint32_t at) {
    One j(cs, im, at); if (!j.p) return 0;
    auto place = [&](uint64_t t) -> uint64_t { return t > 0xFFFF && t < 0x800000000000ull ? t : 0; };
    if (j.p->id == X86_INS_JMP) {
        const cs_x86_op& o = j.x().operands[0];
        if (o.type == X86_OP_IMM) return (uint64_t)o.imm;
        if (o.type == X86_OP_MEM) {   // the address stands in the code, mostly right after the jump
            if (o.mem.base != X86_REG_RIP || o.mem.index != X86_REG_INVALID) return 0;
            const uint32_t slot = im.vaToRva(im.base + at + j.p->size + o.mem.disp);
            if (slot == 0xFFFFFFFFu || !im.valid(slot, 8) || !im.isExec(slot) || im.iat.count(slot)) return 0;
            return place(im.u64(slot));
        }
    } else if (j.p->id != X86_INS_RET || j.x().op_count) return 0;
    Known k;
    for (uint32_t a = from; a < at;) {
        One in(cs, im, a); if (!in.p) return 0;
        k.step(in.p); if (!k.ok) { k = Known(); }
        a += in.p->size; if (a > at) return 0;
    }
    auto v = j.p->id == X86_INS_RET ? k.get(k.sp) : k.val(j.x().operands[0]);
    return v ? place(*v) : 0;
}

bool FindDetour(csh cs, const Image& im, uint32_t to, const std::function<bool(uint32_t)>& inside, Detour& d) {
    if (!im.isExec(to) || im.pdataAt(to) || inside(to)) return false;
    return Walk(cs, im, to, inside, d) && d.back;
}

bool FindCalledDetour(csh cs, const Image& im, uint32_t to, Detour& d) {
    if (!im.isExec(to) || im.pdataAt(to) || im.exports.count(to)) return false;
    // does it use a register that is the caller's (rbx, rbp, rsi, rdi, r12-r15) without having set it?
    uint32_t a = to, wrote = 1u << 4; bool uses = false;
    for (int n = 0; n < 24 && !uses; ++n) {
        One in(cs, im, a); if (!in.p) return false;
        const unsigned id = in.p->id; const cs_x86& x = in.x();
        if (id == X86_INS_JMP || id == X86_INS_RET || id == X86_INS_CALL || Jcc(id) || Stops(id)) break;
        const bool zero = (id == X86_INS_XOR || id == X86_INS_SUB) && x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[1].type == X86_OP_REG && x.operands[0].reg == x.operands[1].reg;
        auto read = [&](unsigned r) { const int g = Gpr(r); if (g >= 0 && (0xF0E8u >> g & 1) && !(wrote >> g & 1)) uses = true; };
        // a save (`push rbx`, `mov [rsp+8], rbx`) is a function of its own beginning
        const bool save = id == X86_INS_PUSH || (id == X86_INS_MOV && x.operands[0].type == X86_OP_MEM && x.operands[0].mem.base == X86_REG_RSP);
        if (save) { const cs_x86_op& o = x.operands[id == X86_INS_PUSH ? 0 : 1]; const int g = o.type == X86_OP_REG ? Gpr(o.reg) : -1; if (g >= 0 && (0xF0E8u >> g & 1)) return false; }
        for (int i = 0; i < x.op_count && !zero; ++i) {
            const cs_x86_op& o = x.operands[i];
            if (o.type == X86_OP_MEM) { read(o.mem.base); read(o.mem.index); }
            else if (o.type == X86_OP_REG && (o.access & CS_AC_READ)) read(o.reg);
        }
        for (int i = 0; i < x.op_count; ++i) if (x.operands[i].type == X86_OP_REG && (x.operands[i].access & CS_AC_WRITE)) { const int g = Gpr(x.operands[i].reg); if (g >= 0) wrote |= 1u << g; }
        a += in.p->size;
    }
    if (!uses) return false;
    d.call = true;
    return Walk(cs, im, to, [](uint32_t) { return false; }, d) && !d.rets.empty();
}

uint32_t HookedOwner(csh cs, const Image& im, uint32_t rva, uint32_t* hook) {
    const RuntimeFn* p = im.pdataAt(rva);
    if (!p || p->begin != p->root || rva <= p->root || rva - p->root > 32) return 0;
    uint32_t from = p->root, a = from;
    for (int n = 0; n < 6 && a < rva; ++n) {   // the jump may need a few instructions (`mov rax, X; jmp rax`)
        One in(cs, im, a); if (!in.p) return 0;
        if (in.p->id == X86_INS_JMP || in.p->id == X86_INS_RET) {
            const uint64_t t = ConstTarget(cs, im, from, a); const uint32_t r = im.vaToRva(t);
            if (!t || a + in.p->size > rva || (r != 0xFFFFFFFFu && im.ownerOf(r) == p->root)) return 0;
            if (hook) *hook = r;
            return p->root;
        }
        // only what makes the jump may stand before it: `xor ecx, ecx; jmp f` is a function of its own
        switch (in.p->id) { case X86_INS_MOV: case X86_INS_MOVABS: case X86_INS_PUSH: case X86_INS_XCHG: case X86_INS_NOP: case X86_INS_ENDBR64: break; default: return 0; }
        a += in.p->size;
    }
    return 0;
}

} // namespace dc
