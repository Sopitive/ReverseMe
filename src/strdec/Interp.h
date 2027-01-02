#pragma once
// strdec/Interp.h -- follows constants through one function, without an emulator. Each block runs once, along the first path
// that reaches it, with everything unknown that the function did not compute itself. Registers and memory hold either known
// bytes or "symbol + offset" (the stack pointer, a pointer argument, a call's result), so text put together on the stack or
// behind a pointer is seen with its exact place. Backtracking uses an undo log, so a big function costs no state copies.
#include "Program.h"
#include "Text.h"
#include <functional>
#include <unordered_map>

namespace strdec {

struct Val { uint32_t sym = 0; uint64_t v = 0; uint8_t known = 0;       // sym 0: value with a mask of known bytes; else symbol + v
    bool full() const { return sym == 0 && known == 0xFF; }
    static Val C(uint64_t x) { return { 0, x, 0xFF }; } };
struct Vec { uint8_t b[32] = {}; uint32_t known = 0; };
struct Key { uint32_t sym; uint64_t off; bool operator==(const Key& o) const { return sym == o.sym && off == o.off; } bool operator<(const Key& o) const { return sym != o.sym ? sym < o.sym : off < o.off; } };
struct KeyHash { size_t operator()(const Key& k) const { return (size_t)((k.off + k.sym * 0x9E3779B97F4A7C15ull) * 0xD6E8FEB86659FD93ull >> 7); } };
struct Cell { uint8_t b = 0; bool known = false; uint8_t idx = 0; bool over = false, stale = false; uint32_t tag = 0, site = 0, look = 0; };   // tag: byte idx of a stored symbolic value; over: replaced other text; look: written before this scan; stale: a callee had its address

static const uint32_t kStackSym = 1;
static const uint64_t kEntryOff = 0x100000008ull;      // rsp at entry, as an offset: 8 modulo 16, like the real one

struct Built { uint32_t first = 0, last = 0; uint32_t sym = 0; uint64_t off = 0; Run run; };   // first / last: instructions that wrote it
struct CallState {                                     // what is known at one call
    uint32_t site = 0, target = 0; Val r[16]; std::vector<std::pair<Key, uint8_t>> mem; bool capped = false;
};

// Text that lay at this place plainly before, with its bytes in another order (byte swapping): nothing was hidden.
inline bool Rearranged(const Program& P, uint64_t va, const Run& r) {
    uint64_t a = va - P.base; if (!P.inImage(va) || !P.has(a, r.bytes)) return false;
    int h[256] = {}, diff = 0; for (uint32_t i = 0; i < r.bytes; ++i) ++h[P.img[a + i]];
    for (char c : r.text) --h[(uint8_t)c]; if (r.wide) h[0] -= (int)r.text.size();
    for (int v : h) diff += v < 0 ? -v : v;
    return diff <= 4 && diff * 2 <= (int)r.bytes;
}

class Interp {
public:
    const Program& P; size_t minLen;
    std::vector<Built> built;
    std::function<bool(uint32_t site, uint32_t target)> wantCall;      // capture the state at this call?
    std::vector<CallState> calls;
    bool tooBig = false; size_t overLimit = 0;        // calls whose state was not kept: too many, or too much memory

    Interp(const Program& p, size_t m) : P(p), minLen(m) {}

    void run(Dec& d, const Func& f) {
        built.clear(); calls.clear(); mem_.clear(); undo_.clear(); dirty_.clear(); syms_.assign(1, Val{}); next_ = 2; tooBig = false; overLimit = held_ = 0;
        if (!P.decode(d, f, ins_, kMaxIns)) { tooBig = true; return; }
        if (ins_.empty()) return;
        size_t n = ins_.size(); std::vector<char> lead(n, 0), seen(n, 0); lead[0] = 1;
        for (size_t i = 0; i < n; ++i) { auto& x = ins_[i]; if (x.target && x.id != X86_INS_CALL) { int t = at(x.target); if (t >= 0) lead[t] = 1; } if (i + 1 < n && (IsJcc(x.id) || EndsFlow(x.id))) lead[i + 1] = 1; }
        for (auto& v : R) v = fresh(); for (auto& v : X) v = Vec{};
        R[4] = { kStackSym, kEntryOff, 0 };
        struct Pend { int at; size_t mark; bool doubt; Val r[16]; Vec x[32]; };
        std::vector<Pend> st; Val br[16]; bool haveBase = false;
        auto push = [&](int i, bool doubt) { if (i < 0 || seen[i] || st.size() > 4096) return; st.emplace_back(); auto& p = st.back(); p.at = i; p.doubt = doubt; p.mark = undo_.size(); std::copy(R, R + 16, p.r); std::copy(X, X + 32, p.x); };
        push(0, false); size_t orphan = 0;
        for (;;) {
            if (st.empty()) {   // code reached only through a jump table or a handler: start it with the frame, nothing else
                while (orphan < n && !(lead[orphan] && !seen[orphan])) ++orphan;
                if (orphan >= n) break;
                rewind(0); for (auto& v : R) v = fresh(); for (auto& v : X) v = Vec{};
                if (haveBase) { R[4] = br[4]; R[5] = br[5]; } else R[4] = { kStackSym, kEntryOff - 0x1000, 0 };
                push((int)orphan, false);
            }
            { auto& p = st.back(); rewind(p.mark); std::copy(p.r, p.r + 16, R); std::copy(p.x, p.x + 32, X); }
            int i = st.back().at; bool doubt = st.back().doubt; st.pop_back(); flags_.known = false; if (seen[i]) continue;
            for (;;) {
                if (seen[i]) { if (!doubt) { replay(i); scan(); } break; }   // a way the values rule out, back on the main path: nothing new
                seen[i] = 1; auto& x = ins_[i];
                int nx = i + 1 < (int)n && ins_[i + 1].rva == x.end() ? i + 1 : -1;
                if (x.id == X86_INS_CALL) { doCall(x, nx >= 0 ? &ins_[nx] : nullptr); doubt = false; }
                else if (x.id == X86_INS_JMP) {
                    int t = x.target ? at(x.target) : -1;
                    if (t < 0) { scan(); if (x.target) capture(x, x.target); else if (!haveBase) { haveBase = true; std::copy(R, R + 16, br); } break; }
                    i = t; continue;
                } else if (EndsFlow(x.id)) { scan(); break; }
                else if (IsJcc(x.id)) {   // values known: the real way first, the other one later and with doubt
                    int c = decide(x.id), t = x.target ? at(x.target) : -1;
                    if (c == 1 && t >= 0) { push(nx, true); i = t; continue; }
                    if (c < 0) doubt = false;
                    push(t, c == 0);
                }
                else step(x);
                if (nx < 0) { scan(); break; }
                i = nx;
            }
        }
        tidy();
    }

private:
    static constexpr size_t kMaxIns = 120000;
    struct Flags { bool known = false, test = false; uint64_t a = 0, b = 0; int w = 8; } flags_;
    // 1 = the branch is taken, 0 = not taken, -1 = the values are not known
    int decide(unsigned id) const {
        if (!flags_.known) return -1;
        int sh = 64 - flags_.w * 8; uint64_t a = flags_.a << sh, b = flags_.b << sh; if (flags_.test) { a &= b; b = 0; } int64_t sa = (int64_t)a, sb = (int64_t)b;
        switch (id) { case X86_INS_JE: return a == b; case X86_INS_JNE: return a != b; case X86_INS_JA: return a > b; case X86_INS_JAE: return a >= b; case X86_INS_JB: return a < b; case X86_INS_JBE: return a <= b;
            case X86_INS_JG: return sa > sb; case X86_INS_JGE: return sa >= sb; case X86_INS_JL: return sa < sb; case X86_INS_JLE: return sa <= sb; default: return -1; }
    }
    void note(const Ins& x) {
        switch (x.id) {
        case X86_INS_CMP: case X86_INS_TEST: { flags_.known = false; if (x.n != 2) return; int w = x.op[0].size; if (w > 8) return; Val a = get(x, x.op[0], w), b = get(x, x.op[1], w);
            if (a.sym || b.sym || a.known != 0xFF || b.known != 0xFF) return; flags_ = { true, x.id == X86_INS_TEST, a.v, b.v, w }; return; }
        case X86_INS_MOV: case X86_INS_MOVABS: case X86_INS_LEA: case X86_INS_MOVZX: case X86_INS_MOVUPS: case X86_INS_MOVAPS: case X86_INS_MOVDQA: case X86_INS_MOVDQU: case X86_INS_PUSH: case X86_INS_POP: case X86_INS_NOP: return;
        default: flags_.known = false; }
    }
    Val R[16]; Vec X[32];
    std::unordered_map<Key, Cell, KeyHash> mem_;
    struct Undo { Key k; Cell c; bool had; };
    size_t held_ = 0; std::vector<Undo> undo_; std::vector<Key> dirty_; std::vector<Val> syms_; uint32_t next_ = 2, look_ = 1;
    std::vector<Ins> ins_;

    Val fresh() { return { next_++, 0, 0 }; }
    int at(uint32_t rva) const { auto it = std::lower_bound(ins_.begin(), ins_.end(), rva, [](const Ins& a, uint32_t r) { return a.rva < r; }); return it != ins_.end() && it->rva == rva ? (int)(it - ins_.begin()) : -1; }
    void rewind(size_t m) { while (undo_.size() > m) { auto& u = undo_.back(); if (u.had) mem_[u.k] = u.c; else mem_.erase(u.k); undo_.pop_back(); } dirty_.clear(); }

    // ---- memory
    void put(Key k, const Cell& c) {
        auto it = mem_.find(k); bool over = false;
        if (it != mem_.end() && it->second.known && it->second.b && !(c.known && c.b == it->second.b)) {   // text is being replaced: look at it first
            if (it->second.look == look_ && Printable(it->second.b)) { scan(); it = mem_.find(k); }
            over = true;
        }
        undo_.push_back({ k, it == mem_.end() ? Cell{} : it->second, it != mem_.end() });
        Cell n = c; n.look = look_; n.over = over;
        if (it == mem_.end()) mem_.emplace(k, n); else it->second = n;
        if (c.known) dirty_.push_back(k);
    }
    bool getByte(Key k, uint8_t& b) const {
        auto it = mem_.find(k); if (it != mem_.end()) { b = it->second.b; return it->second.known && !it->second.stale; }
        if (k.sym == 0 && P.inImage(k.off)) { b = P.img[k.off - P.base]; return true; }
        return false;
    }
    void storeVal(Key k, const Val& v, int w, uint32_t site) {
        uint32_t tag = 0; if (v.sym && w == 8) { tag = (uint32_t)syms_.size(); syms_.push_back(v); }
        for (int i = 0; i < w; ++i) { Cell c; c.site = site; if (!v.sym) { c.known = v.known >> i & 1; c.b = c.known ? (uint8_t)(v.v >> (i * 8)) : 0; } c.tag = tag; c.idx = (uint8_t)i; put({ k.sym, k.off + i }, c); }
    }
    Val loadVal(Key k, int w, uint32_t site) {
        auto it = mem_.find(k);
        if (w == 8 && it != mem_.end() && it->second.tag) {
            uint32_t t = it->second.tag; bool ok = true;
            for (int i = 0; i < 8 && ok; ++i) { auto q = mem_.find({ k.sym, k.off + i }); ok = q != mem_.end() && q->second.tag == t && q->second.idx == i; }
            if (ok) return syms_[t];
        }
        Val r{ 0, 0, 0 };
        for (int i = 0; i < w; ++i) { uint8_t b; if (getByte({ k.sym, k.off + i }, b)) { r.v |= (uint64_t)b << (i * 8); r.known |= (uint8_t)(1u << i); } }
        if (w == 8 && !r.known) { r = fresh(); if (it == mem_.end()) storeVal(k, r, 8, site); return r; }   // the same unknown pointer when it is read again
        for (int i = w; i < 8; ++i) r.known |= (uint8_t)(1u << i);
        return r;
    }
    bool addr(const Ins& x, const cs_x86_op& o, Key& k) const {
        if (o.mem.segment == X86_REG_FS || o.mem.segment == X86_REG_GS) return false;
        uint32_t sym = 0; uint64_t a = (uint64_t)o.mem.disp;
        if (o.mem.base == X86_REG_RIP) { k = { 0, P.base + x.end() + a }; return true; }
        if (o.mem.base != X86_REG_INVALID) { Reg b = RegOf(o.mem.base); if (b.no < 0 || b.w != 8) return false; const Val& v = R[b.no]; if (!v.sym && !v.full()) return false; sym = v.sym; a += v.v; }
        if (o.mem.index != X86_REG_INVALID) {
            Reg b = RegOf(o.mem.index); if (b.no < 0 || b.w != 8) return false; const Val& v = R[b.no];
            if (v.sym) { if (sym || o.mem.scale != 1) return false; sym = v.sym; a += v.v; } else if (v.full()) a += v.v * (uint64_t)o.mem.scale; else return false;
        }
        k = { sym, a }; return true;
    }

    // ---- operands
    Val get(const Ins& x, const cs_x86_op& o, int w) {
        if (o.type == X86_OP_IMM) return Val::C((uint64_t)o.imm);
        if (o.type == X86_OP_MEM) { Key k; if (addr(x, o, k)) return loadVal(k, w, x.rva); return w == 8 ? fresh() : hide(w); }
        Reg r = RegOf(o.reg); if (r.no < 0) return Val{}; Val v = R[r.no];
        if (r.w == 8) return v;
        if (v.sym) return hide(r.w);
        if (r.high) { v.v >>= 8; v.known >>= 1; }
        uint64_t m = (1ull << (r.w * 8)) - 1; v.v &= m; v.known = (uint8_t)((v.known & ((1u << r.w) - 1)) | (0xFFu << r.w)); return v;
    }
    static Val hide(int w) { return { 0, 0, (uint8_t)(w >= 8 ? 0 : 0xFFu << w) }; }
    void set(const Ins& x, const cs_x86_op& o, Val v, int w) {
        if (o.type == X86_OP_MEM) { Key k; if (addr(x, o, k)) storeVal(k, v, w, x.rva); return; }
        Reg r = RegOf(o.reg); if (r.no < 0) return; Val& d = R[r.no];
        if (r.w == 8) { d = v; return; }
        if (v.sym) v = hide(r.w);
        uint64_t m = (1ull << (r.w * 8)) - 1; uint8_t km = (uint8_t)((1u << r.w) - 1);
        if (r.w == 4) { d = { 0, v.v & m, (uint8_t)((v.known & km) | 0xF0) }; return; }
        int sh = r.high ? 1 : 0; if (d.sym) d = Val{ 0, 0, 0 };
        d.v = (d.v & ~(m << (sh * 8))) | (v.v & m) << (sh * 8); d.known = (uint8_t)((d.known & ~(km << sh)) | (v.known & km) << sh);
        if (d.known != 0xFF) { uint64_t keep = 0; for (int i = 0; i < 8; ++i) if (d.known >> i & 1) keep |= 0xFFull << (i * 8); d.v &= keep; }
    }
    void clobber(const Ins& x) {
        for (int i = 0; i < 16; ++i) if ((x.gprW >> i & 1) && i != 4) R[i] = fresh();
        for (int i = 0; i < 32; ++i) if (x.xmmW >> i & 1) X[i] = Vec{};
        for (int i = 0; i < x.n; ++i) if (x.op[i].type == X86_OP_MEM && (x.op[i].access & CS_AC_WRITE)) { Key k; if (addr(x, x.op[i], k)) for (int j = 0; j < x.op[i].size && j < 64; ++j) { Cell c; c.site = x.rva; put({ k.sym, k.off + j }, c); } }
    }

    // ---- vectors
    Vec getv(const Ins& x, const cs_x86_op& o, int w) {
        Vec r; 
        if (o.type == X86_OP_MEM) { Key k; if (addr(x, o, k)) for (int i = 0; i < w && i < 32; ++i) { uint8_t b; if (getByte({ k.sym, k.off + i }, b)) { r.b[i] = b; r.known |= 1u << i; } } return r; }
        if (o.type == X86_OP_REG) { int v = VecOf(o.reg); if (v >= 0) return X[v]; Val g = get(x, o, 8); if (!g.sym) for (int i = 0; i < 8; ++i) if (g.known >> i & 1) { r.b[i] = (uint8_t)(g.v >> (i * 8)); r.known |= 1u << i; } }
        return r;
    }
    void setv(const Ins& x, const cs_x86_op& o, const Vec& v, int w) {
        if (o.type == X86_OP_MEM) { Key k; if (addr(x, o, k)) for (int i = 0; i < w && i < 32; ++i) { Cell c; c.site = x.rva; c.known = v.known >> i & 1; c.b = c.known ? v.b[i] : 0; put({ k.sym, k.off + i }, c); } return; }
        int d = VecOf(o.reg);
        if (d < 0) { Val g{ 0, 0, 0 }; int rw = RegOf(o.reg).w; for (int i = 0; i < 8; ++i) if (i >= w || (v.known >> i & 1)) { g.known |= (uint8_t)(1u << i); if (i < w) g.v |= (uint64_t)v.b[i] << (i * 8); } set(x, o, g, rw); return; }
        uint32_t m = w >= 32 ? 0xFFFFFFFFu : (1u << w) - 1; Vec r = X[d];
        for (int i = 0; i < w && i < 32; ++i) r.b[i] = v.b[i]; r.known = (r.known & ~m) | (v.known & m);
        if (x.vex) { for (int i = w; i < 32; ++i) r.b[i] = 0; r.known |= ~m; }
        X[d] = r;
    }
    static uint32_t laneMask(int w) { return w >= 32 ? 0xFFFFFFFFu : (1u << w) - 1; }
    template <class F> static Vec lanes(const Vec& a, const Vec& b, int total, int w, F f) {
        Vec r; for (int i = 0; i + w <= total; i += w) { uint32_t m = laneMask(w) << i; if ((a.known & m) != m || (b.known & m) != m) continue; uint64_t p = 0, q = 0; memcpy(&p, a.b + i, w); memcpy(&q, b.b + i, w); p = f(p, q); memcpy(r.b + i, &p, w); r.known |= m; } return r;
    }
    template <class F> static Vec pick(int total, F f) { Vec r; for (int i = 0; i < total; ++i) { uint8_t b = 0; if (f(i, b)) { r.b[i] = b; r.known |= 1u << i; } } return r; }   // byte i of the result
    static bool byteOf(const Vec& v, int i, uint8_t& b) { b = v.b[i]; return v.known >> i & 1; }

    bool vector(const Ins& x) {
        if (x.n < 1) return false;
        const auto& D = x.op[0]; const auto& S = x.op[x.n > 1 ? x.n - 1 : 0];
        auto width = [&] { int w = 16; for (int i = 0; i < x.n; ++i) if (x.op[i].type == X86_OP_REG && x.op[i].reg >= X86_REG_YMM0 && x.op[i].reg <= X86_REG_YMM31) w = 32; return w; };
        auto mmx = [&] { for (int i = 0; i < x.n; ++i) if (x.op[i].type == X86_OP_REG && ((x.op[i].reg >= X86_REG_MM0 && x.op[i].reg <= X86_REG_MM7) || (x.op[i].reg >= X86_REG_ZMM0 && x.op[i].reg <= X86_REG_ZMM31))) return true; return false; };
        auto moveN = [&](int w, bool zeroUp) { Vec v = getv(x, S, w); if (zeroUp && D.type == X86_OP_REG && VecOf(D.reg) >= 0) { for (int i = w; i < 16; ++i) { v.b[i] = 0; } v.known = (v.known & laneMask(w)) | (0xFFFFu & ~laneMask(w)); setv(x, D, v, 16); } else setv(x, D, v, w); return true; };
        auto bin = [&](int w, auto f) { int t = width(); const auto& A = x.n > 2 ? x.op[1] : D; setv(x, D, lanes(getv(x, A, t), getv(x, S, t), t, w, f), t); return true; };
        auto same = [&] { const auto& A = x.n > 2 ? x.op[1] : D; return S.type == X86_OP_REG && A.type == X86_OP_REG && S.reg == A.reg; };
        auto shift = [&](int w, bool left) { if (S.type != X86_OP_IMM) return false; int t = width(); unsigned c = (unsigned)S.imm & 255; Vec a = getv(x, x.n > 2 ? x.op[1] : D, t);
            setv(x, D, lanes(a, a, t, w, [&](uint64_t p, uint64_t) { return c >= (unsigned)w * 8 ? 0 : left ? p << c : p >> c; }), t); return true; };
        auto unpack = [&](int w, bool hi) { int t = width(); Vec a = getv(x, x.n > 2 ? x.op[1] : D, t), b = getv(x, S, t);
            setv(x, D, pick(t, [&](int i, uint8_t& o) { int lane = i & 16, j = i & 15, e = j / (2 * w), in = j % (2 * w); int s = lane + (hi ? 8 : 0) + e * w + in % w; return byteOf(in < w ? a : b, s, o); }), t); return true; };
        if (mmx()) return false;
        switch (x.id) {
        case X86_INS_MOVAPS: case X86_INS_MOVUPS: case X86_INS_MOVAPD: case X86_INS_MOVUPD: case X86_INS_MOVDQA: case X86_INS_MOVDQU: case X86_INS_LDDQU: case X86_INS_MOVNTDQ: case X86_INS_MOVNTPS:
        case X86_INS_VMOVAPS: case X86_INS_VMOVUPS: case X86_INS_VMOVAPD: case X86_INS_VMOVUPD: case X86_INS_VMOVDQA: case X86_INS_VMOVDQU: case X86_INS_VLDDQU:
            if (x.n != 2) return false; setv(x, D, getv(x, S, width()), width()); return true;
        case X86_INS_MOVQ: case X86_INS_VMOVQ: return x.n == 2 && moveN(8, true);
        case X86_INS_MOVD: case X86_INS_VMOVD: return x.n == 2 && moveN(4, true);
        case X86_INS_MOVSS: case X86_INS_VMOVSS: return x.n == 2 && moveN(4, S.type == X86_OP_MEM);
        case X86_INS_MOVSD: case X86_INS_VMOVSD: return x.n == 2 && (D.type == X86_OP_REG || S.type == X86_OP_REG) && moveN(8, S.type == X86_OP_MEM);
        case X86_INS_MOVLPS: case X86_INS_MOVLPD: return x.n == 2 && moveN(8, false);
        case X86_INS_MOVHPS: case X86_INS_MOVHPD: { if (x.n != 2) return false;
            if (D.type == X86_OP_MEM) { Vec v = getv(x, S, 16), h; memcpy(h.b, v.b + 8, 8); h.known = v.known >> 8 & 0xFF; setv(x, D, h, 8); return true; }
            Vec v = getv(x, D, 16), h = getv(x, S, 8); memcpy(v.b + 8, h.b, 8); v.known = (v.known & 0xFF) | (h.known & 0xFF) << 8; setv(x, D, v, 16); return true; }
        case X86_INS_MOVLHPS: { Vec v = getv(x, D, 16), h = getv(x, S, 16); memcpy(v.b + 8, h.b, 8); v.known = (v.known & 0xFF) | (h.known & 0xFF) << 8; setv(x, D, v, 16); return true; }
        case X86_INS_PXOR: case X86_INS_XORPS: case X86_INS_XORPD: case X86_INS_VPXOR: case X86_INS_VXORPS: case X86_INS_VXORPD:
            if (same()) { Vec z; z.known = laneMask(width()); setv(x, D, z, width()); return true; }
            return bin(1, [](uint64_t a, uint64_t b) { return a ^ b; });
        case X86_INS_POR: case X86_INS_ORPS: case X86_INS_ORPD: case X86_INS_VPOR: case X86_INS_VORPS: return bin(1, [](uint64_t a, uint64_t b) { return a | b; });
        case X86_INS_PAND: case X86_INS_ANDPS: case X86_INS_ANDPD: case X86_INS_VPAND: case X86_INS_VANDPS: return bin(1, [](uint64_t a, uint64_t b) { return a & b; });
        case X86_INS_PANDN: case X86_INS_ANDNPS: case X86_INS_VPANDN: return bin(1, [](uint64_t a, uint64_t b) { return ~a & b; });
        case X86_INS_PADDB: case X86_INS_VPADDB: return bin(1, [](uint64_t a, uint64_t b) { return a + b; });
        case X86_INS_PADDW: case X86_INS_VPADDW: return bin(2, [](uint64_t a, uint64_t b) { return a + b; });
        case X86_INS_PADDD: case X86_INS_VPADDD: return bin(4, [](uint64_t a, uint64_t b) { return a + b; });
        case X86_INS_PADDQ: case X86_INS_VPADDQ: return bin(8, [](uint64_t a, uint64_t b) { return a + b; });
        case X86_INS_PSUBB: case X86_INS_VPSUBB: return bin(1, [](uint64_t a, uint64_t b) { return a - b; });
        case X86_INS_PSUBW: case X86_INS_VPSUBW: return bin(2, [](uint64_t a, uint64_t b) { return a - b; });
        case X86_INS_PSUBD: case X86_INS_VPSUBD: return bin(4, [](uint64_t a, uint64_t b) { return a - b; });
        case X86_INS_PCMPEQB: case X86_INS_PCMPEQD: case X86_INS_PCMPEQW: case X86_INS_VPCMPEQD: case X86_INS_VPCMPEQB:
            if (!same()) return false; { Vec o; memset(o.b, 0xFF, 32); o.known = laneMask(width()); setv(x, D, o, width()); } return true;
        case X86_INS_PSLLW: case X86_INS_VPSLLW: return shift(2, true); case X86_INS_PSRLW: case X86_INS_VPSRLW: return shift(2, false);
        case X86_INS_PSLLD: case X86_INS_VPSLLD: return shift(4, true); case X86_INS_PSRLD: case X86_INS_VPSRLD: return shift(4, false);
        case X86_INS_PSLLQ: case X86_INS_VPSLLQ: return shift(8, true); case X86_INS_PSRLQ: case X86_INS_VPSRLQ: return shift(8, false);
        case X86_INS_PUNPCKLBW: case X86_INS_VPUNPCKLBW: return unpack(1, false); case X86_INS_PUNPCKHBW: case X86_INS_VPUNPCKHBW: return unpack(1, true);
        case X86_INS_PUNPCKLWD: case X86_INS_VPUNPCKLWD: return unpack(2, false); case X86_INS_PUNPCKHWD: case X86_INS_VPUNPCKHWD: return unpack(2, true);
        case X86_INS_PUNPCKLDQ: case X86_INS_UNPCKLPS: case X86_INS_VPUNPCKLDQ: return unpack(4, false); case X86_INS_PUNPCKHDQ: case X86_INS_VPUNPCKHDQ: return unpack(4, true);
        case X86_INS_PUNPCKLQDQ: case X86_INS_UNPCKLPD: case X86_INS_VPUNPCKLQDQ: return unpack(8, false); case X86_INS_PUNPCKHQDQ: case X86_INS_VPUNPCKHQDQ: return unpack(8, true);
        case X86_INS_PSHUFD: case X86_INS_VPSHUFD: { if (x.n != 3) return false; int t = width(); Vec a = getv(x, x.op[1], t); unsigned c = (unsigned)x.op[2].imm;
            setv(x, D, pick(t, [&](int i, uint8_t& o) { int j = i & 15; return byteOf(a, (i & 16) + (int)(c >> (j / 4 * 2) & 3) * 4 + j % 4, o); }), t); return true; }
        case X86_INS_PSHUFLW: case X86_INS_PSHUFHW: { if (x.n != 3) return false; Vec a = getv(x, x.op[1], 16); unsigned c = (unsigned)x.op[2].imm; int lo = x.id == X86_INS_PSHUFLW ? 0 : 8;
            setv(x, D, pick(16, [&](int i, uint8_t& o) { int s = i; if (i >= lo && i < lo + 8) { int j = i - lo; s = lo + (int)(c >> (j / 2 * 2) & 3) * 2 + j % 2; } return byteOf(a, s, o); }), 16); return true; }
        case X86_INS_PSLLDQ: case X86_INS_PSRLDQ: { if (S.type != X86_OP_IMM) return false; Vec a = getv(x, D, 16); int c = (int)std::min<int64_t>(S.imm & 255, 16); bool l = x.id == X86_INS_PSLLDQ;
            setv(x, D, pick(16, [&](int i, uint8_t& o) { int s = l ? i - c : i + c; if (s < 0 || s > 15) { o = 0; return true; } return byteOf(a, s, o); }), 16); return true; }
        case X86_INS_PSHUFB: case X86_INS_VPSHUFB: { int t = width(); Vec a = getv(x, x.n > 2 ? x.op[1] : D, t), m = getv(x, S, t);
            setv(x, D, pick(t, [&](int i, uint8_t& o) { uint8_t q; if (!byteOf(m, i, q)) return false; if (q & 0x80) { o = 0; return true; } return byteOf(a, (i & 16) + (q & 15), o); }), t); return true; }
        case X86_INS_PMOVZXBW: case X86_INS_VPMOVZXBW: { int t = width(); Vec a = getv(x, S, t / 2); setv(x, D, pick(t, [&](int i, uint8_t& o) { if (i & 1) { o = 0; return true; } return byteOf(a, i / 2, o); }), t); return true; }
        case X86_INS_PINSRB: case X86_INS_PINSRW: case X86_INS_PINSRD: case X86_INS_PINSRQ: { if (x.n != 3) return false; int w = x.id == X86_INS_PINSRB ? 1 : x.id == X86_INS_PINSRW ? 2 : x.id == X86_INS_PINSRD ? 4 : 8;
            Vec v = getv(x, D, 16), s = getv(x, x.op[1], w); int k = (int)(x.op[2].imm & (16 / w - 1)) * w; for (int i = 0; i < w; ++i) { v.b[k + i] = s.b[i]; v.known = (v.known & ~(1u << (k + i))) | (s.known >> i & 1) << (k + i); } setv(x, D, v, 16); return true; }
        default: return false;
        }
    }

    // ---- integer instructions
    void step(const Ins& x) {
        note(x);
        const int w = x.n ? x.op[0].size : 8;
        auto u = [&](uint64_t v) { return w >= 8 ? v : v & ((1ull << (w * 8)) - 1); };
        auto known = [&](const Val& v) { return !v.sym && v.known == 0xFF; };
        switch (x.id) {
        case X86_INS_MOV: case X86_INS_MOVABS: {
            if (x.n != 2) break; const auto& s = x.op[1]; if (s.type == X86_OP_REG && RegOf(s.reg).no < 0) break;
            set(x, x.op[0], get(x, s, w), w); return; }
        case X86_INS_MOVZX: { Val v = get(x, x.op[1], x.op[1].size); set(x, x.op[0], v, w); return; }
        case X86_INS_MOVSX: case X86_INS_MOVSXD: { int sw = x.op[1].size; Val v = get(x, x.op[1], sw); if (!known(v)) { set(x, x.op[0], w == 8 ? fresh() : hide(w), w); return; }
            int sh = 64 - sw * 8; set(x, x.op[0], Val::C(u((uint64_t)((int64_t)(v.v << sh) >> sh))), w); return; }
        case X86_INS_LEA: { Key k; if (!addr(x, x.op[1], k)) break; Val v = k.sym ? Val{ k.sym, k.off, 0 } : Val::C(u(k.off)); set(x, x.op[0], v, w); return; }
        case X86_INS_PUSH: { Val v = x.n ? get(x, x.op[0], 8) : Val{}; R[4].v -= 8; storeVal({ R[4].sym, R[4].v }, v, 8, x.rva); return; }
        case X86_INS_POP: { Val v = loadVal({ R[4].sym, R[4].v }, 8, x.rva); R[4].v += 8; if (x.n) set(x, x.op[0], v, 8); return; }
        case X86_INS_LEAVE: R[4] = R[5]; R[5] = loadVal({ R[4].sym, R[4].v }, 8, x.rva); R[4].v += 8; if (!R[4].sym && !R[4].full()) R[4] = fresh(); return;
        case X86_INS_XCHG: { if (x.n != 2) break; Val a = get(x, x.op[0], w), b = get(x, x.op[1], w); set(x, x.op[0], b, w); set(x, x.op[1], a, w); return; }
        case X86_INS_XOR: case X86_INS_SUB: if (x.n == 2 && x.op[1].type == X86_OP_REG && x.op[0].type == X86_OP_REG && x.op[0].reg == x.op[1].reg) { set(x, x.op[0], Val::C(0), w); return; } [[fallthrough]];
        case X86_INS_ADD: case X86_INS_AND: case X86_INS_OR: {
            if (x.n != 2) break; Val a = get(x, x.op[0], w), b = get(x, x.op[1], w);
            if (x.id == X86_INS_ADD && w == 8 && (a.sym != 0) != (b.sym != 0) && known(a.sym ? b : a)) { set(x, x.op[0], Val{ a.sym | b.sym, a.v + b.v, 0 }, 8); return; }
            if (x.id == X86_INS_SUB && w == 8 && a.sym && known(b)) { set(x, x.op[0], Val{ a.sym, a.v - b.v, 0 }, 8); return; }
            if (x.id == X86_INS_SUB && w == 8 && a.sym && a.sym == b.sym) { set(x, x.op[0], Val::C(a.v - b.v), 8); return; }
            if (x.id == X86_INS_AND && w == 8 && a.sym && known(b)) { if (a.sym == kStackSym && (int64_t)b.v < 0) { set(x, x.op[0], Val{ a.sym, a.v & b.v, 0 }, 8); return; } break; }
            if (a.sym || b.sym) break;
            if (x.id == X86_INS_ADD || x.id == X86_INS_SUB) { if (!known(a) || !known(b)) { int k = 0; while (k < w && (a.known & b.known) >> k & 1) ++k; uint64_t m = k ? (1ull << (k * 8 - 1) << 1) - 1 : 0;   // low bytes need only low bytes
                    uint64_t v = (x.id == X86_INS_ADD ? a.v + b.v : a.v - b.v) & m; set(x, x.op[0], Val{ 0, v, (uint8_t)(((1u << k) - 1) | (w < 8 ? 0xFFu << w : 0)) }, w); return; }
                set(x, x.op[0], Val::C(u(x.id == X86_INS_ADD ? a.v + b.v : a.v - b.v)), w); return; }
            Val r{ 0, 0, 0 };
            for (int i = 0; i < 8; ++i) { uint8_t p = (uint8_t)(a.v >> (i * 8)), q = (uint8_t)(b.v >> (i * 8)); bool kp = a.known >> i & 1, kq = b.known >> i & 1; uint8_t o = 0; bool k = kp && kq;
                if (x.id == X86_INS_XOR) o = p ^ q; else if (x.id == X86_INS_OR) { o = p | q; if ((kp && p == 255) || (kq && q == 255)) { k = true; o = 255; } } else { o = p & q; if ((kp && !p) || (kq && !q)) { k = true; o = 0; } }
                if (k) { r.v |= (uint64_t)o << (i * 8); r.known |= (uint8_t)(1u << i); } }
            r.v = u(r.v); set(x, x.op[0], r, w); return; }
        case X86_INS_NOT: case X86_INS_NEG: case X86_INS_INC: case X86_INS_DEC: {
            Val a = get(x, x.op[0], w); if (w == 8 && a.sym && (x.id == X86_INS_INC || x.id == X86_INS_DEC)) { a.v += x.id == X86_INS_INC ? 1 : -1; set(x, x.op[0], a, 8); return; }
            if (!known(a)) break; uint64_t v = x.id == X86_INS_NOT ? ~a.v : x.id == X86_INS_NEG ? 0 - a.v : x.id == X86_INS_INC ? a.v + 1 : a.v - 1; set(x, x.op[0], Val::C(u(v)), w); return; }
        case X86_INS_SHL: case X86_INS_SHR: case X86_INS_SAR: case X86_INS_ROL: case X86_INS_ROR: {
            Val a = get(x, x.op[0], w), c = x.n > 1 ? get(x, x.op[1], 1) : Val::C(1); if (!known(a) || !known(c)) break;
            unsigned bits = w * 8, k = (unsigned)c.v & (w == 8 ? 63 : 31); uint64_t v = u(a.v);
            if (x.id == X86_INS_SHL) v = k >= bits ? 0 : v << k; else if (x.id == X86_INS_SHR) v = k >= bits ? 0 : v >> k;
            else if (x.id == X86_INS_SAR) { int sh = 64 - bits; int64_t s = (int64_t)(v << sh) >> sh; v = (uint64_t)(s >> std::min(k, 63u)); }
            else { k %= bits; if (k) v = x.id == X86_INS_ROL ? v << k | v >> (bits - k) : v >> k | v << (bits - k); }
            set(x, x.op[0], Val::C(u(v)), w); return; }
        case X86_INS_IMUL: { if (x.n < 2) break; Val a = get(x, x.op[x.n == 3 ? 1 : 0], w), b = get(x, x.op[x.n - 1], w); if (!known(a) || !known(b)) break; set(x, x.op[0], Val::C(u(a.v * b.v)), w); return; }
        case X86_INS_BSWAP: { Val a = get(x, x.op[0], w); if (!known(a) || w < 4) break; set(x, x.op[0], Val::C(w == 8 ? __builtin_bswap64(a.v) : __builtin_bswap32((uint32_t)a.v)), w); return; }
        case X86_INS_CDQE: { Val a = R[0]; if (a.sym || (a.known & 15) != 15) break; R[0] = Val::C((uint64_t)(int64_t)(int32_t)a.v); return; }
        case X86_INS_STOSB: case X86_INS_STOSW: case X86_INS_STOSD: case X86_INS_STOSQ: case X86_INS_MOVSB: case X86_INS_MOVSW: case X86_INS_MOVSQ: {
            int e = x.id == X86_INS_STOSB || x.id == X86_INS_MOVSB ? 1 : x.id == X86_INS_STOSW || x.id == X86_INS_MOVSW ? 2 : x.id == X86_INS_STOSD ? 4 : 8;
            bool mv = x.id == X86_INS_MOVSB || x.id == X86_INS_MOVSW || x.id == X86_INS_MOVSQ; uint64_t n = 1; if (x.rep) { if (!R[1].full()) break; n = R[1].v; }
            Val di = R[7], si = R[6]; if ((!di.sym && !di.full()) || (mv && !si.sym && !si.full()) || n > 4096) break;
            for (uint64_t i = 0; i < n * e; ++i) { Cell c; c.site = x.rva; if (mv) c.known = getByte({ si.sym, si.v + i }, c.b); else if (!R[0].sym && (R[0].known >> (i % e) & 1)) { c.known = true; c.b = (uint8_t)(R[0].v >> (i % e * 8)); } if (!c.known) c.b = 0; put({ di.sym, di.v + i }, c); }
            R[7].v += n * e; if (mv) R[6].v += n * e; if (x.rep) R[1] = Val::C(0); return; }
        case X86_INS_NOP: case X86_INS_CMP: case X86_INS_TEST: case X86_INS_ENDBR64: return;
        default: if (vector(x)) return;
        }
        if (x.id == X86_INS_MOVSD && vector(x)) return;
        clobber(x);
    }

    // The path joins code that already ran: follow it to its next call or branch, so text finished there is seen whole.
    void replay(int i) {
        if (dirty_.empty()) return;
        for (int k = 0; k < 96 && i >= 0; ++k) {
            const Ins& x = ins_[i]; if (x.id == X86_INS_JMP) { i = x.target ? at(x.target) : -1; continue; }
            if (IsJcc(x.id) && decide(x.id) == 1) { i = x.target ? at(x.target) : -1; continue; }
            if (x.id == X86_INS_CALL || (IsJcc(x.id) && decide(x.id) < 0) || EndsFlow(x.id)) return;
            if (!IsJcc(x.id)) step(x);
            i = i + 1 < (int)ins_.size() && ins_[i + 1].rva == x.end() ? i + 1 : -1;
        }
    }
    void capture(const Ins& x, uint32_t t) {
        if (!wantCall || !wantCall(x.rva, t)) return;
        if (calls.size() >= 4096 || held_ > 4000000) { ++overLimit; return; }
        CallState c; c.site = x.rva; c.target = t; std::copy(R, R + 16, c.r); if (x.id == X86_INS_JMP) c.r[4].v += 8;
        for (auto& [k, v] : mem_) if (v.known) { if (c.mem.size() >= 65536) { c.capped = true; break; } c.mem.push_back({ k, v.b }); }
        std::sort(c.mem.begin(), c.mem.end(), [](auto& a, auto& b) { return a.first < b.first; });
        held_ += c.mem.size(); calls.push_back(std::move(c));
    }
    void doCall(const Ins& x, const Ins* next) {
        scan(); flags_.known = false; uint32_t t = x.target;
        if (!t && x.n == 1) { Val v = get(x, x.op[0], 8); if (v.full() && P.inImage(v.v) && P.exec(v.v - P.base)) t = (uint32_t)(v.v - P.base); }
        if (t) capture(x, t);
        bool probe = next && next->id == X86_INS_SUB && next->n == 2 && next->op[0].type == X86_OP_REG && next->op[0].reg == X86_REG_RSP && next->op[1].type == X86_OP_REG;   // the stack probe keeps rax
        if (probe) return;
        // memory behind the arguments may hold something else now; its old bytes stay available for a later decoder call
        for (int i : { 1, 2, 8, 9 }) if (R[i].sym) for (uint64_t j = 0; j < 64; ++j) {
            auto it = mem_.find({ R[i].sym, R[i].v + j }); if (it == mem_.end()) break; if (!it->second.known || it->second.stale) continue;
            undo_.push_back({ it->first, it->second, true }); it->second.stale = true;
        }
        for (int i : { 0, 1, 2, 8, 9, 10, 11 }) R[i] = fresh();
        for (int i = 0; i < 32; ++i) if (i < 6 || i > 15) X[i] = Vec{}; else X[i].known &= 0xFFFF;
    }

    // ---- text in what was written since the last look
    void scan() {
        if (dirty_.empty()) return;
        std::sort(dirty_.begin(), dirty_.end()); dirty_.erase(std::unique(dirty_.begin(), dirty_.end()), dirty_.end());
        Key done{ 0, 0 }; bool any = false; std::vector<uint8_t> b; std::vector<Cell> at; std::vector<Run> runs;
        for (auto& k : dirty_) {
            if (any && k.sym == done.sym && k.off < done.off) continue;
            auto know = [&](uint64_t off, Cell& c) { auto it = mem_.find({ k.sym, off }); if (it == mem_.end() || !it->second.known || it->second.stale) return false; c = it->second; return true; };
            Cell c; if (!know(k.off, c)) continue;
            uint64_t lo = k.off; while (k.off - lo < 65536 && know(lo - 1, c)) --lo;
            b.clear(); at.clear(); uint64_t hi = lo; while (hi - lo < 131072 && know(hi, c)) { b.push_back(c.b); at.push_back(c); ++hi; }
            done = { k.sym, hi }; any = true; runs.clear();
            FindRuns(b.data(), b.size(), -1, -1, minLen, runs);
            for (auto& r : runs) {
                if (built.size() >= 20000) break;
                // what is left of an older text, or a newer one half written over it
                uint32_t newest = 0, oldest = ~0u; for (uint32_t i = 0; i < r.bytes; ++i) { auto& q = at[r.at + i]; oldest = std::min(oldest, q.look); if (q.over) newest = std::max(newest, q.look); }
                if (newest > oldest || (r.at && at[r.at - 1].over && !at[r.at - 1].b && at[r.at - 1].look > oldest)) continue;
                if (!k.sym && Rearranged(P, lo + r.at, r)) continue;
                Built o; o.sym = k.sym; o.off = lo + r.at; o.first = 0xFFFFFFFFu;
                for (uint32_t i = 0; i < r.bytes; ++i) { o.first = std::min(o.first, at[r.at + i].site); o.last = std::max(o.last, at[r.at + i].site); }
                o.run = std::move(r); built.push_back(std::move(o));
            }
        }
        dirty_.clear(); ++look_;
    }
    // The same place seen at several calls: keep the finished text, not its beginnings.
    void tidy() {
        std::stable_sort(built.begin(), built.end(), [](const Built& a, const Built& b) { return a.sym != b.sym ? a.sym < b.sym : a.off != b.off ? a.off < b.off : a.run.text.size() > b.run.text.size(); });
        std::vector<Built> out;
        for (auto& x : built) {
            bool dup = false;
            for (size_t i = out.size(); i-- > 0 && !dup;) { auto& y = out[i]; if (y.sym != x.sym || y.off + y.run.bytes < x.off || out.size() - i > 64) break;
                uint64_t d = x.off - y.off; size_t cu = y.run.wide ? 2 : 1; if (y.run.wide == x.run.wide && d % cu == 0 && d / cu + x.run.text.size() <= y.run.text.size() && !y.run.text.compare(d / cu, x.run.text.size(), x.run.text)) { dup = true; y.run.conf = std::max(y.run.conf, d ? 0 : x.run.text == y.run.text ? x.run.conf : 0); } }
            if (!dup) out.push_back(std::move(x));
        }
        built.swap(out);
    }
};

} // namespace strdec
