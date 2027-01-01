// dc/SemInterp.cpp — the seeded world (SemWorld) and an interpreter for dc's
// final IR (after out-of-SSA), the "dc side" of the semantic check (Sem.h).
//
// The interpreter gives every IR operator the meaning the printed C has:
// integer ops wrap at their width, comparisons are C comparisons (a float
// compare involving NaN is false except !=), shifts use the x86 count mask,
// divisions by zero end the run as a Fault. Anything it cannot model (raw asm,
// leftover flags, unknown intrinsics) ends the run as Unsupported, which makes
// the seed uncheckable rather than a mismatch.
#include "dc/Sem.h"
#include "dc/Struct.h"
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <unordered_map>

namespace dc {

// ---- world ------------------------------------------------------------------------
static uint64_t Mix(uint64_t x) {   // splitmix64 finaliser
    x += 0x9E3779B97F4A7C15ull;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
    return x ^ (x >> 31);
}
static uint32_t SmallFloat(uint64_t h) {   // a float in [-64, 64) with a few fraction bits
    float f = (float)((int64_t)(h % 2048) - 1024) / 16.0f;
    uint32_t b; memcpy(&b, &f, 4); return b;
}

uint64_t SemWorld::value(uint64_t key) const {
    uint64_t h = Mix(key ^ (seed * 0xD1B54A32D192ED03ull));
    uint64_t r = Mix(h);
    // A linked world (the top bits of its seed): every word is a pointer into one small block whose low half reads as a small number,
    // so objects, lists and trees hold together and counts stay short. 2: a quarter of the words are 0 or 1 instead.
    if (const unsigned linked = (unsigned)(seed >> 60)) return linked == 2 && (h & 3) == 0 ? (h >> 2) & 1 : kHeap + (r & 0xFFF8);
    // (h & 15) picks the kind of word; every kind but two is `(r & mask) + base`: no 16-way branch to mispredict on every word
    static constexpr uint64_t mask[14] = { 0xF, 0xF, 0xF, 0xF, 0, 0, 0, 0, 0x3FFFF8, 0x3FFFF8, 0x3FFFF8, 0x3FFFF8, 0xFFFFFFFF, 0xFFFF };
    static constexpr uint64_t base[14] = { 0, 0, 0, 0,  0, 0,  0xFFFFFFFF,  1,  kHeap, kHeap, kHeap, kHeap,  0, 0 };   // small int, 0, -1 (32 bits), 1,
    const unsigned k = h & 15;                                       // heap (a 4 MiB arena: few distinct pages to map), dword, word
    if (k < 14) return (r & mask[k]) + base[k];
    if (k == 14) return (uint64_t)SmallFloat(r);   // one float: as a pointer it stays canonical
    return im && im->sizeOfImage ? im->base + ((r % im->sizeOfImage) & ~7ull) : r & 0xFFFF;
}
uint64_t SemWorld::cell(uint64_t qaddr) const { return value(qaddr * 0x2545F4914F6CDD1Dull + 0x51); }
// .bss (a writable section's zero-fill past its raw data) is runtime state: seed it like the heap,
// so code guarded by `if (g_engine)` runs. Everything else in the image is the file's bytes.
bool SemWorld::seededImageByte(uint64_t addr) const {
    if (!im) return false;
    uint32_t rva = (uint32_t)(addr - im->base);
    for (auto& sec : im->secs)
        if (rva >= sec.va && rva < sec.va + std::max(sec.vsize, sec.rawsize)) return sec.write() && rva - sec.va >= sec.rawsize;
    return false;
}
uint8_t SemWorld::initByte(uint64_t addr) const {
    if (!poke.empty()) { auto it = poke.find(addr); if (it != poke.end()) return it->second; }
    if (addr == rsp0() || (addr > rsp0() && addr < rsp0() + 8)) return (uint8_t)(kRetMagic >> ((addr - rsp0()) * 8));
    if (im && addr >= im->base && addr - im->base < im->img.size() && !seededImageByte(addr)) return im->img[addr - im->base];
    if (saltedAt(addr)) return (uint8_t)(Mix((addr >> 3) * 0x2545F4914F6CDD1Dull + seed + salt * 0x9E3779B97F4A7C15ull) >> ((addr & 7) * 8));
    return (uint8_t)(cell(addr >> 3) >> ((addr & 7) * 8));
}
void SemWorld::fill(uint64_t addr, uint8_t* out, size_t n) const {
    const uint64_t end = addr + n, r0 = rsp0();
    for (uint64_t a = addr; a < end;) {
        uint8_t* o = out + (a - addr);
        if (a >= r0 && a < r0 + 8) { *o = (uint8_t)(kRetMagic >> ((a - r0) * 8)); ++a; continue; }
        // the file's bytes, a run at a time: up to the end of the section, of its raw data when the rest is seeded, or the next section
        if (im && a >= im->base && a - im->base < im->img.size()) {
            uint64_t rva = a - im->base, stop = im->img.size(); bool seeded = false;
            for (auto& sec : im->secs) {   // (the first section that holds the address decides, as in seededImageByte)
                uint64_t lo = sec.va, hi = lo + std::max(sec.vsize, sec.rawsize);
                if (rva < lo) { stop = std::min(stop, lo); continue; }
                if (rva >= hi) continue;
                uint64_t raw = lo + sec.rawsize;
                seeded = sec.write() && rva >= raw;
                stop = std::min(stop, sec.write() && !seeded ? std::min(raw, hi) : hi);
                break;
            }
            if (!seeded) {
                size_t k = (size_t)std::min<uint64_t>(stop - rva, end - a);
                memcpy(o, im->img.data() + rva, k); a += k; continue;
            }
        }
        if (saltedAt(a)) { *o = initByte(a); ++a; continue; }
        uint64_t c = cell(a >> 3);
        if ((a & 7) || end - a < 8) { *o = (uint8_t)(c >> ((a & 7) * 8)); ++a; continue; }
        memcpy(o, &c, 8); a += 8;
    }
    for (auto it = poke.lower_bound(addr); it != poke.end() && it->first < end; ++it) out[it->first - addr] = it->second;
}
// Each read falls in its own 4096-tick interval, with seeded variation inside it.
uint64_t SemWorld::timestamp(uint64_t index) const {
    return (Mix(seed) & 0x0000FFFFFFFFF000ull) + index * 4096 + (Mix(seed ^ index) & 4095);
}

uint64_t SemWorld::callRet(int k) const {
    if (!retPoke.empty()) { auto it = retPoke.find(k); if (it != retPoke.end()) return it->second; }
    return value(0xCA11000000ull + (uint64_t)k);
}
uint64_t SemWorld::clob(int k, int loc) const {
    if (ptrFill && loc >= 64) return kHeap + 0x5000000 + (Mix(seed ^ 0xF177ull ^ ((uint64_t)k << 8) ^ (uint64_t)loc) & 0x3FFFF0);
    if (loc >= 64 && seed >> 60) return value(0xF177000000ull ^ ((uint64_t)k << 8) ^ (uint64_t)loc);
    return Mix(seed ^ (loc < 64 ? salt * 0xA24BAED4963EE407ull : 0) ^ 0xC10B000000ull ^ ((uint64_t)k << 8) ^ (uint64_t)loc) | 0x8000000000000001ull; }   // (64..: what a callee writes through a pointer: a value, not junk)

void SemWorld::init(const Image* image, uint64_t s) {
    im = image; seed = s;
    for (int r = 0; r < 16; ++r) gpr[r] = value(0x5E6000ull + (uint64_t)r);
    gpr[RSP] = rsp0();
    for (int x = 0; x < 16; ++x) {
        uint64_t h = Mix(seed ^ (0x0F10A7ull + (uint64_t)x));
        // float args: a small float in lane 0 (a double reading of the same bits is garbage, which is fine)
        xmm[x][0] = (h & 1) ? (uint64_t)SmallFloat(h >> 1) | ((uint64_t)SmallFloat(h >> 23) << 32) : value(0xF000ull + (uint64_t)x);
        xmm[x][1] = Mix(h);
    }
}

const char* SemEndName(SemEnd e) {
    switch (e) {
    case SemEnd::None: return "none"; case SemEnd::Return: return "return"; case SemEnd::Halt: return "halt";
    case SemEnd::Timeout: return "timeout"; case SemEnd::Fault: return "fault"; case SemEnd::Unsupported: return "unsupported";
    }
    return "?";
}

// ---- interpreter ------------------------------------------------------------------------
namespace {

struct V { uint64_t lo = 0, hi = 0; };
V Vk(uint64_t lo, uint64_t hi = 0) { V v; v.lo = lo; v.hi = hi; return v; }
V Fit(V v, uint8_t size) {
    if (size >= 16) return v;
    v.hi = 0; v.lo &= MaskOf(size); return v;
}
float F32(uint64_t b) { uint32_t u = (uint32_t)b; float f; memcpy(&f, &u, 4); return f; }
double F64(uint64_t b) { double d; memcpy(&d, &b, 8); return d; }
uint64_t B32(float f) { uint32_t u; memcpy(&u, &f, 4); return u; }
uint64_t B64(double d) { uint64_t u; memcpy(&u, &d, 8); return u; }

struct Stop { SemEnd end; std::string why; };

struct Interp {
    Decompiler& d;
    const Function& fn;
    const SemWorld& W;
    const SemOptions& o;
    SemRun& R;
    std::vector<V> web;
    bool sawUndef = false;
    std::vector<char> def, undefv;   // undefv: the web holds a value computed from an Undef
    std::unordered_map<uint64_t, uint8_t> mem;   // every byte written
    int lastCall = -1;
    std::vector<char> warned;
    // a collapsed inline (Expr::inl, Inline.h): the callee's IR runs in place on the caller's memory and call log
    Interp* parent = nullptr;                 // nested run: reads fall back to the caller's writes
    std::map<std::pair<int, int>, V> ovr;     // nested run: (LocKind, register) -> the argument value
    V nRet, nRetX;                            // nested run: what the callee returned (rax, xmm0)

    Interp(Decompiler& dd, const Function& f, const SemWorld& w, const SemOptions& op, SemRun& r)
        : d(dd), fn(f), W(w), o(op), R(r) {}

    [[noreturn]] void stop(SemEnd e, const std::string& why) { throw Stop{ e, why }; }

    uint8_t rd8(uint64_t a) { auto it = mem.find(a); if (it != mem.end()) return it->second; return parent ? parent->rd8(a) : W.initByte(a); }
    static bool Canon(uint64_t a, uint8_t n) { return a < 0x0000800000000000ull && a + n <= 0x0000800000000000ull; }
    V load(uint64_t a, uint8_t n) {
        if (!Canon(a, n)) stop(SemEnd::Fault, "access to non-canonical address");
        V v;
        for (int i = 0; i < n && i < 16; ++i) { uint64_t b = rd8(a + i); if (i < 8) v.lo |= b << (8 * i); else v.hi |= b << (8 * (i - 8)); }
        return v;
    }
    void store(uint64_t a, V v, uint8_t n) {
        if (!Canon(a, n)) stop(SemEnd::Fault, "access to non-canonical address");
        for (int i = 0; i < n && i < 16; ++i) mem[a + i] = (uint8_t)((i < 8 ? v.lo >> (8 * i) : v.hi >> (8 * (i - 8))) & 0xFF);
    }

    int webOf(int v) const { int w = fn.vars[v].web; return w >= 0 ? w : v; }
    V readVar(int v, uint8_t size) {
        int w = webOf(v);
        if (!def[w]) {
            if (!warned[w]) { warned[w] = 1; R.notes.push_back("read of a variable no path assigned (var " + std::to_string(v) + ")"); }
            return Fit(Vk(0xBADBADBADBADBAD0ull, 0xBADBADBADBADBAD0ull), size);
        }
        if (undefv[w]) sawUndef = true;
        return Fit(web[w], size);
    }
    void writeVar(int v, V x, bool fromUndef = false) { int w = webOf(v); web[w] = x; def[w] = 1; undefv[w] = fromUndef; noteVar(w, x, fromUndef); }
    void noteVar(int w, V x, bool undef) {   // SemVars: what each printed variable is given, in order
        if (!o.vars || parent) return;
        auto it = o.vars->varOf.find(w); if (it == o.vars->varOf.end()) return;
        if (undef) o.vars->undef.insert(it->second);
        o.vars->given[it->second].push_back({ x.lo, x.hi });
    }

    static int64_t S(uint64_t x, uint8_t size) { return SignExt(x, size); }
    V cmpInt(Op op, V a, V b, uint8_t sz) {
        bool r = false;
        if (sz >= 16) {
            if (op == Op::Eq) r = a.lo == b.lo && a.hi == b.hi; else if (op == Op::Ne) r = !(a.lo == b.lo && a.hi == b.hi);
            else stop(SemEnd::Unsupported, "16-byte ordered compare");
            return Vk(r);
        }
        uint64_t x = a.lo & MaskOf(sz), y = b.lo & MaskOf(sz);
        switch (op) {
        case Op::Eq: r = x == y; break; case Op::Ne: r = x != y; break;
        case Op::Ult: r = x < y; break; case Op::Ule: r = x <= y; break; case Op::Ugt: r = x > y; break; case Op::Uge: r = x >= y; break;
        case Op::Slt: r = S(x, sz) < S(y, sz); break; case Op::Sle: r = S(x, sz) <= S(y, sz); break;
        case Op::Sgt: r = S(x, sz) > S(y, sz); break; case Op::Sge: r = S(x, sz) >= S(y, sz); break;
        default: break;
        }
        return Vk(r);
    }
    double fval(V v, uint8_t sz) { return sz == 4 ? (double)F32(v.lo) : F64(v.lo); }
    V fbits(double x, uint8_t sz) { return sz == 4 ? Vk(B32((float)x)) : Vk(B64(x)); }

    V eval(const EP& e);
    V evalIntrin(const EP& e);
    V evalCall(const EP& e);
    void run();
    void execStmts(const Block& B, uint64_t& steps) {
    for (const Stmt& s : B.st) {
        if (++steps > o.maxSteps) stop(SemEnd::Timeout, "step budget");
        switch (s.k) {
        case SK::Nop: break;
        case SK::Phi: stop(SemEnd::Unsupported, "phi after out-of-SSA");
        case SK::Assign: { sawUndef = false; V x = eval(s.val); writeVar(s.dst, x, sawUndef); break; }
        case SK::Store: { uint64_t a = eval(s.addr).lo; V v = eval(s.val); store(a, v, s.size); break; }
        case SK::Call: {
            if (!s.val) stop(SemEnd::Unsupported, "unresolved call");
            lastCall = -1;
            V r = eval(s.val);
            int k = lastCall;
            if (s.dst >= 0) writeVar(s.dst, r);
            for (int dv : s.defs) {
                const Loc& l = fn.locs[fn.vars[dv].loc];
                if (k < 0) { writeVar(dv, Vk(0xBADBADBADBADBAD0ull)); continue; }
                if (l.kind == LocKind::Reg) writeVar(dv, Vk(l.idx == RAX ? W.callRet(k) : W.clob(k, (int)l.idx)));
                else if (l.kind == LocKind::Xmm) writeVar(dv, Vk(l.idx == 0 ? W.callRet(k) : W.clob(k, 16 + (int)l.idx), W.clob(k, 32 + (int)l.idx)));
            }
            break;
        }
        case SK::Asm:
            if (!s.val) stop(SemEnd::Unsupported, "inline asm: " + s.text);
            eval(s.val);
            break;
        }
    }
    }
    void finishRet(const Block& B, uint64_t steps);
    void runAst(const Node& root);
};

V Interp::eval(const EP& e) {
    const uint8_t sz = e->size;
    auto A = [&](int i) { return eval(e->a[i]); };
    switch (e->op) {
    case Op::Const: return Fit(Vk(e->k), sz);
    case Op::FConst: return fbits(e->f, sz);
    case Op::Var: return readVar((int)e->k, sz);
    case Op::Undef: sawUndef = true; return Fit(Vk(0xBADBADBADBADBAD0ull), sz);
    case Op::Global: return Vk(fn.base + e->k);
    case Op::StackAddr: return Vk(W.rsp0() + e->k);
    case Op::Load: return load(A(0).lo, sz);
    case Op::Add: case Op::Sub: case Op::Mul: case Op::And: case Op::Or: case Op::Xor: {
        V a = A(0), b = A(1);
        if (sz >= 16) {
            if (e->op == Op::And) return Vk(a.lo & b.lo, a.hi & b.hi);
            if (e->op == Op::Or) return Vk(a.lo | b.lo, a.hi | b.hi);
            if (e->op == Op::Xor) return Vk(a.lo ^ b.lo, a.hi ^ b.hi);
            stop(SemEnd::Unsupported, "16-byte arithmetic");
        }
        uint64_t r = 0;
        switch (e->op) {
        case Op::Add: r = a.lo + b.lo; break; case Op::Sub: r = a.lo - b.lo; break; case Op::Mul: r = a.lo * b.lo; break;
        case Op::And: r = a.lo & b.lo; break; case Op::Or: r = a.lo | b.lo; break; default: r = a.lo ^ b.lo; break;
        }
        return Fit(Vk(r), sz);
    }
    case Op::UMulHi: case Op::SMulHi: {
        V a = A(0), b = A(1);
        if (sz == 8) {
            if (e->op == Op::UMulHi) return Vk((uint64_t)(((unsigned __int128)a.lo * b.lo) >> 64));
            return Vk((uint64_t)(((__int128)(int64_t)a.lo * (__int128)(int64_t)b.lo) >> 64));
        }
        int bits = sz * 8;
        if (e->op == Op::UMulHi) return Fit(Vk(((a.lo & MaskOf(sz)) * (b.lo & MaskOf(sz))) >> bits), sz);
        return Fit(Vk((uint64_t)((S(a.lo, sz) * S(b.lo, sz)) >> bits)), sz);
    }
    case Op::UDiv: case Op::SDiv: case Op::URem: case Op::SRem: {
        V a = A(0), b = A(1);
        uint64_t x = a.lo & MaskOf(sz), y = b.lo & MaskOf(sz);
        if (!y) stop(SemEnd::Fault, "division by zero");
        if (e->op == Op::UDiv) return Fit(Vk(x / y), sz);
        if (e->op == Op::URem) return Fit(Vk(x % y), sz);
        int64_t sx = S(x, sz), sy = S(y, sz);
        if (sy == -1 && sx == S(1ull << (sz * 8 - 1), sz)) stop(SemEnd::Fault, "division overflow");
        return Fit(Vk((uint64_t)(e->op == Op::SDiv ? sx / sy : sx % sy)), sz);
    }
    case Op::Shl: case Op::Shr: case Op::Sar: case Op::Rol: case Op::Ror: {
        V a = A(0), b = A(1);
        unsigned bits = sz * 8, c = (unsigned)(b.lo & (sz == 8 ? 63 : 31));
        uint64_t x = a.lo & MaskOf(sz), r = 0;
        switch (e->op) {
        case Op::Shl: r = c >= 64 ? 0 : x << c; break;
        case Op::Shr: r = c >= 64 ? 0 : x >> c; break;
        case Op::Sar: r = (uint64_t)(S(x, sz) >> (c > 63 ? 63 : c)); break;
        case Op::Rol: c %= bits; r = c ? (x << c) | (x >> (bits - c)) : x; break;
        default: c %= bits; r = c ? (x >> c) | (x << (bits - c)) : x; break;
        }
        return Fit(Vk(r), sz);
    }
    case Op::Neg: return Fit(Vk(0 - A(0).lo), sz);
    case Op::Not: { V a = A(0); return Fit(Vk(~a.lo, ~a.hi), sz); }
    case Op::LNot: { V a = A(0); return Vk((Fit(a, e->a[0]->size).lo | Fit(a, e->a[0]->size).hi) == 0); }
    case Op::Eq: case Op::Ne: case Op::Ult: case Op::Ule: case Op::Ugt: case Op::Uge:
    case Op::Slt: case Op::Sle: case Op::Sgt: case Op::Sge: {
        uint8_t w = std::max(e->a[0]->size, e->a[1]->size);
        V a = A(0), b = A(1);
        return cmpInt(e->op, a, b, w);
    }
    case Op::LAnd: { if (!(A(0).lo & 0xFF)) return Vk(0); return Vk((A(1).lo & 0xFF) != 0); }
    case Op::LOr: { if (A(0).lo & 0xFF) return Vk(1); return Vk((A(1).lo & 0xFF) != 0); }
    case Op::Ite: return (A(0).lo & 0xFF) ? Fit(A(1), sz) : Fit(A(2), sz);
    case Op::ZExt: return Fit(A(0), e->a[0]->size);
    case Op::SExt: {
        V a = A(0); uint8_t from = e->a[0]->size;
        if (from >= 8) return sz >= 16 ? Vk(a.lo, (int64_t)a.lo < 0 ? ~0ull : 0) : Fit(a, sz);
        int64_t s = S(a.lo, from);
        return sz >= 16 ? Vk((uint64_t)s, s < 0 ? ~0ull : 0) : Fit(Vk((uint64_t)s), sz);
    }
    case Op::Low: return Fit(A(0), sz);
    case Op::High8: return Vk((A(0).lo >> 8) & 0xFF);
    case Op::Concat: {
        V h = A(0), l = A(1); uint8_t ls = e->a[1]->size;
        if (ls >= 8) return Vk(l.lo, h.lo);
        return Fit(Vk((h.lo << (ls * 8)) | (l.lo & MaskOf(ls))), sz);
    }
    case Op::FAdd: case Op::FSub: case Op::FMul: case Op::FDiv: {
        if (sz != 4 && sz != 8) stop(SemEnd::Unsupported, "vector float op");
        V a = A(0), b = A(1);
        if (sz == 4) {
            float x = F32(a.lo), y = F32(b.lo), r = e->op == Op::FAdd ? x + y : e->op == Op::FSub ? x - y : e->op == Op::FMul ? x * y : x / y;
            if (std::isnan(r)) R.nanCompared = true;   // NaN payloads differ between emulator and host
            return Vk(B32(r));
        }
        double x = F64(a.lo), y = F64(b.lo), r = e->op == Op::FAdd ? x + y : e->op == Op::FSub ? x - y : e->op == Op::FMul ? x * y : x / y;
        if (std::isnan(r)) R.nanCompared = true;
        return Vk(B64(r));
    }
    case Op::FNeg: return Fit(Vk(A(0).lo ^ (sz == 4 ? 0x80000000ull : 0x8000000000000000ull)), sz);
    case Op::FAbs: return Fit(Vk(A(0).lo & (sz == 4 ? 0x7FFFFFFFull : 0x7FFFFFFFFFFFFFFFull)), sz);
    case Op::FSqrt: { V a = A(0); double q = sz == 4 ? (double)sqrtf(F32(a.lo)) : sqrt(F64(a.lo)); if (std::isnan(q)) R.nanCompared = true;
                      return sz == 4 ? Vk(B32(sqrtf(F32(a.lo)))) : Vk(B64(sqrt(F64(a.lo)))); }
    case Op::FMin: case Op::FMax: {   // minss/maxss: the second operand unless the first is strictly smaller/greater
        V a = A(0), b = A(1); double x = fval(a, sz), y = fval(b, sz);
        bool first = e->op == Op::FMin ? x < y : x > y;
        return Fit(first ? a : b, sz);
    }
    case Op::FEq: case Op::FNe: case Op::FLt: case Op::FLe: case Op::FGt: case Op::FGe: case Op::FUEq: case Op::FONe: case Op::FUnord: case Op::FOrd: {
        uint8_t w = e->a[0]->size == 8 ? 8 : 4;
        double x = fval(A(0), w), y = fval(A(1), w); bool r = false;
        switch (e->op) {
        case Op::FUEq: r = !std::islessgreater(x, y); break; case Op::FONe: r = std::islessgreater(x, y); break;
        case Op::FEq: r = x == y; break; case Op::FNe: r = x != y; break;
        // UCOMIS sets both carry and zero for unordered operands (JB and JBE).
        case Op::FLt: r = !(x >= y); break;
        case Op::FLe: r = !(x > y); break; case Op::FGt: r = x > y; break; case Op::FGe: r = x >= y; break;
        case Op::FUnord: r = std::isnan(x) || std::isnan(y); break; default: r = !std::isnan(x) && !std::isnan(y); break;
        }
        return Vk(r);
    }
    case Op::IToF: case Op::UToF: {
        V a = A(0); uint8_t from = e->a[0]->size;
        if (e->op == Op::IToF) { int64_t s = S(a.lo, from); return sz == 4 ? Vk(B32((float)s)) : Vk(B64((double)s)); }
        uint64_t u = a.lo & MaskOf(from); return sz == 4 ? Vk(B32((float)u)) : Vk(B64((double)u));
    }
    case Op::FToI: case Op::FToIRound: {
        uint8_t w = e->a[0]->size == 8 ? 8 : 4;
        double x = fval(A(0), w);
        if (e->op == Op::FToIRound) x = nearbyint(x); else x = trunc(x);
        double lim = sz == 8 ? 9223372036854775808.0 : 2147483648.0;
        uint64_t indef = sz == 8 ? 0x8000000000000000ull : 0x80000000ull;
        if (std::isnan(x) || x >= lim || x < -lim) return Vk(indef);
        return Fit(Vk((uint64_t)(int64_t)x), sz);
    }
    case Op::FConv: {
        V a = A(0);
        if (sz == 8 ? std::isnan(F32(a.lo)) : std::isnan(F64(a.lo))) R.nanCompared = true;
        if (sz == 8) return Vk(B64((double)F32(a.lo)));
        return Vk(B32((float)F64(a.lo)));
    }
    case Op::Bitcast: return Fit(A(0), sz);
    case Op::Call: return evalCall(e);
    case Op::Intrin: return evalIntrin(e);
    default: stop(SemEnd::Unsupported, "operator left in the IR (flags?)");
    }
}

// Lane helpers for the packed SSE intrinsics the lifter emits as _mm_<mnemonic>(...).
static uint32_t L32(const V& v, int i) { return (uint32_t)(i < 2 ? v.lo >> (32 * i) : v.hi >> (32 * (i - 2))); }
static void S32(V& v, int i, uint32_t x) {
    uint64_t& w = i < 2 ? v.lo : v.hi; int sh = 32 * (i & 1);
    w = (w & ~(0xFFFFFFFFull << sh)) | ((uint64_t)x << sh);
}
static uint16_t L16(const V& v, int i) { return (uint16_t)(i < 4 ? v.lo >> (16 * i) : v.hi >> (16 * (i - 4))); }
static void S16(V& v, int i, uint16_t x) {
    uint64_t& w = i < 4 ? v.lo : v.hi; int sh = 16 * (i & 3);
    w = (w & ~(0xFFFFull << sh)) | ((uint64_t)x << sh);
}
static uint8_t L8(const V& v, int i) { return (uint8_t)(i < 8 ? v.lo >> (8 * i) : v.hi >> (8 * (i - 8))); }
static float LF(const V& v, int i) { return F32(L32(v, i)); }
static double LD(const V& v, int i) { return F64(i ? v.hi : v.lo); }

bool Interp_Simd(const std::string& m, const std::vector<V>& a, V& r) {
    auto bin = [&](int i) -> const V& { return a[a.size() > 1 ? i : 0]; };
    if (a.empty()) return false;
    const V& x = a[0];
    const V& y = a.size() > 1 ? a[1] : a[0];
    uint64_t imm = a.size() > 2 ? a[2].lo : (a.size() > 1 ? a[1].lo : 0);
    (void)bin;
    auto f4 = [&](float (*op)(float, float)) { for (int i = 0; i < 4; ++i) S32(r, i, (uint32_t)B32(op(LF(x, i), LF(y, i)))); return true; };
    auto d2 = [&](double (*op)(double, double)) { r.lo = B64(op(LD(x, 0), LD(y, 0))); r.hi = B64(op(LD(x, 1), LD(y, 1))); return true; };
    if (m == "addps") return f4([](float p, float q) { return p + q; });
    if (m == "subps") return f4([](float p, float q) { return p - q; });
    if (m == "mulps") return f4([](float p, float q) { return p * q; });
    if (m == "divps") return f4([](float p, float q) { return p / q; });
    if (m == "minps") return f4([](float p, float q) { return p < q ? p : q; });
    if (m == "maxps") return f4([](float p, float q) { return p > q ? p : q; });
    if (m == "addpd") return d2([](double p, double q) { return p + q; });
    if (m == "subpd") return d2([](double p, double q) { return p - q; });
    if (m == "mulpd") return d2([](double p, double q) { return p * q; });
    if (m == "divpd") return d2([](double p, double q) { return p / q; });
    if (m == "xorps" || m == "xorpd" || m == "pxor") { r = Vk(x.lo ^ y.lo, x.hi ^ y.hi); return true; }
    if (m == "andps" || m == "andpd" || m == "pand") { r = Vk(x.lo & y.lo, x.hi & y.hi); return true; }
    if (m == "orps" || m == "orpd" || m == "por") { r = Vk(x.lo | y.lo, x.hi | y.hi); return true; }
    if (m == "andnps" || m == "andnpd" || m == "pandn") { r = Vk(~x.lo & y.lo, ~x.hi & y.hi); return true; }
    if (m == "movss") { r = x; S32(r, 0, L32(y, 0)); return true; }   // movss/movsd xmm, xmm: lane 0 from the source, the rest kept
    if (m == "movsd") { r = Vk(y.lo, x.hi); return true; }
    if (m == "unpcklps") { S32(r, 0, L32(x, 0)); S32(r, 1, L32(y, 0)); S32(r, 2, L32(x, 1)); S32(r, 3, L32(y, 1)); return true; }
    if (m == "unpckhps") { S32(r, 0, L32(x, 2)); S32(r, 1, L32(y, 2)); S32(r, 2, L32(x, 3)); S32(r, 3, L32(y, 3)); return true; }
    if (m == "unpcklpd" || m == "punpcklqdq" || m == "movlhps") { r = Vk(x.lo, y.lo); return true; }
    if (m == "unpckhpd" || m == "punpckhqdq") { r = Vk(x.hi, y.hi); return true; }
    if (m == "movhlps") { r = Vk(y.hi, x.hi); return true; }
    if (m == "movlpd") { r = Vk(y.lo, x.hi); return true; }
    if (m == "movhpd") { r = Vk(x.lo, y.lo); return true; }
    if (m == "punpckldq") { S32(r, 0, L32(x, 0)); S32(r, 1, L32(y, 0)); S32(r, 2, L32(x, 1)); S32(r, 3, L32(y, 1)); return true; }
    if (m == "punpckhdq") { S32(r, 0, L32(x, 2)); S32(r, 1, L32(y, 2)); S32(r, 2, L32(x, 3)); S32(r, 3, L32(y, 3)); return true; }
    if (m == "punpcklwd") { for (int i = 0; i < 4; ++i) { S16(r, 2 * i, L16(x, i)); S16(r, 2 * i + 1, L16(y, i)); } return true; }
    if (m == "punpckhwd") { for (int i = 0; i < 4; ++i) { S16(r, 2 * i, L16(x, 4 + i)); S16(r, 2 * i + 1, L16(y, 4 + i)); } return true; }
    if (m == "shufps" && a.size() >= 3) { S32(r, 0, L32(x, imm & 3)); S32(r, 1, L32(x, (imm >> 2) & 3)); S32(r, 2, L32(y, (imm >> 4) & 3)); S32(r, 3, L32(y, (imm >> 6) & 3)); return true; }
    if (m == "pshufd" && a.size() >= 2) { V s = x; for (int i = 0; i < 4; ++i) S32(r, i, L32(s, (imm >> (2 * i)) & 3)); return true; }
    if (m == "cvtdq2ps") { for (int i = 0; i < 4; ++i) S32(r, i, (uint32_t)B32((float)(int32_t)L32(x, i))); return true; }
    if (m == "cvtdq2pd") { r = Vk(B64((double)(int32_t)L32(x, 0)), B64((double)(int32_t)L32(x, 1))); return true; }
    if (m == "cvtps2pd") { r = Vk(B64((double)LF(x, 0)), B64((double)LF(x, 1))); return true; }
    if (m == "cvtpd2ps") { r = V{}; S32(r, 0, (uint32_t)B32((float)LD(x, 0))); S32(r, 1, (uint32_t)B32((float)LD(x, 1))); return true; }
    if (m == "cvttps2dq" || m == "cvtps2dq") {
        for (int i = 0; i < 4; ++i) { double f = m == "cvtps2dq" ? nearbyint(LF(x, i)) : trunc(LF(x, i));
            S32(r, i, (std::isnan(f) || f >= 2147483648.0 || f < -2147483648.0) ? 0x80000000u : (uint32_t)(int32_t)f); }
        return true;
    }
    if (m == "sqrtps") { for (int i = 0; i < 4; ++i) S32(r, i, (uint32_t)B32(sqrtf(LF(x, i)))); return true; }
    if (m == "paddd" || m == "psubd") { for (int i = 0; i < 4; ++i) S32(r, i, m == "paddd" ? L32(x, i) + L32(y, i) : L32(x, i) - L32(y, i)); return true; }
    if (m == "paddq" || m == "psubq") { r = m == "paddq" ? Vk(x.lo + y.lo, x.hi + y.hi) : Vk(x.lo - y.lo, x.hi - y.hi); return true; }
    if (m == "paddw" || m == "psubw") { for (int i = 0; i < 8; ++i) S16(r, i, (uint16_t)(m == "paddw" ? L16(x, i) + L16(y, i) : L16(x, i) - L16(y, i))); return true; }
    if ((m == "psrldq" || m == "pslldq") && a.size() >= 2) {
        unsigned n = (unsigned)(imm > 16 ? 16 : imm) * 8;
        unsigned __int128 v = ((unsigned __int128)x.hi << 64) | x.lo;
        v = n >= 128 ? 0 : (m == "psrldq" ? v >> n : v << n);
        r = Vk((uint64_t)v, (uint64_t)(v >> 64)); return true;
    }
    if ((m == "psrld" || m == "pslld" || m == "psrad") && a.size() >= 2) {
        uint64_t c = y.lo;
        for (int i = 0; i < 4; ++i) { uint32_t w = L32(x, i);
            S32(r, i, m == "psrad" ? (uint32_t)((int32_t)w >> (c > 31 ? 31 : c)) : c > 31 ? 0 : m == "psrld" ? w >> c : w << c); }
        return true;
    }
    if ((m == "psrlq" || m == "psllq") && a.size() >= 2) {
        uint64_t c = y.lo;
        r = c > 63 ? V{} : m == "psrlq" ? Vk(x.lo >> c, x.hi >> c) : Vk(x.lo << c, x.hi << c); return true;
    }
    if (m == "movmskps") { uint64_t b = 0; for (int i = 0; i < 4; ++i) b |= (uint64_t)(L32(x, i) >> 31) << i; r = Vk(b); return true; }
    if (m == "movmskpd") { r = Vk((x.lo >> 63) | ((x.hi >> 63) << 1)); return true; }
    if (m == "pmovmskb") { uint64_t b = 0; for (int i = 0; i < 16; ++i) b |= (uint64_t)(L8(x, i) >> 7) << i; r = Vk(b); return true; }
    if (m == "pextrw" && a.size() >= 2) { r = Vk(L16(x, (int)(imm & 7))); return true; }
    return false;
}

V Interp::evalIntrin(const EP& e) {
    std::string n = e->name;
    if (n == "!__rm_catch") return Fit(V{}, 1);   // the exception edge of a try block: nothing throws here
    if (n.compare(0, 4, "_mm_") == 0) {
        std::vector<V> a; for (auto& k : e->a) a.push_back(Fit(eval(k), k->size));
        V r;
        if (Interp_Simd(n.substr(4), a, r)) {
            std::string m = n.substr(4);
            bool fl = m.size() > 2 && (m.compare(m.size() - 2, 2, "ps") == 0 || m.compare(m.size() - 2, 2, "pd") == 0) && m.compare(0, 3, "mov") != 0 &&
                      m.compare(0, 3, "and") != 0 && m.compare(0, 2, "or") != 0 && m.compare(0, 3, "xor") != 0;
            if (fl && m.compare(m.size() - 2, 2, "pd") == 0) { if (std::isnan(LD(r, 0)) || std::isnan(LD(r, 1))) R.nanCompared = true; }
            else if (fl) for (int i = 0; i < 4; ++i) if (std::isnan(LF(r, i))) R.nanCompared = true;
            return Fit(r, e->size);
        }
        stop(SemEnd::Unsupported, "intrinsic " + n);
    }
    bool fx = !n.empty() && n[0] == '!';
    if (fx) n = n.substr(1);
    const uint8_t sz = e->size;
    auto A = [&](int i) { return eval(e->a[i]); };
    if (n == "__entry_home_addr" || n == "__capture_home_addr") return Vk(W.rsp0() + A(0).lo);
    if (n == "__rdtsc") return Vk(W.timestamp(R.timestampReads++));
    if (n == "__readgsqword" || n == "__readgsdword" || n == "__readgsword" || n == "__readgsbyte")
        return load(SemWorld::kTeb + A(0).lo, sz);
    if (n == "__merge_low") { V old = A(0), v = A(1); uint8_t w = e->a[1]->size;
        if (w >= 8) { old.lo = v.lo; if (w >= 16) old.hi = v.hi; } else old.lo = (old.lo & ~MaskOf(w)) | (v.lo & MaskOf(w));
        return old; }
    if (n == "__fastfail" || n == "__ud2" || n == "__debugbreak" || n == "__halt") stop(SemEnd::Halt, n);
    // dc's alloca: (size, block offset above the new rsp, frame offset of rsp before) -> the machine's block
    if (n == "_alloca" && e->a.size() == 3) {
        uint64_t size = A(0).lo;   // a seeded size can put the machine's block below the modelled stack
        if (size > 0x1000000) stop(SemEnd::Unsupported, "alloca of a seeded size beyond 16 MiB");
        return Vk(W.rsp0() + e->a[2]->k - size + e->a[1]->k);
    }
    if (n == "_byteswap_uint64") return Vk(__builtin_bswap64(A(0).lo));
    if (n == "_byteswap_ulong") return Vk(__builtin_bswap32((uint32_t)A(0).lo));
    if (n == "__popcnt16" || n == "__popcnt" || n == "__popcnt64") return Vk(__builtin_popcountll(A(0).lo & MaskOf(e->a[0]->size)));
    if (n == "_tzcnt_u16" || n == "_tzcnt_u32" || n == "_tzcnt_u64" || n == "__bsf") { uint64_t x = A(0).lo & MaskOf(e->a[0]->size);
        if (!x) { if (n == "__bsf") stop(SemEnd::Unsupported, "bsf of 0"); return Vk(e->a[0]->size * 8); } return Vk(__builtin_ctzll(x)); }
    if (n == "__lzcnt16" || n == "__lzcnt" || n == "__lzcnt64" || n == "__bsr") { uint64_t x = A(0).lo & MaskOf(e->a[0]->size); int bits = e->a[0]->size * 8;
        if (!x) { if (n == "__bsr") stop(SemEnd::Unsupported, "bsr of 0"); return Vk(bits); }
        int hi = 63 - __builtin_clzll(x); return Vk(n == "__bsr" ? hi : bits - 1 - hi); }
    if (n == "__OFMUL__" || n == "is_mul_ok") {
        uint8_t w = e->a[0]->size; V a = A(0), b = A(1);
        bool of;
        if (n == "__OFMUL__") { __int128 p = (__int128)S(a.lo, w) * S(b.lo, w); of = p != (__int128)S((uint64_t)p, w); }
        else { unsigned __int128 p = (unsigned __int128)(a.lo & MaskOf(w)) * (b.lo & MaskOf(w)); of = (p >> (w * 8)) != 0; }
        return Vk(n == "__OFMUL__" ? of : !of);
    }
    if (n == "memset" || n == "__stosw" || n == "__stosd" || n == "__stosq" || n == "memcpy" || n == "__movsw" || n == "__movsd" || n == "__movsq") {
        uint8_t w = (n == "memset" || n == "memcpy") ? 1 : n.back() == 'w' ? 2 : n.back() == 'd' ? 4 : 8;
        uint64_t dst = A(0).lo, cnt = A(2).lo;
        if (cnt > 0x100000) stop(SemEnd::Unsupported, "huge rep count");
        bool set = n == "memset" || n.compare(0, 6, "__stos") == 0;
        V v = A(1);
        for (uint64_t i = 0; i < cnt; ++i) {
            if (set) store(dst + i * w, v, w);
            else store(dst + i * w, load(v.lo + i * w, w), w);
        }
        return V{};
    }
    if (n.compare(0, 12, "_Interlocked") == 0) {
        uint64_t a = A(0).lo; V old = load(a, sz), x = e->a.size() > 1 ? A(1) : V{}; V nv = old;
        std::string op = n.substr(12);
        while (!op.empty() && isdigit((unsigned char)op.back())) op.pop_back();
        if (op == "ExchangeAdd") nv = Fit(Vk(old.lo + x.lo), sz);
        else if (op == "Exchange") nv = Fit(x, sz);
        else if (op == "Increment") { nv = Fit(Vk(old.lo + 1), sz); store(a, nv, sz); return nv; }
        else if (op == "Decrement") { nv = Fit(Vk(old.lo - 1), sz); store(a, nv, sz); return nv; }
        else if (op == "And") nv = Fit(Vk(old.lo & x.lo), sz);
        else if (op == "Or") nv = Fit(Vk(old.lo | x.lo), sz);
        else if (op == "Xor") nv = Fit(Vk(old.lo ^ x.lo), sz);
        else if (op == "CompareExchange") { V cmp = A(2); if ((old.lo & MaskOf(sz)) == (cmp.lo & MaskOf(sz))) store(a, x, sz); return old; }
        else stop(SemEnd::Unsupported, "intrinsic " + e->name);
        store(a, nv, sz);
        return old;
    }
    stop(SemEnd::Unsupported, "intrinsic " + e->name);
}

namespace {
// The IR the checker interprets for function `rva` (the form the C text is printed from), kept per decompiler.
const Function* CalleeIr(Decompiler& d, uint32_t rva) {
    static std::mutex mu;
    static std::map<std::pair<Decompiler*, uint32_t>, std::unique_ptr<Function>> cache;
    std::lock_guard<std::mutex> lk(mu);
    auto it = cache.find({ &d, rva });
    if (it != cache.end()) return it->second.get();
    auto f = std::make_unique<Function>();
    std::string err;
    if (d.analyze(rva, *f, err, d.maxDepth)) {
        SwitchFromCompareTrees(*f); DuplicateReturns(*f); Optimize(*f); OutOfSSA(*f); PrepareCfg(*f);
    } else f.reset();
    return (cache[{ &d, rva }] = std::move(f)).get();
}
} // namespace

V Interp::evalCall(const EP& e) {
    if (e->inl && e->a[0]->op == Op::Global) {
        if (const Function* cf = CalleeIr(d, (uint32_t)e->a[0]->k)) {
            Interp N(d, *cf, W, o, R);
            N.parent = this;
            static const int argRegs[4] = { RCX, RDX, R8, R9 };
            for (size_t i = 0; i < cf->params.size() && i + 1 < e->a.size(); ++i) {
                const ParamInfo& p = cf->params[i];
                if (p.slot < 0 || p.slot >= 4) continue;
                bool saw = sawUndef; sawUndef = false;
                V v = eval(e->a[i + 1]);
                sawUndef = saw || sawUndef;
                N.ovr[{ (int)(p.isFloat ? LocKind::Xmm : LocKind::Reg), p.isFloat ? p.slot : argRegs[p.slot] }] = v;
            }
            N.run();
            for (auto& [a, v] : N.mem) if (!W.inFrame(a)) mem[a] = v;
            lastCall = -1;
            return Fit(cf->retFloat ? N.nRetX : N.nRet, e->size);
        }
    }
    SemCall c;
    c.ip = e->ip;
    c.target = eval(e->a[0]).lo;
    if (c.target >= 0x0000800000000000ull) stop(SemEnd::Fault, "call to a non-canonical address");   // #GP on the machine
    const Summary* cs = nullptr;   // a direct call's callee summary: how much of each argument it reads
    if (e->a[0]->op == Op::Global && e->a[0]->k >= d.image().base) cs = d.summary((uint32_t)(e->a[0]->k - d.image().base), d.maxDepth);
    for (size_t i = 1; i < e->a.size(); ++i) {
        bool saw = sawUndef; sawUndef = false;
        V v = eval(e->a[i]);
        c.a.push_back(v.lo); c.asz.push_back(e->a[i]->size); c.aUndef.push_back(sawUndef);
        uint8_t rd = 0;
        if (cs && i - 1 < cs->params.size()) { const ParamInfo& p = cs->params[i - 1]; if (!p.isFloat && !p.unread && p.size <= 8) rd = p.size; }
        c.aRead.push_back(rd);
        sawUndef = saw || sawUndef;
    }
    int k = (int)R.calls.size();
    if (k >= 400) stop(SemEnd::Timeout, "call budget");
    R.calls.push_back(c);
    lastCall = k;
    return Fit(Vk(W.callRet(k), W.clob(k, 32)), e->size);
}

void Interp::run() {
    size_t nv = fn.vars.size();
    web.assign(nv, V{}); def.assign(nv, 0); undefv.assign(nv, 0); warned.assign(nv, 0);
    for (size_t v = 0; v < nv; ++v) {
        if (fn.vars[v].version != 0) continue;
        const Loc& l = fn.locs[fn.vars[v].loc];
        V x;
        auto ov = ovr.find({ (int)l.kind, (int)l.idx });
        if (ov != ovr.end()) x = ov->second;
        else if (l.kind == LocKind::Reg && l.idx >= 0 && l.idx < 16) x = Vk(W.gpr[l.idx]);
        else if (l.kind == LocKind::Xmm && l.idx >= 0 && l.idx < 16) x = Vk(W.xmm[l.idx][0], W.xmm[l.idx][1]);
        else if (l.kind == LocKind::Stack) x = load(W.rsp0() + (uint64_t)l.idx, l.size ? l.size : 8);
        else continue;
        int w = webOf((int)v); web[w] = x; def[w] = 1; noteVar(w, x, false);
    }
    int b = fn.entry;
    uint64_t steps = 0;
    for (;;) {
        const Block& B = fn.b[b];
        if (B.dead) stop(SemEnd::Unsupported, "control reached a dead block");
        execStmts(B, steps);
        const Term& t = B.t;
        if (++steps > o.maxSteps) stop(SemEnd::Timeout, "step budget");   // statement-free loops count too
        switch (t.k) {
        case TK::Jmp: b = B.succ[0]; break;
        case TK::Br: {
            static const bool trace = getenv("REVERSEME_SEM_TRACE") != nullptr;
            bool c = (eval(t.cond).lo & 0xFF) != 0;
            if (trace) fprintf(stderr, "[sem-dc] B%d @%llX %s -> %s\n", b, (unsigned long long)B.start, FormatExpr(fn, t.cond).c_str(), c ? "T" : "F");
            b = c ? B.succ[0] : B.succ[1];
            break;
        }
        case TK::Switch: {
            V x = eval(t.idx); int64_t iv = SignExt(x.lo, t.idx->size); uint64_t uv = x.lo & MaskOf(t.idx->size);
            int to = -1;
            for (auto& [vals, si] : t.cases) for (int64_t cv : vals) if (cv == iv || (uint64_t)cv == uv) to = si;
            if (to < 0) to = t.defaultSucc;
            static const bool trace = getenv("REVERSEME_SEM_TRACE") != nullptr;
            if (trace) fprintf(stderr, "[sem-dc] B%d @%llX switch %s = %lld -> succ %d\n", b, (unsigned long long)B.start, FormatExpr(fn, t.idx).c_str(), (long long)iv, to);
            if (to < 0) stop(SemEnd::Unsupported, "switch value outside its cases");
            b = B.succ[to];
            break;
        }
        case TK::Ret: finishRet(B, steps); return;
        case TK::Unreachable:
            if (parent) stop(SemEnd::Halt, "noreturn");
            R.end = SemEnd::Halt; R.why = "noreturn"; R.steps = steps; return;
        default: stop(SemEnd::Unsupported, "terminator kind");
        }
    }
}

void Interp::finishRet(const Block& B, uint64_t steps) {
    const Term& t = B.t;
    if (parent) {   // a collapsed inline's callee: its result goes back to the caller, the run goes on
        if (fn.retFloat && t.retXmm) nRetX = eval(t.retXmm);
        else if (fn.retSize && t.retVal) nRet = eval(t.retVal);
        return;
    }
    R.end = SemEnd::Return;
    sawUndef = false;
    if (fn.retFloat && t.retXmm) { V v = eval(t.retXmm); R.xmm0[0] = v.lo; R.xmm0[1] = v.hi; }
    else if (fn.retSize && t.retVal) R.rax = eval(t.retVal).lo;
    R.retUndef = sawUndef;
    R.steps = steps;
}

// ---- the structured AST (dc/Struct.h): what the printed C does, statement by statement --------------------
namespace {
enum class Flow { Next, Break, Continue, Goto, Ret, Halt };
struct AstExec {
    Interp& I;
    uint64_t steps = 0;
    int seek = -1;                      // goto in flight: skip everything until the Block of this block id
    int target = -1;
    static bool Has(const Node& n, int blk) {
        if (n.k == NK::Block && n.block == blk) return true;
        for (auto& k : n.kids) if (Has(k, blk)) return true;
        return false;
    }
    Flow exec(const Node& n) {
        switch (n.k) {
        case NK::Seq:
            for (auto& k : n.kids) {
                if (seek >= 0 && !Has(k, seek)) continue;
                Flow f = exec(k);
                if (f != Flow::Next) return f;
            }
            return Flow::Next;
        case NK::Block:
            if (seek >= 0) { if (n.block != seek) return Flow::Next; seek = -1; }
            I.execStmts(I.fn.b[n.block], steps);
            return Flow::Next;
        case NK::Return:
            if (seek >= 0) return Flow::Next;
            I.finishRet(I.fn.b[n.block], steps);
            return Flow::Ret;
        case NK::Unreachable:
            if (seek >= 0) return Flow::Next;
            I.R.end = SemEnd::Halt; I.R.why = "noreturn"; I.R.steps = steps;
            return Flow::Halt;
        case NK::Break: return seek >= 0 ? Flow::Next : Flow::Break;
        case NK::Continue: return seek >= 0 ? Flow::Next : Flow::Continue;
        case NK::Goto:
            if (seek >= 0) return Flow::Next;
            target = n.block;
            return Flow::Goto;
        case NK::If: {
            if (++steps > I.o.maxSteps) I.stop(SemEnd::Timeout, "step budget");
            int arm;
            if (seek >= 0) arm = Has(n.kids[0], seek) ? 0 : Has(n.kids[1], seek) ? 1 : -1;
            else arm = (I.eval(n.cond).lo & 0xFF) != 0 ? 0 : 1;
            return arm < 0 ? Flow::Next : exec(n.kids[arm]);
        }
        case NK::While: case NK::For: case NK::DoWhile: {
            bool first = true;
            for (;;) {
                if (++steps > I.o.maxSteps) I.stop(SemEnd::Timeout, "step budget");
                bool entering = first && seek >= 0;
                if (n.k != NK::DoWhile && !entering) {
                    if (n.kids.size() == 2) I.execStmts(I.fn.b[n.kids[1].block], steps);   // the header statement folded into the condition
                    if (n.cond && (I.eval(n.cond).lo & 0xFF) == 0) return Flow::Next;
                }
                first = false;
                Flow f = exec(n.kids[0]);
                if (f == Flow::Break) return Flow::Next;
                if (f == Flow::Goto || f == Flow::Ret || f == Flow::Halt) return f;
                if (n.k == NK::DoWhile && (I.eval(n.cond).lo & 0xFF) == 0) return Flow::Next;
            }
        }
        case NK::Switch: {
            if (++steps > I.o.maxSteps) I.stop(SemEnd::Timeout, "step budget");
            const Node* hit = nullptr;
            if (seek >= 0) { for (auto& c : n.kids) if (Has(c, seek)) hit = &c; if (!hit) return Flow::Next; }
            else {
                V x = I.eval(n.cond); int64_t iv = SignExt(x.lo, n.cond->size); uint64_t uv = x.lo & MaskOf(n.cond->size);
                for (auto& c : n.kids) if (!c.isDefault) for (int64_t cv : c.vals) if (cv == iv || (uint64_t)cv == uv) hit = &c;
                if (!hit) for (auto& c : n.kids) if (c.isDefault) hit = &c;
                if (!hit) return Flow::Next;
            }
            Flow f = exec(hit->kids[0]);
            return f == Flow::Break ? Flow::Next : f;
        }
        case NK::Try: {   // (no exception is ever thrown here)
            for (auto& k : n.kids) if (seek < 0 || Has(k, seek)) return exec(k);
            return Flow::Next;
        }
        case NK::Case: return exec(n.kids[0]);
        }
        return Flow::Next;
    }
};
} // namespace

void Interp::runAst(const Node& root) {
    size_t nv = fn.vars.size();
    web.assign(nv, V{}); def.assign(nv, 0); undefv.assign(nv, 0); warned.assign(nv, 0);
    for (size_t v = 0; v < nv; ++v) {
        if (fn.vars[v].version != 0) continue;
        const Loc& l = fn.locs[fn.vars[v].loc];
        V x;
        if (l.kind == LocKind::Reg && l.idx >= 0 && l.idx < 16) x = Vk(W.gpr[l.idx]);
        else if (l.kind == LocKind::Xmm && l.idx >= 0 && l.idx < 16) x = Vk(W.xmm[l.idx][0], W.xmm[l.idx][1]);
        else if (l.kind == LocKind::Stack) x = load(W.rsp0() + (uint64_t)l.idx, l.size ? l.size : 8);
        else continue;
        int w = webOf((int)v); web[w] = x; def[w] = 1; noteVar(w, x, false);
    }
    AstExec X{ *this };
    for (int hops = 0; hops < 100000; ++hops) {
        Flow f = X.exec(root);
        if (f == Flow::Ret || f == Flow::Halt) return;
        if (f == Flow::Goto) { X.seek = X.target; continue; }
        stop(SemEnd::Unsupported, X.seek >= 0 ? "goto target missing from the structure" : "structure ended without a return");
    }
    stop(SemEnd::Timeout, "goto budget");
}

} // namespace

void SemInterpRun(Decompiler& d, const Function& fn, const SemWorld& W, const SemOptions& o, SemRun& R) {
    Interp I(d, fn, W, o, R);
    try { I.run(); }
    catch (const Stop& s) { R.end = s.end; R.why = s.why; }
    for (auto& [a, v] : I.mem) if (!W.inFrame(a)) R.writes[a] = v;
}

void SemInterpRunAst(Decompiler& d, const Function& fn, const Node& root, const SemWorld& W, const SemOptions& o, SemRun& R) {
    Interp I(d, fn, W, o, R);
    try { I.runAst(root); }
    catch (const Stop& s) { R.end = s.end; R.why = s.why; }
    for (auto& [a, v] : I.mem) if (!W.inFrame(a)) R.writes[a] = v;
}

} // namespace dc
