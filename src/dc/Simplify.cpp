// dc/Simplify.cpp — expression simplifier: flags -> comparisons, constant
// folding, width cleanup, algebraic identities. Bottom-up, applied to a fixed
// point per node.
#include <set>
#include "dc/Passes.h"
#include "dc/Image.h"

namespace dc {

namespace {

EP C(uint64_t v, uint8_t s) { return Cst(v, s); }
bool IsC(const EP& e, uint64_t v) { return e && e->op == Op::Const && e->k == (v & MaskOf(e->size)); }
bool IsCmpInt(Op o) { return o == Op::Eq || o == Op::Ne || o == Op::Ult || o == Op::Ule || o == Op::Ugt || o == Op::Uge ||
                             o == Op::Slt || o == Op::Sle || o == Op::Sgt || o == Op::Sge; }

Op NegCmp(Op o) {
    switch (o) {
    case Op::Eq: return Op::Ne; case Op::Ne: return Op::Eq;
    case Op::Ult: return Op::Uge; case Op::Uge: return Op::Ult; case Op::Ule: return Op::Ugt; case Op::Ugt: return Op::Ule;
    case Op::Slt: return Op::Sge; case Op::Sge: return Op::Slt; case Op::Sle: return Op::Sgt; case Op::Sgt: return Op::Sle;
    case Op::FUEq: return Op::FONe; case Op::FONe: return Op::FUEq;
    case Op::FEq: return Op::FNe; case Op::FNe: return Op::FEq; case Op::FLt: return Op::FGe; case Op::FGe: return Op::FLt;
    case Op::FLe: return Op::FGt; case Op::FGt: return Op::FLe; case Op::FUnord: return Op::FOrd; case Op::FOrd: return Op::FUnord;
    default: return o;
    }
}
Op SwapCmp(Op o) {
    switch (o) {
    case Op::Ult: return Op::Ugt; case Op::Ugt: return Op::Ult; case Op::Ule: return Op::Uge; case Op::Uge: return Op::Ule;
    case Op::Slt: return Op::Sgt; case Op::Sgt: return Op::Slt; case Op::Sle: return Op::Sge; case Op::Sge: return Op::Sle;
    case Op::FLt: return Op::FGt; case Op::FGt: return Op::FLt; case Op::FLe: return Op::FGe; case Op::FGe: return Op::FLe;
    default: return o;
    }
}
EP Cmp(Op o, EP a, EP b) { return Mk(o, 1, { a, b }); }

// CC(flags) -> boolean expression; nullptr when not expressible.
EP FlagsToCond(const EP& F, CondCode cc) {
    FK k = (FK)F->k; uint8_t s = F->size;
    const EP& r = F->a[0]; const EP& a = F->a[1]; const EP& b = F->a[2];
    auto onValue = [&](const EP& v) -> EP {
        EP z = C(0, v->size);
        switch (cc) {
        case CC_E: return Cmp(Op::Eq, v, z); case CC_NE: return Cmp(Op::Ne, v, z);
        case CC_S: case CC_L: return Cmp(Op::Slt, v, z); case CC_NS: case CC_GE: return Cmp(Op::Sge, v, z);
        case CC_LE: return Cmp(Op::Sle, v, z); case CC_G: return Cmp(Op::Sgt, v, z);
        case CC_BE: return Cmp(Op::Eq, v, z); case CC_A: return Cmp(Op::Ne, v, z);
        case CC_B: return C(0, 1); case CC_AE: return C(1, 1);
        case CC_O: return C(0, 1); case CC_NO: return C(1, 1);
        default: return nullptr;
        }
    };
    switch (k) {
    case FK::Cmp: case FK::Sub:
        // `sub x, y; jz`: test the result the instruction kept, not the overwritten x
        if (k == FK::Sub && (cc == CC_E || cc == CC_NE) && r->op == Op::Var) return onValue(r);
        switch (cc) {
        case CC_E: return Cmp(Op::Eq, a, b); case CC_NE: return Cmp(Op::Ne, a, b);
        case CC_B: return Cmp(Op::Ult, a, b); case CC_AE: return Cmp(Op::Uge, a, b);
        case CC_BE: return Cmp(Op::Ule, a, b); case CC_A: return Cmp(Op::Ugt, a, b);
        case CC_L: return Cmp(Op::Slt, a, b); case CC_GE: return Cmp(Op::Sge, a, b);
        case CC_LE: return Cmp(Op::Sle, a, b); case CC_G: return Cmp(Op::Sgt, a, b);
        case CC_S: return Cmp(Op::Slt, Mk(Op::Sub, s, { a, b }), C(0, s));
        case CC_NS: return Cmp(Op::Sge, Mk(Op::Sub, s, { a, b }), C(0, s));
        default: return nullptr;
        }
    case FK::Test: {
        EP v = ExprEq(a, b) ? a : Mk(Op::And, s, { a, b });
        return onValue(v);
    }
    case FK::Logic: case FK::Shift:
        if (k == FK::Shift && (cc == CC_B || cc == CC_AE) && b->op == Op::Const && F->a.size() > 3 && F->a[3]->op == Op::Const) {
            // CF = the last bit shifted out: bit n-1 (right) or bit width-n (left) of the source
            uint64_t n = b->k, w = (uint64_t)s * 8;
            if (n == 0 || n > w) return nullptr;
            uint64_t bit = F->a[3]->k ? n - 1 : w - n;
            EP v = Mk(Op::And, s, { a, C(1ull << bit, s) });
            return Cmp(cc == CC_B ? Op::Ne : Op::Eq, v, C(0, s));
        }
        if (k == FK::Shift && (cc == CC_B || cc == CC_AE || cc == CC_O || cc == CC_NO)) return nullptr;
        return onValue(r);
    case FK::Add:
        switch (cc) {
        case CC_B: return Cmp(Op::Ult, r, a); case CC_AE: return Cmp(Op::Uge, r, a);
        case CC_L: return Cmp(Op::Slt, r, C(0, s)); case CC_GE: return Cmp(Op::Sge, r, C(0, s));
        case CC_LE: return Cmp(Op::Sle, r, C(0, s)); case CC_G: return Cmp(Op::Sgt, r, C(0, s));
        default: return onValue(r);
        }
    case FK::Inc: case FK::Dec:
        if (cc == CC_B || cc == CC_AE) {   // CF is preserved: ask the previous flags
            if (F->a.size() > 3 && F->a[3]->op == Op::Flags) return FlagsToCond(F->a[3], cc);
            return nullptr;
        }
        if (cc == CC_BE || cc == CC_A) return nullptr;
        return onValue(r);
    case FK::Adc: case FK::Sbb: {
        // carry out of a + b + cin = r: r < a, or r == a with a carry in; borrow of a - b - cin: a < b, or a == b with a borrow in
        if (cc == CC_E || cc == CC_NE || cc == CC_S || cc == CC_NS) return onValue(r);
        if (cc != CC_B && cc != CC_AE) return nullptr;
        if (F->a.size() < 4 || F->a[3]->op != Op::Flags) return nullptr;
        EP cin = FlagsToCond(F->a[3], CC_B);
        if (!cin) return nullptr;
        EP lt = k == FK::Adc ? Cmp(Op::Ult, r, a) : Cmp(Op::Ult, a, b);
        EP eq = k == FK::Adc ? Cmp(Op::Eq, r, a) : Cmp(Op::Eq, a, b);
        EP c = Mk(Op::LOr, 1, { lt, Mk(Op::LAnd, 1, { eq, cin }) });
        return cc == CC_B ? c : Mk(Op::LNot, 1, { c });
    }
    case FK::Neg:
        if (cc == CC_B) return Cmp(Op::Ne, a, C(0, s));
        if (cc == CC_AE) return Cmp(Op::Eq, a, C(0, s));
        return onValue(r);
    case FK::Blsr:
        if (cc == CC_B) return Cmp(Op::Eq, a, C(0, s));
        if (cc == CC_AE) return Cmp(Op::Ne, a, C(0, s));
        if (cc == CC_BE || cc == CC_A) return nullptr;
        return onValue(r);
    case FK::PTest: {
        EP z = Cmp(Op::Eq, r, C(0xFFFF, s)), c = Cmp(Op::Eq, a, C(0xFFFF, s));
        switch (cc) {
        case CC_E: return z; case CC_NE: return Cmp(Op::Ne, r, C(0xFFFF, s));
        case CC_B: return c; case CC_AE: return Cmp(Op::Ne, a, C(0xFFFF, s));
        case CC_BE: return Mk(Op::LOr, 1, { c, z });
        case CC_A: return Mk(Op::LNot, 1, { Mk(Op::LOr, 1, { c, z }) });
        default: return nullptr;
        }
    }
    case FK::ZeroCount: {
        // LZCNT/TZCNT set CF for zero input (a full-width count) and ZF for zero result.
        EP cf = Cmp(Op::Eq, r, C(s * 8, s)), zf = Cmp(Op::Eq, r, C(0, s));
        switch (cc) {
        case CC_B: return cf; case CC_AE: return Cmp(Op::Ne, r, C(s * 8, s));
        case CC_E: return zf; case CC_NE: return Cmp(Op::Ne, r, C(0, s));
        case CC_BE: return Mk(Op::LOr, 1, { cf, zf });
        case CC_A: return Mk(Op::LNot, 1, { Mk(Op::LOr, 1, { cf, zf }) });
        default: return nullptr;
        }
    }
    case FK::PopCount:
        // Only ZF can be set, and the result is always nonnegative.
        if (cc == CC_P || cc == CC_NP) return C(cc == CC_NP, 1);
        return onValue(r);
    case FK::FCmp:
        switch (cc) {
        case CC_A: return Cmp(Op::FGt, a, b); case CC_AE: return Cmp(Op::FGe, a, b);
        case CC_B: return Cmp(Op::FLt, a, b); case CC_BE: return Cmp(Op::FLe, a, b);
        // UCOMIS sets ZF for equal and for unordered operands.
        case CC_E: return Cmp(Op::FUEq, a, b); case CC_NE: return Cmp(Op::FONe, a, b);
        case CC_P: return Cmp(Op::FUnord, a, b); case CC_NP: return Cmp(Op::FOrd, a, b);
        default: return nullptr;
        }
    case FK::Bt: {
        // `(x & (1 << n)) != 0`: what MSVC compiles to `bt` (`((x >> n) & 1) != 0` is shr + and), n at its full width (bt
        // reduces the bit index itself; a byte n made the rebuild `movzx` it: sub_14036A680)
        EP bit = Mk(Op::And, s, { a, Mk(Op::Shl, s, { C(1, s), b }) });
        if (b->op == Op::Const) bit = Mk(Op::And, s, { a, C(1ull << (b->k & 63), s) });
        if (cc == CC_B) return Cmp(Op::Ne, bit, C(0, s));
        if (cc == CC_AE) return Cmp(Op::Eq, bit, C(0, s));
        return nullptr;
    }
    case FK::Mul: case FK::UMul: {   // CF = OF = the product does not fit
        if (cc != CC_O && cc != CC_NO && cc != CC_B && cc != CC_AE) return nullptr;
        EP ok = k == FK::Mul ? Mk(Op::LNot, 1, { IntrinE("__OFMUL__", 1, { a, b }, Ty::Bool) }) : IntrinE("is_mul_ok", 1, { a, b }, Ty::Bool);
        return (cc == CC_NO || cc == CC_AE) ? ok : Mk(Op::LNot, 1, { ok });
    }
    default: return nullptr;
    }
}

bool Fits(uint64_t v, uint8_t from, uint8_t to, bool sgn) {
    if (to >= 8) return true;
    if (!sgn) return (v & ~MaskOf(to)) == 0;
    int64_t sv = SignExt(v, from); int64_t lo = -(1ll << (to * 8 - 1)), hi = (1ll << (to * 8 - 1)) - 1;
    return sv >= lo && sv <= hi;
}

EP FoldBin(Op op, uint8_t s, uint64_t x, uint64_t y) {
    uint64_t m = MaskOf(s); x &= m; y &= m; uint64_t r;
    int bits = s * 8;
    switch (op) {
    case Op::Add: r = x + y; break; case Op::Sub: r = x - y; break; case Op::Mul: r = x * y; break;
    case Op::And: r = x & y; break; case Op::Or: r = x | y; break; case Op::Xor: r = x ^ y; break;
    case Op::Shl: r = y >= (uint64_t)bits ? 0 : x << y; break;
    case Op::Shr: r = y >= (uint64_t)bits ? 0 : x >> y; break;
    case Op::Sar: r = (uint64_t)(SignExt(x, s) >> (y >= (uint64_t)bits ? bits - 1 : y)); break;
    case Op::UDiv: if (!y) return nullptr; r = x / y; break;
    case Op::URem: if (!y) return nullptr; r = x % y; break;
    case Op::Eq: return C(x == y, 1); case Op::Ne: return C(x != y, 1);
    case Op::Ult: return C(x < y, 1); case Op::Ule: return C(x <= y, 1); case Op::Ugt: return C(x > y, 1); case Op::Uge: return C(x >= y, 1);
    case Op::Slt: return C(SignExt(x, s) < SignExt(y, s), 1); case Op::Sle: return C(SignExt(x, s) <= SignExt(y, s), 1);
    case Op::Sgt: return C(SignExt(x, s) > SignExt(y, s), 1); case Op::Sge: return C(SignExt(x, s) >= SignExt(y, s), 1);
    default: return nullptr;
    }
    return C(r, s);
}

EP Rule(const EP& e);   // one rewrite step; nullptr = no change

} // namespace

static thread_local int g_simpDepth = 0;
static thread_local const Image* g_simpImage = nullptr;   // read-only constants (SetSimplifyImage)

// Bits of a constant operand: a Const, or an 8/16-byte load from read-only data (an SSE mask
// kept as a load because its bit pattern is a NaN).
static bool ConstBits(const EP& e, uint64_t& lo) {
    if (e->op == Op::Const) { lo = e->k; return true; }
    if (e->op == Op::ZExt) return ConstBits(e->a[0], lo);
    if (e->op == Op::Load && e->a[0]->op == Op::Global && g_simpImage && g_simpImage->isReadOnlyData((uint32_t)e->a[0]->k)) {
        lo = e->size >= 8 ? g_simpImage->u64((uint32_t)e->a[0]->k) : g_simpImage->u32((uint32_t)e->a[0]->k); return true;
    }
    return false;
}
static bool IsIntrin(const EP& e, const char* n) { return e->op == Op::Intrin && e->name == n; }
static int CountEffects(const EP& e) {
    int n = (e->op == Op::Call || (e->op == Op::Intrin && !e->name.empty() && e->name[0] == '!')) ? 1 : 0;
    for (auto& k : e->a) n += CountEffects(k);
    return n;
}

void SetSimplifyImage(const Image* im) { g_simpImage = im; }
const Image* SimplifyImage() { return g_simpImage; }
// REVERSEME_DC_VARIANT="no-homed,memset,..": per-run switches of the printing-only rules (a best-of build compiles one tree per
// variant and keeps each function's best, tools/emit/bestof.py). Empty: the defaults.
static const std::set<std::string>& VariantSet() {
    static const std::set<std::string> v = [] {
        std::set<std::string> r; const char* e = getenv("REVERSEME_DC_VARIANT");
        std::string s = e ? e : "", cur;
        for (char c : s + ",") { if (c == ',' || c == ' ') { if (!cur.empty()) r.insert(cur); cur.clear(); } else cur += c; }
        return r;
    }();
    return v;
}
bool DcVariant(const char* name) { return VariantSet().count(name) != 0; }
std::string DcVariantTag() {
    std::string t; for (auto& x : VariantSet()) t += (t.empty() ? "" : "+") + x;
    return t;
}
bool IsReadOnlyLoad(const EP& e) {
    return e->op == Op::Load && e->size <= 16 && e->a[0]->op == Op::Global && g_simpImage && g_simpImage->isReadOnlyData((uint32_t)e->a[0]->k);
}

EP Simplify(const EP& e) {
    return Subst(e, [](const EP& x) -> EP {
        EP n = Rule(x);
        // an algebraic identity may discard an operand (`Low1((f() & ~0xFF) | 1)` -> 1);
        // never when that operand makes a call
        if (n && HasSideEffects(x) && CountEffects(n) < CountEffects(x)) return nullptr;
        if (!n || g_simpDepth > 24) return n;
        ++g_simpDepth; EP r = Simplify(n); --g_simpDepth;
        return r;
    });
}

} // namespace dc


namespace dc {
namespace {

bool IsNarrowable(Op o) { return o == Op::Add || o == Op::Sub || o == Op::Mul || o == Op::And || o == Op::Or || o == Op::Xor; }

EP Rule(const EP& e) {
    const auto& A = e->a;
    uint8_t s = e->size;
    uint64_t x, y;
    // a lane-0 merge into a zeroed register (`xorps xmm0, xmm0; movss xmm0, xmm1`) is the scalar zero-extended
    if ((IsIntrin(e, "_mm_movss") || IsIntrin(e, "_mm_movsd")) && A.size() == 2 && A[0]->op == Op::Const && A[0]->k == 0)
        return Mk(Op::ZExt, s, { Mk(Op::Low, e->name == "_mm_movss" ? 4 : 8, { A[1] }) });
    switch (e->op) {
    case Op::CC:
        if (A[0]->op == Op::Flags) return FlagsToCond(A[0], (CondCode)e->k);
        return nullptr;
    case Op::Add: case Op::Sub: case Op::Mul: case Op::And: case Op::Or: case Op::Xor:
    case Op::Shl: case Op::Shr: case Op::Sar: case Op::UDiv: case Op::URem: {
        if (A.size() != 2) return nullptr;
        if (IsConst(A[0], &x) && IsConst(A[1], &y)) return FoldBin(e->op, s, x, y);
        bool comm = e->op == Op::Add || e->op == Op::Mul || e->op == Op::And || e->op == Op::Or || e->op == Op::Xor;
        if (comm && A[0]->op == Op::Const && A[1]->op != Op::Const) return Mk(e->op, s, { A[1], A[0] });
        // MSVC's signed division by 2^k, folded back to the source's `x / 2^k` (which compiles to the same `cdq; and edx, m;
        // add eax, edx; sar eax, k`): (x + (x >> 31 & (2^k - 1))) >> k, and for k = 1 (x + (x >>> 31)) >> 1 / (x - (x >> 31)) >> 1.
        // Printed expanded, cl compiled dc's text with `sar`-based rounding instead (246 sites in reach_tag_test, 92 files)
        if (e->op == Op::Sar && (s == 4 || s == 8) && IsConst(A[1], &y) && y >= 1 && y < (uint64_t)s * 8 - 1 && A[0]->size == s) {
            const uint64_t top = (uint64_t)s * 8 - 1;
            const EP& sum = A[0];
            auto signOf = [&](const EP& t, const EP& v) {   // t is `v >> top` (arithmetic): all ones when v < 0
                uint64_t c; return t->op == Op::Sar && t->a.size() == 2 && IsConst(t->a[1], &c) && c == top && ExprEq(t->a[0], v);
            };
            if (sum->a.size() == 2 && !HasSideEffects(sum)) {
                for (int side = 0; side < 2; ++side) {
                    const EP& v = sum->a[side]; const EP& bias = sum->a[1 - side];
                    bool ok = false; uint64_t m;
                    if (sum->op == Op::Add && bias->op == Op::And && bias->a.size() == 2 && IsConst(bias->a[1], &m) && m == (1ull << y) - 1 && signOf(bias->a[0], v)) ok = true;
                    if (sum->op == Op::Add && y == 1 && bias->op == Op::Shr && bias->a.size() == 2 && IsConst(bias->a[1], &m) && m == top && ExprEq(bias->a[0], v)) ok = true;
                    if (sum->op == Op::Sub && side == 0 && y == 1 && signOf(bias, v)) ok = true;
                    if (ok && v->size == s) return Mk(Op::SDiv, s, { v, C(1ull << y, s) });
                    if (sum->op == Op::Sub) break;   // (x - bias) is not commutative
                }
            }
        }
        if (IsConst(A[1], &y)) {
            if (y == 0 && (e->op == Op::Add || e->op == Op::Sub || e->op == Op::Or || e->op == Op::Xor || e->op == Op::Shl || e->op == Op::Shr || e->op == Op::Sar)) return A[0];
            if (y == 0 && (e->op == Op::Mul || e->op == Op::And)) return C(0, s);
            if (y == 1 && (e->op == Op::Mul || e->op == Op::UDiv)) return A[0];
            if (y == MaskOf(s) && e->op == Op::And) return A[0];
            if (y == MaskOf(s) && e->op == Op::Or) return C(MaskOf(s), s);   // `or r, -1` (a call operand survives: see Simplify)
            if (e->op == Op::Sub) return Mk(Op::Add, s, { A[0], C(0 - y, s) });
            // (x + c1) + c2
            if (e->op == Op::Add && A[0]->op == Op::Add && IsConst(A[0]->a[1], &x)) return Mk(Op::Add, s, { A[0]->a[0], C(x + y, s) });
            if (e->op == Op::Add && A[0]->op == Op::StackAddr) return StackAddrE((int64_t)A[0]->k + SignExt(y, s));
            // image-relative addressing (`lea r8, __ImageBase` ... `[r8 + idx*8 + 4E39F20h]`): the constant is a global's RVA. As
            // `&__ImageBase + K` it only works while the rebuilt image keeps the original layout; as the global it is a symbol
            if (e->op == Op::Add && s == 8 && y < 0x40000000 && A[0]->op == Op::Global && A[0]->k == 0) return GlobalE((uint32_t)y);
            if (e->op == Op::Add && s == 8 && y < 0x40000000 && A[0]->op == Op::Add && A[0]->a[0]->op == Op::Global && A[0]->a[0]->k == 0 &&
                A[0]->a[1]->op != Op::Const) return Mk(Op::Add, s, { GlobalE((uint32_t)y), A[0]->a[1] });
            // &global_in_header + K: a split base-relative access -- `&__ImageBase + c1` folded to a header RVA
            // (sectionOf == null) and the real offset c2 was left over. Recombine into the real target so the
            // emitted data image names a defined .data/.rdata symbol, not a PE-header byte it never emits.
            if (e->op == Op::Add && s == 8 && A[0]->op == Op::Global && (uint64_t)A[0]->k + y < 0x40000000 &&
                g_simpImage && !g_simpImage->sectionOf((uint32_t)A[0]->k) && g_simpImage->sectionOf((uint32_t)(A[0]->k + y)))
                return GlobalE((uint32_t)(A[0]->k + y));
            if (e->op == Op::And && A[0]->op == Op::And && IsConst(A[0]->a[1], &x)) return Mk(Op::And, s, { A[0]->a[0], C(x & y, s) });
            // x & 0xFF.. (zero extension of a narrower value)
            if (e->op == Op::And && A[0]->size == s) {
                for (uint8_t n : { 1, 2, 4 }) if (n < s && y == MaskOf(n)) {
                    if (A[0]->op == Op::ZExt && A[0]->a[0]->size <= n) return A[0];
                    return Mk(Op::ZExt, s, { Mk(Op::Low, n, { A[0] }) });
                }
            }
            if (e->op == Op::And && A[0]->op == Op::ZExt && (y & MaskOf(A[0]->a[0]->size)) == MaskOf(A[0]->a[0]->size)) return A[0];
            // PPC rlwinm bit-field extract: ROL(x, r) & m  ->  (x >> (bits - r)) & m, when m is a low
            // contiguous mask (1<<w)-1 whose width w <= r (so no rotate wrap). Turns the pervasive
            // `__ROL4__(v, 0x1A) & 1` into the readable `(v >> 6) & 1`; also low-bit field extracts.
            if (e->op == Op::And && A[0]->op == Op::Rol && A[0]->a.size() == 2 && IsConst(A[0]->a[1], &x)) {
                unsigned bits = (unsigned)s * 8; uint64_t r = bits ? x % bits : 0; uint64_t m = y & MaskOf(s);
                if (r >= 1 && m != 0 && (m & (m + 1)) == 0) {           // m == (1<<w)-1 (contiguous from bit 0)
                    unsigned w = 0; for (uint64_t t = m; t; t >>= 1) ++w;
                    if (w <= r) return Mk(Op::And, s, { Mk(Op::Shr, s, { A[0]->a[0], C(bits - r, s) }), C(m, s) });
                }
            }
            if (e->op == Op::Mul && A[0]->op == Op::Mul && IsConst(A[0]->a[1], &x)) return Mk(Op::Mul, s, { A[0]->a[0], C(x * y, s) });
        }
        // An image-base-relative address in ANY grouping -- `(idx + &__ImageBase) + K`, `&__ImageBase + (idx + K)`,
        // `((base + i) + j) + K` ... (a table lookup `[r8 + rcx + 9253A0h]` with r8 = __ImageBase): flatten the add
        // chain, and if it holds one header-resident global (the image base, or a header byte a partial fold left)
        // plus constants landing inside a section, that sum is a global's RVA. Kept as `&__ImageBase + RVA` it reads
        // whatever the REBUILT image has at that RVA -- its .text grew, so .rdata/.data moved and a .rdata table
        // lookup silently read code bytes. As the global it is a symbol and follows its object.
        if (e->op == Op::Add && s == 8 && g_simpImage) {
            std::vector<EP> terms; uint64_t K = 0;
            std::function<void(const EP&, int)> flat = [&](const EP& x, int d) {
                uint64_t c;
                if (x->op == Op::Add && x->size == 8 && x->a.size() == 2 && d < 8) { flat(x->a[0], d + 1); flat(x->a[1], d + 1); return; }
                if (IsConst(x, &c)) { K += c; return; }
                terms.push_back(x);
            };
            flat(e, 0);
            // `&__ImageBase + idx + (&g - &__ImageBase)` (Opt.cpp RelinkSplitRvas, once the RVA's var inlined): the bases cancel
            for (size_t i = 0; i < terms.size(); ++i) {
                const EP& d = terms[i];
                if (d->op != Op::Sub || d->a.size() != 2 || d->a[0]->op != Op::Global || d->a[1]->op != Op::Global || d->a[1]->k != 0) continue;
                for (size_t j = 0; j < terms.size(); ++j) {
                    if (j == i || terms[j]->op != Op::Global || terms[j]->k != 0) continue;
                    EP r = d->a[0];
                    if (K) r = Mk(Op::Add, s, { r, C(K, s) });
                    for (size_t m = 0; m < terms.size(); ++m) if (m != i && m != j) r = Mk(Op::Add, s, { r, terms[m] });
                    return r;
                }
            }
            int gi = -1;
            for (size_t i = 0; i < terms.size(); ++i)
                if (terms[i]->op == Op::Global && !g_simpImage->sectionOf((uint32_t)terms[i]->k)) { gi = gi == -1 ? (int)i : -2; }
            if (gi >= 0 && K) {
                uint64_t t = terms[gi]->k + K;
                if (t < 0x40000000 && g_simpImage->sectionOf((uint32_t)t)) {
                    EP r = GlobalE((uint32_t)t);
                    for (size_t i = 0; i < terms.size(); ++i) if ((int)i != gi) r = Mk(Op::Add, s, { r, terms[i] });
                    return r;
                }
            }
        }
        if (ExprEq(A[0], A[1])) {
            if (e->op == Op::Xor || e->op == Op::Sub) return C(0, s);
            if (e->op == Op::And || e->op == Op::Or) return A[0];
        }
        if (e->op == Op::Sub) return nullptr;
        // x + (-y) stays; x + Neg(y) -> x - y; Neg(y) + c -> c - y
        if (e->op == Op::Add && A[1]->op == Op::Neg) return Mk(Op::Sub, s, { A[0], A[1]->a[0] });
        if (e->op == Op::Add && A[0]->op == Op::Neg && IsConst(A[1])) return Mk(Op::Sub, s, { A[1], A[0]->a[0] });
        return nullptr;
    }
    case Op::Neg: if (IsConst(A[0], &x)) return C(0 - x, s); if (A[0]->op == Op::Neg) return A[0]->a[0]; return nullptr;
    case Op::Not: if (IsConst(A[0], &x)) return C(~x, s); if (A[0]->op == Op::Not) return A[0]->a[0]; return nullptr;
    case Op::Low: {
        const EP& v = A[0];
        if (v->size == s) return v;
        if (v->size < s) return Mk(Op::ZExt, s, { v });
        // the low lane of a lane-0 merge (`movss xmm0, xmm1`, Lift.cpp) is the source's
        if ((IsIntrin(v, "_mm_movss") && s <= 4) || (IsIntrin(v, "_mm_movsd") && s <= 8)) { if (v->a.size() == 2) return Mk(Op::Low, s, { v->a[1] }); }
        // scalar lanes of SSE conversions / abs masks (MSVC's fabsf: cvtps2pd; andps [mask]; cvtpd2ps)
        if (s == 4 && IsIntrin(v, "_mm_cvtpd2ps") && v->a.size() == 1) return Mk(Op::FConv, 4, { Mk(Op::Low, 8, { v->a[0] }) });
        if (s == 8 && IsIntrin(v, "_mm_cvtps2pd") && v->a.size() == 1) return Mk(Op::FConv, 8, { Mk(Op::Low, 4, { v->a[0] }) });
        if ((s == 8 || s == 4) && (IsIntrin(v, "_mm_andps") || IsIntrin(v, "_mm_andpd")) && v->a.size() == 2) {
            uint64_t m;
            for (int i = 0; i < 2; ++i)
                if (ConstBits(v->a[i], m) && (s == 8 ? m == 0x7FFFFFFFFFFFFFFFull : (m & 0xFFFFFFFFull) == 0x7FFFFFFFull))
                    return Mk(Op::FAbs, s, { Mk(Op::Low, s, { v->a[1 - i] }) });
        }
        if ((s == 8 || s == 4) && (IsIntrin(v, "_mm_xorps") || IsIntrin(v, "_mm_xorpd")) && v->a.size() == 2) {
            uint64_t m;   // lane 0 of a packed sign-mask xor: `-x`
            for (int i = 0; i < 2; ++i)
                if (ConstBits(v->a[i], m) && (s == 8 ? m == 0x8000000000000000ull : (m & 0xFFFFFFFFull) == 0x80000000ull))
                    return Mk(Op::FNeg, s, { Mk(Op::Low, s, { v->a[1 - i] }) });
        }
        if (IsConst(v, &x)) return C(x, s);
        if (v->op == Op::ZExt || v->op == Op::SExt) {
            const EP& in = v->a[0];
            if (in->size == s) return in;
            if (in->size > s) return Mk(Op::Low, s, { in });
            return Mk(v->op, s, { in });
        }
        if (v->op == Op::Low) return Mk(Op::Low, s, { v->a[0] });
        // a load read narrower than the instruction made it: k keeps the instruction's width (the emitter prints a load MSVC
        // did not narrow itself as volatile -- `mov eax, dword ptr [g]; test al, 1` is `(char)*(volatile int *)&g`; a plain
        // `g & 1` compiles to `test byte ptr [g], 1`)
        if (v->op == Op::Load && v->a[0]) {
            auto n = std::make_shared<Expr>(*Mk(Op::Load, s, { v->a[0] }));
            n->k = v->k ? v->k : v->size;
            n->ty = Ty::Unk;
            return n;
        }
        if (IsNarrowable(v->op)) return Mk(v->op, s, { Mk(Op::Low, s, { v->a[0] }), Mk(Op::Low, s, { v->a[1] }) });
        if ((v->op == Op::Shl) && v->a[1]->op == Op::Const) {
            if (v->a[1]->k >= (uint64_t)s * 8) return C(0, s);   // `(x << 32)` seen through its low byte is 0, not a byte shifted by 32
            return Mk(Op::Shl, s, { Mk(Op::Low, s, { v->a[0] }), v->a[1] });
        }
        if (v->op == Op::Not || v->op == Op::Neg) return Mk(v->op, s, { Mk(Op::Low, s, { v->a[0] }) });
        if (v->op == Op::Ite) return Mk(Op::Ite, s, { v->a[0], Mk(Op::Low, s, { v->a[1] }), Mk(Op::Low, s, { v->a[2] }) });
        if ((v->op == Op::SDiv || v->op == Op::UDiv || v->op == Op::SRem || v->op == Op::URem) && v->a.size() == 2) {
            bool sg = v->op == Op::SDiv || v->op == Op::SRem; Op ext = sg ? Op::SExt : Op::ZExt;
            const EP& p = v->a[0]; const EP& q = v->a[1];
            // (a constant was already folded, so its extension is gone: the operation says which one it had)
            auto narrow = [&](const EP& o) -> EP {
                if (o->op == ext && o->a[0]->size == s) return o->a[0];
                if (o->op != Op::Const) return nullptr;
                const uint64_t lo = o->k & MaskOf(s);
                if (s < 8 && (o->k & MaskOf(v->size)) != ((sg ? (uint64_t)SignExt(lo, s) : lo) & MaskOf(v->size))) return nullptr;
                return C(lo, s);
            };
            if (EP n = narrow(p)) if (EP d = narrow(q); d && (p->op != Op::Const || q->op != Op::Const)) return Mk(v->op, s, { n, d });
        }
        return nullptr;
    }
    case Op::ZExt: case Op::SExt: {
        const EP& v = A[0];
        if (v->size == s) return v;
        if (v->size > s) return Mk(Op::Low, s, { v });
        if (IsConst(v, &x)) return C(e->op == Op::ZExt ? x : (uint64_t)SignExt(x, v->size), s);
        if (v->op == e->op) return Mk(e->op, s, { v->a[0] });
        if (e->op == Op::SExt && v->op == Op::ZExt) return Mk(Op::ZExt, s, { v->a[0] });
        return nullptr;
    }
    case Op::Concat: {
        const EP& hi = A[0]; const EP& lo = A[1];
        if (IsC(hi, 0)) return Mk(Op::ZExt, s, { lo });
        if (hi->op == Op::Sar && IsConst(hi->a[1], &y) && y == (uint64_t)lo->size * 8 - 1 && ExprEq(hi->a[0], lo)) return Mk(Op::SExt, s, { lo });
        return nullptr;
    }
    case Op::Ite:
        if (ExprEq(A[1], A[2])) return A[1];
        if (IsConst(A[0], &x)) return x ? A[1] : A[2];
        return nullptr;
    case Op::LNot: {
        const EP& v = A[0];
        if (IsConst(v, &x)) return C(!x, 1);
        if (v->op == Op::LNot) return v->a[0];
        if (IsCmpOp(v->op)) return Mk(NegCmp(v->op), 1, v->a);
        if (v->op == Op::LAnd) return Mk(Op::LOr, 1, { Mk(Op::LNot, 1, { v->a[0] }), Mk(Op::LNot, 1, { v->a[1] }) });
        if (v->op == Op::LOr) return Mk(Op::LAnd, 1, { Mk(Op::LNot, 1, { v->a[0] }), Mk(Op::LNot, 1, { v->a[1] }) });
        return Mk(Op::Eq, 1, { v, C(0, v->size) });
    }
    case Op::FConv: {
        const EP& v = A[0];
        // (float)(double)x == x; (float)fabs((double)x) == fabsf(x) (both conversions are exact)
        if (s == 4 && v->op == Op::FConv && v->size == 8 && v->a[0]->size == 4) return v->a[0];
        if (s == 4 && v->op == Op::FAbs && v->size == 8 && v->a[0]->op == Op::FConv && v->a[0]->a[0]->size == 4)
            return Mk(Op::FAbs, 4, { v->a[0]->a[0] });
        break;
    }
    case Op::LAnd: case Op::LOr: {
        // !__isunordered(a, b) && a == b  ->  a == b ;  __isunordered(a, b) || a != b  ->  a != b
        // (C's == is already false, and != already true, when either side is a NaN)
        const EP& x = A[0]; const EP& y = A[1];
        EP ord = x;
        bool isOrd = e->op == Op::LAnd ? (x->op == Op::FOrd || (x->op == Op::LNot && x->a[0]->op == Op::FUnord))
                                       : (x->op == Op::FUnord);
        if (x->op == Op::LNot) ord = x->a[0];
        Op want = e->op == Op::LAnd ? Op::FEq : Op::FNe;
        if (isOrd && (y->op == want || y->op == (e->op == Op::LAnd ? Op::FUEq : Op::FONe)) && ord->a.size() == 2 &&
            ((ExprEq(ord->a[0], y->a[0]) && ExprEq(ord->a[1], y->a[1])) || (ExprEq(ord->a[0], y->a[1]) && ExprEq(ord->a[1], y->a[0]))))
            return Cmp(want, y->a[0], y->a[1]);
        break;
    }
    default: break;
    }
    if (IsCmpInt(e->op) && A.size() == 2) {
        EP a = A[0], b = A[1]; Op o = e->op;
        if (IsConst(a, &x) && IsConst(b, &y)) return FoldBin(o, a->size, x, y);
        if (a->op == Op::Const && b->op != Op::Const) return Cmp(SwapCmp(o), b, a);
        // unsigned x <= 0 / x > 0 / x >= 1 / x < 1: zero tests
        if ((o == Op::Ule && IsC(b, 0)) || (o == Op::Ult && IsC(b, 1))) return Cmp(Op::Eq, a, C(0, b->size));
        if ((o == Op::Ugt && IsC(b, 0)) || (o == Op::Uge && IsC(b, 1))) return Cmp(Op::Ne, a, C(0, b->size));
        if ((o == Op::Eq || o == Op::Ne) && IsC(b, 0)) {
            // ((x >> c) & m) == 0  ->  (x & (m << c)) == 0   (also through a narrowing Low)
            if (a->op == Op::And && IsConst(a->a[1], &y)) {
                EP sh = a->a[0]; uint8_t lw = a->size;
                if (sh->op == Op::Low) { lw = sh->size; sh = sh->a[0]; }
                uint64_t c;
                if ((sh->op == Op::Shr || sh->op == Op::Sar) && IsConst(sh->a[1], &c) && c < 64 && !HasSideEffects(sh->a[0])) {
                    EP xx = sh->a[0]; unsigned bits = xx->size * 8;
                    uint64_t m = y & MaskOf(lw);
                    // the shifted-in high bits must not reach the mask, and m << c must fit x
                    bool ok = m && c < bits && (m >> (bits - c > 63 ? 63 : bits - c)) == 0 && (sh->op == Op::Shr || (m << c) >> c == m);
                    if (ok && c + (64 - __builtin_clzll(m)) <= bits) return Cmp(o, Mk(Op::And, xx->size, { xx, C(m << c, xx->size) }), C(0, xx->size));
                }
            }
            if (a->op == Op::Neg) return Cmp(o, a->a[0], C(0, a->a[0]->size));
            if (a->op == Op::Sub || a->op == Op::Xor) return Cmp(o, a->a[0], a->a[1]);
            if (a->op == Op::Add && a->a[1]->op == Op::Const) return Cmp(o, a->a[0], C(0 - a->a[1]->k, a->size));
            if (a->ty == Ty::Bool || IsCmpOp(a->op) || a->op == Op::LAnd || a->op == Op::LOr) return o == Op::Ne ? a : Mk(Op::LNot, 1, { a });
            if (a->op == Op::ZExt && (IsCmpOp(a->a[0]->op) || a->a[0]->ty == Ty::Bool)) return o == Op::Ne ? a->a[0] : Mk(Op::LNot, 1, { a->a[0] });
        }
        if ((o == Op::Eq || o == Op::Ne) && IsC(b, 1) && a->op == Op::ZExt && IsCmpOp(a->a[0]->op)) return o == Op::Eq ? a->a[0] : Mk(Op::LNot, 1, { a->a[0] });
        // compare at the narrower width when the constant fits
        if (IsConst(b, &y) && (a->op == Op::ZExt || a->op == Op::SExt)) {
            bool sgnCmp = o == Op::Slt || o == Op::Sle || o == Op::Sgt || o == Op::Sge;
            uint8_t n = a->a[0]->size;
            bool ok = (o == Op::Eq || o == Op::Ne) ? (a->op == Op::ZExt ? Fits(y, b->size, n, false) : Fits(y, b->size, n, true))
                    : (a->op == Op::ZExt ? (!sgnCmp && Fits(y, b->size, n, false)) : (sgnCmp && Fits(y, b->size, n, true)));
            if (ok) return Cmp(o, a->a[0], C(y, n));
        }
        if ((a->op == Op::ZExt && b->op == Op::ZExt) || (a->op == Op::SExt && b->op == Op::SExt)) {
            if (a->a[0]->size == b->a[0]->size) {
                bool sgnCmp = o == Op::Slt || o == Op::Sle || o == Op::Sgt || o == Op::Sge;
                if (o == Op::Eq || o == Op::Ne || (a->op == Op::ZExt) != sgnCmp) return Cmp(o, a->a[0], b->a[0]);
            }
        }
        // (x - c1) cmp c2 for equality: x cmp c1 + c2
        if ((o == Op::Eq || o == Op::Ne) && IsConst(b, &y) && a->op == Op::Add && IsConst(a->a[1], &x)) return Cmp(o, a->a[0], C(y - x, a->size));
    }
    if (IsCmpOp(e->op) && A.size() == 2 && e->op >= Op::FEq && e->op <= Op::FOrd) return nullptr;
    if ((e->op == Op::LAnd || e->op == Op::LOr) && A.size() == 2) {
        if (IsConst(A[0], &x)) return e->op == Op::LAnd ? (x ? A[1] : C(0, 1)) : (x ? C(1, 1) : A[1]);
        if (IsConst(A[1], &y)) return e->op == Op::LAnd ? (y ? A[0] : nullptr) : (y ? nullptr : A[0]);
    }
    return nullptr;
}

} // namespace
} // namespace dc
