#include "PpcEval.h"
#include <cmath>
#include <cstring>

namespace ppc {
namespace lift {

using namespace dc;

namespace {

double D(uint64_t v) { double d; memcpy(&d, &v, 8); return d; }
float F(uint64_t v) { uint32_t u = (uint32_t)v; float f; memcpy(&f, &u, 4); return f; }
uint64_t BD(double d) { uint64_t v; memcpy(&v, &d, 8); return v; }
uint64_t BF(float f) { uint32_t u; memcpy(&u, &f, 4); return u; }
double Fl(uint64_t v, uint8_t sz) { return sz == 4 ? (double)F(v) : D(v); }
uint64_t FromFl(double d, uint8_t sz) { return sz == 4 ? BF((float)d) : BD(d); }

uint8_t ByteAt(EvalState& st, uint64_t a) {
    auto it = st.mem.find(a);
    if (it != st.mem.end()) return it->second;
    return st.memInit ? st.memInit(a) : 0;
}

}  // namespace

uint64_t EvalExpr(const Function& fn, EvalState& st, const EP& e, bool& undef) {
    auto sub = [&](int i) { return EvalExpr(fn, st, e->a[i], undef); };
    uint8_t s = e->size; uint64_t m = MaskOf(s);
    auto S = [&](uint64_t v, uint8_t sz) { return SignExt(v, sz); };
    switch (e->op) {
    case Op::Const: return e->k & m;
    case Op::FConst: return e->size == 4 ? BF((float)e->f) : BD(e->f);
    case Op::Undef: undef = true; return 0;
    case Op::Global: return e->k;
    case Op::StackAddr: return (st.stackBase + e->k) & m;
    case Op::Var: {
        const VarInfo& vi = fn.vars[(int)e->k]; const Loc& l = fn.locs[vi.loc];
        auto key = std::make_pair((int)l.kind, l.idx);
        if (st.undef.count(key) && st.undef[key]) undef = true;
        auto it = st.val.find(key);
        return (it == st.val.end() ? 0 : it->second) & m;
    }
    case Op::Load: {
        uint64_t a = sub(0), v = 0;
        for (int i = 0; i < s; i++) v = v << 8 | ByteAt(st, a + i);
        return v;
    }
    case Op::Add: return (sub(0) + sub(1)) & m;
    case Op::Sub: return (sub(0) - sub(1)) & m;
    case Op::Mul: return (sub(0) * sub(1)) & m;
    case Op::Neg: return (0 - sub(0)) & m;
    case Op::Not: return ~sub(0) & m;
    case Op::And: return sub(0) & sub(1) & m;
    case Op::Or: return (sub(0) | sub(1)) & m;
    case Op::Xor: return (sub(0) ^ sub(1)) & m;
    case Op::Shl: { uint64_t c = sub(1) & (s == 8 ? 63 : 31); return (sub(0) << c) & m; }
    case Op::Shr: { uint64_t c = sub(1) & (s == 8 ? 63 : 31); return ((sub(0) & m) >> c) & m; }
    case Op::Sar: { uint64_t c = sub(1) & (s == 8 ? 63 : 31); return (uint64_t)(S(sub(0), s) >> c) & m; }
    case Op::Rol: { unsigned bits = s * 8; uint64_t c = sub(1) % bits, x = sub(0) & m; return (c ? (x << c) | (x >> (bits - c)) : x) & m; }
    case Op::UDiv: { uint64_t b = sub(1); if (!b) { undef = true; return 0; } return (sub(0) / b) & m; }
    case Op::SDiv: { int64_t b = S(sub(1), s); if (!b) { undef = true; return 0; } int64_t a = S(sub(0), s); if (a == INT64_MIN && b == -1) { undef = true; return 0; } return (uint64_t)(a / b) & m; }
    case Op::UMulHi: { unsigned __int128 p = (unsigned __int128)(sub(0) & m) * (sub(1) & m); return (uint64_t)(p >> (s * 8)) & m; }
    case Op::SMulHi: { __int128 p = (__int128)S(sub(0), s) * (__int128)S(sub(1), s); return (uint64_t)(p >> (s * 8)) & m; }
    case Op::Eq: return sub(0) == sub(1);
    case Op::Ne: return sub(0) != sub(1);
    case Op::Ult: return sub(0) < sub(1);   case Op::Ule: return sub(0) <= sub(1);
    case Op::Ugt: return sub(0) > sub(1);   case Op::Uge: return sub(0) >= sub(1);
    case Op::Slt: { uint8_t z = e->a[0]->size; return S(sub(0), z) < S(sub(1), z); }
    case Op::Sle: { uint8_t z = e->a[0]->size; return S(sub(0), z) <= S(sub(1), z); }
    case Op::Sgt: { uint8_t z = e->a[0]->size; return S(sub(0), z) > S(sub(1), z); }
    case Op::Sge: { uint8_t z = e->a[0]->size; return S(sub(0), z) >= S(sub(1), z); }
    case Op::LAnd: { uint64_t a = sub(0), b = sub(1); return (a && b) ? 1 : 0; }
    case Op::LOr: { uint64_t a = sub(0), b = sub(1); return (a || b) ? 1 : 0; }
    case Op::LNot: return sub(0) ? 0 : 1;
    case Op::Ite: { uint64_t c = sub(0), a = sub(1), b = sub(2); return (c ? a : b) & m; }
    case Op::ZExt: return sub(0) & MaskOf(e->a[0]->size);
    case Op::SExt: return (uint64_t)S(sub(0), e->a[0]->size) & m;
    case Op::Low: return sub(0) & m;
    case Op::FAdd: return FromFl(Fl(sub(0), s) + Fl(sub(1), s), s);
    case Op::FSub: return FromFl(Fl(sub(0), s) - Fl(sub(1), s), s);
    case Op::FMul: return FromFl(Fl(sub(0), s) * Fl(sub(1), s), s);
    case Op::FDiv: return FromFl(Fl(sub(0), s) / Fl(sub(1), s), s);
    case Op::FNeg: return FromFl(-Fl(sub(0), s), s);
    case Op::FAbs: return FromFl(std::fabs(Fl(sub(0), s)), s);
    case Op::FSqrt: return FromFl(std::sqrt(Fl(sub(0), s)), s);
    case Op::FEq: { uint8_t z = e->a[0]->size; return Fl(sub(0), z) == Fl(sub(1), z); }
    case Op::FNe: { uint8_t z = e->a[0]->size; return Fl(sub(0), z) != Fl(sub(1), z); }
    case Op::FLt: { uint8_t z = e->a[0]->size; return Fl(sub(0), z) < Fl(sub(1), z); }
    case Op::FLe: { uint8_t z = e->a[0]->size; return Fl(sub(0), z) <= Fl(sub(1), z); }
    case Op::FGt: { uint8_t z = e->a[0]->size; return Fl(sub(0), z) > Fl(sub(1), z); }
    case Op::FGe: { uint8_t z = e->a[0]->size; return Fl(sub(0), z) >= Fl(sub(1), z); }
    case Op::FUnord: { uint8_t z = e->a[0]->size; double a = Fl(sub(0), z), b = Fl(sub(1), z); return std::isnan(a) || std::isnan(b); }
    case Op::FConv: return FromFl(Fl(sub(0), e->a[0]->size), s);
    case Op::IToF: return FromFl((double)S(sub(0), e->a[0]->size), s);
    case Op::Bitcast: return sub(0) & m;
    case Op::Intrin:
        if (e->name == "__cntlzw") { uint32_t x = (uint32_t)sub(0); return x ? __builtin_clz(x) : 32; }
        if (e->name == "__cntlzd") { uint64_t x = sub(0); return x ? __builtin_clzll(x) : 64; }
        if (e->name == "__lhbrx" || e->name == "__lwbrx" || e->name == "__ldbrx") {      // byte-reversed load: the address is the argument
            uint64_t a = sub(0), v = 0; for (int i = 0; i < s; i++) v |= (uint64_t)ByteAt(st, a + i) << (8 * i); return v; }
        if (e->name == "__sthbrx" || e->name == "__stwbrx" || e->name == "__stdbrx") {   // byte-reversed value of a store
            uint64_t v = sub(0), r = 0; for (int i = 0; i < s; i++) r = r << 8 | ((v >> (8 * i)) & 0xFF); return r; }
        st.unsupported = true; st.why = "intrinsic " + e->name; return 0;
    default: st.unsupported = true; st.why = "operator"; return 0;
    }
}

void ExecStmts(const Function& fn, EvalState& st, const std::vector<Stmt>& stmts) {
    for (auto& s : stmts) {
        if (s.k == SK::Assign) {
            bool u = false; uint64_t v = EvalExpr(fn, st, s.val, u);
            const Loc& l = fn.locs[fn.vars[s.dst].loc]; auto key = std::make_pair((int)l.kind, l.idx);
            st.val[key] = v; st.undef[key] = u;
        } else if (s.k == SK::Store) {
            bool u = false; uint64_t a = EvalExpr(fn, st, s.addr, u), v = EvalExpr(fn, st, s.val, u);
            for (int i = 0; i < s.size; i++) st.mem[a + i] = (uint8_t)(v >> (8 * (s.size - 1 - i)));
        } else { st.unsupported = true; st.why = s.k == SK::Asm ? "asm: " + s.text : "call"; }
    }
}

}  // namespace lift
}  // namespace ppc
