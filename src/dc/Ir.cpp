// dc/Ir.cpp — expression helpers for the IR decompiler.
#include "dc/Ir.h"

namespace dc {

static const char* kGpr[16] = { "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi","r8","r9","r10","r11","r12","r13","r14","r15" };
const char* GprName(int r) { return (r >= 0 && r < 16) ? kGpr[r] : "?"; }

uint64_t MaskOf(uint8_t size) { return size >= 8 ? ~0ull : ((1ull << (size * 8)) - 1); }
int64_t SignExt(uint64_t v, uint8_t size) {
    if (size >= 8) return (int64_t)v;
    unsigned bits = size * 8; uint64_t m = 1ull << (bits - 1); v &= MaskOf(size);
    return (int64_t)((v ^ m) - m);
}

static thread_local uint64_t g_liftIp = 0;
void SetLiftIp(uint64_t ip) { g_liftIp = ip; }

EP Mk(Op op, uint8_t size, std::vector<EP> a, uint64_t k) {
    auto e = std::make_shared<Expr>(); e->op = op; e->size = size; e->a = std::move(a); e->k = k;
    e->ip = g_liftIp;
    if (!e->ip) for (auto& x : e->a) if (x && x->ip) { e->ip = x->ip; break; }
    if (IsCmpOp(op) || op == Op::LAnd || op == Op::LOr || op == Op::LNot) { e->ty = Ty::Bool; }
    else if (IsFloatOp(op)) e->ty = Ty::Float;
    return e;
}
EP Cst(uint64_t v, uint8_t size) { auto e = std::make_shared<Expr>(); e->op = Op::Const; e->size = size; e->k = v & MaskOf(size); e->ip = g_liftIp; return e; }
EP VarE(int v, uint8_t size) { auto e = std::make_shared<Expr>(); e->op = Op::Var; e->size = size; e->k = (uint64_t)v; e->ip = g_liftIp; return e; }
EP UndefE(uint8_t size) { auto e = std::make_shared<Expr>(); e->op = Op::Undef; e->size = size; return e; }
EP GlobalE(uint32_t rva) { auto e = std::make_shared<Expr>(); e->op = Op::Global; e->size = 8; e->k = rva; e->ty = Ty::Ptr; return e; }
EP StackAddrE(int64_t off) { auto e = std::make_shared<Expr>(); e->op = Op::StackAddr; e->size = 8; e->k = (uint64_t)off; e->ty = Ty::Ptr; return e; }
EP FCst(double v, uint8_t size) { auto e = std::make_shared<Expr>(); e->op = Op::FConst; e->size = size; e->f = v; e->ty = Ty::Float; return e; }
EP IntrinE(const std::string& name, uint8_t size, std::vector<EP> a, Ty ty) {
    auto e = std::make_shared<Expr>(); e->op = Op::Intrin; e->size = size; e->a = std::move(a); e->name = name; e->ty = ty; return e;
}

bool IsConst(const EP& e, uint64_t* v) { if (e && e->op == Op::Const) { if (v) *v = e->k; return true; } return false; }
bool IsCmpOp(Op o) {
    switch (o) { case Op::Eq: case Op::Ne: case Op::Ult: case Op::Ule: case Op::Ugt: case Op::Uge:
                 case Op::Slt: case Op::Sle: case Op::Sgt: case Op::Sge:
                 case Op::FEq: case Op::FNe: case Op::FLt: case Op::FLe: case Op::FGt: case Op::FGe: case Op::FUEq: case Op::FONe: case Op::FUnord: case Op::FOrd:
                     return true; default: return false; }
}
bool IsFloatOp(Op o) {
    switch (o) { case Op::FAdd: case Op::FSub: case Op::FMul: case Op::FDiv: case Op::FNeg: case Op::FAbs: case Op::FSqrt:
                 case Op::FMin: case Op::FMax: case Op::IToF: case Op::UToF: case Op::FConv: case Op::FConst: return true;
                 default: return false; }
}
bool HasSideEffects(const EP& e) {
    if (!e) return false;
    if (e->op == Op::Call) return true;
    if (e->op == Op::Intrin && !e->name.empty() && e->name[0] == '!') return true;   // '!' prefix = volatile intrinsic
    for (auto& k : e->a) if (HasSideEffects(k)) return true;
    return false;
}
bool HasLoad(const EP& e) {
    if (!e) return false;
    if (e->op == Op::Load || e->op == Op::Call) return true;
    for (auto& k : e->a) if (HasLoad(k)) return true;
    return false;
}
bool ExprEq(const EP& x, const EP& y) {
    if (x == y) return true;
    if (!x || !y) return false;
    if (x->op != y->op || x->size != y->size || x->k != y->k || x->a.size() != y->a.size()) return false;
    if (x->op == Op::FConst && x->f != y->f) return false;
    if ((x->op == Op::Intrin || x->op == Op::Call) && x->name != y->name) return false;
    if (x->op == Op::Call) return false;   // two calls are never the same value
    for (size_t i = 0; i < x->a.size(); ++i) if (!ExprEq(x->a[i], y->a[i])) return false;
    return true;
}
void ForEachVar(const EP& e, const std::function<void(int)>& f) {
    if (!e) return;
    if (e->op == Op::Var) { f((int)e->k); return; }
    for (auto& k : e->a) ForEachVar(k, f);
}
EP Subst(const EP& e, const std::function<EP(const EP&)>& f) {
    if (!e) return e;
    std::vector<EP> na; bool changed = false;
    if (!e->a.empty()) {
        na.reserve(e->a.size());
        for (auto& k : e->a) { EP n = Subst(k, f); changed |= (n != k); na.push_back(n); }
    }
    EP cur = e;
    if (changed) { auto c = std::make_shared<Expr>(*e); c->a = std::move(na); cur = c; }
    EP r = f(cur);
    return r ? r : cur;
}

} // namespace dc
