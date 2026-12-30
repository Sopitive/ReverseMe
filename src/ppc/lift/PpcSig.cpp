#include "PpcAbi.h"
#include <functional>
#include <set>

namespace ppc {
namespace lift {

using namespace dc;

namespace {

// Does v carry a value this function produced or was given (an argument register passed through)?
// passThrough[v]: the live-in value v is read by something other than a return (a parameter the function also uses)
bool Meaningful(const Function& fn, const std::vector<const Stmt*>& def, const std::vector<char>& passThrough, int v, std::vector<char>& seen) {
    if (v < 0 || seen[v]) return false;
    seen[v] = 1;
    const Stmt* s = def[v];
    if (!s) {
        const VarInfo& vi = fn.vars[v]; const Loc& l = fn.locs[vi.loc];
        return vi.version == 0 && passThrough[v] && ((l.kind == LocKind::PGpr && l.idx >= 3 && l.idx <= 10) || (l.kind == LocKind::PFpr && l.idx >= 1 && l.idx <= 13));
    }
    if (s->k == SK::Phi) { for (int a : s->phi) if (Meaningful(fn, def, passThrough, a, seen)) return true; return false; }
    if (s->dst != v) return false;                              // a call's clobber
    if (s->val && s->val->op == Op::Undef) return false;
    if (s->val && s->val->op == Op::Var) return Meaningful(fn, def, passThrough, (int)s->val->k, seen);
    return true;
}
// a return value expression: undefined values mean "returns nothing"
bool MeaningfulExpr(const Function& fn, const std::vector<const Stmt*>& def, const std::vector<char>& pt, const EP& e) {
    if (!e || e->op == Op::Undef) return false;
    if (e->op == Op::Var) { std::vector<char> seen(fn.vars.size(), 0); return Meaningful(fn, def, pt, (int)e->k, seen); }
    return true;
}

uint8_t ValueWidth(const Function& fn, const std::vector<const Stmt*>& def, const EP& e, int depth = 0) {
    if (!e) return 0;
    if (e->op == Op::ZExt || e->op == Op::SExt) return e->a[0]->size;
    if (e->op == Op::Low) return e->size;
    if (e->op == Op::Var && depth < 6) {
        const Stmt* s = def[(int)e->k];
        if (s && s->k == SK::Assign && s->dst == (int)e->k && s->val) return ValueWidth(fn, def, s->val, depth + 1);
        if (s && s->k == SK::Phi) { uint8_t m = 0; for (int a : s->phi) m = std::max(m, ValueWidth(fn, def, VarE(a, fn.vars[a].size), depth + 1)); return m; }
    }
    if (e->op == Op::Call && e->ty != Ty::Unk) return e->size;
    return e->size;
}

}  // namespace

Summary InferPpcSignature(Function& fn) {
    Summary S; S.known = true;
    std::vector<const Stmt*> def(fn.vars.size(), nullptr);
    for (auto& B : fn.b) if (!B.dead) for (auto& s : B.st) for (int d : StmtDefs(s)) def[d] = &s;
    bool intRet = false, fltRet = false; uint8_t iw = 0, fw = 0;
    std::vector<char> pt(fn.vars.size(), 0);
    {   // live-in registers also read by ordinary statements are parameters
        UseInfo U0 = ComputeUses(fn);
        std::vector<int> retUse(fn.vars.size(), 0);
        for (auto& B : fn.b) if (!B.dead && B.t.k == TK::Ret) {
            if (B.t.retVal && B.t.retVal->op == Op::Var) retUse[(int)B.t.retVal->k]++;
            if (B.t.retXmm && B.t.retXmm->op == Op::Var) retUse[(int)B.t.retXmm->k]++;
        }
        for (size_t v = 0; v < fn.vars.size(); ++v) pt[v] = U0.uses[v] > retUse[v];
    }
    for (auto& B : fn.b) {
        if (B.dead || B.t.k != TK::Ret) continue;
        if (MeaningfulExpr(fn, def, pt, B.t.retVal)) { intRet = true; iw = std::max(iw, ValueWidth(fn, def, B.t.retVal)); }
        if (MeaningfulExpr(fn, def, pt, B.t.retXmm)) { fltRet = true; fw = std::max(fw, ValueWidth(fn, def, B.t.retXmm)); }
    }
    if (intRet && fltRet) fltRet = false;                      // integer wins (r3 is the ordinary result)
    S.retSize = intRet ? (iw && iw <= 4 ? 4 : 8) : fltRet ? (fw == 4 ? 4 : 8) : 0;
    S.retFloat = fltRet;
    for (auto& B : fn.b) {
        if (B.dead || B.t.k != TK::Ret) continue;
        if (!intRet) B.t.retVal = nullptr; else if (B.t.retVal && B.t.retVal->size > S.retSize) B.t.retVal = Simplify(Mk(Op::Low, S.retSize, { B.t.retVal }));
        if (!fltRet) B.t.retXmm = nullptr; else if (B.t.retXmm && S.retSize == 4) B.t.retXmm = Simplify(Mk(Op::FConv, 4, { B.t.retXmm }));
    }
    DeadCodeElim(fn);
    UseInfo U = ComputeUses(fn);
    std::vector<uint8_t> width(fn.vars.size(), 0);
    std::function<void(const EP&)> go = [&](const EP& e) {
        if (e->op == Op::Low && e->a[0]->op == Op::Var) { int v = (int)e->a[0]->k; width[v] = std::max(width[v], e->size); return; }
        if (e->op == Op::Var) { int v = (int)e->k; width[v] = std::max(width[v], e->size); return; }
        for (auto& k : e->a) go(k);
    };
    for (auto& B : fn.b) { if (B.dead) continue; for (auto& s : B.st) ForEachExpr(s, [&](EP& e) { go(e); }); ForEachExpr(B.t, [&](EP& e) { go(e); }); }
    int gv[8], fv[13]; for (int& x : gv) x = -1; for (int& x : fv) x = -1;
    for (size_t v = 0; v < fn.vars.size(); ++v) {
        const VarInfo& vi = fn.vars[v];
        if (vi.version != 0 || U.uses[v] == 0) continue;
        const Loc& l = fn.locs[vi.loc];
        if (l.kind == LocKind::PGpr && l.idx >= 3 && l.idx <= 10) gv[l.idx - 3] = (int)v;
        else if (l.kind == LocKind::PFpr && l.idx >= 1 && l.idx <= 13) fv[l.idx - 1] = (int)v;
    }
    int ni = 0, nf = 0;
    for (int i = 0; i < 8; i++) if (gv[i] >= 0) ni = i + 1;
    for (int i = 0; i < 13; i++) if (fv[i] >= 0) nf = i + 1;
    int slot = 0;
    for (int i = 0; i < ni; i++) {                              // integer parameters in register order, then floats
        ParamInfo p; p.slot = slot++; p.var = gv[i]; p.unread = gv[i] < 0;
        p.size = gv[i] >= 0 && width[gv[i]] ? (width[gv[i]] <= 4 ? 4 : 8) : 8; p.ty = Ty::Int; S.params.push_back(p);
    }
    for (int i = 0; i < nf; i++) {
        ParamInfo p; p.slot = slot++; p.var = fv[i]; p.unread = fv[i] < 0; p.isFloat = true;
        p.size = fv[i] >= 0 && width[fv[i]] == 4 ? 4 : 8; p.ty = Ty::Float; S.params.push_back(p);
    }
    fn.params = S.params; fn.retSize = S.retSize; fn.retFloat = S.retFloat; fn.noReturn = S.noReturn;
    return S;
}

void UndefPpcClobbers(Function& fn) {
    std::vector<char> clob(fn.vars.size(), 0);
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) if (s.k == SK::Call) for (int d : s.defs) clob[d] = 1;
    }
    auto rw = [&](const EP& e) -> EP { return e->op == Op::Var && clob[(int)e->k] ? UndefE(e->size) : nullptr; };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) { if (s.k == SK::Phi) continue; ForEachExpr(s, [&](EP& e) { e = Subst(e, rw); }); }
        ForEachExpr(B.t, [&](EP& e) { e = Subst(e, rw); });
    }
}

void UndefPpcLiveIns(Function& fn) {
    std::set<int> params; for (auto& p : fn.params) if (p.var >= 0) params.insert(p.var);
    auto rw = [&](const EP& e) -> EP {
        if (e->op != Op::Var) return nullptr;
        int v = (int)e->k; const VarInfo& vi = fn.vars[v];
        if (vi.version != 0 || params.count(v)) return nullptr;
        LocKind k = fn.locs[vi.loc].kind;
        if (k == LocKind::PGpr && fn.locs[vi.loc].idx == 13) return IntrinE("__pcr", e->size, {}, Ty::Ptr);   // r13 = the per-thread block pointer, never an input
        if (k == LocKind::PGpr || k == LocKind::PFpr || k == LocKind::PVr || k == LocKind::PCr || k == LocKind::PSpr) return UndefE(e->size);
        return nullptr;
    };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) ForEachExpr(s, [&](EP& e) { e = Subst(e, rw); });
        ForEachExpr(B.t, [&](EP& e) { e = Subst(e, rw); });
    }
}

}  // namespace lift
}  // namespace ppc
