// dc/NarrowExt.cpp — variables that hold a sign/zero-extended narrow value are narrow variables.
//
// `movsxd rax, [rcx+8]` gives an 8-byte variable whose reads are mostly of its low half: every
// comparison, store and 32-bit operation printed `(int)v1`. A web whose every definition is
// `SExt(x)` (or every one `ZExt(x)`) of a value of at most n < 8 bytes, a constant that survives that
// extension, or a copy of such a web, is an n-byte variable; its full-width reads become the
// extension of the narrow variable, which is the same value, and C's integer promotions print
// it without a cast wherever the other operand is 64-bit (EmitExpr.cpp, "narrowExt").
// Exactly value-preserving: the IR gate sees the same function.
#include "dc/Passes.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <numeric>

namespace dc {

namespace {
int Find(std::vector<int>& p, int x) { while (p[x] != x) { p[x] = p[p[x]]; x = p[x]; } return x; }
bool Plain(const EP& x) { return x->ty != Ty::Float && x->ty != Ty::Vec && !IsFloatOp(x->op); }
} // namespace

bool NarrowExtVars(Function& fn) {
    static const int ratio = getenv("REVERSEME_DC_NX") ? atoi(getenv("REVERSEME_DC_NX")) : 1000;   // narrow when low reads * ratio >= wide reads (1000: whenever a low read exists; -1: off)
    if (ratio < 0) return false;
    const size_t n = fn.vars.size();
    std::vector<int> parent(n); std::iota(parent.begin(), parent.end(), 0);
    std::vector<char> bad(n, 0), def(n, 0);
    std::vector<uint8_t> kind(n, 0), need(n, 0);   // per var: 1 sext 2 zext (3 clash); the narrowest width its definitions fit
    struct Cp { int dst, src; };
    std::vector<Cp> copies;
    std::vector<int> low(n, 0), wide(n, 0);
    auto fits = [](uint64_t c, uint8_t sz, int k) {   // the 8-byte constant c is the k-extension of its low sz bytes
        return k == 1 ? (uint64_t)SignExt(c & MaskOf(sz), sz) == c : (c & ~MaskOf(sz)) == 0;
    };
    // reads: Low(k, v) is a narrow read; a bare v is a wide read
    std::function<void(const EP&)> scan = [&](const EP& e) {
        if (e->op == Op::Var) { int v = (int)e->k; if (e->size != fn.vars[v].size) bad[v] = 2; else ++wide[v]; return; }
        if (e->op == Op::Low && e->a[0]->op == Op::Var && e->a[0]->size == fn.vars[(int)e->a[0]->k].size) { ++low[(int)e->a[0]->k]; return; }
        for (auto& k : e->a) scan(k);
    };
    std::vector<std::pair<int, uint64_t>> consts;
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            if (s.k == SK::Nop) continue;
            for (int d : s.defs) if (d >= 0) bad[d] = 3;
            if (s.k == SK::Phi) {
                if (s.dst < 0) continue;
                def[s.dst] = 1;
                for (int p : s.phi) if (p >= 0) { int x = Find(parent, p), y = Find(parent, s.dst); if (x != y) parent[x] = y; }
                continue;
            }
            ForEachExpr(s, [&](EP& e) { if (s.k == SK::Assign && e == s.val && s.dst >= 0) return; scan(e); });
            if (s.dst < 0) continue;
            def[s.dst] = 1;
            if (s.k != SK::Assign || !s.val) { bad[s.dst] = s.k == SK::Call ? 4 : 5; continue; }
            const EP& v = s.val; const uint8_t W = fn.vars[s.dst].size;
            if ((v->op == Op::SExt || v->op == Op::ZExt) && v->size == W && v->a[0]->size < W && Plain(v->a[0])) {
                int k = v->op == Op::SExt ? 1 : 2;
                kind[s.dst] |= (uint8_t)k; need[s.dst] = std::max(need[s.dst], v->a[0]->size);
                scan(v->a[0]);
            } else if (v->op == Op::Undef) {   // any value will do: it narrows with the rest of the web
            } else if (v->op == Op::Const && v->size == W) consts.push_back({ s.dst, v->k });
            else if (v->op == Op::Var && v->size == W && fn.vars[(int)v->k].size == W) { copies.push_back({ s.dst, (int)v->k }); ++wide[(int)v->k]; }
            else { bad[s.dst] = 6; scan(v); }
        }
        ForEachExpr(B.t, [&](EP& e) { scan(e); });
    }
    // per web
    std::vector<uint8_t> wk(n, 0), wn(n, 0); std::vector<char> wbad(n, 0), wdef(n, 0);
    std::vector<int> wlow(n, 0), wwide(n, 0);
    for (size_t v = 0; v < n; ++v) {
        int r = Find(parent, (int)v);
        wk[r] |= kind[v]; wn[r] = std::max(wn[r], need[v]);
        if (bad[v]) wbad[r] = 1;
        if (def[v]) wdef[r] = 1;
        const VarInfo& vi = fn.vars[v]; const Loc& l = fn.locs[vi.loc];
        if (vi.version == 0 || l.kind == LocKind::Xmm || l.kind == LocKind::Flags || vi.size < 2 || vi.size > 8) wbad[r] = 1;
        wlow[r] += low[v]; wwide[r] += wide[v];
    }
    for (auto& c : consts) {
        int r = Find(parent, c.first);
        if (wk[r] == 1 || wk[r] == 2) {
            uint8_t m = 1; while (m < 8 && !fits(c.second, m, wk[r])) m = (uint8_t)(m * 2);
            wn[r] = std::max(wn[r], m);
        }
    }
    for (size_t r = 0; r < n; ++r) if (Find(parent, (int)r) == (int)r && (wk[r] != 1 && wk[r] != 2)) wbad[r] = 1;   // no extension, or both kinds
    for (size_t r = 0; r < n; ++r) if (wn[r] == 3) wn[r] = 4;
    // copies of a candidate web (and what they need) settle by iteration
    for (bool ch = true; ch;) {
        ch = false;
        for (auto& c : copies) {
            int rd = Find(parent, c.dst), rs = Find(parent, c.src);
            if (rd == rs || wbad[rd]) continue;
            if (wbad[rs] || wk[rs] != wk[rd]) { wbad[rd] = 1; ch = true; continue; }
            if (wn[rs] > wn[rd]) { wn[rd] = wn[rs]; ch = true; }
        }
        for (auto& c : consts) {
            int r = Find(parent, c.first);
            if (!wbad[r] && !fits(c.second, wn[r], wk[r])) { wbad[r] = 1; ch = true; }
        }
    }
    std::vector<uint8_t> newSize(n, 0);
    for (size_t v = 0; v < n; ++v) {
        int r = Find(parent, (int)v);
        if (wbad[r] || !wdef[r] || wn[r] == 0 || wn[r] >= fn.vars[v].size) continue;
        // a narrow read saves a cast; a wide read of an extension may cost one: keep the web when reads of the narrow value dominate
        if ((int64_t)wlow[r] * ratio < wwide[r] || wlow[r] == 0) continue;
        newSize[v] = wn[r];
    }
    // the copies' webs agree on size: a copy into a narrower web than its source would truncate
    for (bool ch = true; ch;) {
        ch = false;
        for (auto& c : copies) {
            if (!newSize[c.dst] || newSize[c.dst] >= fn.vars[c.dst].size) continue;
            if (!newSize[c.src] ? true : newSize[c.src] > newSize[c.dst]) {
                if (!newSize[c.src]) { for (size_t v = 0; v < n; ++v) if (Find(parent, (int)v) == Find(parent, c.dst)) newSize[v] = 0; ch = true; }
                else { for (size_t v = 0; v < n; ++v) if (Find(parent, (int)v) == Find(parent, c.dst)) newSize[v] = newSize[c.src]; ch = true; }
            }
        }
    }
    bool any = false;
    for (size_t v = 0; v < n; ++v) if (newSize[v]) any = true;
    if (!any) return false;
    auto rw = [&](const EP& e) -> EP {
        if (e->op != Op::Var || !newSize[e->k] || e->size == newSize[e->k]) return nullptr;
        int r = Find(parent, (int)e->k);
        return Mk(wk[r] == 1 ? Op::SExt : Op::ZExt, e->size, { VarE((int)e->k, newSize[e->k]) });
    };
    auto narrowTo = [&](const EP& v, uint8_t w, int k) -> EP {   // the value of an extension (or constant / copy) at w bytes
        if ((v->op == Op::SExt || v->op == Op::ZExt) && v->a[0]->size <= w) return v->a[0]->size == w ? v->a[0] : Mk(v->op, w, { v->a[0] });
        if (v->op == Op::Const) return Cst(v->k & MaskOf(w), w);
        (void)k;
        return Simplify(Mk(Op::Low, w, { v }));
    };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            if (s.k == SK::Nop) continue;
            if (s.k == SK::Phi) { if (s.dst >= 0 && newSize[s.dst]) s.size = newSize[s.dst]; continue; }
            const bool narrowDef = s.dst >= 0 && newSize[s.dst] && s.k == SK::Assign && s.val;
            if (narrowDef) {   // the definition: the extended value's own narrow form (the copy of a narrowed web is its extension)
                EP val = s.val;
                ForEachExpr(s, [&](EP& e) { if (e != val) e = Simplify(Subst(e, rw)); });
                s.val = narrowTo(Simplify(Subst(val, rw)), newSize[s.dst], 0);
                continue;
            }
            ForEachExpr(s, [&](EP& e) { e = Simplify(Subst(e, rw)); });
        }
        ForEachExpr(B.t, [&](EP& e) { e = Simplify(Subst(e, rw)); });
    }
    for (size_t v = 0; v < n; ++v) if (newSize[v]) fn.vars[v].size = newSize[v];
    return true;
}

} // namespace dc
