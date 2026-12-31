// dc/Cfg.cpp — CFG preparation for structuring (runs after OutOfSSA).
//
//  * empty `goto` blocks are bypassed;
//  * short-circuit conditions: a statement-free branch block with a single
//    predecessor that shares a target with it merges into that predecessor as
//    `c1 && c2` / `c1 || c2` (negated forms included);
//  * a jump table's bound check (`if (idx > N) goto default`) folds into the
//    switch as its default, and a biased index (`switch (x - 8)`) is undone.
#include "dc/Struct.h"
#include "dc/Passes.h"
#include <algorithm>

namespace dc {

static void RecomputePreds(Function& fn) {
    for (auto& B : fn.b) B.pred.clear();
    for (size_t i = 0; i < fn.b.size(); ++i) if (!fn.b[i].dead) for (int s : fn.b[i].succ) fn.b[s].pred.push_back((int)i);
}

static bool BypassEmpty(Function& fn) {
    bool any = false;
    // an empty block that heads a loop of its own and falls into ANOTHER loop's header is the outer loop of a nest
    // (`do { for (;;) { .. } .. } while (..)`): bypassed, both back edges reach one header and the two loops print as one
    // `while (1)` with a `continue` for the inner one (Halo Wars BSkipList, after UnrotateLoops)
    DomInfo D = ComputeDom(fn);
    auto headsLoop = [&](int x, int except) {
        if (x < 0 || x >= (int)D.order.size() || D.order[x] < 0) return false;
        for (int p : fn.b[x].pred) if (p != except && p < (int)D.order.size() && D.order[p] >= 0 && D.dominates(x, p)) return true;
        return false;
    };
    for (size_t i = 0; i < fn.b.size(); ++i) {
        Block& B = fn.b[i];
        if (B.dead || (int)i == fn.entry || !B.st.empty() || B.t.k != TK::Jmp || B.succ.size() != 1) continue;
        int t = B.succ[0];
        if (t == (int)i) continue;
        if (headsLoop((int)i, -1) && headsLoop(t, (int)i)) continue;
        // follow chains of empty jumps, guarding against empty cycles
        for (int hops = 0; hops < 64; ++hops) {
            Block& T = fn.b[t];
            if (T.st.empty() && T.t.k == TK::Jmp && T.succ.size() == 1 && T.succ[0] != t && t != fn.entry && T.succ[0] != (int)i) t = T.succ[0];
            else break;
        }
        bool used = false;
        for (size_t j = 0; j < fn.b.size(); ++j) {
            if (fn.b[j].dead || j == i) continue;
            for (auto& s : fn.b[j].succ) if (s == (int)i) { s = t; used = true; }
        }
        if (used || B.pred.empty()) { B.dead = true; any = true; }
    }
    if (any) RecomputePreds(fn);
    return any;
}

static bool ShortCircuit(Function& fn) {
    bool any = false;
    for (size_t a = 0; a < fn.b.size(); ++a) {
        Block& A = fn.b[a];
        if (A.dead || A.t.k != TK::Br || A.succ.size() != 2) continue;
        for (int side = 0; side < 2; ++side) {
            int bk = A.succ[side], other = A.succ[1 - side];
            if (bk == (int)a || bk == other) continue;
            Block& B = fn.b[bk];
            if (B.dead || B.t.k != TK::Br || !B.st.empty() || B.pred.size() != 1 || B.succ.size() != 2) continue;
            if (CatchBranch(A.t) || CatchBranch(B.t)) continue;   // an exception edge, no condition
            int T = B.succ[0], F = B.succ[1];
            if (T == bk || F == bk) continue;
            EP c1 = A.t.cond, c2 = B.t.cond, nc;
            int nt, nf;
            auto Not = [](const EP& e) { return Simplify(Mk(Op::LNot, 1, { e })); };
            if (side == 0) {
                if (F == other) { nc = Mk(Op::LAnd, 1, { c1, c2 }); nt = T; nf = other; }
                else if (T == other) { nc = Mk(Op::LAnd, 1, { c1, Not(c2) }); nt = F; nf = other; }
                else continue;
            } else {
                if (T == other) { nc = Mk(Op::LOr, 1, { c1, c2 }); nt = other; nf = F; }
                else if (F == other) { nc = Mk(Op::LOr, 1, { c1, Not(c2) }); nt = other; nf = T; }
                else continue;
            }
            A.t.cond = nc; A.succ = { nt, nf };
            ProvAdd(A.t.src, B.t.ip); ProvMerge(A.t.src, B.t.src);
            B.dead = true;
            RecomputePreds(fn);
            any = true;
            break;
        }
    }
    return any;
}

static EP StripExt(EP e) { while (e->op == Op::ZExt || e->op == Op::SExt) e = e->a[0]; return e; }

// Is c (true -> the default edge when toDefault, else true -> the switch) the jump
// table's range check on the switch index?
static bool IsBoundCheck(const EP& c, const EP& idx, bool toDefault) {
    if (!c || c->a.size() != 2 || c->a[1]->op != Op::Const) return false;
    Op o = c->op;
    bool ok = toDefault ? (o == Op::Ugt || o == Op::Uge) : (o == Op::Ule || o == Op::Ult);
    return ok && ExprEq(StripExt(c->a[0]), StripExt(idx));
}

static void FoldSwitchBounds(Function& fn) {
    for (size_t si = 0; si < fn.b.size(); ++si) {
        Block& S = fn.b[si];
        if (S.dead || S.t.k != TK::Switch || !S.st.empty() || S.pred.size() != 1) continue;
        int p = S.pred[0];
        Block& P = fn.b[p];
        if (P.t.k != TK::Br || P.succ.size() != 2) continue;
        int d = P.succ[0] == (int)si ? P.succ[1] : P.succ[1] == (int)si ? P.succ[0] : -1;
        if (d < 0 || d == (int)si) continue;
        if (S.t.defaultSucc >= 0 && S.succ[S.t.defaultSucc] != d) continue;
        bool toDefault = P.succ[0] == d;
        if (!IsBoundCheck(P.t.cond, S.t.idx, toDefault)) {
            // `other || bound` (true -> default): keep `other`, the switch's default covers the bound.
            // Only when `other` is evaluated first, so dropping the bound check skips no side effect.
            const EP& c = P.t.cond;
            if (toDefault && c && c->op == Op::LOr && IsBoundCheck(c->a[1], S.t.idx, true)) {
                P.t.cond = c->a[0];
                int k = -1;
                for (size_t i = 0; i < S.succ.size(); ++i) if (S.succ[i] == d) k = (int)i;
                if (k < 0) { k = (int)S.succ.size(); S.succ.push_back(d); }
                S.t.defaultSucc = k;
                RecomputePreds(fn);
            }
            continue;   // anything else is a real condition, not the table's range check
        }
        { Term keep = P.t; P.t = S.t; ProvAdd(P.t.src, keep.ip); ProvMerge(P.t.src, keep.src); }
        P.succ = S.succ;
        int k = -1;
        for (size_t i = 0; i < P.succ.size(); ++i) if (P.succ[i] == d) k = (int)i;
        if (k < 0) { k = (int)P.succ.size(); P.succ.push_back(d); }
        P.t.defaultSucc = k;
        S.dead = true;
        RecomputePreds(fn);
    }
    // de-bias: switch (x + c) { case v: } -> switch (x) { case v - c: }
    for (auto& B : fn.b) {
        if (B.dead || B.t.k != TK::Switch || !B.t.idx) continue;
        EP x = B.t.idx;
        while (x->op == Op::ZExt || x->op == Op::SExt) x = x->a[0];
        uint64_t c;
        if (x->op == Op::Add && IsConst(x->a[1], &c)) {
            int64_t bias = SignExt(c, x->a[1]->size);
            for (auto& cs : B.t.cases) for (auto& v : cs.first) v -= bias;
            B.t.idx = x->a[0];
        } else B.t.idx = x;
    }
}

void PrepareCfg(Function& fn) {
    RecomputePreds(fn);
    for (int round = 0; round < 8; ++round) {
        bool ch = BypassEmpty(fn);
        ch |= ShortCircuit(fn);
        if (!ch) break;
    }
    FoldSwitchBounds(fn);
}

} // namespace dc
