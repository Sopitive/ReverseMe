// dc/SwitchTree.cpp — sparse switches compiled into comparison trees.
//
// MSVC lowers a sparse `switch` into a binary-search tree of compares on one
// value (`if (x > 0x804) { if (x > 0xC04) ... if (x == 0x580A) ...`). Starting
// at a branch on `x op c`, every value set is split along the tree; blocks that
// only test the same `x` (possibly biased, `x - 0x3C0A == 4`) are absorbed and
// the leaves become case targets. The largest leaf set is the default. Runs on
// SSA, before out-of-SSA, so the absorbed tests' temporaries die in DCE.
#include "dc/Passes.h"
#include <optional>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <set>

namespace dc {

namespace {

using Iv = std::vector<std::pair<uint64_t, uint64_t>>;   // sorted, disjoint, inclusive

Iv Norm(Iv v) {
    std::sort(v.begin(), v.end());
    Iv o;
    for (auto& r : v) {
        if (!o.empty() && r.first <= o.back().second + 1 && o.back().second != ~0ull) o.back().second = std::max(o.back().second, r.second);
        else o.push_back(r);
    }
    return o;
}
Iv Inter(const Iv& a, const Iv& b) {
    Iv o;
    for (auto& x : a) for (auto& y : b) {
        uint64_t lo = std::max(x.first, y.first), hi = std::min(x.second, y.second);
        if (lo <= hi) o.push_back({ lo, hi });
    }
    return Norm(o);
}
Iv Minus(const Iv& a, const Iv& b, uint64_t mask) {
    Iv comp; uint64_t cur = 0; bool done = false;
    for (auto& y : Norm(b)) {
        if (y.first > cur) comp.push_back({ cur, y.first - 1 });
        if (y.second >= mask) { done = true; break; }
        cur = y.second + 1;
    }
    if (!done) comp.push_back({ cur, mask });
    return Inter(a, comp);
}
uint64_t Count(const Iv& a) { uint64_t n = 0; for (auto& r : a) { uint64_t c = r.second - r.first + 1; if (!c || n + c < n) return ~0ull; n += c; } return n; }
// values v (width mask) with (v + bias) & mask in [lo, hi]
Iv Shift(uint64_t lo, uint64_t hi, uint64_t bias, uint64_t mask) {
    uint64_t a = (lo - bias) & mask, b = (hi - bias) & mask;
    if (a <= b) return { { a, b } };
    return Norm({ { 0, b }, { a, mask } });
}
// values of e = x + bias (width mask) satisfying `e op c`
bool Sat(Op op, uint64_t c, uint64_t bias, uint64_t mask, Iv& out) {
    uint64_t smin = (mask >> 1) + 1;   // most negative, as unsigned
    auto U = [&](uint64_t lo, uint64_t hi) { Iv r; if (lo <= hi) r = Shift(lo, hi, bias, mask); return r; };
    auto S = [&](int64_t lo, int64_t hi) {   // signed range on e
        Iv r; if (lo > hi) return r;
        uint64_t l = (uint64_t)lo & mask, h = (uint64_t)hi & mask;
        if ((lo < 0) == (hi < 0)) return U(l, h);
        Iv a = U(l, mask), b = U(0, h); a.insert(a.end(), b.begin(), b.end()); return Norm(a);
    };
    int64_t sc = SignExt(c, (uint8_t)((__builtin_popcountll(mask) + 7) / 8));
    int64_t smn = -(int64_t)smin, smx = (int64_t)(smin - 1);
    switch (op) {
    case Op::Eq: out = U(c, c); return true;
    case Op::Ne: out = Norm([&] { Iv a = U(0, c ? c - 1 : 0), b = c < mask ? U(c + 1, mask) : Iv{}; if (!c) a.clear(); a.insert(a.end(), b.begin(), b.end()); return a; }()); return true;
    case Op::Ult: out = c ? U(0, c - 1) : Iv{}; return true;
    case Op::Ule: out = U(0, c); return true;
    case Op::Ugt: out = c < mask ? U(c + 1, mask) : Iv{}; return true;
    case Op::Uge: out = U(c, mask); return true;
    case Op::Slt: out = sc > smn ? S(smn, sc - 1) : Iv{}; return true;
    case Op::Sle: out = S(smn, sc); return true;
    case Op::Sgt: out = sc < smx ? S(sc + 1, smx) : Iv{}; return true;
    case Op::Sge: out = S(sc, smx); return true;
    default: return false;
    }
}

// What every try needs to know of the function: made once, and again only after a switch was put in.
struct Facts {
    UseInfo U;
    std::vector<std::pair<int, int>> where;   // var -> the block and statement that define it
    DomInfo D;
    explicit Facts(const Function& fn) : U(ComputeUses(fn)), where(fn.vars.size(), { -1, -1 }), D(ComputeDom(fn)) {
        for (int b = 0; b < (int)fn.b.size(); ++b) {
            if (fn.b[b].dead) continue;
            for (int i = 0; i < (int)fn.b[b].st.size(); ++i) for (int d : StmtDefs(fn.b[b].st[i])) where[d] = { b, i };
        }
    }
};

struct Tree {
    Function& fn;
    const UseInfo& U;
    const std::vector<std::pair<int, int>>& where;
    int xVar = -1; uint8_t w = 0; uint64_t mask = 0;
    std::map<int, Iv> leaves;
    std::vector<int> tests, passes;
    bool generic = false;   // some test was a bit test or the like, evaluated per value
    int eqTests = 0;        // tests of the form x == c / x != c: the leaves of a real switch's search tree
    int root = -1;          // the tree's first test: where hoisted statements go
    const DomInfo& D;
    std::map<int, std::vector<int>> hoist;   // absorbed block -> its statements that move to the root
    Tree(Function& f, const Facts& k) : fn(f), U(k.U), where(k.where), D(k.D) {}
    // e == x + bias ?
    bool Biased(const EP& e, int& x, uint64_t& bias, int depth = 0) {
        if (e->op == Op::Var) {
            int v = (int)e->k;
            auto [b, i] = where[v];
            if (depth < 2 && b >= 0 && fn.b[b].st[i].k == SK::Assign && fn.b[b].st[i].dst == v && fn.b[b].st[i].val->op == Op::Add &&
                fn.b[b].st[i].val->a[1]->op == Op::Const && fn.b[b].st[i].val->size == e->size) {
                int x2; uint64_t b2;
                if (Biased(fn.b[b].st[i].val->a[0], x2, b2, depth + 1) && (xVar < 0 || x2 == xVar)) {
                    x = x2; bias = b2 + fn.b[b].st[i].val->a[1]->k; return true;
                }
            }
            x = v; bias = 0; return true;
        }
        if (e->op == Op::Add && e->a[1]->op == Op::Const) {
            if (!Biased(e->a[0], x, bias, depth + 1)) return false;
            bias += e->a[1]->k; return true;
        }
        return false;
    }
    bool TestOf(int b, Op& op, uint64_t& c, uint64_t& bias) {
        const Block& B = fn.b[b];
        if (B.t.k != TK::Br || !B.t.cond || B.succ.size() != 2) return false;
        EP k = B.t.cond;
        if (!IsCmpOp(k->op) || k->a.size() != 2 || k->a[1]->op != Op::Const) return false;
        // `x8 == c` on the narrow value the chain widens: MSVC's `movsx edx, cl; sub edx, 0x43; je` becomes
        // `rdx = SExt4(cl) - 0x43; if (cl == 0x43)` -- the simplifier narrowed the first test back to the byte.
        // For == / != that is exactly `rdx == SExt(c) - 0x43`: test the widened value the rest of the chain tests
        // (roman_value, truthbench: `if (a1 == 'C')` stayed outside the switch).
        if ((k->op == Op::Eq || k->op == Op::Ne) && k->a[0]->op != Op::Var) {
            for (auto& st : B.st) {
                if (st.k != SK::Assign || st.dst < 0 || !st.val || st.val->op != Op::Add || st.val->a.size() != 2) continue;
                const EP& ext = st.val->a[0]; const EP& kk = st.val->a[1];
                if ((ext->op != Op::SExt && ext->op != Op::ZExt) || ext->a.empty() || kk->op != Op::Const) continue;
                if (!ExprEq(ext->a[0], k->a[0]) || ext->a[0]->size != k->a[0]->size) continue;
                uint8_t ws = st.val->size;
                uint64_t cw = ext->op == Op::SExt ? (uint64_t)SignExt(k->a[1]->k, k->a[0]->size) : k->a[1]->k;
                cw = (cw + kk->k) & MaskOf(ws);
                k = Mk(k->op, k->size, { VarE(st.dst, ws), Cst(cw, ws) });
                break;
            }
        }
        if (w && k->a[0]->size != w) return false;
        int x; if (!Biased(k->a[0], x, bias)) return false;
        if (xVar >= 0 && x != xVar) return false;
        xVar = x; w = k->a[0]->size; mask = MaskOf(w);
        op = k->op; c = k->a[1]->k; bias &= mask;
        return true;
    }
    // statement-free (except temporaries that only feed test branches) -- or a pure value later code reads,
    // which moves up to the root: MSVC's subtract chain sets a case's result register mid-chain
    // (`mov eax, 5; sub edx, eax; je` -- roman_value, truthbench: 'V' returns the 5 the chain subtracted),
    // and stopping there split one switch into two ifs and a switch on the rebased value
    bool Absorbable(int b) {
        std::vector<int> up;
        for (int i = 0; i < (int)fn.b[b].st.size(); ++i) {
            auto& s = fn.b[b].st[i];
            if (s.k == SK::Nop) continue;
            if (s.k != SK::Assign || s.dst < 0 || HasSideEffects(s.val) || HasLoad(s.val)) return false;
            // used only by this block's own test (a use in another block's test is a value the absorbed
            // block computes for later code: `sub edx, 1` chains whose remainder the default arm reads)
            bool local = true;
            for (auto& st : U.sites[s.dst]) if (st.second != -1 || st.first != b) local = false;
            if (local) continue;
            if (root < 0) return false;
            // a pure value used elsewhere: hoistable when everything it reads is already defined at the root
            // (SSA: the root dominates every absorbed block, so the hoisted definition dominates its uses)
            bool avail = true;
            ForEachVar(s.val, [&](int v) {
                int db = (size_t)v < fn.vars.size() ? fn.vars[v].defBlock : -1;
                if (db >= 0 && !D.dominates(db, root)) avail = false;
                if (db == b) avail = false;
            });
            // and no test in the tree reads it: absorbed tests die, a hoisted value they read would then be live
            for (auto& st : U.sites[s.dst]) if (st.second == -1 && st.first != b) {
                const Block& UB = fn.b[st.first];
                if (UB.t.k == TK::Br) avail = false;
            }
            if (!avail) return false;
            up.push_back(i);
        }
        if (!up.empty()) hoist[b] = up;
        return true;
    }
    // any other condition of x alone (bit tests, ...): evaluated per value when the set is small
    EP Inline(const EP& e, int depth = 0) {
        return Subst(e, [&](const EP& x) -> EP {
            if (x->op != Op::Var || (int)x->k == xVar) return nullptr;
            auto [b, i] = where[(int)x->k];
            if (depth > 2 || b < 0 || fn.b[b].st[i].k != SK::Assign || fn.b[b].st[i].dst != (int)x->k) return nullptr;
            const EP& v = fn.b[b].st[i].val;
            if (HasLoad(v) || HasSideEffects(v)) return nullptr;
            return Inline(v, depth + 1);
        });
    }
    bool GenericTest(int b) {
        const Block& B = fn.b[b];
        if (xVar < 0 || B.t.k != TK::Br || !B.t.cond || B.succ.size() != 2) return false;
        EP c = Inline(B.t.cond);
        if (HasLoad(c) || HasSideEffects(c)) return false;
        bool only = true; ForEachVar(c, [&](int v) { if (v != xVar) only = false; });
        return only;
    }
    bool EvalSplit(int b, const Iv& set, Iv& t, Iv& f) {
        if (Count(set) > 4096) return false;
        EP c = Inline(fn.b[b].t.cond);
        Iv tt, ff;
        for (auto& rg : set) for (uint64_t v = rg.first;; ++v) {
            EP r = Simplify(Subst(c, [&](const EP& x) -> EP { return (x->op == Op::Var && (int)x->k == xVar) ? Cst(v, x->size) : nullptr; }));
            uint64_t k; if (!IsConst(r, &k)) return false;
            (k ? tt : ff).push_back({ v, v });
            if (v == rg.second) break;
        }
        t = Norm(tt); f = Norm(ff); return true;
    }
    void Walk(int b, Iv set, int depth) {
        Op op; uint64_t c, bias;
        Iv t, f;
        bool ok = depth <= 64 && (TestOf(b, op, c, bias) ? true : false);
        if (ok) { Iv sat; Sat(op, c, bias, mask, sat); t = Inter(set, sat); f = Minus(set, sat, mask); if (op == Op::Eq || op == Op::Ne) ++eqTests; }
        else if (depth <= 64 && depth > 0 && GenericTest(b) && EvalSplit(b, set, t, f)) ok = generic = true;
        if (!ok) { leaves[b] = Norm([&] { Iv a = leaves[b]; a.insert(a.end(), set.begin(), set.end()); return a; }()); return; }
        tests.push_back(b);
        for (int k = 0; k < 2; ++k) {
            int s = fn.b[b].succ[k];
            const Iv& vs = k == 0 ? t : f;
            if (vs.empty()) continue;
            Op o2; uint64_t c2, b2;
            bool inner = s != b && fn.b[s].pred.size() == 1 && Absorbable(s) && (TestOf(s, o2, c2, b2) || GenericTest(s));
            if (inner) { Walk(s, vs, depth + 1); continue; }
            // empty `goto` blocks between a test and its target dissolve into the switch too
            for (int hop = 0; hop < 8; ++hop) {
                const Block& S = fn.b[s];
                if (!S.st.empty() || S.t.k != TK::Jmp || S.pred.size() != 1 || S.succ[0] == s) break;
                passes.push_back(s); s = S.succ[0];
            }
            Iv a = leaves[s]; a.insert(a.end(), vs.begin(), vs.end()); leaves[s] = Norm(a);
        }
    }
};

bool TryRoot(Function& fn, int r, const Facts& known) {
    Tree T(fn, known);
    Op op; uint64_t c, bias;
    if (!T.TestOf(r, op, c, bias)) return false;
    T.root = r;
    T.Walk(r, Iv{ { 0, T.mask } }, 0);
    if (getenv("REVERSEME_DC_TRACE")) fprintf(stderr, "[dc] switchtree root B%d tests=%zu leaves=%zu\n", r, T.tests.size(), T.leaves.size());
    if (T.tests.size() < 3 || T.leaves.size() < 3) return false;
    int def = -1; uint64_t best = 0;
    for (auto& [blk, iv] : T.leaves) { uint64_t n = Count(iv); if (def < 0 || n > best) { def = blk; best = n; } }
    uint64_t total = 0;
    for (auto& [blk, iv] : T.leaves) {
        if (blk == def) continue;
        uint64_t n = Count(iv);
        if (n > 12) { if (getenv("REVERSEME_DC_TRACE")) fprintf(stderr, "[dc]   leaf B%d has %llu values\n", blk, (unsigned long long)n); return false; }   // `case 1 ... 40:` is a range test, an if
        total += n;
    }
    if (total < 4 || total > 512) return false;
    if (T.generic && total > 24) return false;
    if (T.eqTests < 2 && total > 16) return false;   // a ladder of range tests (`x < -63`, `x >= 64`) is an if chain, not a switch with a hundred labels   // `(op & 0x10)`, `(op & 0x40)` ladders are not a switch with a hundred case labels
    // phi arguments flowing from the absorbed tests must agree per target
    std::set<int> inTree(T.tests.begin(), T.tests.end());
    inTree.insert(T.passes.begin(), T.passes.end());
    for (auto& [blk, iv] : T.leaves) {
        for (auto& s : fn.b[blk].st) {
            if (s.k != SK::Phi) continue;
            int val = -1;
            for (size_t k = 0; k < fn.b[blk].pred.size(); ++k) {
                if (!inTree.count(fn.b[blk].pred[k])) continue;
                if (val >= 0 && s.phi[k] != val) { if (getenv("REVERSEME_DC_TRACE")) fprintf(stderr, "[dc]   phi conflict at B%d\n", blk); return false; }
                val = s.phi[k];
            }
        }
    }
    // rewrite: r switches; absorbed tests die
    Block& R = fn.b[r];
    Term t; t.k = TK::Switch; t.ip = R.t.ip; t.idx = VarE(T.xVar, T.w);
    std::vector<int> succ;
    for (auto& [blk, iv] : T.leaves) {
        int k = (int)succ.size(); succ.push_back(blk);
        if (blk == def) { t.defaultSucc = k; continue; }
        std::vector<int64_t> vals;
        for (auto& rg : iv) for (uint64_t v = rg.first;; ++v) { vals.push_back(SignExt(v, T.w)); if (v == rg.second) break; }
        t.cases.push_back({ vals, k });
    }
    for (auto& [blk, iv] : T.leaves) {   // collapse the tree's phi entries into one from r
        auto& P = fn.b[blk].pred;
        std::vector<int> keep; int firstTree = -1;
        for (size_t k = 0; k < P.size(); ++k) {
            if (inTree.count(P[k])) { if (firstTree < 0) { firstTree = (int)k; keep.push_back((int)k); } }
            else keep.push_back((int)k);
        }
        for (auto& s : fn.b[blk].st) if (s.k == SK::Phi) { std::vector<int> np; for (int k : keep) np.push_back(s.phi[k]); s.phi = np; }
        std::vector<int> nprd; for (int k : keep) nprd.push_back((int)k == firstTree ? r : P[k]);
        P = nprd;
    }
    // hoisted statements of absorbed blocks: to the end of the root's statements (before its new switch)
    for (int b : T.tests) {
        if (b == r) continue;
        auto it = T.hoist.find(b);
        if (it == T.hoist.end()) continue;
        for (int i : it->second) {
            Stmt st = fn.b[b].st[i];
            int d = st.dst;
            fn.b[r].st.push_back(st);
            fn.b[b].st[i].k = SK::Nop;
            if (d >= 0 && (size_t)d < fn.vars.size()) { fn.vars[d].defBlock = r; fn.vars[d].defStmt = (int)fn.b[r].st.size() - 1; }
        }
    }
    for (int b : T.tests) if (b != r) fn.b[b].dead = true;
    for (int b : T.passes) fn.b[b].dead = true;
    R.t = t; R.succ = succ;
    return true;
}

// `if (idx > N) goto D; <pure index math>; switch (idx) {...}`: the bound check
// becomes the switch's default (SSA, so hoisting the pure statements is safe).
bool FoldBound(Function& fn, int si) {
    Block& S = fn.b[si];
    if (S.dead || S.t.k != TK::Switch || S.pred.size() != 1) return false;
    int p = S.pred[0];
    Block& P = fn.b[p];
    if (p == si || P.t.k != TK::Br || P.succ.size() != 2) return false;
    int d = P.succ[0] == si ? P.succ[1] : P.succ[1] == si ? P.succ[0] : -1;
    if (d < 0 || d == si) return false;
    if (S.t.defaultSucc >= 0 && S.succ[S.t.defaultSucc] != d) return false;
    for (auto& s : S.st) if (s.k != SK::Assign || HasSideEffects(s.val) || HasLoad(s.val)) return false;
    // D reached from both P and S must see the same phi values
    std::vector<int> pi, sidx;
    for (size_t k = 0; k < fn.b[d].pred.size(); ++k) { if (fn.b[d].pred[k] == p) pi.push_back((int)k); if (fn.b[d].pred[k] == si) sidx.push_back((int)k); }
    for (auto& s : fn.b[d].st) if (s.k == SK::Phi && !pi.empty()) for (int k : sidx) if (s.phi[k] != s.phi[pi[0]]) return false;
    // move statements, take over the terminator
    P.st.insert(P.st.end(), S.st.begin(), S.st.end());
    S.st.clear();
    P.t = S.t;
    P.succ = S.succ;
    int k = -1;
    for (size_t i = 0; i < P.succ.size(); ++i) if (P.succ[i] == d) k = (int)i;
    if (k < 0) { k = (int)P.succ.size(); P.succ.push_back(d); }
    P.t.defaultSucc = k;
    // predecessor lists: S's targets now come from P; D loses the S entry if it already had P
    for (int t : S.succ) {
        if (t == d && !pi.empty()) {
            auto& pr = fn.b[t].pred;
            for (int q = (int)pr.size() - 1; q >= 0; --q) if (pr[q] == si) {
                pr.erase(pr.begin() + q);
                for (auto& s : fn.b[t].st) if (s.k == SK::Phi) s.phi.erase(s.phi.begin() + q);
            }
            continue;
        }
        for (auto& x : fn.b[t].pred) if (x == si) x = p;
    }
    S.dead = true;
    return true;
}

} // namespace

// Blocks no path from the entry reaches any more (infeasible compare-tree edges) die;
// predecessor lists and phi operands drop their entries.
void PruneUnreachable(Function& fn) {
    std::vector<char> seen(fn.b.size(), 0);
    std::vector<int> st{ fn.entry }; seen[fn.entry] = 1;
    while (!st.empty()) { int b = st.back(); st.pop_back(); for (int s : fn.b[b].succ) if (!seen[s] && !fn.b[s].dead) { seen[s] = 1; st.push_back(s); } }
    for (size_t b = 0; b < fn.b.size(); ++b) if (!seen[b]) fn.b[b].dead = true;
    for (size_t b = 0; b < fn.b.size(); ++b) {
        if (fn.b[b].dead) continue;
        auto& P = fn.b[b].pred;
        for (int k = (int)P.size() - 1; k >= 0; --k) {
            if (!fn.b[P[k]].dead) continue;
            for (auto& s : fn.b[b].st) if (s.k == SK::Phi && k < (int)s.phi.size()) s.phi.erase(s.phi.begin() + k);
            P.erase(P.begin() + k);
        }
    }
}

void SwitchFromCompareTrees(Function& fn) {
    for (int b = 0; b < (int)fn.b.size(); ++b) FoldBound(fn, b);
    std::optional<Facts> known;
    for (int b = 0; b < (int)fn.b.size(); ++b) {
        if (fn.b[b].dead || fn.b[b].t.k != TK::Br) continue;
        if (!known) known.emplace(fn);
        // an inner test of a tree is absorbed from its root, not tried on its own
        if (fn.b[b].pred.size() == 1) {
            Tree T(fn, *known); Op op; uint64_t c, bias;
            int p = fn.b[b].pred[0];
            if (T.TestOf(p, op, c, bias) && T.Absorbable(b) && T.TestOf(b, op, c, bias)) continue;
        }
        if (TryRoot(fn, b, *known)) known.reset();
    }
    PruneUnreachable(fn);
}

} // namespace dc
