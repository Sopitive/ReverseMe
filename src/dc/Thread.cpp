// dc/Thread.cpp — pre-SSA jump threading of flag-only branch blocks.
//
// Optimised code shares a conditional jump between paths that set the flags
// differently (`cmp a,b; jl X` / `test c,c` both falling into one `jne Y`).
// In SSA that is a phi of flags, which no comparison can express. A block that
// holds nothing but a flags branch is copied into each predecessor instead, so
// every copy reads the flags its own path produced.
#include "dc/Passes.h"
#include <functional>
#include <map>
#include <set>
#include <algorithm>
#include <cstdio>
#include <cstdlib>

namespace dc {

static bool ReadsFlags(const EP& e) {
    if (!e) return false;
    if (e->op == Op::CC) return true;
    for (auto& k : e->a) if (ReadsFlags(k)) return true;
    return false;
}

// Every predecessor sets the flags with the SAME expression over the same registers (after resolving the lifter's
// operand snapshots), and writes none of those registers again before the jump: the merge block can recompute the
// flags itself, and SSA gives the registers an ordinary phi -- no copy per path. MSVC's rotated loop reuses the guard's
// `test edx, edx` at the exit test (`jle` -> the `jne` after the loop's own `test edx, edx`): copied per path, the C
// tested `level == 0` twice and joined them with a goto (lua_getstack, truthbench). The source shape
// (`for (...; level > 0 && ...; ...)` then `if (level == 0 && ...)`) compiles back to the original's exact bytes.
static bool SameFlagsInEveryPred(Function& fn, int bi, const std::vector<int>& preds) {
    int flagsVar = -1;
    for (size_t v = 0; v < fn.vars.size(); ++v) {
        int li = fn.vars[v].loc;
        if (li >= 0 && li < (int)fn.locs.size() && fn.locs[li].kind == LocKind::Flags && fn.vars[v].version < 0) { flagsVar = (int)v; break; }
    }
    if (flagsVar < 0) return false;
    auto isTmp = [&](int v) { int li = v >= 0 && v < (int)fn.vars.size() ? fn.vars[v].loc : -1; return li >= 0 && li < (int)fn.locs.size() && fn.locs[li].kind == LocKind::Tmp; };
    auto isReg = [&](int v) { int li = v >= 0 && v < (int)fn.vars.size() ? fn.vars[v].loc : -1; return li >= 0 && li < (int)fn.locs.size() && fn.locs[li].kind == LocKind::Reg && fn.vars[v].version < 0; };
    EP key;
    for (int p : preds) {
        const Block& P = fn.b[p];
        int fi = -1;
        for (int i = (int)P.st.size() - 1; i >= 0; --i) {
            const Stmt& q = P.st[i];
            if (q.k == SK::Assign && q.dst == flagsVar) { fi = i; break; }
            if (q.k == SK::Call || q.k == SK::Asm) return false;
            for (int d : q.defs) if (d == flagsVar) return false;
        }
        if (fi < 0 || !P.st[fi].val || P.st[fi].val->op != Op::Flags) return false;   // set further up: keep copying
        // resolve the operand snapshots (`t = rdx; fl = Flags(test, t & t, t, t)`) within this block
        bool ok = true;
        std::function<EP(const EP&, int)> res = [&](const EP& e, int depth) -> EP {
            return Subst(e, [&](const EP& x) -> EP {
                if (x->op != Op::Var) return nullptr;
                int v = (int)x->k;
                if (isReg(v)) return nullptr;
                if (!isTmp(v) || depth > 4) { ok = false; return nullptr; }
                for (int i = fi - 1; i >= 0; --i) if (P.st[i].k == SK::Assign && P.st[i].dst == v) return res(P.st[i].val, depth + 1);
                ok = false; return nullptr;
            });
        };
        EP k = res(P.st[fi].val, 0);
        if (!ok || !k) return false;
        // the registers it reads keep their value to the end of the block
        std::vector<int> regs; ForEachVar(k, [&](int v) { regs.push_back(v); });
        for (size_t i = fi + 1; i < P.st.size(); ++i) {
            const Stmt& q = P.st[i];
            for (int r : regs) { if (q.dst == r) return false; for (int d : q.defs) if (d == r) return false; }
            if (q.k == SK::Call || q.k == SK::Asm) return false;
        }
        if (!key) key = k;
        else if (!ExprEq(key, k)) return false;
    }
    if (!key) return false;
    Stmt a; a.k = SK::Assign; a.dst = flagsVar; a.val = key; a.ip = fn.b[bi].start;
    fn.b[bi].st.insert(fn.b[bi].st.begin(), a);
    return true;
}

void ThreadFlagBranches(Function& fn) {
    auto recompute = [&] {
        for (auto& B : fn.b) B.pred.clear();
        for (size_t i = 0; i < fn.b.size(); ++i) if (!fn.b[i].dead) for (int s : fn.b[i].succ) fn.b[s].pred.push_back((int)i);
    };
    recompute();
    size_t n0 = fn.b.size();
    for (size_t bi = 0; bi < n0; ++bi) {
        if (fn.b[bi].dead || (int)bi == fn.entry) continue;
        if (!fn.b[bi].st.empty() || fn.b[bi].t.k != TK::Br || !ReadsFlags(fn.b[bi].t.cond)) continue;
        if (fn.b[bi].pred.size() < 2) continue;
        std::vector<int> preds = fn.b[bi].pred;
        bool self = false; for (int p : preds) if (p == (int)bi) self = true;
        if (self) continue;
        if (SameFlagsInEveryPred(fn, (int)bi, preds)) continue;   // recomputed in the block itself: kept shared
        for (int p : preds) {
            Block& P = fn.b[p];
            if (P.t.k == TK::Jmp && P.succ.size() == 1 && P.succ[0] == (int)bi) {
                Term t = fn.b[bi].t; t.ip = fn.b[bi].t.ip;
                P.t = t; P.succ = fn.b[bi].succ;
                continue;
            }
            for (auto& s : P.succ) {
                if (s != (int)bi) continue;
                Block c; c.start = fn.b[bi].start; c.end = fn.b[bi].end; c.t = fn.b[bi].t; c.succ = fn.b[bi].succ; c.tryMask = fn.b[bi].tryMask;
                fn.b.push_back(c);
                s = (int)fn.b.size() - 1;
            }
        }
        fn.b[bi].dead = true;
        recompute();
    }
}

} // namespace dc

namespace dc {

// SSA: a return block that holds nothing but phis is copied into each
// predecessor (`return phi(a, b)` -> `return a` / `return b`), the way
// Hex-Rays prints early returns instead of jumping to a shared epilogue.
void DuplicateReturns(Function& fn, bool keepCallResults) {
    size_t n0 = fn.b.size();

    for (size_t r = 0; r < n0; ++r) {
        Block& R = fn.b[r];
        if (R.dead || R.t.k != TK::Ret || R.pred.size() < 2 || (int)r == fn.entry) continue;
        bool onlyPhis = true;
        for (auto& s : R.st) if (s.k != SK::Phi && s.k != SK::Nop) onlyPhis = false;
        if (!onlyPhis) continue;
        // the returned value IS a call (`return f(phi(a, b))`): copied per path it becomes two call sites -- the original made
        // one, after the join (Halo Wars BDynamicArrayFixedHeapAllocator::allocBuf: `if (flag) n = align(n); return alloc(n)`)
        if (keepCallResults && R.t.retVal && HasSideEffects(R.t.retVal)) continue;
        std::vector<int> preds = R.pred;
        bool self = false; for (int p : preds) if (p == (int)r) self = true;
        if (self) continue;
        // a predecessor that is `v = g(..); goto R` with v the phi's input from it: printed as `return g(..)`, MSVC tail-calls
        // g (`jmp g`) where the original called it and fell into the shared epilogue -- keep the return shared. (A call
        // whose result crosses a branch or a loop first is no tail-call candidate: duplicating stays as the original did.)
        // the returned phi lives in a register other than rax (`mov al, bl; ...; ret`): the original kept a RESULT VARIABLE
        // across the join (`char r = 0; ... r = 1; return r;`, the zero register doubling as r) -- per-path `return 0` /
        // `return 1` makes MSVC materialise each constant in al instead. Kept shared (an rax phi is ambiguous: early returns
        // put their constants straight into al).
        if (keepCallResults && R.t.retVal) {
            EP rv = R.t.retVal;
            while (rv && rv->op != Op::Var && rv->a.size() == 1 && (rv->op == Op::Low || rv->op == Op::ZExt || rv->op == Op::SExt)) rv = rv->a[0];
            if (rv && rv->op == Op::Var && rv->k < fn.vars.size()) {
                const VarInfo& vi = fn.vars[rv->k];
                bool isPhi = false;
                for (auto& s : R.st) if (s.k == SK::Phi && s.dst == (int)rv->k) isPhi = true;
                // ... but not a register merged by a PARTIAL write (`xor dl, dl` = `rdx & 0xFF00`): its phi carries what the
                // register held before (0x180037BE4: the TLS index) -- per-path returns fold that away, a shared one prints it
                std::function<bool(int, int)> partial = [&](int v, int depth) -> bool {
                    if (v < 0 || v >= (int)fn.vars.size() || depth > 6) return true;
                    const Stmt* dp = nullptr;   // (defBlock / defStmt are stale by now: find the definition)
                    for (auto& B : fn.b) { if (B.dead) continue; for (auto& q : B.st) if ((q.k == SK::Assign || q.k == SK::Phi) && q.dst == v) dp = &q; }
                    if (!dp) return false;
                    const Stmt& d = *dp;
                    if (d.k == SK::Phi) { for (int u : d.phi) if (u != v && partial(u, depth + 1)) return true; return false; }
                    if (d.k != SK::Assign || !d.val) return false;
                    if (d.val->op == Op::And && d.val->a.size() == 2 && d.val->a[1]->op == Op::Const && (d.val->a[1]->k & 0xFF) == 0) return true;
                    return false;
                };
                if (isPhi && vi.loc >= 0 && vi.loc < (int)fn.locs.size() && !partial((int)rv->k, 0)) {
                    const Loc& L = fn.locs[vi.loc];
                    if ((L.kind == LocKind::Reg && L.idx != RAX) || L.kind == LocKind::Stack) continue;
                }
            }
        }
        if (keepCallResults && R.t.retVal && R.t.retVal->op == Op::Var) {
            bool tailCand = false;
            for (auto& s : R.st) {
                if (s.k != SK::Phi || s.dst != (int)R.t.retVal->k) continue;
                for (size_t k = 0; k < preds.size() && k < s.phi.size(); ++k) {
                    const Block& P = fn.b[preds[k]];
                    if (P.t.k != TK::Jmp || P.succ.size() != 1) continue;
                    const Stmt* last = nullptr;
                    for (auto& q : P.st) if (q.k != SK::Nop) last = &q;
                    if (last && last->k == SK::Call && last->dst >= 0 && last->dst == s.phi[k]) tailCand = true;
                }
            }
            if (tailCand) continue;
        }
        for (size_t k = 0; k < preds.size(); ++k) {
            Term t = fn.b[r].t;
            auto rw = [&](const EP& e) -> EP {
                if (e->op != Op::Var) return nullptr;
                for (auto& s : fn.b[r].st) if (s.k == SK::Phi && s.dst == (int)e->k && k < s.phi.size()) return VarE(s.phi[k], e->size);
                return nullptr;
            };
            if (t.retVal) t.retVal = Subst(t.retVal, rw);
            if (t.retXmm) t.retXmm = Subst(t.retXmm, rw);
            int p = preds[k];
            Block& P = fn.b[p];
            if (P.t.k == TK::Jmp && P.succ.size() == 1) { P.t = t; P.succ.clear(); continue; }
            Block c; c.start = fn.b[r].start; c.end = fn.b[r].start; c.t = t; c.pred = { p };
            int ci = (int)fn.b.size();
            fn.b.push_back(c);
            for (auto& s : fn.b[p].succ) if (s == (int)r) { s = ci; break; }
        }
        fn.b[r].dead = true;
        fn.b[r].pred.clear();
    }
}

// ---- loop un-rotation ---------------------------------------------------------------------------------------------
// MSVC compiles a top-tested loop whose test reads memory (`for (;;) { q = p->next[i]; if (q == nil || !less(q)) break;
// p = q; }`) rotated: the test once before the loop (the guard G), an invariant it hoisted (the chain), the body, and
// the same test again at the bottom (the latch L) on the values the back edge carries. Printed as written, that is a
// guard + `while (1) { ...; q2 = q->next[i]; if (q2 == nil) { p = q; break; } p = q; q = q2; }`; MSVC rotates THAT
// again -- a second copy of the test, other registers, other block order (Halo Wars BSkipList::erase / find, deflate).
// The top-tested form compiles back to the original's shape (probed: `je` to the exit, the hoisted load, the body, the
// test at the bottom, `jne` back). Here: one header N computes the test from phis of the values both edges carry.
// Exact when the guard's exit predicate, over the values entering the loop, IS the latch's over the values the back
// edge carries (matched through slice temporaries, invariants and the header's phis), both exit to one block whose
// phis take corresponding values, and the chain is invariant (pure, reading nothing the loop changes) -- it then runs
// each iteration and computes the same values.
namespace {
struct Unrot {
    Function& fn;
    explicit Unrot(Function& f) : fn(f) {}
    static void Count(const EP& e, int v, int& n) { if (e) ForEachVar(e, [&](int x) { if (x == v) ++n; }); }
    // the statements of block bi that compute its branch condition (indices, any order); false: not movable
    bool Slice(int bi, std::map<int, int>& def) {
        Block& B = fn.b[bi];
        std::set<int> need; ForEachVar(B.t.cond, [&](int v) { need.insert(v); });
        int first = -1;
        for (int i = (int)B.st.size() - 1; i >= 0; --i) {
            Stmt& q = B.st[i];
            if (q.k == SK::Nop) continue;
            if (q.k == SK::Assign && need.count(q.dst) && q.val) {
                if (HasSideEffects(q.val)) return false;
                def[q.dst] = i; first = i;
                ForEachVar(q.val, [&](int v) { need.insert(v); });
            }
        }
        // what stays in the block after the first slice statement: no memory write the moved loads would cross, and no
        // read of a slice value (it moves out of the block)
        for (int i = first < 0 ? (int)B.st.size() : first; i < (int)B.st.size(); ++i) {
            Stmt& q = B.st[i];
            if (q.k == SK::Nop || (q.k == SK::Assign && def.count(q.dst) && def.at(q.dst) == i)) continue;
            if (q.k == SK::Phi) return false;
            if (q.k != SK::Assign || !q.val || HasSideEffects(q.val)) return false;
            bool rd = false; ForEachVar(q.val, [&](int v) { if (def.count(v)) rd = true; });
            if (rd) return false;
        }
        return true;
    }
};
}

static bool UnrotateOne(Function& fn) {
    DomInfo D = ComputeDom(fn);
    UseInfo U = ComputeUses(fn);
    for (int h = 0; h < (int)fn.b.size(); ++h) {
        if (fn.b[h].dead || fn.b[h].pred.size() != 2 || D.order.size() <= (size_t)h || D.order[h] < 0) continue;
        int kL = -1;
        for (int k = 0; k < 2; ++k) if (D.dominates(h, fn.b[h].pred[k])) kL = k;
        if (kL < 0 || D.dominates(h, fn.b[h].pred[1 - kL])) continue;
        int l = fn.b[h].pred[kL], c = fn.b[h].pred[1 - kL];
        if (l == h || fn.b[l].t.k != TK::Br || fn.b[l].succ.size() != 2 || fn.b[l].succ[0] == fn.b[l].succ[1]) continue;
        int lE = fn.b[l].succ[0] == h ? 1 : fn.b[l].succ[1] == h ? 0 : -1;
        if (lE < 0) continue;
        int e = fn.b[l].succ[lE];
        std::vector<int> chain; int g = c;
        while (fn.b[g].t.k == TK::Jmp && fn.b[g].succ.size() == 1 && fn.b[g].pred.size() == 1 && chain.size() < 4) {
            chain.insert(chain.begin(), g); g = fn.b[g].pred[0];
        }
        if (g == h || fn.b[g].dead || fn.b[g].t.k != TK::Br || fn.b[g].succ.size() != 2 || D.dominates(h, g) || e == h) continue;
        int s0 = chain.empty() ? h : chain.front();
        int gE = fn.b[g].succ[0] == e && fn.b[g].succ[1] == s0 ? 0 : fn.b[g].succ[1] == e && fn.b[g].succ[0] == s0 ? 1 : -1;
        if (gE < 0) continue;
        int kGE = -1, kLE = -1;
        for (int k = 0; k < (int)fn.b[e].pred.size(); ++k) { if (fn.b[e].pred[k] == g) kGE = k; if (fn.b[e].pred[k] == l) kLE = k; }
        if (kGE < 0 || kLE < 0) continue;
        // the header's phis: input (a from the preheader edge, b from the latch)
        struct PhiIn { int dst, a, b; };
        std::vector<PhiIn> phis; bool okPhi = true;
        for (auto& q : fn.b[h].st) {
            if (q.k == SK::Nop) continue;
            if (q.k != SK::Phi) break;
            if (q.phi.size() != 2) { okPhi = false; break; }
            phis.push_back({ q.dst, q.phi[1 - kL], q.phi[kL] });
        }
        if (!okPhi) continue;
        Unrot u(fn);
        std::map<int, int> gDef, lDef;
        if (!u.Slice(g, gDef) || !u.Slice(l, lDef) || gDef.empty()) continue;
        // the chain: invariant and pure
        std::set<int> chainDef; bool chainOk = true, chainLoads = false;
        for (int cb : chain)
            for (auto& q : fn.b[cb].st) {
                if (q.k == SK::Nop) continue;
                if (q.k != SK::Assign || !q.val || HasSideEffects(q.val)) { chainOk = false; break; }
                ForEachVar(q.val, [&](int v) {
                    if (chainDef.count(v)) return;
                    if (gDef.count(v)) chainOk = false;
                    for (auto& P : phis) if (P.dst == v || P.a == v) chainOk = false;
                });
                if (HasLoad(q.val)) chainLoads = true;
                chainDef.insert(q.dst);
            }
        if (!chainOk) continue;
        // a variable the chain reads may not be defined inside the loop (only the defs that dominate G are invariant)
        std::vector<char> inLoop(fn.b.size(), 0);
        { std::vector<int> st{ l }; inLoop[h] = 1;
          while (!st.empty()) { int x = st.back(); st.pop_back(); if (inLoop[x]) continue; inLoop[x] = 1; for (int p : fn.b[x].pred) if (!inLoop[p]) st.push_back(p); } }
        std::set<int> loopDef;
        for (size_t bi = 0; bi < fn.b.size(); ++bi) if (inLoop[bi]) for (auto& q : fn.b[bi].st) {
            if (q.dst >= 0) loopDef.insert(q.dst);
            for (int d : q.defs) loopDef.insert(d);
            if (chainLoads && (q.k == SK::Store || q.k == SK::Call || q.k == SK::Asm || (q.val && HasSideEffects(q.val)))) chainOk = false;
        }
        for (int cb : chain) for (auto& q : fn.b[cb].st) if (q.val) ForEachVar(q.val, [&](int v) { if (loopDef.count(v)) chainOk = false; });
        if (!chainOk) continue;
        // a preheader input defined in the chain cannot come from G
        bool aOk = true; for (auto& P : phis) if (chainDef.count(P.a) || lDef.count(P.a)) aOk = false;
        if (!aOk) continue;
        // a leaf of the guard's test that some input phi takes on entry -> that phi
        std::map<int, int> aPhi; std::set<int> aDup;
        for (size_t i = 0; i < phis.size(); ++i) {
            if (gDef.count(phis[i].a)) continue;
            if (aPhi.count(phis[i].a)) aDup.insert(phis[i].a); else aPhi[phis[i].a] = (int)i;
        }
        // the exit predicates match
        std::map<int, int> m;   // guard slice var -> latch slice var
        std::function<bool(const EP&, const EP&)> match = [&](const EP& x, const EP& y) -> bool {
            if (!x || !y) return x == y;
            if (x->op != y->op || x->size != y->size || x->a.size() != y->a.size()) return false;
            if (x->op == Op::Var) {
                int gx = (int)x->k, ly = (int)y->k;
                if (gDef.count(gx)) {
                    if (!lDef.count(ly)) return false;
                    auto it = m.find(gx);
                    if (it != m.end()) return it->second == ly;
                    m[gx] = ly;
                    return match(fn.b[g].st[gDef[gx]].val, fn.b[l].st[lDef[ly]].val);
                }
                if (lDef.count(ly)) return false;
                if (aPhi.count(gx)) return !aDup.count(gx) && phis[aPhi[gx]].b == ly;
                for (auto& P : phis) if (P.dst == gx || P.dst == ly) return false;
                return gx == ly && !loopDef.count(gx);
            }
            if (x->op == Op::Const || x->op == Op::Global || x->op == Op::StackAddr || x->op == Op::CC || x->op == Op::Flags || x->op == Op::Load) { if (x->k != y->k) return false; }
            if (x->op == Op::FConst && x->f != y->f) return false;
            if ((x->op == Op::Call || x->op == Op::Intrin) && x->name != y->name) return false;
            for (size_t i = 0; i < x->a.size(); ++i) if (!match(x->a[i], y->a[i])) return false;
            return true;
        };
        auto exitPred = [&](int bi, int ex) { const EP& cnd = fn.b[bi].t.cond; return ex == 0 ? cnd : Simplify(Mk(Op::LNot, 1, { cnd })); };
        if (!match(exitPred(g, gE), exitPred(l, lE))) continue;
        // header phis: output (G slice value / its latch twin) or input (anything else)
        std::map<int, int> outOf;   // header phi dst -> guard slice var
        bool hOk = true;
        for (auto& P : phis) {
            if (gDef.count(P.a)) { auto it = m.find(P.a); if (it == m.end() || it->second != P.b) hOk = false; else outOf[P.dst] = P.a; }
            else if (lDef.count(P.b)) hOk = false;
        }
        if (!hOk) continue;
        // exit phis
        std::vector<std::pair<int, int>> ePairs;   // (phi stmt idx, kind) resolved below
        bool eOk = true;
        for (auto& q : fn.b[e].st) {
            if (q.k == SK::Nop) continue;
            if (q.k != SK::Phi) break;
            int gi = q.phi[kGE], li = q.phi[kLE];
            if (gDef.count(gi)) { auto it = m.find(gi); if (it == m.end() || it->second != li) eOk = false; continue; }
            bool found = false;
            for (auto& P : phis) if (!gDef.count(P.a) && P.a == gi && P.b == li) found = true;
            if (found) continue;
            if (gi == li && !lDef.count(li) && !loopDef.count(li) && !chainDef.count(li)) continue;
            eOk = false;
        }
        if (!eOk) continue;
        // every use of a slice value is one the rewrite removes
        auto onlyHere = [&](const std::map<int, int>& def, int bi, int hk, int ek) {
            for (auto& d : def) {
                int v = d.first, n = 0;
                for (auto& d2 : def) Unrot::Count(fn.b[bi].st[d2.second].val, v, n);
                Unrot::Count(fn.b[bi].t.cond, v, n);
                for (auto& q : fn.b[h].st) if (q.k == SK::Phi && q.phi.size() == 2 && q.phi[hk] == v) ++n;
                for (auto& q : fn.b[e].st) if (q.k == SK::Phi && q.phi[ek] == v) ++n;
                if (n != U.uses[v]) return false;
            }
            return true;
        };
        if (!onlyHere(gDef, g, 1 - kL, kGE) || !onlyHere(lDef, l, kL, kLE)) continue;

        // ---- rewrite
        int n = (int)fn.b.size();
        fn.b.push_back(Block{});
        Block& N = fn.b[n];
        N.start = fn.b[l].start; N.end = fn.b[l].end;
        std::map<int, int> rep;   // old var -> new var (everywhere)
        std::map<int, int> clone; // guard slice var -> N's
        for (auto& P : phis) {
            if (outOf.count(P.dst)) continue;
            int nv = fn.newVar(fn.vars[P.dst].loc, 3000000 + P.dst, fn.vars[P.dst].size);
            fn.vars[nv].ty = fn.vars[P.dst].ty; fn.vars[nv].defBlock = n;
            Stmt q; q.k = SK::Phi; q.dst = nv; q.size = fn.vars[P.dst].size; q.phi = { P.a, P.b };
            N.st.push_back(q);
            rep[P.dst] = nv;
        }
        std::vector<int> order; for (auto& d : gDef) order.push_back(d.second);
        std::sort(order.begin(), order.end());
        for (int i : order) {
            int v = fn.b[g].st[i].dst;
            clone[v] = fn.newVar(fn.vars[v].loc, 3000000 + v, fn.vars[v].size);
            fn.vars[clone[v]].ty = fn.vars[v].ty; fn.vars[clone[v]].defBlock = n;
        }
        auto inN = [&](const EP& x) -> EP {
            return Subst(x, [&](const EP& y) -> EP {
                if (y->op != Op::Var) return nullptr;
                int v = (int)y->k;
                if (clone.count(v)) return VarE(clone[v], y->size);
                if (aPhi.count(v) && !aDup.count(v)) return VarE(rep[phis[aPhi[v]].dst], y->size);
                return nullptr;
            });
        };
        for (int i : order) { Stmt q = fn.b[g].st[i]; q.dst = clone[q.dst]; q.val = inN(q.val); fn.b[n].st.push_back(q); }
        for (auto& o : outOf) rep[o.first] = clone[o.second];
        fn.b[n].t = fn.b[g].t; fn.b[n].t.cond = inN(fn.b[g].t.cond);
        fn.b[n].succ = fn.b[g].succ; fn.b[n].pred = { g, l };
        // G and L lose their slices and jump to N
        for (int bi : { g, l }) {
            const std::map<int, int>& def = bi == g ? gDef : lDef;
            std::vector<Stmt> keep;
            for (int i = 0; i < (int)fn.b[bi].st.size(); ++i) {
                bool sl = false; for (auto& d : def) if (d.second == i) sl = true;
                if (!sl) keep.push_back(fn.b[bi].st[i]);
            }
            fn.b[bi].st = std::move(keep);
            Term t; t.k = TK::Jmp; t.ip = fn.b[bi].t.ip; fn.b[bi].t = t;
            fn.b[bi].succ = { n };
        }
        // the loop path: s0 is entered from N; the header keeps only that edge
        if (chain.empty()) {
            std::vector<int> pr; for (int p : fn.b[h].pred) if (p == g) pr.push_back(n); else if (p != l) pr.push_back(p);
            fn.b[h].pred = pr;
        } else {
            fn.b[s0].pred = { n };
            std::vector<int> pr; for (int p : fn.b[h].pred) if (p != l) pr.push_back(p);
            fn.b[h].pred = pr;
        }
        { std::vector<Stmt> keep; for (auto& q : fn.b[h].st) if (q.k != SK::Phi) keep.push_back(q); fn.b[h].st = std::move(keep); }
        // the chain now runs straight into the header (its only predecessor): one block, so the optimiser folds its
        // single-use loads into the header's test and the two exits join as `if (q == nil || !less(q, *key)) break;`
        // -- the source's condition. Left as its own statement (`k = *key;` between the breaks) MSVC kept the loop's
        // second exit out of line (Halo Wars BSkipList::insert, probed: the joined condition is the original's bytes).
        if (!chain.empty()) {
            std::vector<Stmt> st;
            for (int cb : chain) { st.insert(st.end(), fn.b[cb].st.begin(), fn.b[cb].st.end()); fn.b[cb].dead = true; fn.b[cb].pred.clear(); fn.b[cb].succ.clear(); fn.b[cb].st.clear(); }
            st.insert(st.end(), fn.b[h].st.begin(), fn.b[h].st.end());
            fn.b[h].st = std::move(st);
            for (int& x : fn.b[n].succ) if (x == s0) x = h;
            fn.b[h].pred = { n };
        }
        // the exit: G's edge becomes N's, L's goes away
        for (auto& q : fn.b[e].st) {
            if (q.k != SK::Phi) continue;
            int gi = q.phi[kGE], li = q.phi[kLE];
            int nvIn = gi;
            if (gDef.count(gi)) nvIn = clone[gi];
            else for (auto& P : phis) if (!gDef.count(P.a) && P.a == gi && P.b == li) nvIn = rep[P.dst];
            q.phi[kGE] = nvIn;
            q.phi.erase(q.phi.begin() + kLE);
        }
        fn.b[e].pred[kGE] = n;
        fn.b[e].pred.erase(fn.b[e].pred.begin() + kLE);
        // header phi values -> N's, everywhere (N dominates every use the header's phis had)
        auto rw = [&](const EP& y) -> EP { if (y->op == Op::Var && rep.count((int)y->k)) return VarE(rep[(int)y->k], y->size); return nullptr; };
        for (auto& B : fn.b) {
            if (B.dead) continue;
            for (auto& q : B.st) {
                if (q.k == SK::Phi) { for (int& a : q.phi) if (rep.count(a)) a = rep[a]; continue; }
                ForEachExpr(q, [&](EP& x) { x = Subst(x, rw); });
            }
            ForEachExpr(B.t, [&](EP& x) { x = Subst(x, rw); });
        }
        fn.topTested.insert(n);
        if (getenv("REVERSEME_DC_TRACE")) fprintf(stderr, "[dc] unrotate 0x%X: header B%d guard B%d latch B%d exit B%d -> B%d\n", fn.rva, h, g, l, e, n);
        return true;
    }
    return false;
}

void UnrotateLoops(Function& fn) {
    static bool off = getenv("REVERSEME_DC_NO_UNROTATE") != nullptr;
    if (off) return;
    for (int i = 0; i < 64 && UnrotateOne(fn); ++i) {}
}

} // namespace dc
