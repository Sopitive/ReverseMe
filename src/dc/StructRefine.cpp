// dc/StructRefine.cpp — AST clean-up after structuring.
//
//  * nested sequences flatten; code after a jump (return/break/continue/goto) is dead;
//  * `if (c) {} else {E}` -> `if (!c) {E}`; `if (c) {T; jump} else {E}` -> `if (c) {T; jump} E`;
//  * `while (1) { if (c) break; S }` -> `while (!c) { S }` when the header has no statements;
//  * `while (1) { S; if (c) continue; break; }` -> `do { S } while (c)`;
//  * a trailing `continue` in a loop body is dropped.
#include "dc/Struct.h"
#include "dc/Passes.h"
#include <functional>
#include <map>

namespace dc {

namespace {

const Function* g_fn = nullptr;
const std::vector<char>* g_goto = nullptr;

// ---- liveness of the web variables (built on demand, for moving loop-carried copies) ---------------
int WebOf(int v) { return g_fn->vars[v].web >= 0 ? g_fn->vars[v].web : v; }
struct Liveness {
    bool built = false;
    size_t words = 0;
    std::vector<std::vector<uint64_t>> in;
    bool get(int b, int w) const { return (in[b][w >> 6] >> (w & 63)) & 1; }
};
Liveness g_live;

void BuildLiveness() {
    const Function& fn = *g_fn;
    size_t nb = fn.b.size(), nv = fn.vars.size();
    Liveness& L = g_live;
    L.built = true; L.words = (nv + 63) / 64;
    std::vector<std::vector<uint64_t>> gen(nb, std::vector<uint64_t>(L.words, 0)), kill = gen;
    L.in = gen;
    auto setb = [](std::vector<uint64_t>& v, int i) { v[i >> 6] |= 1ull << (i & 63); };
    auto getb = [](const std::vector<uint64_t>& v, int i) { return (v[i >> 6] >> (i & 63)) & 1; };
    for (size_t b = 0; b < nb; ++b) {
        const Block& B = fn.b[b];
        if (B.dead) continue;
        for (const Stmt& s : B.st) {
            ForEachExpr(const_cast<Stmt&>(s), [&](EP& e) { ForEachVar(e, [&](int v) { int w = WebOf(v); if (!getb(kill[b], w)) setb(gen[b], w); }); });
            for (int d : StmtDefs(s)) if (d >= 0) setb(kill[b], WebOf(d));
        }
        ForEachExpr(const_cast<Term&>(B.t), [&](EP& e) { ForEachVar(e, [&](int v) { int w = WebOf(v); if (!getb(kill[b], w)) setb(gen[b], w); }); });
    }
    for (bool ch = true; ch;) {
        ch = false;
        for (int b = (int)nb - 1; b >= 0; --b) {
            if (fn.b[b].dead) continue;
            std::vector<uint64_t> out(L.words, 0);
            for (int sc : fn.b[b].succ) for (size_t k = 0; k < L.words; ++k) out[k] |= L.in[sc][k];
            for (size_t k = 0; k < L.words; ++k) {
                uint64_t n = (out[k] & ~kill[b][k]) | gen[b][k];
                if (n != L.in[b][k]) { L.in[b][k] = n; ch = true; }
            }
        }
    }
}

void CollectBlocks(const Node& n, std::vector<char>& in) {
    if ((n.k == NK::Block || n.k == NK::Return) && n.block >= 0) in[n.block] = 1;
    for (auto& k : n.kids) CollectBlocks(k, in);
}

// no memory access, call or trapping operation: running it one more time is unobservable
bool PureExpr(const EP& e) {
    switch (e->op) {
    case Op::Const: case Op::Var: case Op::Undef:
    case Op::Add: case Op::Sub: case Op::Mul: case Op::And: case Op::Or: case Op::Xor: case Op::Shl: case Op::Shr: case Op::Sar:
    case Op::Neg: case Op::Not: case Op::LNot: case Op::ZExt: case Op::SExt: case Op::Low: case Op::Ite:
    case Op::Eq: case Op::Ne: case Op::Ult: case Op::Ule: case Op::Ugt: case Op::Uge: case Op::Slt: case Op::Sle: case Op::Sgt: case Op::Sge:
        break;
    default: return false;
    }
    for (auto& a : e->a) if (!PureExpr(a)) return false;
    return true;
}
// a label-free block of pure assignments (loop-carried copies / increments)
bool IsCopyBlock(const Node& n) {
    if (n.k != NK::Block || n.block < 0 || (*g_goto)[n.block]) return false;
    for (auto& s : g_fn->b[n.block].st) {
        if (s.k == SK::Nop) continue;
        if (s.k != SK::Assign || s.dst < 0 || !s.val || !PureExpr(s.val)) return false;
    }
    return true;
}

bool HasLabel(const Node& n) {
    if (n.k == NK::Block && n.block >= 0 && (*g_goto)[n.block]) return true;
    for (auto& k : n.kids) if (HasLabel(k)) return true;
    return false;
}

bool IsJump(const Node& n) {
    return n.k == NK::Return || n.k == NK::Break || n.k == NK::Continue || n.k == NK::Goto || n.k == NK::Unreachable;
}
bool EndsInJump(const Node& n) {
    if (IsJump(n)) return true;
    if (n.k == NK::Seq) return !n.kids.empty() && EndsInJump(n.kids.back());
    if (n.k == NK::If) return n.kids.size() == 2 && EndsInJump(n.kids[0]) && EndsInJump(n.kids[1]) && !n.kids[1].kids.empty();
    return false;
}
bool EmptyBlock(const Node& n) {
    if (n.k == NK::Seq) { for (auto& k : n.kids) if (!EmptyBlock(k)) return false; return true; }
    if (n.k != NK::Block) return false;
    if (g_goto && (*g_goto)[n.block]) return false;   // a label is not empty: patterns must keep it
    for (auto& s : g_fn->b[n.block].st) if (s.k != SK::Nop) return false;
    return true;
}
bool IsOnly(const Node& n, NK k) {
    if (n.k == k) return true;
    if (n.k == NK::Seq) {
        const Node* last = nullptr; int cnt = 0;
        for (auto& c : n.kids) if (!EmptyBlock(c)) { last = &c; ++cnt; }
        return cnt == 1 && IsOnly(*last, k);
    }
    return false;
}
bool HasOwnContinue(const Node& n) {
    if (n.k == NK::Continue) return true;
    if (n.k == NK::While || n.k == NK::DoWhile) return false;
    for (auto& k : n.kids) if (HasOwnContinue(k)) return true;
    return false;
}
bool HasOwnBreak(const Node& n) {
    if (n.k == NK::Break) return true;
    if (n.k == NK::While || n.k == NK::DoWhile || n.k == NK::Switch) return false;
    for (auto& k : n.kids) if (HasOwnBreak(k)) return true;
    return false;
}
// x == c  |  x == c1 || x == c2 ...
bool CaseCond(const EP& c, EP& x, std::vector<int64_t>& vals) {
    if (c->op == Op::Eq && c->a[1]->op == Op::Const && !HasSideEffects(c->a[0])) {
        if (x && !ExprEq(x, c->a[0])) return false;
        x = c->a[0]; vals.push_back(SignExt(c->a[1]->k, c->a[1]->size)); return true;
    }
    if (c->op == Op::LOr) return CaseCond(c->a[0], x, vals) && CaseCond(c->a[1], x, vals);
    return false;
}
const Node* Single(const Node& n) {
    if (n.k != NK::Seq) return &n;
    const Node* one = nullptr;
    for (auto& k : n.kids) { if (EmptyBlock(k)) continue; if (one) return nullptr; one = &k; }
    return one;
}
// if (x == a) A else if (x == b) B else if (x == c) C [else D]  ->  switch (x)
static void TakeProv(Node& n, const Node& f) { if (f.ip) n.ip = f.ip; ProvAdd(n.src, f.ip); ProvMerge(n.src, f.src); }
bool ChainToSwitch(Node& n) {
    if (n.k != NK::If || n.kids.size() != 2) return false;
    EP x; std::vector<std::pair<std::vector<int64_t>, const Node*>> cases;
    const Node* cur = &n;
    const Node* deflt = nullptr;
    Node pv;   // provenance of every condition the switch replaces
    std::vector<Node> cpv;   // ... and of each case separately
    while (true) {
        std::vector<int64_t> v;
        // `x != c` is `x == c` with the arms swapped
        bool neg = cur->cond->op == Op::Ne && cur->cond->a[1]->op == Op::Const;
        EP cc = neg ? Mk(Op::Eq, cur->cond->size, { cur->cond->a[0], cur->cond->a[1] }) : cur->cond;
        if (!CaseCond(cc, x, v)) { deflt = cur; break; }
        bool dup = false;   // a value an earlier arm took cannot reach this arm: the rest stays an if chain (the default)
        for (auto& cs : cases) for (int64_t a : cs.first) for (int64_t b : v) if (a == b) dup = true;
        for (size_t i = 0; i < v.size(); ++i) for (size_t j = i + 1; j < v.size(); ++j) if (v[i] == v[j]) dup = true;
        if (dup) { deflt = cur; break; }
        const Node& thenArm = cur->kids[neg ? 1 : 0];
        const Node& elseArm = cur->kids[neg ? 0 : 1];
        if (HasOwnBreak(thenArm)) return false;
        cases.push_back({ v, &thenArm }); TakeProv(pv, *cur); { Node t; TakeProv(t, *cur); cpv.push_back(t); }
        const Node* e = Single(elseArm);
        if (!e) { deflt = &elseArm; break; }
        if (e->k != NK::If || e->kids.size() != 2) { deflt = &elseArm; break; }
        cur = e;
    }
    if (cases.size() < 3) return false;
    if (deflt && HasOwnBreak(*deflt)) return false;
    Node sw; sw.k = NK::Switch; sw.cond = x; TakeProv(sw, pv); sw.ip = n.ip;
    for (size_t ci = 0; ci < cases.size(); ++ci) { auto& c = cases[ci]; Node cn; cn.k = NK::Case; cn.vals = c.first; cn.ip = cpv[ci].ip; cn.src = cpv[ci].src; cn.kids.push_back(*c.second); sw.kids.push_back(std::move(cn)); }
    if (deflt && !EmptyBlock(*deflt)) { Node cn; cn.k = NK::Case; cn.isDefault = true; cn.kids.push_back(*deflt); sw.kids.push_back(std::move(cn)); }
    n = std::move(sw);
    return true;
}
EP Not(const EP& c) { return Simplify(Mk(Op::LNot, 1, { c })); }
Node AsSeq(Node n) { if (n.k == NK::Seq) return n; Node s; s.k = NK::Seq; s.kids.push_back(std::move(n)); return s; }

void Flatten(Node& n) {
    for (auto& k : n.kids) Flatten(k);
    if (n.k != NK::Seq) return;
    std::vector<Node> out;
    for (auto& k : n.kids) {
        if (k.k == NK::Seq) { for (auto& g : k.kids) out.push_back(std::move(g)); }
        else out.push_back(std::move(k));
    }
    // dead code after an unconditional jump (a goto target is never dead)
    for (size_t i = 0; i < out.size(); ++i) if (IsJump(out[i])) {
        std::vector<Node> keep(out.begin(), out.begin() + i + 1);
        for (size_t j = i + 1; j < out.size(); ++j) if (HasLabel(out[j])) { keep.insert(keep.end(), out.begin() + j, out.end()); break; }
        out = std::move(keep);
        break;
    }
    n.kids = std::move(out);
}

// while (1) { B; if (c) break; S }  ->  do { B; S } while (!c)   when S is only pure loop-carried copies:
// S then also runs once more on the way out, which is unobservable if what it sets is dead after the loop
// and the condition does not read it.
bool DoWhileWithCopies(Node& n) {
    if (n.hdrBlock >= 0 && g_fn->topTested.count(n.hdrBlock)) return false;   // a top-tested `for (;;)` (UnrotateLoops)
    Node& body = n.kids[0];
    if (body.k != NK::Seq) return false;
    size_t m = body.kids.size(), q = m;
    EP cont; uint64_t contIp = 0; Prov contSrc;   // the loop continues while this holds (and where that test came from)
    std::vector<Node> S;              // the copies run on the way round
    size_t pre = 0;                   // body.kids[0..pre) stay in front
    if (m >= 2 && body.kids[m - 1].k == NK::Break && body.kids[m - 2].k == NK::If && body.kids[m - 2].kids.size() == 2 &&
        EmptyBlock(body.kids[m - 2].kids[1]) && body.kids[m - 2].cond) {
        // ...; if (c) { S; continue; } break;
        Node& f = body.kids[m - 2];
        Node arm = AsSeq(f.kids[0]);
        Flatten(arm);
        if (arm.kids.empty() || arm.kids.back().k != NK::Continue) return false;
        for (size_t j = 0; j + 1 < arm.kids.size(); ++j) { if (!IsCopyBlock(arm.kids[j])) { if (getenv("REVERSEME_DC_SHAPES")) fprintf(stderr, "WHY %x impure\n", g_fn->rva); return false; } S.push_back(arm.kids[j]); }
        if (S.empty()) return false;
        cont = f.cond; pre = m - 2; contIp = f.ip; contSrc = f.src; ProvAdd(contSrc, f.ip);
    } else {
        while (q > 0 && IsCopyBlock(body.kids[q - 1])) --q;
        if (q == 0 || q == m) return false;
        Node& f = body.kids[q - 1];
        if (f.k != NK::If || f.kids.size() != 2 || !IsOnly(f.kids[0], NK::Break) || !EmptyBlock(f.kids[1]) || !f.cond) return false;
        for (size_t j = q; j < m; ++j) S.push_back(body.kids[j]);
        cont = Not(f.cond); pre = q - 1; contIp = f.ip; contSrc = f.src; ProvAdd(contSrc, f.ip);
    }
    for (size_t j = 0; j < pre; ++j) if (HasOwnContinue(body.kids[j]) || HasLabel(body.kids[j])) return false;
    std::vector<int> defs;
    for (auto& sn : S) for (auto& st : g_fn->b[sn.block].st) for (int d : StmtDefs(st)) if (d >= 0) defs.push_back(WebOf(d));
    // the condition runs before the copies in the original; hoisting them makes it read the new value.
    // `t = d + K; ...; if (c(d)) { d = t; }` : c(d) becomes c(t - K).
    for (auto& sn : S) for (auto& st : g_fn->b[sn.block].st) {
        if (st.k != SK::Assign || st.dst < 0 || !st.val || st.val->op != Op::Var) continue;
        int d = WebOf(st.dst), t = (int)st.val->k;
        bool rd = false;
        ForEachVar(cont, [&](int v) { if (WebOf(v) == d) rd = true; });
        if (!rd) continue;
        EP inv, key; int ndef = 0;
        std::vector<char> pb(g_fn->b.size(), 0), all(g_fn->b.size(), 0), sb(g_fn->b.size(), 0);
        for (size_t j = 0; j < pre; ++j) CollectBlocks(body.kids[j], pb);
        CollectBlocks(n, all);
        for (auto& sn : S) sb[sn.block] = 1;
        // d changes nowhere in the loop but in the copies, and t is set once, before the condition
        for (size_t b = 0; b < g_fn->b.size(); ++b) {
            if (!all[b] || sb[b]) continue;
            for (auto& s2 : g_fn->b[b].st) for (int dd : StmtDefs(s2)) if (dd >= 0 && WebOf(dd) == d) { ndef = 100; }
        }
        for (size_t b = 0; b < g_fn->b.size(); ++b) {
            if (!all[b]) continue;
            for (auto& s2 : g_fn->b[b].st) for (int dd : StmtDefs(s2)) if (dd >= 0 && WebOf(dd) == WebOf(t) && !pb[b]) ndef = 100;
        }
        for (size_t b = 0; b < g_fn->b.size(); ++b) {
            if (!pb[b]) continue;
            for (auto& s2 : g_fn->b[b].st) for (int dd : StmtDefs(s2)) if (dd >= 0 && WebOf(dd) == WebOf(t)) {
                ++ndef;
                EP av = s2.k == SK::Assign ? s2.val : nullptr;
                if (av && av->op == Op::ZExt) av = av->a[0];
                const EP* xv = av && av->op == Op::Add ? &av->a[0] : nullptr;
                if (xv && (*xv)->op == Op::Low && (*xv)->a[0]->op == Op::Var) xv = &(*xv)->a[0];   // Low4(d) + K : the condition reads the narrow value
                if (av && av->op == Op::Add && xv && (*xv)->op == Op::Var && WebOf((int)(*xv)->k) == d && av->a[1]->op == Op::Const) {
                    key = av->a[0];
                    EP tv = VarE(t, g_fn->vars[t].size);
                    if (tv->size > av->size) tv = Mk(Op::Low, av->size, { tv });
                    if (tv->size == av->size) inv = Mk(Op::Sub, av->size, { tv, av->a[1] });
                }
            }
        }
        if (ndef != 1 || !inv) { if (getenv("REVERSEME_DC_SHAPES")) fprintf(stderr, "WHY %x cond-reads\n", g_fn->rva); return false; }
        cont = Simplify(Subst(cont, [&](const EP& e) -> EP { return key && ExprEq(e, key) ? inv : nullptr; }));
    }
    bool reads = false;
    ForEachVar(cont, [&](int v) { for (int d : defs) if (d == WebOf(v)) reads = true; });
    if (reads) return false;
    if (!g_live.built) BuildLiveness();
    std::vector<char> inLoop(g_fn->b.size(), 0);
    CollectBlocks(n, inLoop);
    for (size_t b = 0; b < g_fn->b.size(); ++b) {
        if (!inLoop[b] || g_fn->b[b].dead) continue;
        for (int sc : g_fn->b[b].succ) {
            if (inLoop[sc]) continue;
            for (int d : defs) if (g_live.get(sc, d)) { if (getenv("REVERSEME_DC_SHAPES")) fprintf(stderr, "WHY %x live-after\n", g_fn->rva); return false; }
        }
    }
    std::vector<Node> nb;
    for (size_t j = 0; j < pre; ++j) nb.push_back(std::move(body.kids[j]));
    for (auto& sn : S) nb.push_back(std::move(sn));
    body.kids = std::move(nb);
    n.k = NK::DoWhile; n.cond = cont; n.ip = contIp; ProvMerge(n.src, contSrc);
    return true;
}

// A condition that reads the web exactly once, where that read is evaluated whatever the other operands do:
// not behind the right side of && / ||, not in a ternary arm, and every operand beside it is free of side effects.
int CountWebReads(const EP& e, int web) {
    if (e->op == Op::Var) return WebOf((int)e->k) == web;
    int n = 0;
    for (auto& a : e->a) n += CountWebReads(a, web);
    return n;
}
bool ReadPath(const EP& e, int web) {
    if (e->op == Op::Var) return WebOf((int)e->k) == web;
    int hit = -1;
    for (size_t i = 0; i < e->a.size(); ++i) if (CountWebReads(e->a[i], web)) hit = (int)i;
    if (hit < 0) return false;
    if ((e->op == Op::LAnd || e->op == Op::LOr || e->op == Op::Ite) && hit != 0) return false;
    for (size_t i = 0; i < e->a.size(); ++i) if ((int)i != hit && HasSideEffects(e->a[i])) return false;
    return ReadPath(e->a[hit], web);
}
bool LeadsWith(const EP& c, int web) { return CountWebReads(c, web) == 1 && ReadPath(c, web); }

// while (1) { v = e; if (c) break; S }  ->  while (!c) S   with `v = e` printed inside the condition
// (the statement stays as the loop's second child; the printer folds it in)
bool HeaderAssignCond(Node& n) {
    if (n.kids.size() != 1 || n.cond) return false;
    Node& body = n.kids[0];
    if (body.k != NK::Seq || body.kids.size() < 3) return false;
    Node& B = body.kids[0];
    if (B.k != NK::Block || (*g_goto)[B.block]) return false;
    const Stmt* only = nullptr;
    for (auto& st : g_fn->b[B.block].st) { if (st.k == SK::Nop) continue; if (only) return false; only = &st; }
    if (!only || only->dst < 0 || (only->k != SK::Assign && only->k != SK::Call) || !only->val) return false;
    Node& f = body.kids[1];
    if (f.k != NK::If || f.kids.size() != 2 || !IsOnly(f.kids[0], NK::Break) || !EmptyBlock(f.kids[1]) || !f.cond) return false;
    EP c = Not(f.cond); TakeProv(n, f);
    if (!LeadsWith(c, WebOf(only->dst))) return false;
    for (size_t j = 2; j < body.kids.size(); ++j) if (HasLabel(body.kids[j]) && false) return false;
    Node pre = std::move(B);
    std::vector<Node> nb;
    for (size_t j = 2; j < body.kids.size(); ++j) nb.push_back(std::move(body.kids[j]));
    body.kids = std::move(nb);
    n.cond = c;
    n.kids.push_back(std::move(pre));
    return true;
}

void DropTrailingContinue(Node& body) {
    if (body.k != NK::Seq || body.kids.empty()) return;
    Node& last = body.kids.back();
    if (last.k == NK::Continue) { body.kids.pop_back(); return; }
    if (last.k == NK::If) { for (auto& a : last.kids) DropTrailingContinue(a); }
}

// the same expression up to SSA versions: variables compare by web (the C variable they print as)
bool SameByWeb(const EP& x, const EP& y) {
    if (!x || !y) return x == y;
    if (x->op != y->op || x->size != y->size || x->a.size() != y->a.size()) return false;
    if (x->op == Op::Var) return WebOf((int)x->k) == WebOf((int)y->k);
    if (x->op == Op::Const || x->op == Op::Global || x->op == Op::StackAddr || x->op == Op::CC || x->op == Op::Flags) { if (x->k != y->k) return false; }
    if (x->op == Op::FConst && x->f != y->f) return false;
    if ((x->op == Op::Call || x->op == Op::Intrin) && x->name != y->name) return false;
    for (size_t i = 0; i < x->a.size(); ++i) if (!SameByWeb(x->a[i], y->a[i])) return false;
    return true;
}

// if (B) { while (A) { S; if (!B) break; } }  ->  while (B && A) { S }
// MSVC rotates `for (; B && A; )` into a guard on B, a loop testing A at the top and B at the bottom; printed as the
// guard + `while (A) { ...; if (!B) break; }`, the rebuild laid the loop out differently (lua_getstack, truthbench:
// the merged form compiles back to the original's exact bytes). The guard tests B before the first pass, the break
// before every later one: the same check, so the merged condition is exact -- when B and A have no side effects and
// nothing in S skips the bottom test (`continue`).
bool MergeGuardIntoLoop(Node& n) {
    if (n.k != NK::If || n.kids.size() != 2 || !EmptyBlock(n.kids[1]) || !n.cond || !PureExpr(n.cond)) return false;
    Node& T = n.kids[0];
    if (T.k != NK::Seq) return false;
    int wi = -1;
    for (size_t i = 0; i < T.kids.size(); ++i) {
        if (EmptyBlock(T.kids[i])) continue;
        if (wi >= 0 || T.kids[i].k != NK::While) return false;
        wi = (int)i;
    }
    if (wi < 0) return false;
    Node& W = T.kids[wi];
    if (!W.cond || !PureExpr(W.cond) || W.kids.empty()) return false;
    Node& body = W.kids[0];
    if (body.k != NK::Seq || body.kids.empty() || HasOwnContinue(body) || HasLabel(body)) return false;
    Node& last = body.kids.back();
    if (last.k != NK::If || last.kids.size() != 2 || !IsOnly(last.kids[0], NK::Break) || !EmptyBlock(last.kids[1]) || !last.cond) return false;
    if (!SameByWeb(Not(last.cond), n.cond) && !SameByWeb(last.cond, Not(n.cond))) return false;
    for (size_t q = 0; q + 1 < body.kids.size(); ++q) if (HasOwnBreak(body.kids[q])) return false;   // another exit keeps its own shape
    body.kids.pop_back();
    Node L = std::move(W);
    L.cond = Mk(Op::LAnd, 1, { n.cond, L.cond });
    TakeProv(L, n);
    n = std::move(L);
    return true;
}

// if (G) { do S while (C); }  ->  while (C) S      when C, at the guard, IS G
// MSVC rotates `for (i = 0; i < n; ++i)` / `while (c)` into a guard + do-while; dc folds the guard with what it knows
// (`0 < n` -> `n != 0`, i a constant zero). Printed so, MSVC compiled the folded guard as `cmp [n], r; je` where the
// original has the loop's own `cmp r, [n]; jae` (Halo Wars BSkipList::clear; probed: the loop's own condition as the
// guard, or the while / for, is the original's bytes). C at the guard: the variables it reads replaced by the constants
// the straight-line code just before assigned them (their last assignment, nothing after it).
static bool MergeGuardIntoDoWhile(Node& seq) {
    if (seq.k != NK::Seq) return false;
    for (size_t i = 0; i < seq.kids.size(); ++i) {
        Node& f = seq.kids[i];
        if (f.k != NK::If || f.kids.size() != 2 || !EmptyBlock(f.kids[1]) || !f.cond || HasSideEffects(f.cond)) continue;   // loads: C replaces G at G's own point
        Node* dw = nullptr; int cnt = 0;
        if (f.kids[0].k == NK::DoWhile) { dw = &f.kids[0]; cnt = 1; }
        else if (f.kids[0].k == NK::Seq) for (auto& c : f.kids[0].kids) { if (EmptyBlock(c) && !HasLabel(c)) continue; ++cnt; dw = &c; }
        if (cnt != 1 || !dw || dw->k != NK::DoWhile || !dw->cond || HasSideEffects(dw->cond) || HasLabel(f.kids[0])) continue;
        // constants assigned to the webs C reads by the straight-line blocks right before the guard
        std::map<int, EP> val; std::set<int> seen;
        std::set<int> reads; ForEachVar(dw->cond, [&](int v) { reads.insert(WebOf(v)); });
        for (size_t j = i; j-- > 0;) {
            const Node& b = seq.kids[j];
            if (b.k != NK::Block || b.block < 0) break;
            const auto& st = g_fn->b[b.block].st;
            for (size_t q = st.size(); q-- > 0;) {
                const Stmt& s = st[q];
                for (int d : StmtDefs(s)) {
                    if (d < 0) continue;
                    int w = WebOf(d);
                    if (!reads.count(w) || seen.count(w)) continue;
                    seen.insert(w);
                    uint64_t k = 0;
                    if (s.k == SK::Assign && s.dst == d && s.val && IsConst(s.val, &k)) val[w] = s.val;
                }
            }
        }
        EP at = Simplify(Subst(dw->cond, [&](const EP& x) -> EP {
            if (x->op != Op::Var) return nullptr;
            auto it = val.find(WebOf((int)x->k));
            return it == val.end() ? nullptr : Cst(it->second->k, x->size);
        }));
        if (getenv("REVERSEME_DC_SHAPES")) fprintf(stderr, "GUARDDW %x guard %s | cond@guard %s\n", g_fn->rva, FormatExpr(*g_fn, Simplify(f.cond)).c_str(), FormatExpr(*g_fn, at).c_str());
        if (!SameByWeb(at, Simplify(f.cond))) continue;
        Node W = std::move(*dw);
        W.k = NK::While;
        TakeProv(W, f);
        f = std::move(W);
        return true;
    }
    return false;
}

bool Rewrite(Node& n) {
    bool ch = false;
    if (ChainToSwitch(n)) ch = true;
    for (auto& k : n.kids) ch |= Rewrite(k);
    if (MergeGuardIntoLoop(n)) return true;
    if (MergeGuardIntoDoWhile(n)) return true;
    if (n.k == NK::If && n.kids.size() == 2) {
        Node& T = n.kids[0]; Node& E = n.kids[1];
        if (EmptyBlock(T) && !EmptyBlock(E)) { n.cond = Not(n.cond); std::swap(T, E); ch = true; }
        else if (!T.kids.empty() && IsOnly(E, NK::Break) && !IsOnly(T, NK::Break) && !EndsInJump(T)) {
            // keep the jump in the then-arm: if (!c) break; T
            n.cond = Not(n.cond); std::swap(T, E); ch = true;
        }
    }
    if (n.k == NK::Seq) {
        // if (c) {T; jump} else {E}  ->  if (c) {T; jump} E
        for (size_t i = 0; i < n.kids.size(); ++i) {
            Node& k = n.kids[i];
            if (k.k != NK::If || k.kids.size() != 2 || EmptyBlock(k.kids[1])) continue;
            if (EndsInJump(k.kids[0])) {
                Node E = AsSeq(std::move(k.kids[1]));
                k.kids[1] = Node{};
                n.kids.insert(n.kids.begin() + i + 1, E.kids.begin(), E.kids.end());
                ch = true;
            } else if (EndsInJump(k.kids[1]) && !EmptyBlock(k.kids[0])) {
                k.cond = Not(k.cond); std::swap(k.kids[0], k.kids[1]);
                Node E = AsSeq(std::move(k.kids[1]));
                k.kids[1] = Node{};
                n.kids.insert(n.kids.begin() + i + 1, E.kids.begin(), E.kids.end());
                ch = true;
            }
        }
    }
    if (n.k == NK::Seq) {
        // if (c) { T; jump } J  (J a lone break / continue ending the sequence)  ->  if (!c) J; T
        // the loop body a top-tested `for (;;)` with two exits prints as (UnrotateLoops): `if (q != nil) { ..; if (less)
        // continue; break; } break;` -> `if (q == nil) break; ..; if (!less) break;`, the source's own shape
        for (size_t i = 0; i < n.kids.size(); ++i) {
            Node& k = n.kids[i];
            if (k.k != NK::If || k.kids.size() != 2 || !EmptyBlock(k.kids[1]) || !k.cond || !EndsInJump(k.kids[0]) || EmptyBlock(k.kids[0])) continue;
            size_t j = i + 1;
            while (j < n.kids.size() && EmptyBlock(n.kids[j]) && !HasLabel(n.kids[j])) ++j;
            if (j + 1 != n.kids.size() || HasLabel(n.kids[j]) || !(IsOnly(n.kids[j], NK::Break) || IsOnly(n.kids[j], NK::Continue))) continue;
            if (IsOnly(k.kids[0], NK::Break) || IsOnly(k.kids[0], NK::Continue)) continue;   // `if (c) continue; break;`: the loop rules below
            Node J = std::move(n.kids[j]);
            Node T = AsSeq(std::move(k.kids[0]));
            k.cond = Not(k.cond); k.kids[0] = std::move(J);
            n.kids.erase(n.kids.begin() + i + 1, n.kids.end());
            n.kids.insert(n.kids.end(), T.kids.begin(), T.kids.end());
            ch = true;
            break;
        }
    }
    if (n.k == NK::While && !n.cond) {
        Node& body = n.kids[0];
        DropTrailingContinue(body);
        if (body.k == NK::Seq) {
            size_t i = 0;
            while (i < body.kids.size() && EmptyBlock(body.kids[i])) ++i;
            if (i < body.kids.size() && body.kids[i].k == NK::If && body.kids[i].kids.size() == 2) {
                Node& f = body.kids[i];
                bool thenBreak = IsOnly(f.kids[0], NK::Break), elseBreak = IsOnly(f.kids[1], NK::Break);
                bool elseEmpty = EmptyBlock(f.kids[1]);
                bool restIsBreak = i + 2 == body.kids.size() && body.kids[i + 1].k == NK::Break;
                for (size_t q = 0; q < i; ++q) if (HasLabel(body.kids[q])) {   // a goto to the header re-tests the condition
                    std::function<int(const Node&)> lab = [&](const Node& x) -> int { if (x.k == NK::Block && (*g_goto)[x.block]) return x.block; for (auto& k : x.kids) { int r = lab(k); if (r >= 0) return r; } return -1; };
                    n.block = lab(body.kids[q]);
                }
                if (thenBreak && !elseBreak) {             // while (1) { if (c) break; S }
                    n.cond = Not(f.cond); TakeProv(n, f);
                    Node rest = AsSeq(std::move(f.kids[1]));
                    std::vector<Node> nb(rest.kids.begin(), rest.kids.end());
                    for (size_t j = i + 1; j < body.kids.size(); ++j) nb.push_back(std::move(body.kids[j]));
                    body.kids = std::move(nb);
                    DropTrailingContinue(body);
                    return true;
                }
                if (elseEmpty && restIsBreak && !thenBreak) {   // while (1) { if (c) { S; continue; } break; }
                    n.cond = f.cond; TakeProv(n, f);
                    Node t = AsSeq(std::move(f.kids[0]));
                    body = std::move(t);
                    DropTrailingContinue(body);
                    return true;
                }
            }
            size_t m = body.kids.size();
            if (m >= 1 && body.kids[m - 1].k == NK::If && body.kids[m - 1].kids.size() == 2) {
                Node& f = body.kids[m - 1];
                bool tc = IsOnly(f.kids[0], NK::Continue), eb = IsOnly(f.kids[1], NK::Break);
                bool tb = IsOnly(f.kids[0], NK::Break), ec = IsOnly(f.kids[1], NK::Continue);
                bool ee = EmptyBlock(f.kids[1]);
                bool other = false; for (size_t q = 0; q + 1 < m; ++q) other |= HasOwnContinue(body.kids[q]);
                // a loop UnrotateLoops recovered was a top-tested `for (;;)`: MSVC rotates that one (the first exit test
                // copied before the loop) and not a `do .. while (c)` -- the bottom exit stays `if (!c) break;`
                bool top = n.hdrBlock >= 0 && g_fn->topTested.count(n.hdrBlock);
                if (top && !other && tc && eb) {
                    f.cond = Not(f.cond); Node br; br.k = NK::Break; f.kids[0] = std::move(br); f.kids[1] = Node{};
                    return true;
                }
                if (!top && !other && ((tc && eb) || (tb && (ec || ee)))) {    // ...; if (c) continue; else break;  |  ...; if (c) break;
                    EP c = tc ? f.cond : Not(f.cond); TakeProv(n, f);
                    body.kids.pop_back();
                    n.k = NK::DoWhile; n.cond = c;
                    return true;
                }
            }
            if (m >= 2 && body.kids[m - 1].k == NK::Break && body.kids[m - 2].k == NK::If && body.kids[m - 2].kids.size() == 2 &&
                IsOnly(body.kids[m - 2].kids[0], NK::Continue) && EmptyBlock(body.kids[m - 2].kids[1]) &&
                [&] { for (size_t q = 0; q + 2 < m; ++q) if (HasOwnContinue(body.kids[q])) return false; return true; }()) {
                EP c = body.kids[m - 2].cond; TakeProv(n, body.kids[m - 2]);
                if (n.hdrBlock >= 0 && g_fn->topTested.count(n.hdrBlock)) {   // top-tested (above): `if (!c) break;`
                    Node& f = body.kids[m - 2];
                    f.cond = Not(c); Node br; br.k = NK::Break; f.kids[0] = std::move(br);
                    body.kids.resize(m - 1);
                    return true;
                }
                body.kids.resize(m - 2);
                n.k = NK::DoWhile; n.cond = c;
                return true;
            }
        }
    }
    if (n.k == NK::While && !n.cond && DoWhileWithCopies(n)) return true;
    if (n.k == NK::While && !n.cond && HeaderAssignCond(n)) return true;
    if (n.k == NK::While || n.k == NK::DoWhile) {
        DropTrailingContinue(n.kids[0]);
        // loop tail `if (c) continue; J;` -> `if (!c) J;` (falling off the body continues anyway)
        Node& body = n.kids[0];
        size_t m = body.k == NK::Seq ? body.kids.size() : 0;
        if (m >= 2 && IsJump(body.kids[m - 1]) && body.kids[m - 1].k != NK::Continue && body.kids[m - 2].k == NK::If &&
            body.kids[m - 2].kids.size() == 2 && IsOnly(body.kids[m - 2].kids[0], NK::Continue) && EmptyBlock(body.kids[m - 2].kids[1]) &&
            !(n.k == NK::DoWhile)) {
            Node& f = body.kids[m - 2];
            f.cond = Not(f.cond);
            Node j = std::move(body.kids[m - 1]);
            body.kids.pop_back();
            Node t; t.k = NK::Seq; t.kids.push_back(std::move(j));
            f.kids[0] = std::move(t);
            ch = true;
        } else if (m >= 2 && n.k == NK::While && IsJump(body.kids[m - 1]) && body.kids[m - 1].k != NK::Continue && body.kids[m - 2].k == NK::If &&
                   body.kids[m - 2].kids.size() == 2 && EmptyBlock(body.kids[m - 2].kids[1]) && !body.kids[m - 2].kids[0].kids.empty()) {
            // loop tail `if (c) { X; continue; } J;` -> `if (!c) J; X;`
            Node& f = body.kids[m - 2];
            Node arm = AsSeq(std::move(f.kids[0]));
            Flatten(arm);
            if (!arm.kids.empty() && arm.kids.back().k == NK::Continue) {
                arm.kids.pop_back();
                Node j = std::move(body.kids[m - 1]);
                body.kids.pop_back();
                f.cond = Not(f.cond);
                Node t; t.k = NK::Seq; t.kids.push_back(std::move(j));
                f.kids[0] = std::move(t);
                f.kids[1] = Node{};
                for (auto& k : arm.kids) body.kids.push_back(std::move(k));
                ch = true;
            } else f.kids[0] = std::move(arm);
        }
    }
    return ch;
}


// `i = e; while (c(i)) { ...; i = f(i); }` -> `for (i = e; c(i); i = f(i)) { ... }` when nothing in the body
// continues (a `continue` skipped the step) : the init is the last statement of the block before the loop and
// the step the last statement of the loop body.
const Stmt* LastStmt(const Node& n, int* idx) {
    if (n.k != NK::Block || n.block < 0) return nullptr;
    const auto& st = g_fn->b[n.block].st;
    for (int i = (int)st.size() - 1; i >= 0; --i) if (st[i].k != SK::Nop) { if (idx) *idx = i; return &st[i]; }
    return nullptr;
}
// (a block printed in two places -- a shared `p += 2` before the loop, copied into another switch arm that then jumps to the
//  loop's head -- keeps its statements in both: the header takes them out of the block by number, and the other copy lost its
//  assignment. Expat's UTF-16 scanner jumped into the loop without the step)
void CountBlocks(const Node& n, std::map<int, int>& c) { if (n.k == NK::Block) ++c[n.block]; for (auto& k : n.kids) CountBlocks(k, c); }
void MakeFors(Node& n, const std::map<int, int>& shown) {
    for (auto& k : n.kids) MakeFors(k, shown);
    if (n.k != NK::Seq) return;
    for (size_t i = 1; i < n.kids.size(); ++i) {
        Node& w = n.kids[i];
        if (w.k != NK::While || w.kids.size() != 1 || w.kids[0].k != NK::Seq || w.kids[0].kids.empty()) continue;
        if (HasOwnContinue(w.kids[0])) continue;
        int ii = -1, si = -1;
        const Stmt* init = LastStmt(n.kids[i - 1], &ii);
        const Stmt* step = LastStmt(w.kids[0].kids.back(), &si);
        if (!init || !step || init->k != SK::Assign || step->k != SK::Assign || init->dst < 0 || step->dst < 0) continue;
        int wv = WebOf(init->dst);
        if (WebOf(step->dst) != wv || (w.cond && CountWebReads(w.cond, wv) == 0) || !step->val) continue;
        bool rd = false;
        ForEachVar(step->val, [&](int v) { if (WebOf(v) == wv) rd = true; });
        if (!rd) continue;
        if (shown.at(n.kids[i - 1].block) > 1 || shown.at(w.kids[0].kids.back().block) > 1) continue;
        w.k = NK::For;
        w.aux = { n.kids[i - 1].block, ii, w.kids[0].kids.back().block, si };
    }
}

void DbgShapes(const Function& fn, const Node& n) {
    if (n.k == NK::While && !n.cond) {
        std::string sig;
        const Node& b = n.kids[0];
        std::function<std::string(const Node&)> sh = [&](const Node& x) -> std::string {
            switch (x.k) {
            case NK::Block: { int c = 0; for (auto& st : fn.b[x.block].st) if (st.k != SK::Nop) ++c; return c ? "B" + std::to_string(std::min(c, 4)) + ((*g_goto)[x.block] ? "L" : "") : ""; }
            case NK::If: return "If(" + sh(x.kids[0]) + "|" + sh(x.kids[1]) + ")";
            case NK::Seq: { std::string r; for (auto& k : x.kids) { std::string t = sh(k); if (!t.empty()) r += (r.empty() ? "" : " ") + t; } return "[" + r + "]"; }
            case NK::Break: return "brk"; case NK::Continue: return "cont"; case NK::Return: return "ret"; case NK::Goto: return "goto";
            case NK::While: return "W"; case NK::DoWhile: return "DW"; case NK::Switch: return "SW"; default: return "?";
            }
        };
        fprintf(stderr, "SHAPE %x %s\n", fn.rva, sh(b).c_str());
    }
    for (auto& k : n.kids) DbgShapes(fn, k);
}

} // namespace

// A void function (a declared `void` return): `if (c) return; REST` at the end of the body is `if (!c) { REST }`
// (what Hex-Rays prints); the early return of a value no longer exists to keep apart.
static void FoldTailReturn(Function& fn, Node& s) {
    if (s.k != NK::Seq) return;
    for (size_t i = 0; i + 1 < s.kids.size(); ++i) {
        Node& k = s.kids[i];
        if (k.k != NK::If || k.kids.size() != 2 || !IsOnly(k.kids[0], NK::Return) || !EmptyBlock(k.kids[1]) || HasLabel(k.kids[0])) continue;
        bool lab = false; for (size_t j = i + 1; j < s.kids.size(); ++j) if (HasLabel(s.kids[j])) lab = true;
        if (lab) return;
        std::function<void(const Node&)> gone = [&](const Node& x) { if (x.k == NK::Block || x.k == NK::Return) fn.foldedBlocks.insert(x.block); for (auto& c : x.kids) gone(c); };
        gone(k.kids[0]);   // the dropped `return` stays accounted for (the printer's self-check)
        Node rest; rest.k = NK::Seq;
        for (size_t j = i + 1; j < s.kids.size(); ++j) rest.kids.push_back(std::move(s.kids[j]));
        s.kids.resize(i + 1);
        if (!rest.kids.empty() && rest.kids.back().k == NK::Return) { fn.foldedBlocks.insert(rest.kids.back().block); rest.kids.pop_back(); }
        Node& f = s.kids[i];
        f.cond = Not(f.cond); f.kids[0] = std::move(rest); f.kids[1] = Node{};
        FoldTailReturn(fn, f.kids[0]);
        return;
    }
}

void RefineAst(const Function& fn, Node& root, const std::vector<char>& gotoTargets) {
    g_fn = &fn; g_goto = &gotoTargets; g_live = Liveness();
    for (int i = 0; i < 16; ++i) {
        Flatten(root);
        if (!Rewrite(root)) break;
    }
    Flatten(root);
    if (fn.foldTailReturn) { FoldTailReturn(const_cast<Function&>(fn), root); Flatten(root); }
    if (!getenv("REVERSEME_DC_NOFOR")) { std::map<int, int> shown; CountBlocks(root, shown); MakeFors(root, shown); }
    if (getenv("REVERSEME_DC_SHAPES")) DbgShapes(fn, root);
}

} // namespace dc
