// slice/Graph.cpp -- see Graph.h.
#include "slice/Graph.h"
#include "dc/Passes.h"
#include <algorithm>
#include <cstring>

namespace slicer {
using namespace dc;

namespace {
constexpr size_t kMaxVertices = 60000;

void SplitSum(const EP& e, int sign, Place& p, std::vector<EP>& terms, bool& ok, int depth = 0) {
    if (!e || depth > 64) { ok = false; return; }
    uint64_t c;
    if (IsConst(e, &c)) { p.off += sign * SignExt(c, e->size); return; }
    if (e->op == Op::Add && e->size == 8 && e->a.size() == 2 && sign > 0) { SplitSum(e->a[0], 1, p, terms, ok, depth + 1); SplitSum(e->a[1], 1, p, terms, ok, depth + 1); return; }
    if (e->op == Op::Sub && e->size == 8 && e->a.size() == 2 && sign > 0 && IsConst(e->a[1], &c)) { p.off -= SignExt(c, e->a[1]->size); SplitSum(e->a[0], 1, p, terms, ok, depth + 1); return; }
    terms.push_back(e);
}
bool PureValue(const EP& e) {   // the value depends on variables alone
    if (!e || e->op == Op::Load || e->op == Op::Call || e->op == Op::Intrin || e->op == Op::Undef || e->op == Op::StackAddr) return false;
    for (auto& a : e->a) if (!PureValue(a)) return false;
    return true;
}
bool SameTerms(const Place& x, const Place& y, const std::function<bool(const EP&, const EP&)>& eq) {
    if (x.terms.size() != y.terms.size()) return false;
    std::vector<char> used(y.terms.size(), 0);
    for (auto& t : x.terms) {
        bool hit = false;
        for (size_t i = 0; i < y.terms.size() && !hit; ++i) if (!used[i] && eq(t, y.terms[i])) { used[i] = 1; hit = true; }
        if (!hit) return false;
    }
    return true;
}
} // namespace

Place PlaceOf(const EP& addr, const std::function<int(int)>& web) {
    Place p; bool ok = true; std::vector<EP> t;
    SplitSum(addr, 1, p, t, ok);
    if (!ok) return Place{};
    if (t.empty()) return Place{};   // a constant address
    if (t.size() == 1 && t[0]->op == Op::StackAddr) { p.k = Place::Frame; p.off += (int64_t)t[0]->k; return p; }
    if (t.size() == 1 && t[0]->op == Op::Global) { p.k = Place::Global; p.off += (int64_t)t[0]->k; return p; }
    for (auto& x : t) if (x->op == Op::StackAddr) { p.k = Place::FrameIdx; return p; }
    for (auto& x : t) if (!PureValue(x)) return Place{};
    // a variable's SSA names that share a web are the same C variable: compare by web
    std::vector<int> ws;
    for (auto& x : t) {
        p.terms.push_back(Subst(x, [&](const EP& e) -> EP { return e->op == Op::Var && web((int)e->k) != (int)e->k ? VarE(web((int)e->k), e->size) : nullptr; }));
        ForEachVar(x, [&](int v) { ws.push_back(web(v)); });
    }
    std::sort(ws.begin(), ws.end()); ws.erase(std::unique(ws.begin(), ws.end()), ws.end());
    p.webs = ws; p.k = Place::Sym;
    return p;
}

Alias Overlap(const Mem& w, const Mem& r, bool same, bool frameTaken) {
    auto ranges = [&] {
        if (w.p.off + w.size <= r.p.off || r.p.off + r.size <= w.p.off) return Alias::No;
        if (w.maybe || r.maybe) return Alias::Maybe;
        return w.p.off <= r.p.off && w.p.off + w.size >= r.p.off + r.size ? Alias::Covers : Alias::Yes;
    };
    auto frame = [](const Mem& m) { return m.p.k == Place::Frame || m.p.k == Place::FrameIdx; };
    const Place::K a = w.p.k, b = r.p.k;
    if (a == b && (a == Place::Frame || a == Place::Global)) return ranges();
    if (frame(w) && frame(r)) return Alias::Maybe;
    if (frame(w) || frame(r)) {
        const Mem& o = frame(w) ? r : w;
        if (o.p.k == Place::Global) return Alias::No;   // two different objects, both named
        return frameTaken ? Alias::Maybe : Alias::No;   // a frame whose address nothing holds: no pointer leads there
    }
    if (a == Place::Sym && b == Place::Sym && same && SameTerms(w.p, r.p, [](const EP& x, const EP& y) { return ExprEq(x, y); })) return ranges();
    return Alias::Maybe;
}

namespace {

struct Builder {
    const PrintedFn& p; const Function& fn; const EffectFn& effect; Graph& g;
    std::set<std::pair<int, int>> inFor;        // statements a `for` header prints
    bool tooBig = false, hasTry = false, csr = false;
    struct Ctx { int brk = 1, cont = 1, parent = -1; };

    int web(int v) const { return v >= 0 && v < (int)fn.vars.size() && fn.vars[v].web >= 0 ? fn.vars[v].web : v; }
    int add(VK k, const Node* n, int parent) {
        if (g.v.size() >= kMaxVertices) { tooBig = true; return 1; }
        Vtx x; x.k = k; x.node = n; x.parent = parent; g.v.push_back(x); return (int)g.v.size() - 1;
    }

    // ---- what an expression reads ----
    void addr(Vtx& x, const EP& a, int depth) {
        Place pl; std::vector<EP> t; bool ok = true;
        SplitSum(a, 1, pl, t, ok);
        if (!ok) { expr(x, a, depth + 1); return; }
        for (auto& e : t) if (e->op != Op::StackAddr && e->op != Op::Global) expr(x, e, depth + 1);
    }
    void load(Vtx& x, const EP& a, int64_t size) { x.loads.push_back({ PlaceOf(a, [&](int v) { return web(v); }), size }); }
    void store(Vtx& x, const EP& a, int64_t size, bool maybe = false) { x.stores.push_back({ PlaceOf(a, [&](int v) { return web(v); }), size, maybe }); }
    void barrier(Vtx& x) { x.readsAll = x.writesAll = x.otherReads = true; }
    void intrin(Vtx& x, const EP& e, int depth) {
        const std::string& n = e->name;
        auto is = [&](const char* s) { return n.rfind(s, 0) == 0; };
        size_t from = 0;
        uint64_t c = 0;
        if (is("!_Interlocked") && !e->a.empty()) { addr(x, e->a[0], depth); load(x, e->a[0], e->size); store(x, e->a[0], e->size, is("!_InterlockedCompareExchange")); from = 1; }
        else if (n == "!memset" && e->a.size() == 3 && IsConst(e->a[2], &c) && c < (1u << 30)) { addr(x, e->a[0], depth); store(x, e->a[0], (int64_t)c); from = 1; }
        else if (n == "!memcpy" && e->a.size() == 3 && IsConst(e->a[2], &c) && c < (1u << 30)) {
            addr(x, e->a[0], depth); addr(x, e->a[1], depth); load(x, e->a[1], (int64_t)c); store(x, e->a[0], (int64_t)c); from = 2; }
        else if (is("!__result") || is("__stack_result") || is("__asm_out") || is("__readeflags")) x.use.push_back(g.vCall());
        else if (is("!_mm_getcsr")) x.use.push_back(g.vCsr());
        else if (is("!_mm_setcsr")) x.def.push_back(g.vCsr());
        else if (is("__readgs") || is("__readfs")) {   // the block pointers of a thread never change; the rest a callee may write (the last error)
            const bool fixed = e->a.size() == 1 && IsConst(e->a[0], &c) && (c == 0x30 || c == 0x58 || c == 0x60);
            if (!fixed) x.use.push_back(g.vSeg());
        }
        else if (is("!__writegs") || is("!__writefs")) x.maybeDef.push_back(g.vSeg());
        else if (is("!__rdtsc") || is("!__faststorefence") || is("!_alloca") || is("!__debugbreak") || is("!__fastfail") || is("!__ud2") || is("!__halt") || is("!__rm_exception")) {}
        else if (!n.empty() && n[0] == '!') { barrier(x); x.maybeDef.push_back(g.vCsr()); x.maybeDef.push_back(g.vSeg()); }
        for (size_t i = from; i < e->a.size(); ++i) expr(x, e->a[i], depth + 1);
    }
    void expr(Vtx& x, const EP& e, int depth = 0) {
        if (!e) return;
        if (depth > 2000) { barrier(x); return; }
        switch (e->op) {
        case Op::Var: x.use.push_back(web((int)e->k)); return;
        case Op::StackAddr: g.frameTaken = true; x.frameArgs.push_back((int64_t)e->k); return;
        case Op::Load:
            if (IsReadOnlyLoad(e)) return;
            load(x, e->a[0], e->size); addr(x, e->a[0], depth); return;
        case Op::Intrin: intrin(x, e, depth); return;
        case Op::Call: {
            x.isCall = true; x.calls.push_back(e.get());
            const Callee callee = effect ? effect(*e) : Callee{}; const unsigned f = callee.effect;
            if (f & kWrites) x.writesAll = true;
            if (f & kReads) x.readsAll = true;
            x.def.push_back(g.vCall());
            if (f) { x.maybeDef.push_back(g.vSeg()); x.maybeDef.push_back(g.vCsr()); }
            x.use.push_back(g.vCsr());
            for (size_t i = 0; i < e->a.size(); ++i) {
                if (!i && e->a[0]->op == Op::Global) continue;
                const int n = i && i - 1 < callee.bytes.size() ? callee.bytes[i - 1] : 0;
                if (n > 0) if (Place pl = PlaceOf(e->a[i], [&](int v) { return web(v); }); pl.k == Place::Frame) {
                    x.loads.push_back({ pl, n, true }); x.stores.push_back({ pl, n, true }); x.frameArgs.push_back(pl.off); continue;
                }
                expr(x, e->a[i], depth + 1);
            }
            return;
        }
        default:
            if (IsFloatOp(e->op) && e->op != Op::FConst) x.use.push_back(g.vCsr());
            for (auto& a : e->a) expr(x, a, depth + 1);
        }
    }
    void stmt(Vtx& x, const Stmt& s) {
        if (s.dst >= 0) x.def.push_back(web(s.dst));
        for (int d : s.rowDst) if (d >= 0) x.def.push_back(web(d));
        for (int d : s.defs) if (d >= 0) x.maybeDef.push_back(web(d));   // what a call leaves undefined: the C variable keeps its value
        for (int v : s.phi) if (v >= 0) x.use.push_back(web(v));
        if (s.k == SK::Store) { addr(x, s.addr, 0); store(x, s.addr, s.size); expr(x, s.val); return; }
        if (s.k == SK::Asm) {
            x.def.push_back(g.vCall());
            if (!s.val) { barrier(x); x.maybeDef.push_back(g.vCsr()); x.maybeDef.push_back(g.vSeg()); for (auto& u : s.uses) expr(x, u); return; }
        }
        x.bareCall = s.k != SK::Asm && (s.val ? s.val->op == Op::Call : s.k == SK::Call);
        if (s.val) { expr(x, s.val); return; }
        if (s.k == SK::Call) { x.isCall = x.readsAll = x.writesAll = true; x.def.push_back(g.vCall()); }
        ForEachExpr(const_cast<Stmt&>(s), [&](EP& e) { expr(x, e); });
    }

    // ---- control flow; every function returns the vertex control enters at ----
    int block(const Node& n, int next, const Ctx& c) {
        const Block& B = fn.b[n.block];
        for (int i = (int)B.st.size() - 1; i >= 0; --i) {
            if (B.st[i].k == SK::Nop || inFor.count({ n.block, i })) continue;
            int v = add(VK::Stmt, &n, c.parent); if (tooBig) return 1;
            Vtx x = g.v[v]; x.st = i; x.b = n.block; x.succ = { next }; stmt(x, B.st[i]); g.v[v] = x;
            g.stmtAt[{ &n, i }] = v; next = v;
        }
        return next;
    }
    void label(int b, int at, int parent) { if (b >= 0 && b < (int)p.gotoT.size() && p.gotoT[b]) { g.labelAt[b] = at; g.labelParent[b] = parent; } }
    int headStmt(const Node& n, int b, int i, int parent, int next) {
        int v = add(VK::Stmt, &n, parent); if (tooBig) return 1;
        Vtx x = g.v[v]; x.b = b; x.st = i; x.succ = { next }; stmt(x, fn.b[b].st[i]); g.v[v] = x;
        g.headAt[&n].push_back(v); return v;
    }
    int jump(const Node& n, VK k, int to, int next, int parent) {
        int v = add(k, &n, parent); if (tooBig) return 1;
        g.v[v].succ = { to }; g.v[v].fall = next; g.headAt[&n].push_back(v); return v;
    }
    int build(const Node& n, int next, const Ctx& c) {
        if (tooBig) return 1;
        switch (n.k) {
        case NK::Seq: for (size_t i = n.kids.size(); i-- > 0;) next = build(n.kids[i], next, c); return next;
        case NK::Block: { int e = block(n, next, c); label(n.block, e, c.parent); return e; }
        case NK::Return: {
            int v = jump(n, VK::Return, 1, next, c.parent); if (tooBig) return 1;
            Vtx x = g.v[v]; const Term& t = fn.b[n.block].t;
            if (fn.retSize || fn.retFloat || fn.retHva) {
                if (fn.retHva >= 2 || (fn.retFloat && t.retXmm)) { expr(x, t.retXmm); for (auto& r : t.retRows) expr(x, r); }
                else expr(x, t.retVal);
            }
            g.v[v] = x; return v;
        }
        case NK::Break: return jump(n, VK::Jump, c.brk, next, c.parent);
        case NK::Continue: return jump(n, VK::Jump, c.cont, next, c.parent);
        case NK::Goto: { int v = jump(n, VK::Jump, 1, next, c.parent); if (!tooBig) g.v[v].gotoBlock = n.block; return v; }
        case NK::Unreachable: return jump(n, VK::NoReturn, 1, next, c.parent);
        case NK::If: {
            int v = add(VK::Pred, &n, c.parent); if (tooBig) return 1;
            Ctx k = c; k.parent = v;
            int e = n.kids.size() > 1 ? build(n.kids[1], next, k) : next, t = build(n.kids[0], next, k);
            if (tooBig) return 1;
            Vtx x = g.v[v]; expr(x, n.cond); x.succ = { t, e }; g.v[v] = x; g.headAt[&n].push_back(v); return v;
        }
        case NK::While: {
            int v = add(VK::Pred, &n, c.parent), top = v; if (tooBig) return 1;
            Ctx k; k.brk = next; k.parent = v;
            if (n.kids.size() == 2 && n.cond) top = block(n.kids[1], v, c);   // `while ( (v = e) != 0 )`
            k.cont = top;
            int body = build(n.kids[0], top, k); if (tooBig) return 1;
            Vtx x = g.v[v]; x.loop = true;
            if (n.cond) { expr(x, n.cond); x.succ = { body, next }; } else { x.succ = { body }; x.fall = next; }
            g.v[v] = x; g.headAt[&n].push_back(v);
            if (n.kids.size() == 2 && n.cond) for (size_t i = 0; i < fn.b[n.kids[1].block].st.size(); ++i) { auto it = g.stmtAt.find({ &n.kids[1], (int)i }); if (it != g.stmtAt.end()) g.headAt[&n].push_back(it->second); }
            label(n.block, top, c.parent); return top;
        }
        case NK::DoWhile: {
            int v = add(VK::Pred, &n, c.parent); if (tooBig) return 1;
            Ctx k; k.brk = next; k.cont = v; k.parent = v;
            int body = build(n.kids[0], v, k); if (tooBig) return 1;
            Vtx x = g.v[v]; x.loop = true; expr(x, n.cond); x.succ = { body, next }; g.v[v] = x; g.headAt[&n].push_back(v); return body;
        }
        case NK::For: {
            int v = add(VK::Pred, &n, c.parent); if (tooBig) return 1;
            int step = headStmt(n, n.aux[2], n.aux[3], v, v), init = headStmt(n, n.aux[0], n.aux[1], c.parent, v);
            Ctx k; k.brk = next; k.cont = step; k.parent = v;
            int body = build(n.kids[0], step, k); if (tooBig) return 1;
            Vtx x = g.v[v]; x.loop = true;
            if (n.cond) { expr(x, n.cond); x.succ = { body, next }; } else { x.succ = { body }; x.fall = next; }
            g.v[v] = x; g.headAt[&n].push_back(v); return init;
        }
        case NK::Switch: {
            int v = add(VK::Pred, &n, c.parent); if (tooBig) return 1;
            Ctx k = c; k.brk = next; k.parent = v;
            std::vector<const Node*> cs; for (auto& q : n.kids) cs.push_back(&q);
            std::stable_sort(cs.begin(), cs.end(), [](const Node* a, const Node* b) {   // the order the printer writes them in
                if (a->isDefault != b->isDefault) return !a->isDefault;
                int64_t x = a->vals.empty() ? 0 : a->vals[0], y = b->vals.empty() ? 0 : b->vals[0]; return x < y; });
            std::vector<int> to; bool def = false; int below = next;
            for (size_t i = cs.size(); i-- > 0;) {
                int br = add(VK::Jump, &n, v); if (tooBig) return 1;
                g.v[br].succ = { next }; g.v[br].fall = below; g.breakAt[cs[i]] = br;
                below = build(cs[i]->kids[0], br, k); if (tooBig) return 1;
                to.push_back(below); def |= cs[i]->isDefault;
            }
            if (!def) to.push_back(next);
            Vtx x = g.v[v]; expr(x, n.cond); x.succ = to; g.v[v] = x; g.headAt[&n].push_back(v); return v;
        }
        case NK::Case: return n.kids.empty() ? next : build(n.kids[0], next, c);
        case NK::Try: hasTry = true; return next;
        }
        return next;
    }

    void collectFor(const Node& n) {
        if (n.k == NK::For) { inFor.insert({ n.aux[0], n.aux[1] }); inFor.insert({ n.aux[2], n.aux[3] }); }
        for (auto& k : n.kids) collectFor(k);
    }

    // post-dominators of succ + fall, and control dependence from them
    void control() {
        const int N = (int)g.v.size();
        std::vector<std::vector<int>> out(N), in(N);
        for (int i = 0; i < N; ++i) {
            out[i] = g.v[i].succ; if (g.v[i].fall >= 0) out[i].push_back(g.v[i].fall);
            std::sort(out[i].begin(), out[i].end()); out[i].erase(std::unique(out[i].begin(), out[i].end()), out[i].end());
        }
        auto order = [&](std::vector<int>& post, std::vector<int>& num) {   // post-order of the reversed graph from Exit
            for (auto& x : in) x.clear();
            for (int i = 0; i < N; ++i) for (int s : out[i]) in[s].push_back(i);
            post.clear(); num.assign(N, -1);
            std::vector<std::pair<int, size_t>> st{ { 1, 0 } }; std::vector<char> seen(N, 0); seen[1] = 1;
            while (!st.empty()) {
                auto& [x, i] = st.back();
                if (i < in[x].size()) { int y = in[x][i++]; if (!seen[y]) { seen[y] = 1; st.push_back({ y, 0 }); } }
                else { num[x] = (int)post.size(); post.push_back(x); st.pop_back(); }
            }
        };
        std::vector<int> post, num; order(post, num);
        bool stuck = false;
        for (int i = 2; i < N; ++i) if (num[i] < 0) { out[i].push_back(1); stuck = true; }   // (a loop the text has no way out of)
        if (stuck) order(post, num);
        g.ipdom.assign(N, -1); g.ipdom[1] = 1;
        for (bool ch = true; ch;) {
            ch = false;
            for (size_t q = post.size(); q-- > 0;) {
                int x = post[q]; if (x == 1) continue;
                int d = -1;
                for (int s : out[x]) {
                    if (g.ipdom[s] < 0) continue;
                    if (d < 0) { d = s; continue; }
                    int a = s, b = d;
                    while (a != b) { while (num[a] < num[b]) a = g.ipdom[a]; while (num[b] < num[a]) b = g.ipdom[b]; }
                    d = a;
                }
                if (d >= 0 && g.ipdom[x] != d) { g.ipdom[x] = d; ch = true; }
            }
        }
        g.cd.assign(N, {}); g.cdKids.assign(N, {});
        for (int a = 0; a < N; ++a) {
            if (out[a].size() < 2) continue;
            for (int s : out[a]) for (int r = s; r >= 0 && r != g.ipdom[a] && r != 1; r = g.ipdom[r]) {
                if (!g.cd[r].empty() && g.cd[r].back() == a) continue;
                g.cd[r].push_back(a); g.cdKids[a].push_back(r);
            }
        }
    }

    bool run(std::string& err) {
        g.nVar = (int)fn.vars.size();
        g.v.resize(2); g.v[0].k = VK::Entry; g.v[1].k = VK::Exit;
        g.frameTaken = fn.variadic;
        collectFor(p.root);
        int e = build(p.root, 1, Ctx{});
        if (tooBig) { err = "the function prints more than " + std::to_string(kMaxVertices) + " statements: too large to slice"; return false; }
        if (hasTry) { err = "the printed C has try blocks: slicing them is not supported"; return false; }
        g.v[0].succ = { e }; g.v[0].fall = 1;
        for (auto& x : g.v) if (x.gotoBlock >= 0) {
            auto it = g.labelAt.find(x.gotoBlock);
            if (it != g.labelAt.end()) x.succ = { it->second };
            else { err = "a goto's label is missing from the decompiled text: a slice would be wrong"; return false; }
        }
        const int N = (int)g.v.size();
        for (auto& x : g.v) for (auto* l : { &x.use, &x.def, &x.maybeDef }) { std::sort(l->begin(), l->end()); l->erase(std::unique(l->begin(), l->end()), l->end()); }
        g.pred.assign(N, {});
        for (int i = 0; i < N; ++i) { auto s = g.v[i].succ; std::sort(s.begin(), s.end()); s.erase(std::unique(s.begin(), s.end()), s.end()); for (int q : s) g.pred[q].push_back(i); }
        for (int i = 0; i < N; ++i) if (g.v[i].k == VK::NoReturn)   // the call control does not come back from
            for (int q : g.pred[i]) if (g.v[q].k == VK::Stmt) g.v[i].callBefore.push_back(q);
        control();
        return true;
    }
};

} // namespace

bool BuildGraph(const PrintedFn& p, const EffectFn& effect, Graph& g, std::string& err) {
    Builder b{ p, p.fn, effect, g };
    return b.run(err);
}

} // namespace slicer
