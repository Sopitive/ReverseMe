// dc/OutSsa.cpp — leave SSA: phi -> copies (Sreedhar method I), then
// interference-based copy coalescing into webs (VarInfo::web).
//
// Every phi `d = phi(a_i)` gets a fresh d': `d' = a_i` at the end of each
// predecessor and `d = d'` at the top of the block. The copies are then
// coalesced whenever the two sides do not interfere (liveness on the final,
// post-propagation code, so moved expressions are accounted for). Copies
// whose two sides end up in one web disappear.
#include "dc/Passes.h"
#include <algorithm>
#include <numeric>
#include <unordered_set>

namespace dc {

namespace {

struct Bits {
    std::vector<uint64_t> w;
    explicit Bits(size_t n = 0) : w((n + 63) / 64, 0) {}
    void set(int i) { w[i >> 6] |= 1ull << (i & 63); }
    void clr(int i) { w[i >> 6] &= ~(1ull << (i & 63)); }
    bool get(int i) const { return (w[i >> 6] >> (i & 63)) & 1; }
    bool orWith(const Bits& o) { bool ch = false; for (size_t k = 0; k < w.size(); ++k) { uint64_t n = w[k] | o.w[k]; ch |= n != w[k]; w[k] = n; } return ch; }
    template <class F> void each(F f) const {
        for (size_t k = 0; k < w.size(); ++k) { uint64_t x = w[k]; while (x) { int b = __builtin_ctzll(x); f((int)(k * 64 + b)); x &= x - 1; } }
    }
};

void Uses(Stmt& s, std::vector<int>& out) {
    out.clear();
    ForEachExpr(s, [&](EP& e) { ForEachVar(e, [&](int v) { out.push_back(v); }); });
}

int Find(std::vector<int>& p, int x) { while (p[x] != x) { p[x] = p[p[x]]; x = p[x]; } return x; }

} // namespace

void OutOfSSA(Function& fn) {
    // 0. split critical edges into blocks with phis, so each edge's copies live on that edge
    //    only (copies of one value for many targets would otherwise interfere with each other)
    size_t nb = fn.b.size();
    for (size_t b = 0; b < nb; ++b) {
        if (fn.b[b].dead || fn.b[b].pred.size() < 2) continue;
        bool hasPhi = false; for (auto& s : fn.b[b].st) if (s.k == SK::Phi) { hasPhi = true; break; }
        if (!hasPhi) continue;
        for (size_t k = 0; k < fn.b[b].pred.size(); ++k) {
            int p = fn.b[b].pred[k];
            if (fn.b[p].succ.size() < 2) continue;
            Block e; e.start = fn.b[b].start; e.end = fn.b[b].start; e.t.k = TK::Jmp; e.t.ip = fn.b[p].t.ip;
            e.succ = { (int)b }; e.pred = { p };
            int ei = (int)fn.b.size();
            fn.b.push_back(e);
            for (auto& s : fn.b[p].succ) if (s == (int)b) { s = ei; break; }
            fn.b[b].pred[k] = ei;
        }
    }
    // 1. phis -> copies
    for (size_t b = 0; b < fn.b.size(); ++b) {
        Block& B = fn.b[b];
        if (B.dead) continue;
        std::vector<Stmt> heads;
        size_t np = 0;
        while (np < B.st.size() && (B.st[np].k == SK::Phi || B.st[np].k == SK::Nop)) ++np;
        for (size_t i = 0; i < np; ++i) {
            Stmt& ph = B.st[i];
            if (ph.k != SK::Phi) continue;
            int d = ph.dst;
            int dp = fn.newVar(fn.vars[d].loc, 100000 + d, fn.vars[d].size);
            for (size_t k = 0; k < B.pred.size() && k < ph.phi.size(); ++k) {
                Block& P = fn.b[B.pred[k]];
                Stmt c; c.k = SK::Assign; c.dst = dp; c.val = VarE(ph.phi[k], fn.vars[ph.phi[k]].size); c.ip = P.t.ip; c.text = "phi";
                if (!c.ip) {   // provenance only (ip feeds the inline notes): anchor the copy at the predecessor's last instruction
                    uint64_t a = P.start;
                    for (auto& ps : P.st) if (ps.k != SK::Nop && ps.ip) a = ps.ip;
                    ProvAdd(c.src, a);
                }
                P.st.push_back(c);
            }
            Stmt h; h.k = SK::Assign; h.dst = d; h.val = VarE(dp, fn.vars[dp].size); h.ip = B.start; h.text = "phi";
            heads.push_back(h);
        }
        if (np) { B.st.erase(B.st.begin(), B.st.begin() + np); B.st.insert(B.st.begin(), heads.begin(), heads.end()); }
    }
    size_t n = fn.vars.size();
    // 2. liveness
    std::vector<Bits> liveIn(fn.b.size(), Bits(n)), liveOut(fn.b.size(), Bits(n)), gen(fn.b.size(), Bits(n)), kill(fn.b.size(), Bits(n));
    std::vector<int> tmp;
    for (size_t b = 0; b < fn.b.size(); ++b) {
        Block& B = fn.b[b]; if (B.dead) continue;
        for (auto& s : B.st) {
            Uses(s, tmp); for (int v : tmp) if (!kill[b].get(v)) gen[b].set(v);
            for (int d : StmtDefs(s)) kill[b].set(d);
        }
        tmp.clear(); ForEachExpr(B.t, [&](EP& e) { ForEachVar(e, [&](int v) { tmp.push_back(v); }); });
        for (int v : tmp) if (!kill[b].get(v)) gen[b].set(v);
    }
    for (bool ch = true; ch;) {
        ch = false;
        for (int b = (int)fn.b.size() - 1; b >= 0; --b) {
            Block& B = fn.b[b]; if (B.dead) continue;
            for (int s : B.succ) ch |= liveOut[b].orWith(liveIn[s]);
            Bits in = liveOut[b];
            for (size_t k = 0; k < in.w.size(); ++k) in.w[k] = (in.w[k] & ~kill[b].w[k]) | gen[b].w[k];
            if (in.w != liveIn[b].w) { liveIn[b] = in; ch = true; }
        }
    }
    // 3. interference
    std::vector<std::unordered_set<int>> adj(n);
    auto edge = [&](int a, int b) { if (a != b) { adj[a].insert(b); adj[b].insert(a); } };
    for (size_t b = 0; b < fn.b.size(); ++b) {
        Block& B = fn.b[b]; if (B.dead) continue;
        Bits live = liveOut[b];
        tmp.clear(); ForEachExpr(B.t, [&](EP& e) { ForEachVar(e, [&](int v) { tmp.push_back(v); }); });
        for (int v : tmp) live.set(v);
        for (int i = (int)B.st.size() - 1; i >= 0; --i) {
            Stmt& s = B.st[i];
            int copySrc = (s.k == SK::Assign && s.val && s.val->op == Op::Var) ? (int)s.val->k : -1;
            for (int d : StmtDefs(s)) {
                live.each([&](int x) { if (x != copySrc) edge(d, x); });
            }
            for (int d : StmtDefs(s)) live.clr(d);
            Uses(s, tmp); for (int v : tmp) live.set(v);
        }
        if ((int)b == fn.entry) {   // live-in values interfere with each other
            std::vector<int> ins; live.each([&](int x) { ins.push_back(x); });
            for (size_t i = 0; i < ins.size(); ++i) for (size_t j = i + 1; j < ins.size(); ++j) edge(ins[i], ins[j]);
        }
    }
    // 4. coalesce copies (phi copies first)
    std::vector<int> parent(n); std::iota(parent.begin(), parent.end(), 0);
    std::vector<std::vector<int>> members(n); for (size_t v = 0; v < n; ++v) members[v] = { (int)v };
    // A register's SSA width can exceed its parameter's C width. Preserve the
    // storage for later full-width definitions when coalescing phi copies.
    std::vector<uint8_t> paramWidth(n, 0), definedWidth(n, 0);
    for (const auto& p : fn.params)
        if (p.var >= 0) paramWidth[p.var] = p.cw();
    for (const auto& B : fn.b) {
        if (B.dead) continue;
        for (const auto& s : B.st) {
            if (s.dst < 0 || !s.val || (s.k != SK::Assign && s.k != SK::Call)) continue;
            if (s.val->op == Op::Var || s.val->op == Op::Undef) continue;
            definedWidth[s.dst] = std::max(definedWidth[s.dst], s.val->size);
        }
    }
    auto interfere = [&](int ra, int rb) {
        const auto& A = members[ra].size() < members[rb].size() ? members[ra] : members[rb];
        int other = members[ra].size() < members[rb].size() ? rb : ra;
        for (int m : A) for (int x : adj[m]) if (Find(parent, x) == other) return true;
        return false;
    };
    auto isFloatLoc = [&](int v) { return fn.locs[fn.vars[v].loc].kind == LocKind::Xmm; };
    for (int pass = 0; pass < 2; ++pass) {
        for (auto& B : fn.b) {
            if (B.dead) continue;
            for (auto& s : B.st) {
                if (s.k != SK::Assign || !s.val || s.val->op != Op::Var || s.dst < 0) continue;
                if ((pass == 0) != (s.text == "phi")) continue;
                int a = s.dst, c = (int)s.val->k;
                if (fn.vars[a].size != fn.vars[c].size || isFloatLoc(a) != isFloatLoc(c)) continue;
                if (fn.vars[a].version == 0 && fn.vars[c].version == 0) continue;
                int ra = Find(parent, a), rc = Find(parent, c);
                if (ra == rc || interfere(ra, rc)) continue;
                // a class holds at most one live-in value (a parameter keeps its identity)
                bool liA = false, liC = false;
                for (int m : members[ra]) liA |= fn.vars[m].version == 0;
                for (int m : members[rc]) liC |= fn.vars[m].version == 0;
                if (liA && liC) continue;
                uint8_t param = std::max(paramWidth[ra], paramWidth[rc]);
                uint8_t width = std::max(definedWidth[ra], definedWidth[rc]);
                if (param && width > param) continue;
                paramWidth[ra] = param;
                definedWidth[ra] = width;
                parent[rc] = ra;
                members[ra].insert(members[ra].end(), members[rc].begin(), members[rc].end());
                members[rc].clear();
            }
        }
    }
    for (size_t v = 0; v < n; ++v) fn.vars[v].web = Find(parent, (int)v);
    // 5. drop self copies
    for (auto& B : fn.b) {
        if (B.dead) continue;
        B.st.erase(std::remove_if(B.st.begin(), B.st.end(), [&](const Stmt& s) {
            return s.k == SK::Assign && s.val && s.val->op == Op::Var && s.dst >= 0 && fn.vars[s.dst].web == fn.vars[(int)s.val->k].web;
        }), B.st.end());
    }
}

} // namespace dc
