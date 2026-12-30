// hermes/HbcEvalCore.cpp -- use/def of registers with emit-then-retract folding (a statement is withdrawn and inlined
// when its value is read exactly once, soon, with nothing in between that could change it).
#include "hermes/HbcEvalInt.h"
namespace hbc {

FnCtx::FnCtx(Decompiler& d, uint32_t id) : D(d), b(d.b_), ix(d.ix_), f(d.b_.funcs[id]), fn(id) {}

int FnCtx::Emit(const std::string& text, const std::vector<uint32_t>& strs, bool effect) {
    Stmt s; s.text = text; s.strs = strs; s.effect = effect; st.push_back(s); lines[cur].push_back((int)st.size() - 1);
    if (effect) ++epoch;
    return (int)st.size() - 1;
}

static bool SrcOk(const FnCtx& c, const RegSt& s) {
    for (auto& p : s.src) if (p.first < c.ver.size() && c.ver[p.first] != p.second) return false;
    return true;
}

Expr FnCtx::Use(uint32_t reg, bool foldable, bool relax) {
    if (reg >= rs.size()) return Txt(Name(reg));
    RegSt& s = rs[reg];
    if (!s.has) { curSrc.push_back({ reg, ver[reg] }); MarkNeeded(reg, cur); return Txt(Name(reg)); }
    if (s.constInline) return s.e;
    bool dead = !B.Live(cur, reg);
    if (!dead) { std::vector<uint32_t> rd, wr; Roles(f, B.ins[cur], rd, wr); for (uint32_t w : wr) if (w == reg) dead = true; }
    if (foldable && dead && curCount[reg] == 1 && s.stmt >= 0 && st[s.stmt].alive && s.reads == 0 && SrcOk(*this, s) && (!s.mem || epoch == s.epoch || (relax && s.e.plain))) {
        st[s.stmt].alive = false; for (auto& p : s.src) curSrc.push_back(p);
        Expr e = s.e; s.has = false; s.stmt = -1; return e;
    }
    ++s.reads; curSrc.push_back({ reg, ver[reg] }); MarkNeeded(reg, cur);
    Expr n = Txt(Name(reg)); n.envLevel = s.e.envLevel; n.depModule = s.e.depModule; n.hint = s.e.hint; n.lit = 0;
    if (s.e.lit == 0) { n.objText = s.e.objText; n.member = s.e.member; }
    return n;
}

// a register all of whose definitions are the same constant reads as that constant everywhere (found in pass 1, applied in pass 2)
void FnCtx::NoteConst(uint32_t reg, const Expr& e) {
    auto it = cdef.find(reg); if (it == cdef.end()) { cdef[reg] = { e, 1 }; return; }
    ++it->second.second; if (it->second.first.text != e.text) it->second.second = 1u << 30;
}

void FnCtx::Def(uint32_t reg, Expr e, bool pure, bool mem, bool isConst) {
    if (reg >= rs.size()) return;
    bool live = B.Live(cur, reg);
    ++ver[reg];
    if (!live) { rs[reg] = RegSt(); if (!pure) Emit(e.text + ";", e.strs, true); return; }
    if (isConst) {
        if (!pass2) NoteConst(reg, e);
        RegSt n; n.has = true; n.constInline = true; n.e = e; n.defInsn = cur; rs[reg] = n;
        if ((noFacts || (cur < (int)needPrev.size() && needPrev[cur])) && e.envLevel == -3) Emit(Name(reg) + " = " + e.text + ";", e.strs, false);   // some reader names the register
        return;
    }
    int id = Emit(Name(reg) + " = " + e.text + ";", e.strs, !pure);
    RegSt n; n.has = true; n.e = e; n.stmt = id; n.mem = mem || !pure; n.epoch = epoch; n.src = curSrc; n.defInsn = cur; rs[reg] = n;
}

void FnCtx::EndBlock(int) {}                       // constants are written out where they are defined, when something reads the register by name

// the constant definitions that can reach a read of `reg` by name (searching back from instruction `at`) must be written out
void FnCtx::MarkNeeded(uint32_t reg, int at) {
    if (needNow.empty()) return;
    if (B.ins.size() > 30000) { for (size_t i = 0; i < needNow.size(); ++i) needNow[i] = 1; return; }
    auto defs = [&](int i) { for (uint32_t w : wrOf[i]) if (w == reg) return true; return false; };
    int bl = B.blockOf[at];
    for (int i = at - 1; i >= B.blockStart[bl]; --i) if (defs(i)) { needNow[i] = 1; return; }
    std::vector<char> seen(B.blockStart.size(), 0); std::vector<int> work{ bl };
    while (!work.empty()) {
        int b = work.back(); work.pop_back();
        for (int p : predsOf[b]) {
            if (seen[p]) continue;
            seen[p] = 1; bool found = false;
            for (int i = B.blockEnd[p] - 1; i >= B.blockStart[p]; --i) if (defs(i)) { needNow[i] = 1; found = true; break; }
            if (!found) work.push_back(p);
        }
    }
}

bool FnCtx::Run() {
    if (!BuildBody(b, f, B)) return false;
    ComputeLiveness(f, B);
    size_t n = B.ins.size(); defs.assign(B.nregs, 0);
    { std::vector<uint32_t> rd, wr; for (const Insn& x : B.ins) { wr.clear(); rd.clear(); Roles(f, x, rd, wr); for (uint32_t w : wr) if (w < defs.size()) ++defs[w]; } }
    chain = D.ChainOf(fn);
    int nb = (int)B.blockStart.size(); std::vector<std::vector<int>> preds(nb); std::vector<char> forceEmpty(nb, 0), valid(nb, 0);
    for (int bl = 0; bl < nb; ++bl) for (int s : B.succ[bl]) preds[s].push_back(bl);
    for (const Handler& h : f.handlers) { auto it = B.at.find(h.target); if (it != B.at.end()) forceEmpty[B.blockOf[it->second]] = 1; }
    for (int i = 0; i < (int)B.ins.size(); ++i) if (IsSaveGen(B.ins[i])) { int t = B.Target(i); if (t >= 0) forceEmpty[B.blockOf[t]] = 0; }
    std::vector<std::map<uint32_t, Expr>> exitC(nb), lastEntry(nb);
    // constants known on entry to a block: those every already-evaluated predecessor agrees on (optimistic: blocks not yet evaluated
    // are ignored, the iteration then removes whatever a later pass disproves)
    auto entryOf = [&](int bl) {
        std::map<uint32_t, Expr> r; if (bl == 0 || forceEmpty[bl] || noFacts) return r;
        const std::map<uint32_t, Expr>* first = nullptr; for (int p : preds[bl]) if (valid[p]) { first = &exitC[p]; break; }
        if (!first) return r;
        for (auto& kv : *first) { bool all = true; for (int p : preds[bl]) if (valid[p]) { auto it = exitC[p].find(kv.first); if (it == exitC[p].end() || it->second.text != kv.second.text) { all = false; break; } } if (all) r[kv.first] = kv.second; }
        return r;
    };
    entryHas = [&](int bl, uint32_t reg, const std::string& text) {
        auto g = gconst.find(reg); if (g != gconst.end() && g->second.text == text) return true;
        auto e = entryOf(bl); auto it = e.find(reg); return it != e.end() && it->second.text == text;
    };
    bool converged = false; needNow.assign(n, 0);
    wrOf.assign(n, {}); { std::vector<uint32_t> rd; for (int i = 0; i < (int)n; ++i) { rd.clear(); Roles(f, B.ins[i], rd, wrOf[i]); } }
    predsOf = preds;
    for (int pass = 0; pass < 14 && !converged; ++pass) {
        pass2 = pass >= 1; needPrev = needNow; needNow.assign(n, 0);
        if (pass == 1) { for (auto& kv : cdef) if (kv.second.second == (uint32_t)defs[kv.first]) gconst[kv.first] = kv.second.first; }
        rs.assign(B.nregs, RegSt()); ver.assign(B.nregs, 0); epoch = 0; st.clear(); slotsOut.clear(); slotStores.clear();
        lines.assign(n, {}); condTaken.assign(n, ""); condFall.assign(n, ""); condStrs.assign(n, {});
        bool changed = false;
        for (int bl = 0; bl < nb; ++bl) {
            for (auto& r : rs) r = RegSt();
            auto put = [&](uint32_t reg, const Expr& e) { RegSt g; g.has = true; g.constInline = true; g.e = e; rs[reg] = g; };
            for (auto& kv : gconst) put(kv.first, kv.second);
            std::map<uint32_t, Expr> en = entryOf(bl);
            for (auto& kv : en) put(kv.first, kv.second);
            if (en.size() != lastEntry[bl].size() || (!en.empty() && !std::equal(en.begin(), en.end(), lastEntry[bl].begin(), [](const std::pair<const uint32_t, Expr>& x, const std::pair<const uint32_t, Expr>& y) { return x.first == y.first && x.second.text == y.second.text; }))) changed = true;
            lastEntry[bl] = en;
            for (int i = B.blockStart[bl]; i < B.blockEnd[bl]; ++i) { cur = i; curSrc.clear(); curCount.clear(); Eval(i); }
            exitC[bl].clear(); for (uint32_t r = 0; r < rs.size(); ++r) if (rs[r].has && rs[r].constInline) exitC[bl][r] = rs[r].e;
            valid[bl] = 1;
            EndBlock(bl);
        }
        if (pass >= 2 && !changed && needPrev == needNow) converged = true;
    }
    if (!converged && !noFacts) {                                                  // no fixpoint: fall back to facts-free output (always sound)
        noFacts = true; gconst.clear(); cdef.clear();
        rs.assign(B.nregs, RegSt()); ver.assign(B.nregs, 0); epoch = 0; st.clear(); slotsOut.clear();
        lines.assign(n, {}); condTaken.assign(n, ""); condFall.assign(n, ""); condStrs.assign(n, {});
        for (int bl = 0; bl < nb; ++bl) { for (auto& r : rs) r = RegSt(); for (int i = B.blockStart[bl]; i < B.blockEnd[bl]; ++i) { cur = i; curSrc.clear(); curCount.clear(); Eval(i); } EndBlock(bl); }
    }
    return true;
}

} // namespace hbc
