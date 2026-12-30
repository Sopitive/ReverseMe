// dc/Ssa.cpp — SSA construction (Cytron et al., semi-pruned phis).
//
// Before: every Var node names a placeholder (VarInfo::version == -1) for a
// storage location. After: every Var names one SSA value. Version 0 values are
// the live-in contents of a location at function entry (parameters, callee-
// saved registers, the incoming stack arguments).
#include "dc/Passes.h"
#include <algorithm>

namespace dc {

namespace {
struct Renamer {
    Function& fn;
    const DomInfo& dom;
    std::vector<std::vector<int>> stack;   // loc -> SSA value stack
    std::vector<int> liveIn;               // loc -> version-0 var
    std::vector<int> nextVer;

    Renamer(Function& f, const DomInfo& d) : fn(f), dom(d) {
        stack.resize(fn.locs.size()); liveIn.assign(fn.locs.size(), -1); nextVer.assign(fn.locs.size(), 1);
    }
    int top(int loc) {
        if (!stack[loc].empty()) return stack[loc].back();
        if (liveIn[loc] < 0) liveIn[loc] = fn.newVar(loc, 0, fn.locs[loc].size);
        return liveIn[loc];
    }
    int fresh(int loc) { int v = fn.newVar(loc, nextVer[loc]++, fn.locs[loc].size); stack[loc].push_back(v); return v; }
    EP use(const EP& e) {
        return Subst(e, [&](const EP& x) -> EP {
            if (x->op != Op::Var) return nullptr;
            int v = (int)x->k;
            if (fn.vars[v].version != -1) return nullptr;
            return VarE(top(fn.vars[v].loc), x->size);
        });
    }
    void run(int b) {
        std::vector<int> pushed;
        Block& B = fn.b[b];
        for (auto& s : B.st) {
            if (s.k == SK::Phi) { int loc = fn.vars[s.dst].loc; s.dst = fresh(loc); pushed.push_back(loc); continue; }
            ForEachExpr(s, [&](EP& e) { e = use(e); });
            auto redef = [&](int& d) { if (d < 0 || fn.vars[d].version != -1) return; int loc = fn.vars[d].loc; d = fresh(loc); pushed.push_back(loc); };
            redef(s.dst);
            for (auto& d : s.defs) redef(d);
        }
        ForEachExpr(B.t, [&](EP& e) { e = use(e); });
        for (int sc : B.succ) {
            Block& S = fn.b[sc];
            for (size_t pi = 0; pi < S.pred.size(); ++pi) {
                if (S.pred[pi] != b) continue;
                for (auto& s : S.st) {
                    if (s.k != SK::Phi) break;
                    int loc = fn.vars[s.phi[pi]].loc;   // placeholder still names the loc
                    if (fn.vars[s.phi[pi]].version == -1) s.phi[pi] = top(loc);
                }
            }
        }
        for (int k : dom.kids[b]) run(k);
        for (int loc : pushed) stack[loc].pop_back();
    }
};
} // namespace

void BuildSSA(Function& fn) {
    DomInfo dom = ComputeDom(fn);
    size_t nl = fn.locs.size();
    // per-loc def blocks, and "global" locs (used before def in some block)
    std::vector<std::vector<int>> defBlocks(nl);
    std::vector<char> global(nl, 0);
    for (int b : dom.rpo) {
        std::vector<char> defined(nl, 0);
        auto noteUse = [&](const EP& e) {
            ForEachVar(e, [&](int v) { if (fn.vars[v].version == -1 && !defined[fn.vars[v].loc]) global[fn.vars[v].loc] = 1; });
        };
        Block& B = fn.b[b];
        for (auto& s : B.st) {
            ForEachExpr(s, [&](EP& e) { noteUse(e); });
            for (int d : StmtDefs(s)) {
                int loc = fn.vars[d].loc; defined[loc] = 1;
                auto& v = defBlocks[loc]; if (v.empty() || v.back() != b) v.push_back(b);
            }
        }
        ForEachExpr(B.t, [&](EP& e) { noteUse(e); });
    }
    // phi placement at the iterated dominance frontier
    std::vector<int> phPh(nl, -1);   // loc -> a placeholder var
    for (size_t v = 0; v < fn.vars.size(); ++v) if (fn.vars[v].version == -1 && phPh[fn.vars[v].loc] < 0) phPh[fn.vars[v].loc] = (int)v;
    std::vector<std::vector<int>> phis(fn.b.size());
    for (size_t loc = 0; loc < nl; ++loc) {
        if (!global[loc] || defBlocks[loc].empty()) continue;
        std::vector<char> has(fn.b.size(), 0), inWork(fn.b.size(), 0);
        std::vector<int> work = defBlocks[loc];
        for (int b : work) inWork[b] = 1;
        while (!work.empty()) {
            int b = work.back(); work.pop_back();
            for (int d : dom.df[b]) {
                if (has[d]) continue;
                has[d] = 1; phis[d].push_back((int)loc);
                if (!inWork[d]) { inWork[d] = 1; work.push_back(d); }
            }
        }
    }
    for (size_t b = 0; b < fn.b.size(); ++b) {
        if (phis[b].empty()) continue;
        std::vector<Stmt> pre;
        for (int loc : phis[b]) {
            Stmt s; s.k = SK::Phi; s.dst = phPh[loc]; s.size = fn.locs[loc].size;
            s.phi.assign(fn.b[b].pred.size(), phPh[loc]);
            s.ip = fn.b[b].start;
            pre.push_back(std::move(s));
        }
        fn.b[b].st.insert(fn.b[b].st.begin(), pre.begin(), pre.end());
    }
    Renamer R(fn, dom);
    R.run(fn.entry);
    // phi args from unreachable preds stay placeholders: give them the live-in value
    for (auto& B : fn.b) for (auto& s : B.st) {
        if (s.k != SK::Phi) continue;
        for (auto& a : s.phi) if (fn.vars[a].version == -1) a = R.top(fn.vars[a].loc);
    }
}

} // namespace dc
