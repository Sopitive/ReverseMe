// dc/ZeroFold.cpp -- fold a variable that is provably always 0 to the constant 0 (readable output).
//
// OutOfSSA runs AFTER the last Optimize pass and inserts coalescing copies, so a value that
// constant-propagation had already reduced to 0 in SSA form can reappear as `v = 0; ... w = v; ...
// (unsigned __int8)v`. Those are never re-propagated, leaving a dead `__int64 v;` declaration and
// cast-noise like `(unsigned __int8)0` in comparisons. This pass re-folds them at the IR level
// (before structuring / printing), so the printer's own used-tracking drops the declaration and the
// simplifier's cast rules give clean `== 0`.
//
// Safety -- a web is folded to 0 only when BOTH hold:
//   (1) EVERY definition of it is `web = Const 0` (no phi / call / asm / clobber def, not a parameter);
//   (2) EVERY use of it is dominated by one of those zero definitions.
// (2) is the gate that makes this correct: without it, a web that is a live-in value on one path and
// 0 on another (two non-interfering SSA values coalesced into one location) would be mis-folded to 0
// on the live-in path. With it, every path reaching a use passes through a `= 0`, so the value read
// is always 0. Iterated to a fixpoint so a chain of zero copies (`w = v` where v already folded to 0,
// making `w = 0`) collapses too. Gated to readable output by the caller: the compilable byte-match
// rebuilds keep every store until they are re-verified with this on.
#include "dc/Passes.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <vector>

namespace dc {

// One detect-and-fold sweep. Returns how many webs it folded this round (0 = fixpoint reached).
static int FoldZeroWebsOnce(Function& fn, const DomInfo& dom) {
    const int nvars = (int)fn.vars.size();
    if (!nvars) return 0;
    auto web = [&](int v) { return (v >= 0 && v < nvars) ? fn.vars[v].web : -1; };
    int maxWeb = -1;
    for (const auto& vi : fn.vars) maxWeb = std::max(maxWeb, vi.web);
    if (maxWeb < 0) return 0;
    const int nw = maxWeb + 1;

    // ok[w]: still a candidate. hasZeroDef[w]: has at least one `w = Const 0`.
    std::vector<char> ok(nw, 1), hasZeroDef(nw, 0);
    auto disq = [&](int w) { if (w >= 0 && w < nw) ok[w] = 0; };

    // parameters and surviving live-ins can never be folded (their entry value is not 0)
    for (const auto& p : fn.params) disq(web(p.var));
    for (int v = 0; v < nvars; ++v) if (fn.vars[v].version == 0) disq(web(v));

    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            for (int d : s.defs) disq(web(d));                 // call clobbers / asm outputs
            for (int r : s.rowDst) disq(web(r));               // __vectorcall HVA result rows
            if (s.k == SK::Phi || s.k == SK::Asm) { disq(web(s.dst)); continue; }
            if (s.k == SK::Call) { disq(web(s.dst)); if (s.call) { disq(web(s.call->retVar)); disq(web(s.call->retXmm)); } continue; }
            if (s.k == SK::Assign && s.dst >= 0) {
                int w = web(s.dst);
                if (s.val && s.val->op == Op::Const && s.val->k == 0) { if (w >= 0 && w < nw) hasZeroDef[w] = 1; }
                else disq(w);                                  // a non-zero assignment to the web
            }
        }
    }
    bool any = false;
    for (int w = 0; w < nw; ++w) { ok[w] = ok[w] && hasZeroDef[w]; any |= ok[w]; }
    if (!any) return 0;

    // Dominance gate: collect the zero-def sites of each surviving candidate, then require every use dominated.
    std::vector<std::vector<std::pair<int, int>>> defs(nw);    // web -> (block, stmt index)
    for (int b = 0; b < (int)fn.b.size(); ++b) {
        if (fn.b[b].dead) continue;
        auto& st = fn.b[b].st;
        for (int i = 0; i < (int)st.size(); ++i)
            if (st[i].k == SK::Assign && st[i].dst >= 0) { int w = web(st[i].dst); if (w >= 0 && w < nw && ok[w]) defs[w].push_back({ b, i }); }
    }
    auto domOk = [&](int w, int b, int i) -> bool {
        for (auto& [db, di] : defs[w]) {
            if (db == b) { if (di < i) return true; }           // same block: the def must precede the use
            else if (dom.dominates(db, b)) return true;
        }
        return false;
    };
    for (int b = 0; b < (int)fn.b.size(); ++b) {
        if (fn.b[b].dead) continue;
        auto& B = fn.b[b];
        for (int i = 0; i < (int)B.st.size(); ++i)
            ForEachExpr(B.st[i], [&](EP& e) { ForEachVar(e, [&](int v) { int w = web(v); if (w >= 0 && w < nw && ok[w] && !domOk(w, b, i)) ok[w] = 0; }); });
        const int ti = (int)B.st.size();                        // the terminator runs after every statement
        ForEachExpr(B.t, [&](EP& e) { ForEachVar(e, [&](int v) { int w = web(v); if (w >= 0 && w < nw && ok[w] && !domOk(w, b, ti)) ok[w] = 0; }); });
    }
    int nfold = 0; for (int w = 0; w < nw; ++w) nfold += ok[w] ? 1 : 0;
    if (!nfold) return 0;

    // Rewrite: every Op::Var of a surviving zero web becomes Cst(0, its width); its now-dead `= 0`
    // assignments become Nops (nothing reads the web as a variable any more, so no declaration is printed).
    auto rw = [&](const EP& e) -> EP {
        if (e->op == Op::Var) { int w = web((int)e->k); if (w >= 0 && w < nw && ok[w]) return Cst(0, e->size); }
        return nullptr;
    };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            if (s.k == SK::Assign && s.dst >= 0) { int w = web(s.dst); if (w >= 0 && w < nw && ok[w]) { s.k = SK::Nop; s.dst = -1; s.val = nullptr; continue; } }
            ForEachExpr(s, [&](EP& e) { e = Subst(e, rw); });
        }
        ForEachExpr(B.t, [&](EP& e) { e = Subst(e, rw); });
    }
    return nfold;
}

void FoldZeroWebs(Function& fn) {
    // Fast path: most functions have no `x = 0` assignment at all -- skip the dominator-tree cost for them.
    bool anyZeroAssign = false;
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) if (s.k == SK::Assign && s.dst >= 0 && s.val && s.val->op == Op::Const && s.val->k == 0) { anyZeroAssign = true; break; }
        if (anyZeroAssign) break;
    }
    if (!anyZeroAssign) return;
    DomInfo dom = ComputeDom(fn);   // the CFG does not change (only Assign -> Nop), so one dom tree serves every round
    int total = 0, round;
    for (int iter = 0; iter < 16 && (round = FoldZeroWebsOnce(fn, dom)) > 0; ++iter) total += round;
    if (total && getenv("REVERSEME_DC_ZEROFOLD_LOG")) fprintf(stderr, "[zerofold] 0x%X: folded %d web(s)\n", fn.rva, total);
}

} // namespace dc
