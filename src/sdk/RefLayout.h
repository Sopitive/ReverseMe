#pragma once
// sdk/RefLayout.h -- tier T5: the linker lays a library's objects out in build order and the compiler lays an object's functions out in
// source order. Two passes of monotone alignment (dynamic programming on structural similarity) between matched functions:
//   (1) inside one reference object file (its functions keep their order even when the target links the objects in another order),
//   (2) between any two matched neighbours (same overall build order).
// Matches that break the order of the rest (longest increasing subsequence) are counted as inconsistent.
#include "RefMatch.h"

namespace sdkverb {

struct LayoutCtx { const Ctx* C; const XSide* A; const RefSide* R; RefRun* Z; std::set<size_t> takenB; double minSim; size_t maxGap = 160; size_t added = 0; };

inline void AlignGap(LayoutCtx& L, const std::vector<size_t>& X, const std::vector<size_t>& Y, const char* label) {
    if (X.empty() || Y.empty() || X.size() > L.maxGap || Y.size() > L.maxGap) return;
    const XSide& A = *L.A; const XSide& B = L.R->S; const bool same = X.size() == Y.size(); const double thr = same ? L.minSim * 0.55 : L.minSim * 0.8;
    std::vector<std::vector<double>> S(X.size() + 1, std::vector<double>(Y.size() + 1, 0)), sim(X.size(), std::vector<double>(Y.size(), 0)); std::vector<std::vector<char>> T(X.size() + 1, std::vector<char>(Y.size() + 1, 0));
    for (size_t i = 0; i < X.size(); ++i) for (size_t j = 0; j < Y.size(); ++j) sim[i][j] = SimN(*L.C, A, X[i], *L.R, Y[j], L.Z->a2b);
    for (size_t i = 1; i <= X.size(); ++i) for (size_t j = 1; j <= Y.size(); ++j) { double best = S[i - 1][j], d = sim[i - 1][j - 1]; char t = 1;
        if (S[i][j - 1] > best) { best = S[i][j - 1]; t = 2; } if (d >= thr && S[i - 1][j - 1] + d > best) { best = S[i - 1][j - 1] + d; t = 3; } S[i][j] = best; T[i][j] = t; }
    for (size_t i = X.size(), j = Y.size(); i > 0 && j > 0;) { char t = T[i][j];
        if (t == 3) { size_t a = X[i - 1], b = Y[j - 1]; if (L.Z->a2b[a] < 0 && !L.takenB.count(b)) { L.Z->a2b[a] = (long)b; RMatch m; m.a = a; m.b = b; m.tier = '5'; m.sim = sim[i - 1][j - 1]; m.how = label; L.Z->m.push_back(m); ++L.Z->perTier['5']; L.takenB.insert(b); ++L.added; } --i; --j; }
        else if (t == 2) --j; else --i; }
}

inline std::vector<size_t> LisBy(std::vector<std::pair<size_t, size_t>> seq) {       // indices (into seq sorted by .first) of the longest run increasing in .second
    std::sort(seq.begin(), seq.end()); std::vector<size_t> tail, tailIdx; std::vector<long> prev(seq.size(), -1);
    for (size_t i = 0; i < seq.size(); ++i) { size_t k = std::lower_bound(tail.begin(), tail.end(), seq[i].second) - tail.begin();
        if (k == tail.size()) { tail.push_back(seq[i].second); tailIdx.push_back(i); } else { tail[k] = seq[i].second; tailIdx[k] = i; } prev[i] = k ? (long)tailIdx[k - 1] : -1; }
    std::vector<size_t> out; for (long i = tail.empty() ? -1 : (long)tailIdx.back(); i >= 0; i = prev[(size_t)i]) out.push_back((size_t)i); std::reverse(out.begin(), out.end()); return out;
}

inline void LayoutFill(const Ctx& C, const XSide& A, const RefSide& R, RefRun& Z, double minSim) {
    LayoutCtx L; L.C = &C; L.A = &A; L.R = &R; L.Z = &Z; L.minSim = minSim; for (auto& m : Z.m) L.takenB.insert(m.b);
    const size_t nA = A.fx.size(), nB = R.S.fx.size();
    // pass 1: per reference object
    std::map<std::string, std::vector<size_t>> objFns; for (size_t g = 0; g < nB; ++g) if (R.want[g]) objFns[R.obj[g]].push_back(g);
    std::map<std::string, std::vector<std::pair<size_t, size_t>>> byObj; for (auto& m : Z.m) byObj[R.obj[m.b]].push_back({ m.b, m.a });
    for (auto& kv : byObj) { auto lis = LisBy(kv.second); if (lis.empty()) continue; std::vector<std::pair<size_t, size_t>> seq = kv.second; std::sort(seq.begin(), seq.end());
        std::vector<std::pair<size_t, size_t>> anc; for (size_t i : lis) anc.push_back(seq[i]);                         // (b, a), increasing in both
        const std::vector<size_t>& Yall = objFns[kv.first];
        auto freeB = [&](size_t lo, size_t hi) { std::vector<size_t> y; for (size_t g : Yall) if (g > lo && g < hi && !L.takenB.count(g)) y.push_back(g); return y; };
        auto freeA = [&](size_t lo, size_t hi) { std::vector<size_t> x; for (size_t f = lo + 1; f < hi; ++f) if (C.isMem[f] && Z.a2b[f] < 0 && A.fx[f].ok) x.push_back(f); return x; };
        for (size_t k = 0; k + 1 < anc.size(); ++k) AlignGap(L, freeA(anc[k].second, anc[k + 1].second), freeB(anc[k].first, anc[k + 1].first), "same source file, between two matched functions");
        std::vector<size_t> yp; for (size_t g : Yall) if (g < anc.front().first && !L.takenB.count(g)) yp.push_back(g);              // prefix: reference functions before the first anchor
        if (!yp.empty()) { std::vector<size_t> x; for (size_t f = anc.front().second; f-- > 0 && x.size() < yp.size() + 2;) { if (!C.isMem[f] || Z.a2b[f] >= 0) break; if (A.fx[f].ok) x.push_back(f); } std::reverse(x.begin(), x.end()); AlignGap(L, x, yp, "same source file, before its first matched function"); }
        std::vector<size_t> ys; for (size_t g : Yall) if (g > anc.back().first && !L.takenB.count(g)) ys.push_back(g);
        if (!ys.empty()) { std::vector<size_t> x; for (size_t f = anc.back().second + 1; f < nA && x.size() < ys.size() + 2; ++f) { if (!C.isMem[f] || Z.a2b[f] >= 0) break; if (A.fx[f].ok) x.push_back(f); } AlignGap(L, x, ys, "same source file, after its last matched function"); } }
    // pass 2: the whole build order
    std::vector<std::pair<size_t, size_t>> seq; for (auto& m : Z.m) seq.push_back({ m.a, m.b }); std::sort(seq.begin(), seq.end()); auto lis = LisBy(seq);
    Z.chain = lis.size(); Z.inconsistent = seq.size() - lis.size(); std::vector<std::pair<size_t, size_t>> ends = { { (size_t)-1, (size_t)-1 } }; for (size_t i : lis) ends.push_back(seq[i]); ends.push_back({ nA, nB });
    for (size_t e = 0; e + 1 < ends.size(); ++e) { size_t a0 = ends[e].first + 1, a1 = ends[e + 1].first, b0 = ends[e].second + 1, b1 = ends[e + 1].second;
        if (e == 0) { a0 = a1 > 400 ? a1 - 400 : 0; b0 = b1 > 400 ? b1 - 400 : 0; } if (e + 2 == ends.size()) { a1 = std::min(a1, a0 + 400); b1 = std::min(b1, b0 + 400); }
        std::vector<size_t> X, Y; for (size_t a = a0; a < a1; ++a) if (C.isMem[a] && Z.a2b[a] < 0 && A.fx[a].ok) X.push_back(a);
        for (size_t b = b0; b < b1; ++b) if (R.want[b] && !L.takenB.count(b) && R.S.fx[b].ok) Y.push_back(b);
        AlignGap(L, X, Y, X.size() == Y.size() ? "same position in the build order between two matched neighbours (equal counts)" : "monotone alignment between two matched neighbours"); }
}

} // namespace sdkverb
