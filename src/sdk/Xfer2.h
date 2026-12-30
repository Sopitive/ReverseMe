#pragma once
// sdk/Xfer2.h -- the matcher: anchors, then unique structure, then the call graph to a fixed point.
#include "Xfer.h"

namespace sdkverb {

struct XMatch { size_t a = 0, b = 0; char tier = '?'; double sim = 0; int depth = 0; };
struct XRes { std::vector<XMatch> m; std::vector<long> a2b, b2a; std::map<char, size_t> perTier; };

// pairs (A function, B function) that sit in the same slot of the same reflected class's vtable in both binaries
inline std::vector<std::pair<size_t, size_t>> SlotAnchors(const Ctx& A, const Ctx& B, const std::set<std::string>* hide = nullptr) {
    std::map<std::string, const sdk::HkClass*> bc; for (auto& c : B.classes) if (c.vtable && !(hide && hide->count(c.name))) bc[c.name] = &c;
    std::map<size_t, std::set<size_t>> pa; std::vector<std::pair<size_t, size_t>> out;
    for (auto& ca : A.classes) { if (!ca.vtable) continue; auto it = bc.find(ca.name); if (it == bc.end()) continue;
        auto va = A.L.in.vtab.find(ca.vtable), vb = B.L.in.vtab.find(it->second->vtable); if (va == A.L.in.vtab.end() || vb == B.L.in.vtab.end()) continue;
        std::map<uint16_t, uint32_t> sb; for (auto& e : vb->second) sb[e.first] = e.second;
        for (auto& e : va->second) { auto q = sb.find(e.first); if (q == sb.end()) continue;
            if (A.L.in.size(e.second) <= 8 || B.L.in.size(q->second) <= 8 || sdk::IsHub(A.L.in, e.second) || sdk::IsHub(B.L.in, q->second)) continue;
            pa[e.second].insert(q->second); } }
    for (auto& kv : pa) if (kv.second.size() == 1) out.push_back({ kv.first, *kv.second.begin() });      // a function in several slots with different partners is ambiguous
    return out;
}

inline XRes MatchSides(const XSide& A, const std::vector<uint8_t>& ma, const XSide& B, const std::vector<uint8_t>& mb,
                       const std::vector<std::pair<size_t, size_t>>& anchors, double minSim,
                       const std::vector<std::pair<size_t, size_t>>* soft = nullptr, bool useStrings = true) {
    XRes R; R.a2b.assign(A.fx.size(), -1); R.b2a.assign(B.fx.size(), -1);
    auto bind = [&](size_t a, size_t b, char t, double s, int d) { if (R.a2b[a] >= 0 || R.b2a[b] >= 0) return false;
        R.a2b[a] = (long)b; R.b2a[b] = (long)a; R.m.push_back({ a, b, t, s, d }); ++R.perTier[t]; return true; };
    std::set<size_t> anchorB; for (auto& p : anchors) { double s = Sim(A, p.first, B, p.second); if (s >= minSim && ma[p.first] && mb[p.second]) bind(p.first, p.second, 'A', s, 0); }
    if (soft) for (auto& p : *soft) { double s = Sim(A, p.first, B, p.second); if (s >= 0.4 && ma[p.first] && mb[p.second]) bind(p.first, p.second, 'V', s, 0); }
    auto uniq = [&](const std::vector<uint64_t>& ha, const std::vector<uint64_t>& hb, char tier, uint32_t minInsn) {
        std::unordered_map<uint64_t, std::vector<size_t>> xa, xb;
        for (size_t f = 0; f < ha.size(); ++f) if (ma[f] && R.a2b[f] < 0 && ha[f] && A.fx[f].ninsn >= minInsn) xa[ha[f]].push_back(f);
        for (size_t f = 0; f < hb.size(); ++f) if (mb[f] && R.b2a[f] < 0 && hb[f] && B.fx[f].ninsn >= minInsn) xb[hb[f]].push_back(f);
        for (auto& kv : xa) { if (kv.second.size() != 1) continue; auto it = xb.find(kv.first); if (it == xb.end() || it->second.size() != 1) continue;
            double s = Sim(A, kv.second[0], B, it->second[0]); if (s >= minSim) bind(kv.second[0], it->second[0], tier, s, 0); } };
    uniq(A.shapeConst, B.shapeConst, 'K', 4);
    std::vector<uint64_t> sa(A.fx.size()), sb(B.fx.size()); for (size_t f = 0; f < sa.size(); ++f) sa[f] = A.fx[f].ok ? A.fx[f].shape : 0; for (size_t f = 0; f < sb.size(); ++f) sb[f] = B.fx[f].ok ? B.fx[f].shape : 0;
    uniq(sa, sb, 'S', 10); if (useStrings) uniq(A.strSet, B.strSet, 'T', 4);
    const sdk::Input& IA = A.C->L.in; const sdk::Input& IB = B.C->L.in;
    for (int round = 1; round <= 10; ++round) { size_t before = R.m.size();
        for (size_t i = 0; i < R.m.size(); ++i) { XMatch cur = R.m[i];
            const auto& ca = A.calls[cur.a]; const auto& cb = B.calls[cur.b];
            if (ca.size() == cb.size()) for (size_t k = 0; k < ca.size(); ++k) { size_t x = (size_t)ca[k], y = (size_t)cb[k];
                if (!ma[x] || !mb[y] || R.a2b[x] >= 0 || R.b2a[y] >= 0) continue; double s = Sim(A, x, B, y); if (s >= minSim) bind(x, y, 'P', s * 0.9, round); }
            std::vector<uint32_t> ua, ub; for (uint32_t c : IA.in[cur.a]) if (ma[c] && R.a2b[c] < 0) ua.push_back(c); for (uint32_t c : IB.in[cur.b]) if (mb[c] && R.b2a[c] < 0) ub.push_back(c);
            if (ua.size() == 1 && ub.size() == 1 && IA.in[cur.a].size() <= 4 && IB.in[cur.b].size() <= 4) { double s = Sim(A, ua[0], B, ub[0]); if (s >= minSim) bind(ua[0], ub[0], 'P', s * 0.85, round); } }
        for (size_t a = 0; a < A.fx.size(); ++a) {                    // neighbour tier: candidates are the unmatched partners of a's matched neighbours
            if (!ma[a] || R.a2b[a] >= 0 || !A.fx[a].ok) continue; std::set<size_t> cand;
            for (uint32_t c : IA.in[a]) { long m = R.a2b[c]; if (m >= 0) for (uint32_t t : B.calls[(size_t)m]) if (mb[t] && R.b2a[t] < 0) cand.insert(t); }
            for (uint32_t c : IA.out[a]) { long m = R.a2b[c]; if (m >= 0) for (uint32_t t : IB.in[(size_t)m]) if (mb[t] && R.b2a[t] < 0) cand.insert(t); }
            if (cand.empty() || cand.size() > 40) continue; double b1 = 0, b2 = 0; size_t bi = 0;
            for (size_t t : cand) { double s = Sim(A, a, B, t); if (s > b1) { b2 = b1; b1 = s; bi = t; } else if (s > b2) b2 = s; }
            if (b1 >= minSim + 0.1 && b1 - b2 >= 0.12) bind(a, bi, 'N', b1 * 0.8, round); }
        if (R.m.size() == before) break; }
    return R;
}

} // namespace sdkverb
