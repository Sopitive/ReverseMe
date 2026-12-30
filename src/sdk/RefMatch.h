#pragma once
// sdk/RefMatch.h -- `sdk names M S --ref DIR`: match a module's SDK members to a reference build, in tiers:
//   T1 exact normalised bytes   T2 shape (+constants, +strings)   T4 call-graph propagation   T5 layout order (monotone alignment)
// (T3 = anchors, RefAnchors.h, enters as pinned pairs). Existing real names pin pairs ('E') that seed T4 / T5 and are never overwritten.
#include "RefLoad.h"

namespace sdkverb {

struct RMatch { size_t a = 0, b = 0; char tier = '?'; double sim = 0; int depth = 0; std::string how; bool sameShape = false; uint32_t ninsnA = 0; };
struct RefRun { std::vector<RMatch> m; std::map<char, size_t> perTier; size_t pinned = 0, inconsistent = 0, chain = 0; std::vector<long> a2b; };

inline bool RealName(const sdk::Input& I, size_t f) { return !I.name[f].empty() && I.nameBy[f].compare(0, 4, "sdk:") != 0; }

// T1: functions whose normalised bytes are identical and unique on both sides
inline void ExactPairs(const XSide& A, const std::vector<uint8_t>& ma, const std::vector<uint64_t>& a0, const std::vector<uint64_t>& a1,
                       const RefSide& R, std::vector<RMatch>& out, std::vector<uint8_t>& usedA, std::vector<uint8_t>& usedB) {
    for (int lvl = 0; lvl < 2; ++lvl) {
        const std::vector<uint64_t>& ha = lvl ? a1 : a0; const std::vector<uint64_t>& hb = lvl ? R.l1 : R.l0;
        std::unordered_map<uint64_t, std::vector<size_t>> xa, xb;
        for (size_t f = 0; f < ha.size(); ++f) if (ma[f] && !usedA[f] && ha[f] && A.fx[f].ok && A.fx[f].ninsn >= 3) xa[ha[f]].push_back(f);
        for (size_t f = 0; f < hb.size(); ++f) if (R.want[f] && !usedB[f] && hb[f] && R.S.fx[f].ok && R.S.fx[f].ninsn >= 3) xb[hb[f]].push_back(f);
        for (auto& kv : xa) { auto it = xb.find(kv.first); if (kv.second.size() != 1 || it == xb.end() || it->second.size() != 1) continue;
            size_t a = kv.second[0], b = it->second[0]; double s = Sim(A, a, R.S, b);
            RMatch m; m.a = a; m.b = b; m.tier = '1'; m.sim = lvl ? std::min(s, 0.9) : 1.0; m.depth = lvl; m.how = lvl ? "identical code up to constants (relocations and immediates masked)" : "identical bytes (relocations masked)";
            out.push_back(m); usedA[a] = usedB[b] = 1; } }
}

// pairs pinned by names the store already holds: a target function with a real name equal to exactly one reference symbol
inline std::vector<std::pair<size_t, size_t>> PinByName(const Ctx& C, const RefSide& R, std::vector<uint8_t>& usedA, std::vector<uint8_t>& usedB) {
    std::unordered_map<std::string, std::vector<size_t>> byName; for (size_t g = 0; g < R.sym.size(); ++g) if (R.want[g]) byName[R.sym[g]].push_back(g);
    std::vector<std::pair<size_t, size_t>> out; const sdk::Input& I = C.L.in;
    for (size_t f = 0; f < I.n(); ++f) { if (!C.isMem[f] || !RealName(I, f)) continue;
        std::string nm = I.name[f]; if (!nm.empty() && nm[0] == '_') nm = nm.substr(1);
        auto it = byName.find(nm); if (it == byName.end() || it->second.size() != 1 || usedB[it->second[0]]) continue;
        out.push_back({ f, it->second[0] }); usedA[f] = 1; usedB[it->second[0]] = 1; }
    return out;
}


// Sim plus the neighbourhood: callees / callers of f that are already matched should be callees / callers of g (agreement raises, conflict lowers)
inline double SimN(const Ctx& C, const XSide& A, size_t f, const RefSide& R, size_t g, const std::vector<long>& a2b) {
    double s = Sim(A, f, R.S, g); if (s <= 0) return s; const sdk::Input& IA = C.L.in; const sdk::Input& IB = R.C.L.in; size_t known = 0, agree = 0;
    for (int dir = 0; dir < 2; ++dir) { const std::vector<uint32_t>& nf = dir ? IA.in[f] : IA.out[f]; const std::vector<uint32_t>& ng = dir ? IB.in[g] : IB.out[g];
        for (uint32_t c : nf) { long m = a2b[c]; if (m < 0) continue; ++known; if (std::binary_search(ng.begin(), ng.end(), (uint32_t)m)) ++agree; } }
    if (!known) return s; double frac = (double)agree / (double)known; return s + 0.25 * frac - 0.2 * (1.0 - frac) * std::min(1.0, (double)known / 3.0);
}

struct RefOpts { double minSim = 0.55; bool strings = true, layout = true, propagate = true; size_t minInsnShape = 10; };

// T3 (data anchors): a string literal / source path / large constant that exactly one unmatched function carries on each side
inline void DataAnchors(const Ctx& C, const XSide& A, const RefSide& R, RefRun& Z, const RefOpts& O) {
    const sdk::Input& IA = C.L.in; const sdk::Input& IB = R.C.L.in; const XSide& B = R.S;
    std::vector<long> b2a(B.fx.size(), -1); for (auto& m : Z.m) b2a[m.b] = (long)m.a;
    auto bind = [&](size_t a, size_t b, char t, double s, const std::string& how) { if (Z.a2b[a] >= 0 || b2a[b] >= 0) return;
        Z.a2b[a] = (long)b; b2a[b] = (long)a; RMatch m; m.a = a; m.b = b; m.tier = t; m.sim = s; m.how = how; Z.m.push_back(m); ++Z.perTier[t]; };
    auto norm = [](std::string s) { for (auto& c : s) { if (c == '\\') c = '/'; c = (char)tolower((unsigned char)c); } return s; };
    auto isPath = [](const std::string& s) { size_t n = s.size(); return n > 4 && (s.compare(n - 2, 2, ".c") == 0 || s.compare(n - 2, 2, ".h") == 0 || s.compare(n - 4, 4, ".cpp") == 0); };
    for (int pass = 0; pass < 2; ++pass) {                                 // 0: strings (unique text), 1: constants
        std::unordered_map<std::string, std::vector<size_t>> ta, tb;
        for (size_t f = 0; f < IA.n(); ++f) if (C.isMem[f] && Z.a2b[f] < 0) {
            if (pass == 0) for (uint32_t id : IA.strs[f]) { const std::string& t = IA.strText[id]; if (t.size() >= 8) ta[isPath(t) ? "P" + norm(t) : "S" + t].push_back(f); }
            else if (A.fx[f].ok) { std::set<int64_t> seen; for (int64_t v : A.fx[f].consts) if ((v >= 0x10000 || v <= -0x10000) && !(v > 0x140000000ll && v < 0x150000000ll) && seen.insert(v).second) ta["C" + std::to_string(v)].push_back(f); } }
        for (size_t g = 0; g < IB.n(); ++g) if (R.want[g] && b2a[g] < 0) {
            if (pass == 0) for (uint32_t id : IB.strs[g]) { const std::string& t = IB.strText[id]; if (t.size() >= 8) tb[isPath(t) ? "P" + norm(t) : "S" + t].push_back(g); }
            else if (B.fx[g].ok) { std::set<int64_t> seen; for (int64_t v : B.fx[g].consts) if ((v >= 0x10000 || v <= -0x10000) && !(v > 0x140000000ll && v < 0x150000000ll) && seen.insert(v).second) tb["C" + std::to_string(v)].push_back(g); } }
        std::map<std::pair<size_t, size_t>, int> votes; std::map<std::pair<size_t, size_t>, std::string> why;
        for (auto& kv : ta) { auto it = tb.find(kv.first); if (it == tb.end()) continue; const char k = kv.first[0];
            if (k == 'P') {                                                  // one source file: mutual best matches between the functions that name it
                const std::vector<size_t>& X = kv.second; const std::vector<size_t>& Y = it->second; if (X.size() > 80 || Y.size() > 80) continue;
                std::vector<std::vector<double>> M(X.size(), std::vector<double>(Y.size(), 0)); for (size_t i = 0; i < X.size(); ++i) for (size_t j = 0; j < Y.size(); ++j) M[i][j] = SimN(C, A, X[i], R, Y[j], Z.a2b);
                auto top2 = [](const std::vector<double>& v, size_t& bi, double& b1, double& b2) { bi = (size_t)-1; b1 = b2 = -1; for (size_t i = 0; i < v.size(); ++i) { if (v[i] > b1) { b2 = b1; b1 = v[i]; bi = i; } else if (v[i] > b2) b2 = v[i]; } };
                for (size_t i = 0; i < X.size(); ++i) { size_t bj; double b1, b2; top2(M[i], bj, b1, b2); if (bj == (size_t)-1) continue;
                    std::vector<double> col(X.size()); for (size_t r = 0; r < X.size(); ++r) col[r] = M[r][bj]; size_t bi; double c1, c2; top2(col, bi, c1, c2);
                    bool lone = X.size() == 1 && Y.size() == 1;
                    if (bi == i && ((lone && b1 >= 0.3) || (b1 >= 0.4 && b1 - std::max(b2, c2) >= 0.08))) { votes[{ X[i], Y[bj] }] += 2; why[{ X[i], Y[bj] }] = "the same source path \"" + kv.first.substr(1) + "\" (best match of "+ std::to_string(X.size()) + " function(s) there)"; } } }
            else if (kv.second.size() == 1 && it->second.size() == 1) { size_t f = kv.second[0], g = it->second[0]; if (SimN(C, A, f, R, g, Z.a2b) >= 0.3) { ++votes[{ f, g }]; if (!why.count({ f, g })) why[{ f, g }] = k == 'S' ? "a string literal only they contain (\"" + kv.first.substr(1, 40) + "\")" : "a constant only they use (" + kv.first.substr(1) + ")"; } } }
        std::vector<std::pair<int, std::pair<size_t, size_t>>> ord; for (auto& kv : votes) ord.push_back({ -kv.second, kv.first });
        std::sort(ord.begin(), ord.end()); for (auto& o : ord) { size_t f = o.second.first, g = o.second.second; double s = SimN(C, A, f, R, g, Z.a2b); if (s >= (pass ? 0.4 : 0.3)) bind(f, g, pass ? 'C' : 'U', s, why[o.second]); }
    }
    (void)O;
}
// T3 (data objects): a function that is the only one to load a data object whose contents (integers, the text of the strings it points to, "a function
// here", "data there") are unique to it in both images: EVP_aes_128_ecb() returns &aes_128_ecb, and no other cipher has the same nid, key length, flags.
inline uint64_t DatumPrint(const sdk::Input& I, uint32_t rva, int& words) {
    uint8_t b[64]; words = 0; if (!I.rd(rva, b, sizeof b) || I.isCode(rva)) return 0; uint64_t h = 0xD47A1111ull;
    for (int k = 0; k < 64; k += 8) { uint64_t w; memcpy(&w, b + k, 8); uint64_t v;
        if (w >= I.base && w - I.base < 0x7FFFFFFFull) { uint32_t t = (uint32_t)(w - I.base); std::string s = I.cstr(t);
            if (s.size() >= 3) { v = 0x5000; for (unsigned char c : s) v = v * 131 + c; ++words; } else if (I.isCode(t)) v = 0xF0F0; else v = 0xDADA; }
        else { v = w; if (w) ++words; }
        h = h * 0x100000001B3ull ^ (v + 0x9E3779B97F4A7C15ull + (h << 6)); }
    return words >= 3 ? h : 0;
}

inline void DatumAnchors(const Ctx& C, const XSide& A, const RefSide& R, RefRun& Z) {
    const sdk::Input& IA = C.L.in; const sdk::Input& IB = R.C.L.in; const XSide& B = R.S;
    std::vector<long> b2a(B.fx.size(), -1); for (auto& m : Z.m) b2a[m.b] = (long)m.a;
    auto collect = [&](const sdk::Input& I, const std::vector<uint8_t>& want, const std::vector<long>& done) { std::unordered_map<uint64_t, std::set<size_t>> M;
        for (size_t f = 0; f < I.n(); ++f) { if (!want[f] || done[f] >= 0) continue; for (uint32_t g : I.glob[f]) { int w; uint64_t h = DatumPrint(I, g, w); if (h) M[h].insert(f); } } return M; };
    std::vector<long> doneA = Z.a2b; auto MA = collect(IA, C.isMem, doneA), MB = collect(IB, R.want, b2a);
    for (auto& kv : MA) { auto it = MB.find(kv.first); if (it == MB.end() || kv.second.size() != 1 || it->second.size() != 1) continue;
        size_t a = *kv.second.begin(), b = *it->second.begin(); if (Z.a2b[a] >= 0 || b2a[b] >= 0) continue;
        double s = Sim(A, a, B, b); if (s < 0.2) continue; Z.a2b[a] = (long)b; b2a[b] = (long)a; RMatch m; m.a = a; m.b = b; m.tier = 'D'; m.sim = s; m.how = "the only function that loads a data object with these contents (integers, string texts, function / data pointers)"; Z.m.push_back(m); ++Z.perTier['D']; }
}

// T4: call-graph propagation to a fixed point (confidence decays with the round)
inline void PropagateRef(const Ctx& C, const XSide& A, const RefSide& R, RefRun& Z, const RefOpts& O) {
    const std::vector<uint8_t>& ma = C.isMem; const XSide& B = R.S; const sdk::Input& IA = C.L.in; const sdk::Input& IB = R.C.L.in;
    std::vector<long> b2a(B.fx.size(), -1); for (auto& m : Z.m) b2a[m.b] = (long)m.a;
    auto bind = [&](size_t a, size_t b, char t, double s, int d, const std::string& how) { if (Z.a2b[a] >= 0 || b2a[b] >= 0 || !ma[a] || !R.want[b]) return false;
        Z.a2b[a] = (long)b; b2a[b] = (long)a; RMatch m; m.a = a; m.b = b; m.tier = t; m.sim = s; m.depth = d; m.how = how; Z.m.push_back(m); ++Z.perTier[t]; return true; };
    for (int round = 1; round <= 10; ++round) { size_t before = Z.m.size();
        for (size_t i = 0; i < Z.m.size(); ++i) { RMatch cur = Z.m[i]; const auto& ca = A.calls[cur.a]; const auto& cb = B.calls[cur.b];
            if (ca.size() == cb.size()) for (size_t k = 0; k < ca.size(); ++k) { size_t x = (size_t)ca[k], y = (size_t)cb[k];
                if (!ma[x] || !R.want[y] || Z.a2b[x] >= 0 || b2a[y] >= 0) continue; double s = Sim(A, x, B, y); if (s >= O.minSim) bind(x, y, 'P', s * 0.9, round, "callee at the same call position of a matched function"); }
            std::vector<uint32_t> ua, ub; for (uint32_t c : IA.in[cur.a]) if (ma[c] && Z.a2b[c] < 0) ua.push_back(c); for (uint32_t c : IB.in[cur.b]) if (R.want[c] && b2a[c] < 0) ub.push_back(c);
            if (ua.size() == 1 && ub.size() == 1 && IA.in[cur.a].size() <= 4 && IB.in[cur.b].size() <= 4) { double s = Sim(A, ua[0], B, ub[0]); if (s >= O.minSim) bind(ua[0], ub[0], 'P', s * 0.85, round, "sole unmatched caller of a matched function"); } }
        for (size_t a = 0; a < A.fx.size(); ++a) { if (!ma[a] || Z.a2b[a] >= 0 || !A.fx[a].ok) continue; std::set<size_t> cand;
            for (uint32_t c : IA.in[a]) { long m = Z.a2b[c]; if (m >= 0) for (uint32_t t : B.calls[(size_t)m]) if (R.want[t] && b2a[t] < 0) cand.insert(t); }
            for (uint32_t c : IA.out[a]) { long m = Z.a2b[c]; if (m >= 0) for (uint32_t t : IB.in[(size_t)m]) if (R.want[t] && b2a[t] < 0) cand.insert(t); }
            if (cand.empty() || cand.size() > 40) continue; double b1 = 0, b2 = 0; size_t bi = 0;
            for (size_t t : cand) { double s = SimN(C, A, a, R, t, Z.a2b); if (s > b1) { b2 = b1; b1 = s; bi = t; } else if (s > b2) b2 = s; }
            if (b1 >= O.minSim + 0.1 && b1 - b2 >= 0.12) bind(a, bi, 'N', b1 * 0.8, round, "best-matching neighbour of matched functions"); }
        if (Z.m.size() == before) break; }
}


// the tiers in order; `forced` pairs (pins, anchors) are bound first without a similarity test
inline RefRun MatchToRef(const Ctx& C, const XSide& A, const std::vector<uint64_t>& a0, const std::vector<uint64_t>& a1, const RefSide& R,
                         const std::vector<std::pair<size_t, size_t>>& forced, const RefOpts& O, const std::vector<uint8_t>* hideA = nullptr) {
    const std::vector<uint8_t>& ma = C.isMem; const XSide& B = R.S; const sdk::Input& IA = C.L.in; const sdk::Input& IB = R.C.L.in;
    RefRun Z; Z.a2b.assign(A.fx.size(), -1); std::vector<long> b2a(B.fx.size(), -1);
    std::vector<uint8_t> usedA(A.fx.size(), 0), usedB(B.fx.size(), 0);
    auto bind = [&](size_t a, size_t b, char t, double s, int d, const std::string& how) { if (Z.a2b[a] >= 0 || b2a[b] >= 0 || !ma[a] || !R.want[b]) return false;
        Z.a2b[a] = (long)b; b2a[b] = (long)a; RMatch m; m.a = a; m.b = b; m.tier = t; m.sim = s; m.depth = d; m.how = how; Z.m.push_back(m); ++Z.perTier[t]; usedA[a] = usedB[b] = 1; return true; };
    for (auto& p : forced) if (bind(p.first, p.second, 'E', Sim(A, p.first, B, p.second), 0, "pinned")) ++Z.pinned;
    if (O.layout || true) { std::vector<RMatch> ex; ExactPairs(A, ma, a0, a1, R, ex, usedA, usedB); for (auto& m : ex) { usedA[m.a] = usedB[m.b] = 0; bind(m.a, m.b, m.tier, m.sim, m.depth, m.how); } }
    auto uniq = [&](const std::vector<uint64_t>& ha, const std::vector<uint64_t>& hb, char tier, uint32_t minInsn, const char* how) {
        std::unordered_map<uint64_t, std::vector<size_t>> xa, xb;
        for (size_t f = 0; f < ha.size(); ++f) if (ma[f] && Z.a2b[f] < 0 && ha[f] && A.fx[f].ninsn >= minInsn) xa[ha[f]].push_back(f);
        for (size_t f = 0; f < hb.size(); ++f) if (R.want[f] && b2a[f] < 0 && hb[f] && B.fx[f].ninsn >= minInsn) xb[hb[f]].push_back(f);
        for (auto& kv : xa) { if (kv.second.size() != 1) continue; auto it = xb.find(kv.first); if (it == xb.end() || it->second.size() != 1) continue;
            double s = Sim(A, kv.second[0], B, it->second[0]); if (s >= O.minSim) bind(kv.second[0], it->second[0], tier, s, 0, how); } };
    uniq(A.shapeConst, B.shapeConst, 'K', 4, "same code shape and constants");
    std::vector<uint64_t> sa(A.fx.size()), sb(B.fx.size()); for (size_t f = 0; f < sa.size(); ++f) sa[f] = A.fx[f].ok ? A.fx[f].shape : 0; for (size_t f = 0; f < sb.size(); ++f) sb[f] = B.fx[f].ok ? B.fx[f].shape : 0;
    uniq(sa, sb, 'S', (uint32_t)O.minInsnShape, "same code shape (instruction classes, control flow)"); if (O.strings) uniq(A.strSet, B.strSet, 'T', 4, "the same string literals");
    DataAnchors(C, A, R, Z, O); DatumAnchors(C, A, R, Z);
    if (O.propagate) PropagateRef(C, A, R, Z, O);
    (void)hideA; return Z;
}

} // namespace sdkverb
