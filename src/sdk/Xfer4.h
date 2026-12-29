#pragma once
// sdk/Xfer4.h -- `sdk names M S --from OTHER --holdout F`: hide a fraction F of the reflected classes both binaries
// agree on (the oracle: each binary derives its class / vtable / slot names from its OWN reflection tables), run the
// matcher and the vtable alignment without them, and count what is recovered and what is wrong.
#include "Stitch.h"

namespace sdkverb {

inline bool HiddenName(const std::string& n, double f) { uint64_t h = 1469598103934665603ull; for (unsigned char c : n) { h ^= c; h *= 1099511628211ull; } return (h % 1000) < (uint64_t)(f * 1000); }

struct Pair2 { size_t a, b; std::string name; };
struct Score { size_t total = 0, matched = 0, correct = 0; };
inline void Pct(const char* what, const Score& s) { printf("//       %-34s %5zu hidden  %5zu matched  %5zu correct   recall %5.1f%%  precision %5.1f%%\n", what, s.total, s.matched, s.correct, s.total ? 100.0 * s.correct / s.total : 0.0, s.matched ? 100.0 * s.correct / s.matched : 0.0); }

inline int CmdHoldout(const Args& a, Ctx& C, const std::string& mod, const std::string& sdkName) {
    Ctx CA; Args b = a; b.from = ""; b.out = ""; if (!Prepare(b, a.from, sdkName, CA)) { std::cerr << "[ERROR] --from " << a.from << ": cannot analyse\n"; return 2; }
    std::set<std::string> hidden; std::set<std::string> inA; for (auto& c : CA.classes) if (c.vtable) inA.insert(c.name);
    for (auto& c : C.classes) if (c.vtable && inA.count(c.name) && HiddenName(c.name, a.holdout)) hidden.insert(c.name);
    auto all = SlotAnchors(CA, C, nullptr), kept = SlotAnchors(CA, C, &hidden); std::set<std::pair<size_t, size_t>> keptSet(kept.begin(), kept.end());
    std::vector<Pair2> slotOracle; for (auto& p : all) if (!keptSet.count(p)) slotOracle.push_back({ p.first, p.second, "" });
    std::map<std::string, size_t> na, nb;                                                   // initialiser oracle: the same functions, found by their own reflection record
    for (auto& n : CA.names) if (n.kind == "function") { int f = CA.L.in.fnStart(n.rva); if (f >= 0 && n.name.find("_vfn") == std::string::npos) na[n.name] = (size_t)f; }
    for (auto& n : C.names) if (n.kind == "function") { int f = C.L.in.fnStart(n.rva); if (f >= 0 && n.name.find("_vfn") == std::string::npos) nb[n.name] = (size_t)f; }
    std::vector<Pair2> initOracle; for (auto& kv : na) { auto it = nb.find(kv.first); if (it == nb.end()) continue; size_t u = kv.first.find('_'); std::string cls = u == std::string::npos ? kv.first : kv.first.substr(0, kv.first.rfind('_'));
        if (hidden.count(cls) || HiddenName(cls, a.holdout)) initOracle.push_back({ kv.second, it->second, kv.first }); }
    XSide SA, SB; if (!BuildSide(SA, CA, CA.isMem) || !BuildSide(SB, C, C.isMem)) return 2;
    std::vector<VTable> ta = FindVtables(CA), tb = FindVtables(C); LabelByReflection(CA, ta); LabelByConsensus(CA, ta);
    std::vector<VTable> truth = tb; LabelByReflection(C, truth); LabelByReflection(C, tb, &hidden);
    std::vector<VTable> tbS = tb; XRes R2 = AlignedMatch(SA, SB, CA, C, ta, tbS, &hidden, true);                  // the production setting: strings on
    XRes R1 = AlignedMatch(SA, SB, CA, C, ta, tb, &hidden, false), R0 = MatchSides(SA, CA.isMem, SB, C.isMem, {}, 0.6, nullptr, false);
    std::vector<Pair2> strOracle;                                      // independent oracle: functions that reference exactly the same non-trivial strings (no other function does, in either binary)
    { std::unordered_map<uint64_t, std::vector<size_t>> xa, xb; auto good = [&](const XSide& S, size_t f) { if (!S.strSet[f]) return false; for (uint32_t id : S.C->L.in.strs[f]) if (S.C->L.in.strText[id].size() >= 8) return true; return false; };
      for (size_t f = 0; f < CA.isMem.size(); ++f) if (CA.isMem[f] && good(SA, f)) xa[SA.strSet[f]].push_back(f);
      for (size_t f = 0; f < C.isMem.size(); ++f) if (C.isMem[f] && good(SB, f)) xb[SB.strSet[f]].push_back(f);
      for (auto& kv : xa) { auto it = xb.find(kv.first); if (kv.second.size() == 1 && it != xb.end() && it->second.size() == 1) strOracle.push_back({ kv.second[0], it->second[0], "" }); } }
    printf("// sdk names %s %s --from %s --holdout %.2f\n//   %zu of the %zu reflected classes with a vtable in both binaries are hidden (their labels and slot anchors are removed); string-based matching is off in the first two blocks (%zu independent string-oracle pairs)\n",
           mod.c_str(), sdkName.c_str(), a.from.c_str(), a.holdout, hidden.size(), [&] { size_t k = 0; for (auto& c : C.classes) if (c.vtable && inA.count(c.name)) ++k; return k; }(), strOracle.size());
    for (int mode = 0; mode < 3; ++mode) { const XRes& R = mode == 0 ? R1 : mode == 1 ? R0 : R2; Score ss, si, st;
        for (auto& p : slotOracle) { ++ss.total; long m = R.a2b[p.a]; if (m >= 0) { ++ss.matched; if ((size_t)m == p.b) ++ss.correct; } }
        for (auto& p : initOracle) { ++si.total; long m = R.a2b[p.a]; if (m >= 0) { ++si.matched; if ((size_t)m == p.b) ++si.correct; } }
        const std::vector<VTable>& lab = mode == 2 ? tbS : tb; if (mode != 1) for (size_t j = 0; j < lab.size(); ++j) if (!truth[j].cls.empty() && hidden.count(truth[j].cls)) { ++st.total; if (!lab[j].cls.empty()) { ++st.matched; if (lab[j].cls == truth[j].cls) ++st.correct; } }
        printf("//   %s\n", mode == 0 ? "with vtable alignment + the other classes' slot anchors, strings off" : mode == 1 ? "structure only (no anchors, no alignment, strings off)" : "production setting: alignment + anchors + string matching");
        Score so; for (auto& p : strOracle) { ++so.total; long m = R.a2b[p.a]; if (m >= 0) { ++so.matched; if ((size_t)m == p.b) ++so.correct; } }
        if (mode != 2) Pct("string-oracle pairs (strings unused)", so); Pct("slot functions of hidden classes", ss); Pct("initialisers of hidden classes", si); if (mode != 1) Pct("vtable class labels", st);
        std::map<char, size_t> tc; for (auto& m : R.m) ++tc[m.tier];
        printf("//       matched in all: %zu function(s) [", R.m.size()); for (auto& kv : tc) printf(" %c=%zu", kv.first, kv.second); printf(" ]  (A anchor, V aligned slot, K identical code, S same structure, T same strings, P propagated)\n"); }
    return 0;
}

} // namespace sdkverb
