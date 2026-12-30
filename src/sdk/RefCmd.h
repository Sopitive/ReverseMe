#pragma once
// sdk/RefCmd.h -- `sdk names M S [--ref DIR] [--json] [--apply]`: reflection / anchor / reference proposals in one stable list.
#include "RefNames.h"
#include "RefAnchors.h"

namespace sdkverb {

inline int TierRank(const std::string& t) { return t == "reflection" ? 0 : t == "from" ? 1 : t == "T3" ? 2 : t == "T1" ? 3 : t == "T2" ? 4 : t == "T5" ? 5 : t == "T4" ? 6 : 7; }

struct RefReport { std::string refDir, lib, version, toolset, opt; size_t xAgree = 0, xDisagree = 0, xNone = 0; std::vector<std::string> xBad; size_t refFns = 0, pinned = 0, chain = 0, inconsistent = 0, anchorDisagree = 0; bool have = false; std::map<char, size_t> perRaw; std::map<std::string, size_t> tierCounts; };

// runs the tiers; returns the proposals (unsorted, unfiltered)
inline bool RunRef(const Args& a, Ctx& C, const std::string& sdkName, const std::vector<Prop>& anchors, RefSide& R, std::vector<Prop>& out, RefReport& rep, RefRun* zout = nullptr) {
    std::string err; if (!LoadRef(a.ref, R, err)) { std::cerr << "[ERROR] --ref: " << err << "\n"; return false; }
    XSide SA; if (!BuildSide(SA, C, C.isMem)) return false;
    SigMaker sm; const sdk::Input& I = C.L.in; std::vector<uint64_t> a0(I.n(), 0), a1(I.n(), 0);
    for (size_t f = 0; f < I.n(); ++f) if (C.isMem[f]) { ByteSigs s = sm.Make(SA.im, I.fb[f], I.fe[f]); a0[f] = s.l0; a1[f] = s.l1; }
    { std::unordered_multimap<uint64_t, size_t> m0, m1; for (size_t g = 0; g < R.sym.size(); ++g) if (R.want[g] && R.l0[g]) { m0.emplace(R.l0[g], g); m1.emplace(R.l1[g], g); }
      for (auto& p : anchors) { int f = I.fnStart(p.rva); if (f < 0 || p.conf == "low") continue; std::set<std::string> cand;
          auto r0 = m0.equal_range(a0[(size_t)f]); for (auto it = r0.first; it != r0.second; ++it) cand.insert(R.sym[it->second]);
          if (cand.empty()) { auto r1 = m1.equal_range(a1[(size_t)f]); for (auto it = r1.first; it != r1.second; ++it) cand.insert(R.sym[it->second]); }
          if (cand.size() != 1) { ++rep.xNone; continue; } if (*cand.begin() == p.name) ++rep.xAgree; else { ++rep.xDisagree; if (rep.xBad.size() < 12) rep.xBad.push_back(p.name + " <> " + *cand.begin()); } } }
    std::vector<uint8_t> usedA(I.n(), 0), usedB(R.S.fx.size(), 0);
    std::vector<std::pair<size_t, size_t>> forced = PinByName(C, R, usedA, usedB);
    std::unordered_map<std::string, std::vector<size_t>> bySym; for (size_t g = 0; g < R.sym.size(); ++g) if (R.want[g]) bySym[R.sym[g]].push_back(g);
    for (auto& p : anchors) { int f = I.fnStart(p.rva); auto it = bySym.find(p.name); if (p.conf == "low" || f < 0 || usedA[(size_t)f] || it == bySym.end() || it->second.size() != 1 || usedB[it->second[0]]) continue;
        forced.push_back({ (size_t)f, it->second[0] }); usedA[(size_t)f] = usedB[it->second[0]] = 1; }
    RefOpts O; O.minSim = a.minSim; O.layout = !a.noLayout; O.propagate = !a.noPropagate; O.strings = true;
    RefOpts O1 = O; O1.propagate = false; RefRun Z = MatchToRef(C, SA, a0, a1, R, forced, O1);
    if (O.layout) LayoutFill(C, SA, R, Z, O.minSim);
    if (O.propagate) PropagateRef(C, SA, R, Z, O);
    for (int round = 0; round < a.rounds; ++round) { size_t before = Z.m.size(); DataAnchors(C, SA, R, Z, O); DatumAnchors(C, SA, R, Z); if (O.propagate) PropagateRef(C, SA, R, Z, O); if (O.layout) LayoutFill(C, SA, R, Z, O.minSim); if (O.propagate) PropagateRef(C, SA, R, Z, O); if (Z.m.size() == before) break; }
    for (auto& m : Z.m) { m.sameShape = SA.fx[m.a].ok && SA.fx[m.a].shape == R.S.fx[m.b].shape; m.ninsnA = SA.fx[m.a].ninsn; }
    rep.have = true; rep.refDir = a.ref; rep.lib = R.lib; rep.version = R.version; rep.toolset = R.toolset; rep.opt = R.opt; rep.refFns = 0; for (size_t g = 0; g < R.want.size(); ++g) rep.refFns += R.want[g];
    rep.pinned = Z.pinned; rep.chain = Z.chain; rep.inconsistent = Z.inconsistent; rep.perRaw = Z.perTier;
    out = RefProps(C, R, Z, sdkName); if (zout) *zout = Z; return true;
}

} // namespace sdkverb
