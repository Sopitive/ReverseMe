#pragma once
// sdk/RefNames.h -- proposals (the stable `sdk names` record), reference matching driver, text / JSON output, --apply.
#include "RefLayout.h"
#include "Stitch.h"

namespace sdkverb {

struct Prop {
    uint32_t rva = 0; std::string name, kind = "function", tier, conf, evidence, library, refSymbol, existing; double score = 0; bool applyRef = false;
    std::string by(const std::string& lib) const { return (tier == "T3" && !applyRef) ? "sdk:" + lib + ":anchor" : (tier == "reflection" || tier == "from") ? "sdk:" + lib : "sdk:" + lib + ":ref"; }
};

inline const char* TierName(char t) { return t == '1' ? "T1" : (t == 'K' || t == 'S' || t == 'T') ? "T2" : (t == 'P' || t == 'N') ? "T4" : (t == 'U' || t == 'C' || t == 'D') ? "T3" : t == '5' ? "T5" : "T0"; }

inline std::pair<const char*, double> RefConf(const RMatch& m, uint32_t ninsn, bool sameShape, double sizeRatio) {
    double s = m.sim; const char* c = "low";
    switch (m.tier) {
        case '1': c = (m.depth == 0 && ninsn >= 6) ? "high" : "med"; break;
        case 'K': c = (ninsn >= 8 && s >= 0.9) ? "high" : "med"; break;
        case 'S': c = (ninsn >= 20 && s >= 0.7) ? "med" : "low"; break;
        case 'T': c = s >= 0.6 ? "med" : "low"; break;
        case 'P': c = (m.depth <= 2 && s >= 0.75) ? "med" : "low"; break;
        case '5': c = s >= 0.7 ? "med" : "low"; break;
        case 'D': c = (sameShape || s >= 0.5) ? "med" : "low"; break;
        case 'U': c = s >= 0.55 ? "med" : "low"; break;
        case 'C': c = s >= 0.6 ? "med" : "low"; break;
        default: break; }
    if (sizeRatio < 0.75 && (m.tier == '5' || m.tier == 'P' || m.tier == 'N' || m.tier == 'U' || m.tier == 'C')) c = "low";          // very different lengths: a helper inlined on one side, or another function
    if (ninsn <= 14 && m.tier != '1' && m.tier != 'K' && m.tier != 'S' && m.tier != 'T' && m.tier != 'D' && (!sameShape || (m.tier == '5' && m.how.find("equal counts") == std::string::npos))) c = "low";          // a tiny function of a different shape (wrapper vs getter ...) is a guess
    double base = !strcmp(c, "high") ? 0.95 : !strcmp(c, "med") ? 0.75 : 0.45; return { c, base * (0.8 + 0.2 * std::min(1.0, s)) };
}

inline std::string ObjStem(const std::string& o) { size_t d = o.rfind('.'); return d == std::string::npos ? o : o.substr(0, d); }

inline std::vector<Prop> RefProps(const Ctx& C, const RefSide& R, const RefRun& Z, const std::string& lib) {
    std::vector<Prop> out; const sdk::Input& IA = C.L.in; std::map<std::string, int> cnt; for (size_t g = 0; g < R.sym.size(); ++g) if (R.want[g] && !R.sym[g].empty()) ++cnt[R.sym[g]];
    for (auto& m : Z.m) { if (m.tier == 'E') continue; Prop p; p.rva = IA.fb[m.a]; std::string sy = R.sym[m.b];
        p.name = cnt[sy] > 1 ? sy + "__" + ObjStem(R.obj[m.b]) : sy; p.refSymbol = sy; p.tier = TierName(m.tier); p.library = lib; auto cs = RefConf(m, std::min(R.S.fx[m.b].ninsn, m.ninsnA ? m.ninsnA : R.S.fx[m.b].ninsn), m.sameShape, m.ninsnA && R.S.fx[m.b].ninsn ? (double)std::min(m.ninsnA, R.S.fx[m.b].ninsn) / (double)std::max(m.ninsnA, R.S.fx[m.b].ninsn) : 1.0); p.conf = cs.first; p.score = cs.second;
        char ev[420]; snprintf(ev, sizeof ev, "%s: matches %s %s %s `%s` (%s, in %s) -- %s, similarity %.2f", p.tier.c_str(), R.lib.c_str(), R.version.c_str(), R.toolset.c_str(), sy.c_str(),
                               m.tier == 'P' || m.tier == 'N' ? "call-graph" : "reference", R.obj[m.b].c_str(), m.how.c_str(), std::min(1.0, m.sim)); p.evidence = ev; p.applyRef = true; out.push_back(p); }
    return out;
}

inline std::vector<Prop> ReflectionProps(const Ctx& C) {
    std::vector<Prop> out; for (auto& n : C.names) { Prop p; p.rva = n.rva; p.name = n.name; p.kind = n.kind; p.conf = n.conf; p.evidence = n.evidence; p.library = C.P().name;
        p.tier = n.evidence.compare(0, 10, "matched to") == 0 ? "from" : "reflection"; p.score = n.conf == "high" ? 0.95 : n.conf == "med" ? 0.75 : 0.45; out.push_back(p); }
    return out;
}

} // namespace sdkverb
