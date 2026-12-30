#pragma once
// sdk/Xfer3.h -- names follow the matches (`sdk names M S --from OTHER`), and an honest hold-out evaluation.
#include "Xfer2.h"

namespace sdkverb {

struct XOut { std::vector<sdk::NameRec> names; XRes R; size_t srcNamed = 0, matchedNamed = 0, conflicts = 0; std::string note; };

inline const char* XConf(char tier, double sim, int depth) {
    if (tier == 'K' || (tier == 'A' && sim >= 0.9)) return "high";
    if (tier == 'S' || tier == 'T' || tier == 'A' || tier == 'V' || (tier == 'P' && depth <= 2 && sim >= 0.75)) return "med";
    return "low";
}

// the names a human or a signature set gave in the source binary (not names the SDK scan derives itself)
inline bool TransferableName(const sdk::Input& I, size_t f) { return !I.name[f].empty() && I.nameBy[f].compare(0, 4, "sdk:") != 0; }

inline XOut NamesFromMatches(const Ctx& CA, const Ctx& CB, const std::string& srcMod, const XRes& R) {
    XOut o; o.R = R; const sdk::Input& IA = CA.L.in; const sdk::Input& IB = CB.L.in;
    std::map<uint32_t, const sdk::NameRec*> derived; for (auto& n : CA.names) if (n.kind == "function") derived[n.rva] = &n;      // names the source's own SDK scan derived (reflection)
    for (auto& m : R.m) { bool human = TransferableName(IA, m.a); auto dv = derived.find(IA.fb[m.a]);
        if (!human && dv == derived.end()) continue; ++o.srcNamed;
        if (TransferableName(IB, m.b)) { if (human && IB.name[m.b] != IA.name[m.a]) ++o.conflicts; continue; }
        ++o.matchedNamed; sdk::NameRec n; n.rva = IB.fb[m.b]; n.name = human ? IA.name[m.a] : dv->second->name; n.kind = "function"; n.conf = XConf(m.tier, m.sim, m.depth);
        if (!human) n.conf = n.conf == "high" ? "med" : "low";
        char ev[200]; snprintf(ev, sizeof ev, "matched to %s 0x%X (%s) by %s, similarity %.2f", srcMod.c_str(), IA.fb[m.a], human ? IA.nameBy[m.a].c_str() : "name derived from its reflection",
            m.tier == 'A' ? "vtable slot" : m.tier == 'V' ? "aligned vtable slot" : m.tier == 'K' ? "identical code" : m.tier == 'S' ? "identical structure" : m.tier == 'T' ? "identical strings" : "call-graph propagation", m.sim);
        n.evidence = ev; n.depth = m.depth; o.names.push_back(n); }
    return o;
}

} // namespace sdkverb
