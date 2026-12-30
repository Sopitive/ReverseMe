#pragma once
// sdk/Vtab2.h -- vtable stitching, step 2: class labels for the vtable candidates.
//   reflection   the hkTypeInfo of a reflected class returned this vtable (exact)
//   aligned      the other binary's vtable of class X holds the functions matched to this table's slots (votes)
//   consensus    the functions in this table that already carry names agree on one class (`X::m` / `X_m`)
#include "Xfer3.h"
#include "Vtab.h"

namespace sdkverb {

inline std::string ClassOfName(const std::string& n) {          // `hkpWorld::step` / `hkpWorld_vfn3` -> hkpWorld
    size_t p = n.find("::"); if (p != std::string::npos && p > 1) return n.substr(0, p);
    p = n.find("_vfn"); if (p != std::string::npos && p > 1) return n.substr(0, p);
    p = n.find("_deletingDtor"); if (p != std::string::npos && p > 1) return n.substr(0, p);
    return "";
}

inline void LabelByReflection(const Ctx& C, std::vector<VTable>& vt, const std::set<std::string>* hide = nullptr) {
    std::map<uint32_t, const sdk::HkClass*> own; for (auto& c : C.classes) if (c.vtable && !(hide && hide->count(c.name))) { auto it = own.find(c.vtable); if (it == own.end() || c.parentName.empty()) own[c.vtable] = &c; }
    for (auto& v : vt) { auto it = own.find(v.rva); if (it != own.end()) { v.cls = it->second->name; v.how = "reflection"; v.clsConf = 3; } }
}

// RTTI (C++ SDKs built with it, e.g. FMOD): the class model's vtable index names the tables; its direct bases give the hierarchy
inline void LabelByRtti(const Ctx& C, std::vector<VTable>& vt, std::map<std::string, std::string>& parents) {
    clsm::Model m; if (!m.build(C.L.img, C.L.secs, C.L.in.base)) return;
    for (auto& v : vt) { if (!v.cls.empty()) continue; auto it = m.vtIndex.find(v.rva); if (it == m.vtIndex.end()) continue;
        v.cls = it->second.first; v.how = "RTTI"; v.clsConf = 3; if (it->second.second > 0) v.how += " (secondary vtable " + std::to_string(it->second.second) + ")"; }
    for (auto& kv : m.byName) for (auto& b : kv.second.bases) if (b.direct && !parents.count(kv.first)) { parents[kv.first] = b.name; break; }
}

inline void LabelByConsensus(const Ctx& C, std::vector<VTable>& vt) {
    const sdk::Input& I = C.L.in;
    for (auto& v : vt) { if (!v.cls.empty()) continue; std::map<std::string, int> votes;
        for (auto& e : v.slots) if (!I.name[e.second].empty() && I.nameBy[e.second].compare(0, 4, "sdk:") != 0) { std::string c = ClassOfName(I.name[e.second]); if (!c.empty()) ++votes[c]; }
        std::string best; int bv = 0; for (auto& kv : votes) if (kv.second > bv) { bv = kv.second; best = kv.first; }
        if (bv >= 2 && bv * 2 >= (int)v.substantial) { v.cls = best; v.how = "consensus of " + std::to_string(bv) + " named slot(s)"; v.clsConf = 1; } }
}

// labels B's tables from A's by the slots the matcher paired; also returns extra (a, b) pairs: the other slots of aligned tables
inline std::vector<std::pair<size_t, size_t>> AlignTables(const std::vector<VTable>& ta, std::vector<VTable>& tb, const XRes& R, const XSide& SA, const XSide& SB) {
    std::map<std::pair<size_t, size_t>, int> votes; std::map<uint32_t, std::vector<std::pair<size_t, uint16_t>>> inB;
    for (size_t j = 0; j < tb.size(); ++j) for (auto& e : tb[j].slots) inB[e.second].push_back({ j, e.first });
    std::map<uint32_t, int> cntA; for (auto& t : ta) for (auto& e : t.slots) ++cntA[e.second];
    for (size_t i = 0; i < ta.size(); ++i) for (auto& e : ta[i].slots) { long b = R.a2b[e.second]; if (b < 0 || cntA[e.second] > 3) continue; auto it = inB.find((uint32_t)b);      // a function in many tables (a base-class slot) identifies no class
        if (it == inB.end() || it->second.size() > 3) continue; for (auto& q : it->second) if (q.second == e.first) ++votes[{ i, q.first }]; }
    std::vector<std::pair<size_t, size_t>> extra; std::map<size_t, std::pair<size_t, int>> bestA, bestB;
    for (auto& kv : votes) { auto& x = bestA[kv.first.first]; if (kv.second > x.second) x = { kv.first.second, kv.second }; auto& y = bestB[kv.first.second]; if (kv.second > y.second) y = { kv.first.first, kv.second }; }
    for (auto& kv : bestA) { size_t i = kv.first, j = kv.second.first; int v = kv.second.second; auto bj = bestB.find(j); if (bj == bestB.end() || bj->second.first != i) continue;
        if (v < 2 || (v < 3 && v * 5 < (int)std::min(ta[i].substantial, tb[j].substantial))) continue;                   // too little agreement
        if (tb[j].cls.empty() && !ta[i].cls.empty()) { tb[j].cls = ta[i].cls; tb[j].how = "aligned with " + SA.C->L.modName + " " + ta[i].cls + " table (" + std::to_string(v) + " slot(s) agree)"; tb[j].clsConf = v >= 4 ? 2 : 1; }
        std::map<uint16_t, uint32_t> sb; for (auto& e : tb[j].slots) sb[e.first] = e.second;
        for (auto& e : ta[i].slots) { auto q = sb.find(e.first); if (q != sb.end() && R.a2b[e.second] < 0 && R.b2a[q->second] < 0 && SA.fx[e.second].ok && SB.fx[q->second].ok) extra.push_back({ e.second, q->second }); } }
    return extra;
}

} // namespace sdkverb
