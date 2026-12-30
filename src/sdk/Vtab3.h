#pragma once
// sdk/Vtab3.h -- vtable stitching, step 3: names for tables, slots, destructors.
//   <Class>_vtbl                      the table (labeled)            vt<rva>_vtbl for an unlabeled one
//   <Class>_deletingDtor / _dtor      slot 0 and the destructor body it calls
//   <Class>_vfn<N>                    a slot first introduced by <Class> (the shallowest labeled class that has the function in slot N)
// A slot function that sits in several tables (a derived class that does not override it) is named for the
// class closest to the root, so overrides show up as new names and inherited slots do not.
#include "Vtab2.h"

namespace sdkverb {

struct StitchStats { size_t tables = 0, labeled = 0, slots = 0, named = 0, dtors = 0, thunks = 0, inherited = 0; };

inline std::map<std::string, std::string> ParentMap(const Ctx* a, const Ctx* b) {
    std::map<std::string, std::string> m; for (const Ctx* c : { a, b }) if (c) for (auto& k : c->classes) if (!k.parentName.empty() && !m.count(k.name)) m[k.name] = k.parentName; return m;
}
inline int Depth(const std::map<std::string, std::string>& pm, std::string c) { int d = 0; for (; d < 64; ++d) { auto it = pm.find(c); if (it == pm.end()) break; c = it->second; } return d; }

struct Own { int depth = 1 << 20; size_t tbl = 0; uint16_t slot = 0; };
// function number -> the table that names it: the labeled class closest to the root that has the function in that slot
inline std::map<uint32_t, Own> SlotOwners(const sdk::Input& I, const std::vector<VTable>& vt, const std::map<std::string, std::string>& pm) {
    std::map<uint32_t, Own> owner;
    for (size_t t = 0; t < vt.size(); ++t) { const VTable& v = vt[t]; int dep = v.cls.empty() ? 1000 : Depth(pm, v.cls);
        for (auto& e : v.slots) { if (sdk::IsUtilityName(I.nameBy[e.second]) || sdk::IsHub(I, e.second) || I.size(e.second) <= 8) continue;
            Own& o = owner[e.second]; if (dep < o.depth || (dep == o.depth && v.slots.size() < vt[o.tbl].slots.size())) { o.depth = dep; o.tbl = t; o.slot = e.first; } } }
    return owner;
}

// `this` of every slot function of a labeled class: rva -> class name
inline std::map<uint32_t, std::string> ThisTypes(const sdk::Input& I, const std::vector<VTable>& vt, const std::map<std::string, std::string>& pm) {
    std::map<uint32_t, std::string> out; for (auto& kv : SlotOwners(I, vt, pm)) if (!vt[kv.second.tbl].cls.empty()) out[I.fb[kv.first]] = vt[kv.second.tbl].cls; return out;
}

inline std::vector<sdk::NameRec> StitchNames(const Ctx& C, const std::vector<VTable>& vt, const std::map<std::string, std::string>& pm, StitchStats& st) {
    const sdk::Input& I = C.L.in; std::vector<sdk::NameRec> out; st.tables = vt.size();
    std::map<uint32_t, Own> owner = SlotOwners(I, vt, pm); char b[40];
    for (auto& v : vt) { if (!v.cls.empty()) ++st.labeled; st.slots += v.slots.size(); }
    for (size_t t = 0; t < vt.size(); ++t) { const VTable& v = vt[t];
        snprintf(b, sizeof b, "vt%06X", v.rva); std::string cn = v.cls.empty() ? b : sdk::Ident(v.cls);
        sdk::NameRec n; n.rva = v.rva; n.name = cn + "_vtbl"; n.kind = "vtable"; n.conf = v.clsConf >= 2 ? "high" : v.clsConf == 1 ? "med" : "low";
        n.evidence = v.cls.empty() ? "pointer table of SDK functions (" + std::to_string(v.slots.size()) + " slots), class unknown" : "vtable of " + v.cls + ": " + v.how; n.cls = v.cls; out.push_back(n); }
    for (auto& kv : owner) { const VTable& v = vt[kv.second.tbl];
        snprintf(b, sizeof b, "vt%06X", v.rva); std::string cn = v.cls.empty() ? b : sdk::Ident(v.cls); uint16_t s = kv.second.slot;
        const char* ks = v.cls.empty() ? nullptr : sdk::KnownSlot(s); if (!ks && s == 0) ks = "deletingDtor";
        sdk::NameRec n; n.rva = I.fb[kv.first]; n.name = cn + "_" + (ks ? std::string(ks) : "vfn" + std::to_string(s)); n.kind = "function"; n.cls = v.cls; n.depth = kv.second.depth;
        n.conf = v.clsConf >= 2 ? (ks ? "med" : "low") : "low"; n.evidence = "slot " + std::to_string(s) + " of the vtable of " + (v.cls.empty() ? std::string("an unlabeled table") : v.cls) + " (" + v.how + ")";
        size_t nt = 0; for (auto& q : vt) for (auto& e : q.slots) if (e.second == kv.first && e.first == s) ++nt; if (nt > 1) { ++st.inherited; n.evidence += "; also in " + std::to_string(nt - 1) + " other table(s)"; }
        if (I.size(kv.first) <= 16 && I.out[kv.first].size() <= 1) { ++st.thunks; n.evidence += "; thunk"; }
        out.push_back(n); ++st.named;
        if (s == 0) for (uint32_t c : I.out[kv.first]) {                                                   // the destructor body the deleting destructor calls
            if (sdk::IsHub(I, c) || I.size(c) <= 16 || owner.count(c) || !C.isMem[c] || I.in[c].size() > 3) continue;
            uint32_t d = I.fb[c] > I.fb[kv.first] ? I.fb[c] - I.fb[kv.first] : I.fb[kv.first] - I.fb[c]; if (d > 0x4000) continue;
            sdk::NameRec dn; dn.rva = I.fb[c]; dn.name = cn + "_dtor"; dn.kind = "function"; dn.conf = "low"; dn.cls = v.cls; dn.evidence = "destructor body called by the deleting destructor of " + (v.cls.empty() ? cn : v.cls); out.push_back(dn); ++st.dtors; break; } }
    return out;
}

} // namespace sdkverb
