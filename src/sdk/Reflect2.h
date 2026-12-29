#pragma once
// sdk/Reflect2.h -- scan every small function for the two reflection initialiser shapes (Reflect.h).
#include "Profile.h"
#include "Reflect.h"

namespace sdk {

inline bool LooksLikeClassName(const Profile& p, const std::string& s) {
    return s.size() >= 4 && Score(p.str, s) >= 0.8 && s.find(' ') == std::string::npos && s.find("::") == std::string::npos;
}

// `T f() { T tmp; return *(void**)&tmp; }`: the accessor constructs a temporary and returns its vptr.
// Follow the constructor it calls to the last store of a constant at [this+0].
inline uint64_t VtableViaCtor(const Input& I, const EmuOut& acc) {
    if (acc.calls.size() != 1) return 0;
    int c = I.fnStart((uint32_t)(acc.calls[0].target - I.base)); if (c < 0) return 0;
    EmuOut r; Emulate(I, (size_t)c, r, 0x600); uint64_t vt = 0;
    for (auto& s : r.thisStores) if (s.first == 0 && s.second.k) vt = s.second.v;
    return vt;
}

// This build keeps no enum link in the member records (the pointer is null). An hkEnum / hkFlags member `contactPointGeneration`
// is, by Havok's own convention, the class enum `ContactPointGeneration`: take it when exactly one reflected enum has that name
// (the member's own class first, then its parents', then any class).
inline void GuessEnums(std::vector<HkClass>& cls) {
    std::map<std::string, std::vector<std::pair<size_t, std::string>>> byName; std::map<std::string, size_t> idx;
    for (size_t i = 0; i < cls.size(); ++i) { idx[cls[i].name] = i; for (auto& e : cls[i].en) if (!e.name.empty()) { std::string l = e.name; for (auto& ch : l) ch = (char)tolower((unsigned char)ch); byName[l].push_back({ i, e.name }); } }
    for (size_t i = 0; i < cls.size(); ++i) for (auto& m : cls[i].mem) {
        if ((m.type != 24 && m.type != 31) || !m.enumName.empty() || m.name.empty()) continue;
        std::string l = m.name; for (auto& ch : l) ch = (char)tolower((unsigned char)ch); auto it = byName.find(l); if (it == byName.end()) continue;
        size_t pick = (size_t)-1; int found = 0;
        for (const HkClass* k = &cls[i]; k; ) { for (auto& c : it->second) if (cls[c.first].name == k->name) { pick = &c - &it->second[0]; ++found; } if (found) break;
            auto p = idx.find(k->parentName); k = p == idx.end() || k->parentName.empty() ? nullptr : &cls[p->second]; }
        if (!found && it->second.size() == 1) { pick = 0; found = 1; }
        if (found == 1) m.enumName = cls[it->second[pick].first].name + "::" + it->second[pick].second; }
}

inline std::vector<HkClass> ScanHkClasses(const Input& I, const Profile& p) {
    std::map<std::string, HkClass> by; std::map<uint32_t, std::string> nameOfObj;
    for (size_t f = 0; f < I.n(); ++f) {
        if (I.strs[f].empty() || I.size(f) > 0x100) continue;
        bool cand = false; for (uint32_t s : I.strs[f]) if (LooksLikeClassName(p, I.strText[s])) { cand = true; break; }
        if (!cand) continue;
        EmuOut e; if (!Emulate(I, f, e)) continue;
        for (auto& c : e.calls) {                                     // class initialiser
            if (!c.reg[1].k || !c.reg[0].k) continue;
            std::string nm = Cs(I, c.reg[1].v); if (!LooksLikeClassName(p, nm) || !c.reg[3].k) continue;
            HkClass& k = by[nm]; if (k.hasClass) continue;
            auto rv = [&](const V& v) { return v.k && v.v > I.base ? (uint32_t)(v.v - I.base) : 0u; };
            auto sv = [&](int d) { auto it = c.stk.find(d); return it != c.stk.end() && it->second.k ? (uint32_t)it->second.v : 0u; };
            auto sr = [&](int d) { auto it = c.stk.find(d); return it != c.stk.end() ? rv(it->second) : 0u; };
            k.name = nm; k.hasClass = true; k.classFn = I.fb[f]; k.obj = rv(c.reg[0]); k.parent = rv(c.reg[2]); k.size = (uint32_t)c.reg[3].v;
            k.enums = sr(0x30); k.nEnums = sv(0x38); k.members = sr(0x40); k.nMembers = sv(0x48);
            nameOfObj[k.obj] = nm;
        }
        for (auto& s : e.stores) {                                    // typeinfo initialiser
            if (!s.val.k) continue; std::string nm = Cs(I, s.val.v); if (!LooksLikeClassName(p, nm)) continue;
            uint64_t fin = 0, cln = 0, vt = 0;
            for (auto& t : e.stores) { if (t.dst == s.dst + 8 && t.val.k) fin = t.val.v; if (t.dst == s.dst + 16 && t.val.k) cln = t.val.v;
                if (t.dst == s.dst + 24 && t.val.callRet) { int g = I.fnStart((uint32_t)(t.val.callRet - I.base)); EmuOut r;
                    if (g >= 0 && Emulate(I, (size_t)g, r, 0x40)) vt = r.rax.k ? r.rax.v : VtableViaCtor(I, r); } }
            HkClass& k = by[nm]; if (k.hasType) continue;
            k.name = nm; k.hasType = true; k.typeFn = I.fb[f]; k.tinfo = (uint32_t)(s.dst - I.base);
            k.finishFn = fin > I.base ? (uint32_t)(fin - I.base) : 0; k.cleanupFn = cln > I.base ? (uint32_t)(cln - I.base) : 0; k.vtable = vt > I.base ? (uint32_t)(vt - I.base) : 0;
        }
    }
    std::vector<HkClass> v;
    for (auto& kv : by) { HkClass& k = kv.second; auto it = nameOfObj.find(k.parent); if (it != nameOfObj.end()) k.parentName = it->second;
        ReadMembers(I, k); ReadEnums(I, k); v.push_back(k); }
    std::map<uint32_t, std::string> obj; for (auto& c : v) if (c.obj) obj[c.obj] = c.name;                     // member class pointers by NAME: usable across binaries
    for (auto& c : v) for (auto& m : c.mem) { auto it = obj.find(m.cls); if (it != obj.end()) m.clsName = it->second; }
    GuessEnums(v);
    return v;
}

} // namespace sdk
