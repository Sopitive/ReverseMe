#pragma once
// sdk/Names.h -- turn the recovered reflection (Reflect2.h) into names for functions, vtables and
// globals. A name is only proposed when the evidence pins it to ONE class; every proposal carries the
// evidence string that `sdk names` prints and the annotation store keeps.
#include "Reflect2.h"
#include "Seeds.h"
#include "Detect.h"

namespace sdk {

struct NameRec { uint32_t rva = 0; std::string name, kind, conf, evidence, cls; int depth = 0; };   // kind: function | vtable | global

inline std::string Ident(const std::string& s) { std::string o; for (char c : s) o += (isalnum((unsigned char)c) || c == '_') ? c : '_'; return o; }

// Public Havok API facts: hkBaseObject has a virtual destructor and __first_virtual_table_function__;
// hkReferencedObject adds calcContentStatistics(collector, class). Checked against the binary's shapes
// (slot 0 frees `this` when the flag is set, slot 1 returns 0, slot 2 takes (collector, class)).
inline const char* KnownSlot(unsigned slot) {
    switch (slot) { case 0: return "deletingDtor"; case 1: return "firstVirtualTableFunction"; case 2: return "calcContentStatistics"; default: return nullptr; }
}

inline int ClassDepth(const std::map<std::string, const HkClass*>& by, const HkClass* c) {
    int d = 0; for (const HkClass* k = c; k && !k->parentName.empty() && d < 64; ++d) { auto it = by.find(k->parentName); k = it == by.end() ? nullptr : it->second; }
    return d;
}

inline std::vector<NameRec> NameFromClasses(const Input& I, const std::vector<HkClass>& cls) {
    std::vector<NameRec> out; std::map<std::string, const HkClass*> by; for (auto& c : cls) by[c.name] = &c;
    std::map<uint32_t, int> fnUse;                                       // how many classes claim one function as finish / cleanup
    for (auto& c : cls) { if (c.finishFn) ++fnUse[c.finishFn]; if (c.cleanupFn) ++fnUse[c.cleanupFn]; }
    std::map<uint32_t, std::vector<const HkClass*>> vtOwner;             // vtable -> classes whose typeinfo reached it
    for (auto& c : cls) if (c.vtable) vtOwner[c.vtable].push_back(&c);
    for (auto& c : cls) {
        std::string n = Ident(c.name);
        if (c.hasClass) { out.push_back({ c.obj, n + "_Class", "global", "high", "hkClass object passed to hkClass::hkClass(\"" + c.name + "\") by " + "initialiser +0x" + [&] { char b[16]; snprintf(b, sizeof b, "%X", c.classFn); return std::string(b); }() });
                          out.push_back({ c.classFn, n + "_classInit", "function", "high", "static initialiser that builds the hkClass \"" + c.name + "\"" }); }
        if (c.hasType) { out.push_back({ c.typeFn, n + "_typeInfoInit", "function", "high", "static initialiser that fills the hkTypeInfo \"" + c.name + "\"" });
                         if (c.tinfo) out.push_back({ c.tinfo, n + "_TypeInfo", "global", "high", "hkTypeInfo of \"" + c.name + "\"" });
                         if (c.finishFn && fnUse[c.finishFn] == 1) out.push_back({ c.finishFn, n + "_finishLoadedObject", "function", "high", "hkTypeInfo.finishLoadedObjectFunction of " + c.name });
                         if (c.cleanupFn && fnUse[c.cleanupFn] == 1) out.push_back({ c.cleanupFn, n + "_cleanupLoadedObject", "function", "high", "hkTypeInfo.cleanupLoadedObjectFunction of " + c.name }); }
    }
    std::set<uint32_t> refd;                                             // every address code refers to: the next one ends a vtable
    for (size_t f = 0; f < I.n(); ++f) for (uint32_t g : I.glob[f]) refd.insert(g);
    for (auto& kv : vtOwner) {                                           // vtable + its slot functions
        const HkClass* owner = kv.second[0]; for (auto* k : kv.second) if (ClassDepth(by, k) < ClassDepth(by, owner)) owner = k;
        std::string on = Ident(owner->name);
        out.push_back({ kv.first, on + "_vtbl", "vtable", kv.second.size() == 1 ? "high" : "med", "vtable returned by the typeInfo accessor of " + owner->name + (kv.second.size() > 1 ? " (shared with a derived class)" : "") });
        auto vt = I.vtab.find(kv.first); if (vt == I.vtab.end()) continue;
        auto nx = refd.upper_bound(kv.first); uint32_t maxSlots = nx == refd.end() ? 96 : std::min<uint32_t>(96, (*nx - kv.first) / 8);
        for (auto& e : vt->second) {
            if (e.first >= maxSlots) continue;
            if (IsUtilityName(I.nameBy[e.second]) || IsHub(I, e.second) || I.size(e.second) <= 8) continue;      // CFG stubs, thunks, shared helpers
            const char* ks = KnownSlot(e.first); char nm[160];
            snprintf(nm, sizeof nm, "%s_%s", on.c_str(), ks ? ks : ("vfn" + std::to_string(e.first)).c_str());
            out.push_back({ I.fb[e.second], nm, "function", ks ? "med" : "low", "slot " + std::to_string(e.first) + " of the vtable of " + owner->name, "", ClassDepth(by, owner) });
        }
    }
    for (auto& r : out) if (r.cls.empty()) { size_t u = r.name.find('_'); for (auto& c : cls) { std::string n = Ident(c.name); if (r.name.compare(0, n.size() + 1, n + "_") == 0 && (r.cls.empty() || n.size() > Ident(r.cls).size())) r.cls = c.name; } (void)u; }
    auto rank = [](const std::string& c) { return c == "high" ? 0 : c == "med" ? 1 : 2; };      // one name per address: strongest, then shallowest class
    std::stable_sort(out.begin(), out.end(), [&](const NameRec& a, const NameRec& b) { return a.rva != b.rva ? a.rva < b.rva : rank(a.conf) != rank(b.conf) ? rank(a.conf) < rank(b.conf) : a.depth < b.depth; });
    out.erase(std::unique(out.begin(), out.end(), [](const NameRec& a, const NameRec& b) { return a.rva == b.rva; }), out.end());
    return out;
}

} // namespace sdk
