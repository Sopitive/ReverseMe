// cls/InferCtor.cpp -- stage 2: ctor vs dtor, base-constructor chains, classes found only by their constructors.
#include "cls/InferScan.h"

namespace rmcls {

static std::string H(uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }

void ResolveCtors(Ctx& c, std::map<uint32_t, CInfo>& ctors) {
    std::set<uint32_t> dtors;
    for (auto& kv : ctors) {
        auto d = c.dtorOf.find(kv.first); if (d == c.dtorOf.end() || d->second.empty()) continue;
        // a deleting destructor calls it: it is that class's destructor -- even when the vtable it stores is a BASE's (a destructor resets the
        // vptr to the base class before running the base's destructor), in which case the class is the one that called it, not the one stored
        if (!d->second.count(kv.second.cls)) { const std::string& k = *d->second.begin(); kv.second.cls = k; auto vi = c.cls.find(k); kv.second.rtti = vi != c.cls.end() && vi->second.fromRtti; }
        kv.second.role = Role::Dtor; dtors.insert(kv.first);
    }
    for (int pass = 0; pass < 3; ++pass) {
        bool changed = false;
        for (auto& kv : ctors) {
            CInfo& ci = kv.second; if (ci.role == Role::Dtor) continue;
            const FnScan& S = c.scan(ci.fn);
            for (auto& ce : S.calls) if (ce.site > ci.site && ce.thisArg && ce.delta == 0 && dtors.count(c.unwrap(ce.target))) { ci.role = Role::Dtor; dtors.insert(ci.fn); changed = true; break; }
        }
        if (!changed) break;
    }
    std::map<std::string, size_t> perVt;
    for (auto& kv : ctors) ++perVt[kv.second.cls];
    for (auto& kv : ctors) {                      // base chains (classes without RTTI) and the member records
        CInfo& ci = kv.second; ClassRec* cr = nullptr; auto it = c.cls.find(ci.cls); if (it != c.cls.end()) cr = &it->second;
        bool rtti = ci.rtti; const FnScan& S = c.scan(ci.fn);
        if (!rtti) {
            if (!cr) { ClassRec r; r.name = ci.cls; r.src = "ctor-scan"; r.by = "infer"; r.vtables = { ci.vt }; c.cls[r.name] = r; cr = &c.cls[r.name]; ++c.st.discovered; }
            std::vector<std::string> bs = ci.inlBases;
            for (auto& ce : S.calls) { if (ce.site >= ci.site || !ce.thisArg || ce.delta != 0) continue;
                auto b = ctors.find(c.unwrap(ce.target)); if (b != ctors.end() && b->second.cls != ci.cls && b->second.role == Role::Ctor) bs.push_back(b->second.cls); }
            for (auto& b : bs) if (ci.role == Role::Ctor && std::find(cr->bases.begin(), cr->bases.end(), b) == cr->bases.end() && !Related(c, b, ci.cls)) { cr->bases.push_back(b); cr->basesSet = true; ++c.st.bases; }
        }
        if (c.mem.count({ ci.fn, ci.cls })) { Role r0 = c.mem[{ ci.fn, ci.cls }].role; if (r0 == Role::DeletingDtor || r0 == Role::Virtual || r0 == Role::Thunk) continue; }
        bool trivial = S.insns <= 6; const char* conf = rtti ? "high" : (perVt[ci.cls] >= 2 || c.vts[ci.vt].slots.size() >= 3 ? "med" : "low");
        std::string ev = "stores vtable " + H(c.im.base + ci.vt) + " at [this+0]" + (trivial ? " (trivial)" : "");
        if (!ci.inlBases.empty()) ev += "; first stores the vtable of base " + ci.inlBases.front();
        c.add(ci.fn, ci.cls, ci.role, "ctor-scan", conf, ev, -1, ci.vt);
        if (ci.role == Role::Dtor) ++c.st.dtors; else ++c.st.ctors;
    }
    for (auto& cr : c.cls) if (cr.second.src == "ctor-scan" && !cr.second.vtables.empty()) {       // discovered classes: confidence from the evidence
        size_t n = perVt[cr.first]; cr.second.conf = (n >= 2 || c.vts[cr.second.vtables[0]].slots.size() >= 3) ? "med" : "low"; }
}

}  // namespace rmcls
