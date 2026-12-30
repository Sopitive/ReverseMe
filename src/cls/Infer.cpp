// cls/Infer.cpp -- the structural inference entry point (docs/CLASSES.md section 4).
#include "cls/InferScan.h"
#include <chrono>

namespace rmcls {

// virtual slots of classes found only by their constructors (no RTTI): slot k belongs to the class unless a base already had it
static void DiscoveredVirtuals(Ctx& c) {
    std::unordered_map<uint32_t, int> holders;
    for (auto& kv : c.cls) if (kv.second.src == "ctor-scan" && !kv.second.vtables.empty()) for (uint32_t f : c.vts[kv.second.vtables[0]].slots) ++holders[f];
    for (auto& kv : c.cls) {
        const ClassRec& r = kv.second; if (r.src != "ctor-scan" || r.vtables.empty()) continue;
        const VtInfo& vi = c.vts[r.vtables[0]];
        for (size_t k = 0; k < vi.slots.size(); ++k) {
            uint32_t f = vi.slots[k]; if (holders[f] > 12) { ++c.st.skippedShared; continue; }
            bool inherited = false;
            for (auto& b : r.bases) { auto bc = c.cls.find(b); if (bc == c.cls.end() || bc->second.vtables.empty()) continue; const VtInfo& bv = c.vts[bc->second.vtables[0]]; if (k < bv.slots.size() && bv.slots[k] == f) inherited = true; }
            if (inherited) continue;
            char ev[96]; snprintf(ev, sizeof ev, "slot %zu of vtable 0x%llX (found by its constructor, no RTTI)", k, (unsigned long long)(c.im.base + vi.rva));
            std::string e2 = ev; Role role = VirtRole(c, f, r.name, false, e2);
            c.add(f, r.name, role, "vtable", r.conf.c_str(), e2, (int)k, vi.rva); if (role == Role::Virtual) ++c.st.virtuals;
        }
    }
}

bool Infer(const std::string& pePath, const FnList& fns, const NameOf& nameOf, const InferOpts& o, InferResult& out, std::string& err) {
    auto t0 = std::chrono::steady_clock::now(); Ctx c; c.opt = o; if (g_minEvidence != 2) c.opt.minEvidence = g_minEvidence; c.nameOf = nameOf; c.fns = fns;
    std::sort(c.fns.begin(), c.fns.end());
    if (!c.im.load(pePath, err)) return false;
    c.H = dc::ClassHier::For(c.im); c.cs = WalkOpen(); if (!c.cs) { err = "capstone init failed"; return false; }
    RttiClasses(c); Discover(c); PassRtti(c);
    std::map<uint32_t, CInfo> ctors; ScanCtors(c, ctors); ResolveCtors(c, ctors); DiscoveredVirtuals(c);
    if (o.methods) { PassObjects(c, ctors); PassMethods(c); PassThis(c);
        std::set<std::string> related; for (auto& kv : c.cls) for (auto& b : kv.second.bases) { related.insert(b); related.insert(kv.first); }
        for (auto& r : o.seedMembers) if (r.kind == Rec::MemberSet && !c.hasClass(r.m.fn)) {
            // a class in a hierarchy: an inherited method is typed with the derived class its callers pass, so the type database's answer is only a guess there
            c.add(r.m.fn, r.m.cls, r.m.role, "this-type", related.count(r.m.cls) ? "low" : r.m.conf.c_str(), r.m.evidence); ++c.st.methods; }
        PassRefine(c); }
    for (auto& kv : c.cls) { Rec r; r.kind = Rec::ClassDef; r.c = kv.second; if (r.c.by.empty()) r.c.by = "infer"; out.recs.push_back(r); }
    for (auto& kv : c.mem) { Rec r; r.kind = Rec::MemberSet; r.m = kv.second; out.recs.push_back(r); }
    WalkClose(c.cs); out.st = c.st; out.st.secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return true;
}

}  // namespace rmcls
