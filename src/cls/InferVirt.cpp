// cls/InferVirt.cpp -- virtual slots of every vtable -> members; thunks and scalar-deleting destructors.
#include "cls/InferCtx.h"

namespace rmcls {

struct Intro { size_t ci; size_t vi; size_t slot; uint32_t fn; bool ovr; };

static std::string Fmt(const char* f, uint64_t a, uint64_t b = 0) { char x[160]; snprintf(x, sizeof x, f, (unsigned long long)a, (unsigned long long)b); return x; }

// What a function held in a vtable is: a this-adjusting thunk (secondary vtable), a scalar / vector deleting destructor (and the destructor it calls),
// or a plain virtual. Adds the destructor as a member of `cls` when the deleting destructor calls it (unless it has the body inlined).
Role VirtRole(Ctx& c, uint32_t f, const std::string& cls, bool secondary, std::string& ev) {
    const FnScan& s = c.scan(f);
    if (secondary && s.adjThunk && s.tail) { ++c.st.thunks; ev += Fmt("; this-adjusting thunk (%+lld) to 0x%llX", (uint64_t)s.adjust, c.im.base + s.tail); return Role::Thunk; }
    if (s.delFlag && s.insns <= 0x40 && s.end - s.fn <= 0x100) {
        ++c.st.delDtors;
        bool inl = false; for (auto& e : s.stores) if (e.isThis) { auto it = c.vts.find(e.vt); if (it != c.vts.end() && it->second.cls == cls) inl = true; }
        // the this-calls are the destructors it runs, then `operator delete(this)` last: exactly one call before the delete (at delta 0) is THE destructor; none or
        // several means the body is inlined (a class with a trivial or multi-base destructor), and the delta-0 callee would be a base's destructor
        std::vector<const CallEv*> tc; for (auto& ce : s.calls) if (ce.thisArg) tc.push_back(&ce);
        if (!tc.empty()) tc.pop_back();
        if (inl || tc.size() != 1 || tc[0]->delta != 0) ev += "; the destructor body is inlined";
        else { uint32_t d = c.unwrap(tc[0]->target);
            if (c.isStart(d) && d != f) { c.add(d, cls, Role::Dtor, "vtable", "med", Fmt("called by deleting destructor 0x%llX", c.im.base + f)); c.dtorOf[d].insert(cls); ++c.st.dtors; } }
        return Role::DeletingDtor;
    }
    return Role::Virtual;
}

void PassRtti(Ctx& c) {
    const auto& H = *c.H;
    std::vector<Intro> intro; std::unordered_map<uint32_t, int> holders;
    for (size_t ci = 0; ci < H.cls.size(); ++ci) {
        const dc::HClass& hc = H.cls[ci];
        for (size_t vi = 0; vi < hc.vts.size(); ++vi) {
            const dc::HVt& v = hc.vts[vi]; const dc::HVt* bv = nullptr;
            for (auto& b : hc.bases) if (b.pdisp == -1 && b.mdisp == v.offset && b.cls >= 0) { for (auto& w : H.cls[b.cls].vts) if (w.offset == 0) { bv = &w; break; } break; }
            for (size_t k = 0; k < v.fns.size(); ++k) {
                uint32_t f = v.fns[k]; if (bv && k < bv->fns.size() && bv->fns[k] == f) continue;     // inherited unchanged
                bool ovr = bv && k < bv->fns.size();
                if (H.isPure(c.im, f)) continue;
                intro.push_back({ ci, vi, k, f, ovr }); ++holders[f];
            }
        }
    }
    for (const Intro& n : intro) {
        const dc::HClass& hc = H.cls[n.ci]; const dc::HVt& v = hc.vts[n.vi]; int hold = holders[n.fn];
        if (hold > 12) { ++c.st.skippedShared; continue; }
        std::string ev = Fmt("vtable 0x%llX slot %llu", c.im.base + v.rva, n.slot) + " (RTTI)";
        ev += n.ovr ? "; overrides the base slot" : "; new slot (not in the base)";
        if (hold > 1) ev += Fmt("; shared by %llu vtables", hold);
        Role role = VirtRole(c, n.fn, hc.name, v.offset != 0, ev);
        if (role == Role::Virtual) ++c.st.virtuals;
        c.add(n.fn, hc.name, role, "rtti", hold > 1 ? "med" : "high", ev, (int)n.slot, v.rva);
    }
}

}  // namespace rmcls
