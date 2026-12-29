// cls/InferScan.cpp -- stage 1 of the constructor scan: who stores a vtable where.
#include "cls/InferScan.h"

namespace rmcls {

static std::string Name(Ctx& c, uint32_t vt) {
    VtInfo& vi = c.vts[vt]; if (!vi.cls.empty()) return vi.cls;
    char b[40]; snprintf(b, sizeof b, "cls_%X", vt); vi.cls = b; return vi.cls;
}

// slots of a vtable found only by its use: consecutive pointers to function starts
static void ReadSlots(Ctx& c, VtInfo& vi) {
    for (uint32_t k = 0; k < 256; ++k) {
        if (k && c.vtSet.count(vi.rva + 8 * k)) break;                         // the next vtable begins
        uint32_t r = c.im.vaToRva(c.im.u64(vi.rva + 8 * k)); if (r == 0xFFFFFFFFu || !c.isStart(r)) break;
        vi.slots.push_back(r); }
}

void ScanCtors(Ctx& c, std::map<uint32_t, CInfo>& ctors) {
    std::set<uint32_t> todo; for (auto& s : c.sites) { uint32_t f = c.rangeOf(s.first).first; if (f) todo.insert(f); }
    for (uint32_t f : todo) {
        const FnScan& S = c.scan(f); if (!S.ok || S.stores.empty()) continue;
        std::vector<const StoreEv*> at0; bool anyThis = false;
        for (auto& e : S.stores) {
            if (e.isThis) { anyThis = true; if (e.base + e.disp == 0) at0.push_back(&e); continue; }
            // not through `this`: an object built inline (operator new result, a stack object, a member of another object)
            auto it = c.vts.find(e.vt); bool known = it != c.vts.end() && it->second.rtti >= 0 && it->second.off == 0 && e.disp == 0;
            if (!known) continue;
            const std::string& K = it->second.cls;
            bool stack = e.reg == 4 || e.reg == 5;
            c.add(f, K, Role::Ctor, "ctor-scan", "low", std::string("inlined: vtable stored at +0x0 of an object ") + (stack ? "on the stack" : "this function allocates or receives"));
            ++c.st.inlined;
        }
        (void)anyThis;
        if (at0.empty()) continue;
        const StoreEv& last = *at0.back(); VtInfo& vi = c.vts[last.vt];
        if (vi.rtti < 0) { vi.rva = last.vt; vi.discovered = true; if (vi.slots.empty()) ReadSlots(c, vi); if (vi.slots.empty()) { c.vts.erase(last.vt); continue; } }
        CInfo ci; ci.fn = f; ci.vt = last.vt; ci.site = last.site; ci.cls = Name(c, last.vt); ci.rtti = vi.rtti >= 0;
        for (size_t i = 0; i + 1 < at0.size(); ++i) { auto it = c.vts.find(at0[i]->vt); if (it == c.vts.end()) continue; std::string n = Name(c, at0[i]->vt); if (n != ci.cls) ci.inlBases.push_back(n); }
        ctors[f] = ci;
    }
}

}  // namespace rmcls
