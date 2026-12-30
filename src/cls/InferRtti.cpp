// cls/InferRtti.cpp -- Ctx::add and the RTTI pass: classes, bases, vtables, virtual slots, thunks, deleting destructors.
#include "cls/InferCtx.h"

namespace rmcls {

void Ctx::add(uint32_t fn, const std::string& c, Role role, const char* src, const char* conf, const std::string& ev, int slot, uint32_t vt) {
    auto key = std::make_pair(fn, c); auto it = mem.find(key);
    if (it == mem.end()) {
        Member m; m.fn = fn; m.cls = c; m.role = role; m.slot = slot; m.vt = vt; m.src = src; m.conf = conf; m.by = "infer"; m.evidence = ev; mem[key] = m; return; }
    Member& m = it->second;
    if (RoleSpec(role) > RoleSpec(m.role)) { m.role = role; if (slot >= 0) m.slot = slot; if (vt) m.vt = vt; }
    else if (m.role == role) { if (m.slot < 0 && slot >= 0) m.slot = slot; if (!m.vt && vt) m.vt = vt; }
    if (ConfRank(conf) > ConfRank(m.conf)) m.conf = conf;
    if (SrcRank(src) > SrcRank(m.src)) m.src = src;
    if (!ev.empty() && m.evidence.find(ev) == std::string::npos) m.evidence += (m.evidence.empty() ? "" : "; ") + ev;
}

bool Related(const Ctx& c, const std::string& a, const std::string& b) {
    auto up = [&](const std::string& x, const std::string& y) {
        std::set<std::string> seen; std::vector<std::string> w{ x };
        while (!w.empty()) { std::string n = w.back(); w.pop_back(); if (n == y) return true; if (!seen.insert(n).second) continue;
            auto it = c.cls.find(n); if (it != c.cls.end()) for (auto& bb : it->second.bases) w.push_back(bb); }
        return false; };
    return up(a, b) || up(b, a);
}

void RttiClasses(Ctx& c) {
    const auto& H = *c.H;
    for (size_t ci = 0; ci < H.cls.size(); ++ci) {
        const dc::HClass& hc = H.cls[ci]; ClassRec r; r.name = hc.name; r.src = "rtti"; r.conf = "high"; r.by = "infer"; r.fromRtti = true;
        r.basesSet = true; for (auto& b : hc.bases) if (b.direct && b.cls >= 0) r.bases.push_back(H.cls[b.cls].name);
        for (auto& v : hc.vts) r.vtables.push_back(v.rva);
        if (r.vtables.empty()) { /* a base never emitted a vtable for: still a class */ }
        r.kind = hc.decorated.compare(0, 4, ".?AU") == 0 ? "struct" : "class";
        for (auto& v : hc.vts) { VtInfo vi; vi.rva = v.rva; vi.off = v.offset; vi.rtti = (int)ci; vi.cls = hc.name; vi.slots = v.fns; c.vts[v.rva] = vi; c.vtSet.insert(v.rva); }
        c.cls[r.name] = r; ++c.st.rttiClasses;
    }
}

}  // namespace rmcls
