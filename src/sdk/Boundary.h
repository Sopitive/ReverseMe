#pragma once
// sdk/Boundary.h -- where the SDK meets the program: the functions the game calls INTO the SDK
// (entry points) and the functions the SDK calls OUT to (callbacks / host services), plus a class-
// field attribution that says which reflected structure a member function works on.
#include "Reflect.h"
#include "Seeds.h"
#include "Detect.h"

namespace sdk {

struct Entry { uint32_t fn = 0; std::vector<uint32_t> callers; };          // function numbers
struct Boundary {
    std::vector<Entry> entries;                  // member functions with at least one non-member direct caller
    std::vector<Entry> callbacks;                // non-member functions that members call (callers = member functions)
    size_t members = 0, internalEdges = 0, inEdges = 0, outEdges = 0;
};

inline Boundary ComputeBoundary(const Input& I, const std::vector<uint8_t>& isMem) {
    Boundary B; std::map<uint32_t, Entry> cb;
    for (size_t f = 0; f < I.n(); ++f) {
        if (isMem[f]) {
            ++B.members; Entry e; e.fn = (uint32_t)f;
            for (uint32_t c : I.in[f]) { if (isMem[c]) ++B.internalEdges; else { e.callers.push_back(c); ++B.inEdges; } }
            if (!e.callers.empty()) B.entries.push_back(e);
            for (uint32_t t : I.out[f]) if (!isMem[t]) { Entry& x = cb[t]; x.fn = t; x.callers.push_back((uint32_t)f); ++B.outEdges; }
        }
    }
    for (auto& kv : cb) B.callbacks.push_back(kv.second);
    auto bySize = [](const Entry& a, const Entry& b) { return a.callers.size() > b.callers.size(); };
    std::stable_sort(B.entries.begin(), B.entries.end(), bySize); std::stable_sort(B.callbacks.begin(), B.callbacks.end(), bySize);
    return B;
}

// A member function "works on" class C when it touches several of C's field offsets that no other
// reflected class of similar size shares. Returns, per function number, the best (class index, hits).
struct FieldHit { int cls = -1; int hits = 0, of = 0; };
inline std::vector<FieldHit> AttributeFields(const Input& I, const std::vector<HkClass>& cls, const std::vector<uint8_t>& isMem) {
    std::vector<FieldHit> best(I.n());
    std::map<uint16_t, int> users;                                         // offset -> number of classes with a field there
    std::vector<std::vector<uint16_t>> offs(cls.size());
    for (size_t c = 0; c < cls.size(); ++c) { std::set<uint16_t> s; for (auto& m : cls[c].mem) if (m.offset >= 0x20 && m.offset < 0x2000) s.insert(m.offset);
        offs[c].assign(s.begin(), s.end()); for (auto o : s) ++users[o]; }
    for (size_t f = 0; f < I.n(); ++f) {
        if (!isMem[f] || I.disp[f].empty()) continue;
        for (size_t c = 0; c < cls.size(); ++c) {
            if (cls[c].mem.size() < 6) continue; int hits = 0, uniq = 0;
            for (uint16_t o : offs[c]) if (std::binary_search(I.disp[f].begin(), I.disp[f].end(), o)) { ++hits; if (users[o] <= 3) ++uniq; }
            if (uniq >= 3 && uniq * 2 >= (int)offs[c].size() / 4 && hits > best[f].hits) best[f] = { (int)c, hits, (int)offs[c].size() };
        }
    }
    return best;
}

// "Composition drivers": a function that loads pointer member M of class O (a field offset few classes share)
// and then calls virtuals of the class C that M points to. In Havok: hkpWorld.simulation -> hkpSimulation, so the
// functions found here are the world-level step / integrate / collide entry points.
struct Driver { size_t fn = 0; std::string outer, member, inner; std::vector<unsigned> slots; bool viaOrchestrator = false; };
// A vtable slot function that itself calls two or more OTHER slots of its own vtable: the class's driver (step / update).
struct Orchestrator { std::string cls; unsigned slot = 0; size_t fn = 0; std::vector<unsigned> calls; };
inline std::vector<Orchestrator> FindOrchestrators(const Input& I, const std::vector<HkClass>& cls) {
    std::vector<Orchestrator> out;
    std::set<uint32_t> seenVt; std::set<size_t> seenFn;
    for (auto& c : cls) { if (!c.vtable || !seenVt.insert(c.vtable).second) continue; auto vt = I.vtab.find(c.vtable); if (vt == I.vtab.end()) continue;
        std::set<unsigned> slots; for (auto& e : vt->second) if (e.first >= 3 && e.first < 40) slots.insert(e.first);
        for (auto& e : vt->second) { if (e.first < 3 || e.first >= 40) continue; Orchestrator o; o.cls = c.name; o.slot = e.first; o.fn = e.second;
            for (uint16_t v : I.vslot[e.second]) if (v % 8 == 0 && v / 8 != e.first && slots.count(v / 8)) o.calls.push_back(v / 8);
            std::sort(o.calls.begin(), o.calls.end()); o.calls.erase(std::unique(o.calls.begin(), o.calls.end()), o.calls.end());
            if (o.calls.size() >= 2 && seenFn.insert(o.fn).second) out.push_back(o); } }
    return out;
}
inline std::vector<Driver> FindDrivers(const Input& I, const std::vector<HkClass>& cls, const std::vector<uint8_t>& isMem) {
    std::vector<Driver> out; std::map<uint32_t, const HkClass*> byObj; auto orch = FindOrchestrators(I, cls); for (auto& c : cls) if (c.obj) byObj[c.obj] = &c;
    for (auto& o : cls) for (auto& m : o.mem) {
        if (o.mem.size() < 8) continue;                                   // tiny classes make every offset look like a link
        if (m.type != 20 || m.offset < 0x8 || m.offset >= 0x2000) continue;
        auto ti = byObj.find(m.cls); if (ti == byObj.end() || !ti->second->vtable) continue;
        const HkClass* in = ti->second; auto vt = I.vtab.find(in->vtable); if (vt == I.vtab.end()) continue;
        std::set<unsigned> slots; for (auto& e : vt->second) if (e.first >= 3 && e.first < 40 && !IsUtilityName(I.nameBy[e.second]) && I.size(e.second) > 8) slots.insert(e.first);
        for (size_t f = 0; f < I.n(); ++f) {
            if (!isMem[f] || !std::binary_search(I.disp[f].begin(), I.disp[f].end(), m.offset)) continue;
            Driver d; d.fn = f; d.outer = o.name; d.member = m.name; d.inner = in->name;
            for (uint16_t v : I.vslot[f]) if (v % 8 == 0 && slots.count(v / 8)) d.slots.push_back(v / 8);
            std::sort(d.slots.begin(), d.slots.end()); d.slots.erase(std::unique(d.slots.begin(), d.slots.end()), d.slots.end());
            for (auto& oc : orch) if (oc.cls == in->name) for (unsigned sl : d.slots) if (sl == oc.slot) d.viaOrchestrator = true;
            if (!d.slots.empty()) out.push_back(d);
        }
    }
    std::stable_sort(out.begin(), out.end(), [&](const Driver& a, const Driver& b) { return a.viaOrchestrator != b.viaOrchestrator ? a.viaOrchestrator : a.slots.size() != b.slots.size() ? a.slots.size() > b.slots.size() : I.in[a.fn].size() > I.in[b.fn].size(); });
    return out;
}

} // namespace sdk
