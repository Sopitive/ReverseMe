#pragma once
// cls/Merge.h -- records (cache + store, in order) -> the merged class database. User beats auto, always.
#include "cls/StoreIo.h"
#include <algorithm>

namespace rmcls {

inline int SrcRank(const std::string& s) {
    static const char* k[] = { "user", "import", "rtti", "vtable", "ctor-scan", "devirt", "this-type", "sdk", "template", "call", "name", "prefix" };
    for (int i = 0; i < 12; ++i) if (s == k[i]) return 12 - i; return 0;
}

inline int RoleSpec(Role r) {
    switch (r) { case Role::Ctor: case Role::Dtor: case Role::DeletingDtor: return 6; case Role::Virtual: return 5; case Role::Operator: case Role::Static: return 4;
                 case Role::Thunk: return 3; case Role::Method: return 2; default: return 0; }
}
// Two automatic records for one (function, class): keep the more specific role, the higher confidence, the better source, every evidence.
inline void Combine(Member& m, const Member& n) {
    if (RoleSpec(n.role) > RoleSpec(m.role)) { m.role = n.role; if (n.slot >= 0) m.slot = n.slot; if (n.vt) m.vt = n.vt; }
    else if (m.role == n.role) { if (m.slot < 0 && n.slot >= 0) m.slot = n.slot; if (!m.vt && n.vt) m.vt = n.vt; }
    if (ConfRank(n.conf) > ConfRank(m.conf)) m.conf = n.conf;
    if (SrcRank(n.src) > SrcRank(m.src)) m.src = n.src;
    if (!n.evidence.empty() && m.evidence.find(n.evidence) == std::string::npos) m.evidence += (m.evidence.empty() ? "" : "; ") + n.evidence;
}

struct Db {
    std::map<std::string, ClassRec> classes;
    std::vector<Member> members;                              // merged; per function ordered primary-first
    std::map<uint32_t, std::vector<size_t>> byFn;
    std::map<std::string, std::vector<size_t>> byClass;
    std::map<std::string, std::vector<std::string>> derived;  // direct derived classes
    size_t userMembers = 0, autoMembers = 0, userClasses = 0;
    std::set<std::pair<uint32_t, std::string>> rejects;       // (fn, class) the user turned down; class "" = every guess for fn
    bool rejected(uint32_t fn, const std::string& c) const { return rejects.count({ fn, c }) || rejects.count({ fn, std::string() }); }

    const Member* primary(uint32_t fn) const {
        auto it = byFn.find(fn); if (it == byFn.end()) return nullptr;
        for (size_t i : it->second) if (!members[i].shadowed) return &members[i];
        return nullptr;
    }
    // members of `cls`; shadowed (overridden) auto guesses only with `all`
    std::vector<const Member*> of(const std::string& cls, bool all = false) const {
        std::vector<const Member*> v; auto it = byClass.find(cls); if (it == byClass.end()) return v;
        for (size_t i : it->second) if (all || !members[i].shadowed) v.push_back(&members[i]);
        return v;
    }
};

struct Layer { std::map<std::string, ClassRec> cls; std::map<std::pair<uint32_t, std::string>, Member> mem; };

inline void Overlay(ClassRec& d, const ClassRec& s) {
    if (s.basesSet) { d.bases = s.bases; d.basesSet = true; }
    if (!s.vtables.empty()) d.vtables = s.vtables;
    if (s.size) d.size = s.size;
    if (!s.kind.empty()) d.kind = s.kind;
    for (auto p : { &ClassRec::src, &ClassRec::conf, &ClassRec::by, &ClassRec::note, &ClassRec::ts }) if (!(s.*p).empty()) d.*p = s.*p;
}

inline void Rename(Layer& L, const std::string& from, const std::string& to) {
    auto it = L.cls.find(from); if (it != L.cls.end()) { ClassRec c = it->second; c.name = to; L.cls.erase(it); L.cls[to] = c; }
    for (auto& kv : L.cls) for (auto& b : kv.second.bases) if (b == from) b = to;
    std::vector<std::pair<std::pair<uint32_t, std::string>, Member>> mv;
    for (auto it2 = L.mem.begin(); it2 != L.mem.end();) {
        if (it2->first.second == from) { Member m = it2->second; m.cls = to; mv.push_back({ { m.fn, to }, m }); it2 = L.mem.erase(it2); } else ++it2; }
    for (auto& p : mv) L.mem[p.first] = p.second;
}

}  // namespace rmcls
