#pragma once
// cls/VerbShow.h -- `class <module> <Class> --methods|--ctors|--dtors|--tree|--layout`: lookup and the member table.
#include "cls/VerbRun.h"

namespace clsv {

inline const ClassRec* FindClass(const Db& db, const Tgt& t, const std::string& q, std::vector<std::string>* near = nullptr) {
    auto it = db.classes.find(q); if (it != db.classes.end()) return &it->second;
    std::string l = rmnames::Lower(q);
    for (auto& kv : db.classes) if (rmnames::Lower(kv.first) == l) return &kv.second;
    uint32_t r = 0; std::string err;
    try { if (rmnames::Resolve(*t.P, q, r, err)) for (auto& kv : db.classes) for (uint32_t v : kv.second.vtables) if (v == r) return &kv.second; } catch (...) {}
    std::vector<const ClassRec*> sub;
    for (auto& kv : db.classes) if (rmnames::Lower(kv.first).find(l) != std::string::npos) sub.push_back(&kv.second);
    if (sub.size() == 1) return sub[0];
    if (near) for (size_t i = 0; i < sub.size() && i < 10; ++i) near->push_back(sub[i]->name);
    return nullptr;
}

// members in the order a person reads them: ctors, dtors, deleting dtors, virtuals by slot, the rest by address
inline std::vector<const Member*> Ordered(const Db& db, const std::string& cls, bool all) {
    auto v = db.of(cls, all);
    auto rank = [](const Member* m) { switch (m->role) { case Role::Ctor: return 0; case Role::Dtor: return 1; case Role::DeletingDtor: return 2; case Role::Virtual: return 3; case Role::Thunk: return 4; default: return 5; } };
    std::stable_sort(v.begin(), v.end(), [&](const Member* a, const Member* b) {
        if (rank(a) != rank(b)) return rank(a) < rank(b);
        if (ConfRank(a->conf) != ConfRank(b->conf) && rank(a) <= 1) return ConfRank(a->conf) > ConfRank(b->conf);
        if (a->slot != b->slot) return a->slot < b->slot; return a->fn < b->fn; });
    return v;
}
// virtual slot k of an ancestor: does a base class already have it (an override) or is it new?
inline const char* OverrideMark(const Db& db, const ClassRec& c, const Member& m) {
    if (m.slot < 0 || (m.role != Role::Virtual && m.role != Role::DeletingDtor)) return "";
    if (m.evidence.find("overrides the base slot") != std::string::npos) return "override";
    if (m.evidence.find("new slot (not in the base)") != std::string::npos) return "new";
    std::vector<std::string> w = c.bases; std::set<std::string> seen;
    while (!w.empty()) { std::string b = w.back(); w.pop_back(); if (!seen.insert(b).second) continue;
        for (const Member* x : db.of(b)) if (x->slot == m.slot && (x->role == Role::Virtual || x->role == Role::DeletingDtor) && x->fn != m.fn) return "override";
        auto ci = db.classes.find(b); if (ci != db.classes.end()) for (auto& bb : ci->second.bases) w.push_back(bb); }
    return "new";
}

inline void MemberJson(std::ostringstream& o, Tgt& t, const Db& db, const ClassRec& c, const Member& m) {
    o << "{\"fn\":\"" << Hex(m.fn) << "\",\"va\":\"" << Hex(t.base + m.fn) << "\",\"name\":\"" << annot::Esc(Display(t, m.fn)) << "\",\"size\":" << SizeOf(t, m.fn)
      << ",\"role\":\"" << RoleName(m.role) << "\",\"slot\":" << m.slot << ",\"vtable\":\"" << (m.vt ? Hex(m.vt) : "") << "\",\"source\":\"" << (m.user ? "user" : annot::Esc(m.src)) << "\",\"confidence\":\""
      << annot::Esc(m.conf) << "\",\"by\":\"" << annot::Esc(m.by) << "\",\"user\":" << (m.user ? "true" : "false") << ",\"shadowed\":" << (m.shadowed ? "true" : "false")
      << ",\"override\":\"" << OverrideMark(db, c, m) << "\",\"evidence\":\"" << annot::Esc(m.evidence) << "\"}";
}
inline void MemberRow(Tgt& t, const Db& db, const ClassRec& c, const Member& m) {
    std::string role = RoleName(m.role); const char* om = OverrideMark(db, c, m); uint32_t sz = SizeOf(t, m.fn);
    std::string src = m.user ? "user" : m.src; if (!m.conf.empty()) src += "/" + m.conf;
    printf("  %-13s %-5s %-12s %5u  %-46s %s%s%s\n", role.c_str(), m.slot >= 0 ? std::to_string(m.slot).c_str() : "", Hex(t.base + m.fn).c_str(), sz,
           Display(t, m.fn).c_str(), src.c_str(), *om ? ("  " + std::string(om)).c_str() : "", m.shadowed ? "  (overridden by a user assignment)" : "");
}

}  // namespace clsv
