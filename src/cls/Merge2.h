#pragma once
#include "cls/Merge.h"

namespace rmcls {

// `recs` in file order; the analysis cache's lines first, then the store's (so an applied record outranks the cache's).
inline Db Build(const std::vector<Rec>& recs) {
    Layer U, A; std::set<std::string> userDeleted; std::set<std::pair<uint32_t, std::string>> rej;
    for (const Rec& r : recs) {
        bool au = IsAutoBy(r.kind <= Rec::ClassRename ? r.c.by : r.m.by); Layer& L = au ? A : U;
        switch (r.kind) {
        case Rec::ClassDef: { ClassRec& d = L.cls[r.c.name]; if (d.name.empty()) d.name = r.c.name; Overlay(d, r.c); if (!au) { d.user = true; userDeleted.erase(r.c.name); } break; }
        case Rec::ClassDel: if (au) A.cls.erase(r.c.name);
            else { U.cls.erase(r.c.name); userDeleted.insert(r.c.name); for (auto it = U.mem.begin(); it != U.mem.end();) { if (it->first.second == r.c.name) it = U.mem.erase(it); else ++it; } } break;
        case Rec::ClassRename: if (!au) {
            if (!U.cls.count(r.c.name) && A.cls.count(r.c.name)) { U.cls[r.c.name] = A.cls[r.c.name]; U.cls[r.c.name].user = true; }
            Rename(U, r.c.name, r.to); Rename(A, r.c.name, r.to); userDeleted.insert(r.c.name); userDeleted.erase(r.to); } break;
        case Rec::MemberSet: { Member m = r.m; m.user = !au; auto k = std::make_pair(m.fn, m.cls); auto o = L.mem.find(k); if (au && o != L.mem.end()) Combine(o->second, m); else L.mem[k] = m; break; }
        case Rec::MemberUnset:
            for (auto it = L.mem.begin(); it != L.mem.end();) { if (it->first.first == r.m.fn && (r.m.cls.empty() || it->first.second == r.m.cls)) it = L.mem.erase(it); else ++it; }
            if (!au && !r.forget) rej.insert({ r.m.fn, r.m.cls }); break;
        case Rec::MemberReject: rej.insert({ r.m.fn, r.m.cls }); break;
        }
    }
    Db db; db.rejects = rej;
    for (auto& kv : A.cls) if (!userDeleted.count(kv.first)) db.classes[kv.first] = kv.second;
    for (auto& kv : U.cls) { ClassRec& d = db.classes[kv.first]; if (d.name.empty()) d.name = kv.first; Overlay(d, kv.second); d.user = true; ++db.userClasses; }
    std::map<uint32_t, std::set<std::string>> userCls;      // fn -> classes the user put it in
    for (auto& kv : U.mem) userCls[kv.first.first].insert(kv.first.second);
    auto hidden = [&](uint32_t fn, const std::string& c) { return rej.count({ fn, c }) || rej.count({ fn, std::string() }); };
    for (auto& kv : U.mem) {
        Member m = kv.second; auto a = A.mem.find(kv.first);
        if (a != A.mem.end()) { if (m.role == Role::Unknown) { m.role = a->second.role; if (m.slot < 0) m.slot = a->second.slot; if (!m.vt) m.vt = a->second.vt; }
                                if (m.evidence.empty()) m.evidence = a->second.evidence; }
        if (m.role == Role::Unknown) m.role = Role::Method;
        if (m.conf.empty()) m.conf = "high";
        m.user = true; db.members.push_back(m); ++db.userMembers;
    }
    for (auto& kv : A.mem) {
        if (U.mem.count(kv.first) || hidden(kv.first.first, kv.first.second) || userDeleted.count(kv.first.second)) continue;
        Member m = kv.second; m.user = false; auto uc = userCls.find(m.fn);
        m.shadowed = uc != userCls.end(); db.members.push_back(m); ++db.autoMembers;
    }
    std::stable_sort(db.members.begin(), db.members.end(), [](const Member& a, const Member& b) {
        if (a.fn != b.fn) return a.fn < b.fn;
        if (a.shadowed != b.shadowed) return !a.shadowed;
        if (a.user != b.user) return a.user;
        if (ConfRank(a.conf) != ConfRank(b.conf)) return ConfRank(a.conf) > ConfRank(b.conf);
        return SrcRank(a.src) > SrcRank(b.src); });
    for (size_t i = 0; i < db.members.size(); ++i) {
        db.byFn[db.members[i].fn].push_back(i); db.byClass[db.members[i].cls].push_back(i);
        if (!db.classes.count(db.members[i].cls)) { ClassRec c; c.name = db.members[i].cls; c.src = db.members[i].src; c.conf = db.members[i].conf; c.user = db.members[i].user; db.classes[c.name] = c; }
    }
    for (auto& kv : db.classes) for (auto& b : kv.second.bases) db.derived[b].push_back(kv.first);
    return db;
}

}  // namespace rmcls
