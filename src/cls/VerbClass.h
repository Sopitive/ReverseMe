#pragma once
// cls/VerbClass.h -- `class <module> <Class> [--methods|--ctors|--dtors|--tree|--layout|--all] [--json]` (the association view).
#include "cls/VerbShow.h"
#include "cls/VerbTree.h"
#include "cls/VerbLayout.h"

namespace clsv {

struct ShowOpts { bool methods = false, ctors = false, dtors = false, tree = false, layout = false, all = false, json = false, noInfer = false; std::string dll; };

inline bool WantsShow(const ShowOpts& o) { return o.methods || o.ctors || o.dtors || o.tree || o.layout; }

inline void Summary(Tgt& t, const Db& db, const ClassRec& c) {
    ClassCounts n = Count(db, c.name);
    printf("%s %s", c.kind.c_str(), c.name.c_str()); for (size_t i = 0; i < c.bases.size(); ++i) printf("%s%s", i ? ", " : " : ", c.bases[i].c_str());
    printf("   [%s%s%s]\n", c.user ? "user" : (c.src.empty() ? "auto" : c.src.c_str()), c.conf.empty() ? "" : "/", c.conf.c_str());
    if (!c.vtables.empty()) { printf("  vtable"); for (size_t i = 0; i < c.vtables.size() && i < 4; ++i) printf(" %s", Hex(t.base + c.vtables[i]).c_str()); if (c.vtables.size() > 4) printf(" ... +%zu", c.vtables.size() - 4); printf("\n"); }
    if (c.size) printf("  size %s\n", Hex(c.size).c_str());
    auto d = db.derived.find(c.name); if (d != db.derived.end() && !d->second.empty()) { printf("  derived (%zu):", d->second.size()); size_t k = 0; for (auto& x : d->second) { if (k++ >= 10) { printf(" ..."); break; } printf(" %s", x.c_str()); } printf("\n"); }
    printf("  %zu member(s): %zu virtual, %zu ctor, %zu dtor\n", n.methods, n.virt, n.ctors, n.dtors);
}

inline int ShowClass(Tgt& t, const Db& db, const ClassRec& c, const ShowOpts& o) {
    auto all = Ordered(db, c.name, o.all); ClassCounts n = Count(db, c.name);
    std::vector<const Member*> ctors, dtors; for (auto* m : all) { if (m->role == Role::Ctor) ctors.push_back(m); if (m->role == Role::Dtor || m->role == Role::DeletingDtor) dtors.push_back(m); }
    if (o.json) {
        std::ostringstream j; j << "{\"module\":\"" << annot::Esc(t.module) << "\",\"name\":\"" << annot::Esc(c.name) << "\",\"kind\":\"" << c.kind << "\",\"source\":\"" << (c.user ? "user" : annot::Esc(c.src))
            << "\",\"confidence\":\"" << c.conf << "\",\"user\":" << (c.user ? "true" : "false") << ",\"rtti\":" << ((c.src == "rtti" || c.fromRtti) ? "true" : "false") << ",\"size\":" << c.size << ",\"bases\":[";
        for (size_t i = 0; i < c.bases.size(); ++i) j << (i ? "," : "") << "\"" << annot::Esc(c.bases[i]) << "\"";
        j << "],\"derived\":["; auto d = db.derived.find(c.name); if (d != db.derived.end()) for (size_t i = 0; i < d->second.size(); ++i) j << (i ? "," : "") << "\"" << annot::Esc(d->second[i]) << "\"";
        j << "],\"vtables\":["; for (size_t i = 0; i < c.vtables.size(); ++i) j << (i ? "," : "") << "{\"rva\":\"" << Hex(c.vtables[i]) << "\",\"va\":\"" << Hex(t.base + c.vtables[i]) << "\"}";
        j << "],\"counts\":{\"members\":" << n.methods << ",\"virtual\":" << n.virt << ",\"ctors\":" << n.ctors << ",\"dtors\":" << n.dtors << "}";
        auto arr = [&](const char* key, const std::vector<const Member*>& v) { j << ",\"" << key << "\":["; for (size_t i = 0; i < v.size(); ++i) { if (i) j << ","; MemberJson(j, t, db, c, *v[i]); } j << "]"; };
        if (o.methods || !WantsShow(o)) arr("methods", all); if (o.ctors || o.methods) arr("ctors", ctors); if (o.dtors || o.methods) arr("dtors", dtors);
        if (o.tree) { j << ",\"tree\":"; TreeJson(db, c.name, j); }
        if (o.layout) { j << ",\"layout\":"; LayoutJson(t, db, c, j); }
        j << "}\n"; std::cout << j.str(); return 0;
    }
    Summary(t, db, c);
    if (o.ctors || o.dtors) { const auto& v = o.ctors ? ctors : dtors; printf("\n%s (%zu):\n", o.ctors ? "constructors" : "destructors", v.size()); for (auto* m : v) MemberRow(t, db, c, *m);
        if (v.empty()) printf("  none found%s\n", o.ctors ? " (inlined constructors would show with `class infer`; assign one by hand: `class assign`)" : ""); }
    if (o.ctors && o.dtors) { printf("\ndestructors (%zu):\n", dtors.size()); for (auto* m : dtors) MemberRow(t, db, c, *m); }
    if (o.methods) { printf("\nmethods (%zu):\n  %-13s %-5s %-12s %5s  %-46s %s\n", all.size(), "role", "slot", "address", "size", "name", "source/confidence"); for (auto* m : all) MemberRow(t, db, c, *m); }
    if (o.tree) { printf("\nhierarchy:\n"); TreeText(db, c.name); }
    if (o.layout) { printf("\nlayout:\n"); LayoutText(t, db, c); }
    return 0;
}

}  // namespace clsv
