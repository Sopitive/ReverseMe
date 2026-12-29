#pragma once
// cls/VerbList.h -- `classes <module> --members`: every class (RTTI, found by constructor, named, user) with its member counts.
#include "cls/VerbImport.h"

namespace clsv {

inline int ListClasses(Tgt& t, const std::string& pat, bool json, bool all, long maxN, const std::string& srcFilter, bool onlyUser, bool noInfer, bool functions = false) {
    Db db = LiveDb(t, !noInfer, true, json); std::string pl = rmnames::Lower(pat); long cap = (all || functions) ? 0 : (maxN ? maxN : 200), shown = 0, matched = 0; std::map<std::string, long> idx;
    std::ostringstream o; if (json) o << "{\"module\":\"" << annot::Esc(t.module) << "\",\"image_base\":\"" << Hex(t.base) << "\",\"classes\":[";
    for (auto& kv : db.classes) {
        const ClassRec& c = kv.second; if (!pl.empty() && rmnames::Lower(c.name).find(pl) == std::string::npos) continue;
        if (onlyUser && !c.user) continue; if (!srcFilter.empty() && c.src != srcFilter && !(srcFilter == "user" && c.user)) continue;
        ++matched; if (cap && shown >= cap) continue; idx[c.name] = shown; ++shown; ClassCounts n = Count(db, c.name); auto d = db.derived.find(c.name); size_t nd = d == db.derived.end() ? 0 : d->second.size();
        std::string src = c.user ? "user" : (c.src.empty() ? "auto" : c.src);
        if (json) {
            o << (shown > 1 ? "," : "") << "{\"name\":\"" << annot::Esc(c.name) << "\",\"kind\":\"" << c.kind << "\",\"source\":\"" << annot::Esc(src) << "\",\"confidence\":\"" << c.conf << "\",\"user\":" << (c.user ? "true" : "false")
              << ",\"primary_vtable\":\"" << (c.vtables.empty() ? "" : Hex(c.vtables[0])) << "\",\"vtables\":" << c.vtables.size() << ",\"size\":" << c.size << ",\"members\":" << n.methods << ",\"virtual\":" << n.virt
              << ",\"ctors\":" << n.ctors << ",\"dtors\":" << n.dtors << ",\"derived\":" << nd << ",\"bases\":[";
            for (size_t i = 0; i < c.bases.size(); ++i) o << (i ? "," : "") << "\"" << annot::Esc(c.bases[i]) << "\""; o << "]}";
        } else
            printf("  %-52s %-14s vt %-12s %4zu member(s) %3zu virt  ctor %zu dtor %zu%s%s\n", c.name.c_str(), (src + (c.conf.empty() ? "" : "/" + c.conf)).c_str(), c.vtables.empty() ? "-" : Hex(t.base + c.vtables[0]).c_str(),
                   n.methods, n.virt, n.ctors, n.dtors, c.bases.empty() ? "" : (" : " + c.bases[0] + (c.bases.size() > 1 ? ", ..." : "")).c_str(), nd ? ("   <- " + std::to_string(nd) + " derived").c_str() : "");
    }
    if (json) {
        o << "],\"matched\":" << matched << ",\"shown\":" << shown << ",\"total\":" << db.classes.size();
        if (functions) {      // every function that has a class: the primary membership (c = index into classes, r = role, s = slot, u = user, q = confidence, o = source)
            o << ",\"functions\":["; bool first = true;
            for (auto& kv : db.byFn) { const Member* m = db.primary(kv.first); auto ci = m ? idx.find(m->cls) : idx.end(); if (!m || ci == idx.end()) continue;
                o << (first ? "" : ",") << "{\"fn\":" << m->fn << ",\"c\":" << ci->second << ",\"r\":\"" << RoleName(m->role) << "\",\"s\":" << m->slot << ",\"u\":" << (m->user ? 1 : 0) << ",\"q\":\"" << m->conf << "\",\"o\":\"" << annot::Esc(m->user ? "user" : m->src) << "\"}"; first = false; }
            o << "]";
        }
        o << "}\n"; std::cout << o.str(); return 0; }
    printf("// classes %s%s: %ld of %zu class(es) (RTTI, found by constructor, named, user-defined; member counts from the store + analysis cache)\n", t.module.c_str(), pat.empty() ? "" : (" ~ \"" + pat + "\"").c_str(), matched, db.classes.size());
    if (shown < matched) printf("// ... %ld more (capped at %ld; --max N or --all)\n", matched - shown, cap);
    return 0;
}

}  // namespace clsv
