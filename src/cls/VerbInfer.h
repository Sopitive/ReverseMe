#pragma once
// cls/VerbInfer.h -- `class infer <module> [<Class>] [--apply]`: the automatic inference as a proposal list.
#include "cls/VerbSet2.h"
#include "cls/VerbReport.h"

namespace clsv {

struct Prop { bool isClass = false; Member m; ClassRec c; std::string status; };

inline std::vector<Prop> Proposals(Tgt& t, const std::string& only, int minRank, bool names, const Db& store, const Db& autoDb) {
    std::vector<Prop> out; (void)names;
    for (auto& kv : autoDb.classes) {
        if (!only.empty() && kv.first != only) continue; if (ConfRank(kv.second.conf) < minRank) continue;
        Prop p; p.isClass = true; p.c = kv.second; auto s = store.classes.find(kv.first);
        p.status = s == store.classes.end() ? "new" : (s->second.user ? "user" : "same"); if (p.status == "same" && s->second.vtables == kv.second.vtables && s->second.bases == kv.second.bases) p.status = "same"; out.push_back(p);
    }
    for (const Member& m : autoDb.members) {
        if (!only.empty() && m.cls != only) continue; if (ConfRank(m.conf) < minRank) continue;
        Prop p; p.m = m; bool inStore = false, userHas = false, sameRec = false;
        for (const Member* x : store.of(m.cls, true)) if (x->fn == m.fn) { inStore = true; userHas = x->user; sameRec = x->role == m.role && x->conf == m.conf && x->slot == m.slot; }
        const Member* pr = store.primary(m.fn); bool userElse = pr && pr->user && pr->cls != m.cls;
        p.status = store.rejected(m.fn, m.cls) ? "rejected" : userHas ? "user" : userElse ? "user-elsewhere" : !inStore ? "new" : sameRec ? "same" : "changed";
        out.push_back(p);
    }
    return out;
}

inline bool Applicable(const Prop& p) { return p.status == "new" || p.status == "changed"; }

inline int InferVerb(Tgt& t, const std::vector<std::string>& pos, bool apply, bool json, bool all, int minRank, bool noNames, bool noMethods, bool rebuild, long maxN, bool useTypes = false) {
    std::string only = pos.size() > 1 ? pos[1] : std::string(); InferResult res; std::string err;
    (void)noMethods; if (rebuild || useTypes || !CacheValid(t.sha)) { if (!RunStructural(t, !noMethods, res, err, json, useTypes)) { std::cerr << "[ERROR] inference failed: " << err << "\n"; return 3; } }
    std::vector<Rec> nr; std::vector<Rec> cache = ReadCache(t.sha); Db d0 = Build(cache); std::set<std::string> known; for (auto& kv : d0.classes) known.insert(kv.first);
    if (!noNames) InferNames(Names(t), known, nr);
    std::vector<Rec> autoRecs = nr; autoRecs.insert(autoRecs.end(), cache.begin(), cache.end()); Db autoDb = Build(autoRecs); Db store = LoadStoreDb(t.sha);
    if (!only.empty()) { const ClassRec* c = FindClass(autoDb, t, only); if (!c) c = FindClass(store, t, only); if (!c) { std::cerr << "[ERROR] no class '" << only << "'\n"; return 4; } only = c->name; }
    auto props = Proposals(t, only, minRank, !noNames, store, autoDb);
    std::map<std::string, size_t> st; for (auto& p : props) ++st[p.status];
    size_t wrote = 0;
    if (apply) {
        std::vector<std::string> lines; std::string ts = StampNow();
        for (auto& p : props) if (Applicable(p)) {
            if (p.isClass) { ClassRec c = p.c; c.by = "infer"; c.ts = ts; lines.push_back(EmitClass("define", c, t.module)); }
            else { Member m = p.m; m.by = "infer"; m.ts = ts; lines.push_back(EmitMember("set", m, t.module)); } }
        if (!lines.empty() && !AppendLines(t.sha, lines, err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; } wrote = lines.size();
    }
    return InferReportT(t, props, st, apply, wrote, json, all, maxN, only);
}

}  // namespace clsv
