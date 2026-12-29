// cls/InferObj.cpp -- methods by OBJECT: a function called with a stack / heap / global object that a known constructor built is a method of its class.
#include "cls/InferScan.h"

namespace rmcls {

// every function that contains `E8 rel32` into `targets`, or (second form) `lea r64,[rip+G]` of a tag in `globals`
static void CallersOf(Ctx& c, const std::unordered_set<uint32_t>& targets, const std::set<int64_t>* globals, std::set<uint32_t>& out) {
    for (const dc::Section& s : c.im.secs) {
        if (!s.exec()) continue;
        uint32_t len = std::min<uint32_t>(std::max(s.vsize, s.rawsize), (uint32_t)c.im.img.size() - s.va); const uint8_t* b = &c.im.img[s.va];
        for (uint32_t i = 0; i + 7 <= len; ++i) {
            uint32_t site = s.va + i, t = 0; int32_t d;
            if (!globals && b[i] == 0xE8) { memcpy(&d, b + i + 1, 4); t = site + 5 + (uint32_t)d; if (!targets.count(t)) continue; }
            else if (globals && (b[i] == 0x48 || b[i] == 0x4C) && b[i + 1] == 0x8D && (b[i + 2] & 0xC7) == 0x05) { memcpy(&d, b + i + 3, 4); t = site + 7 + (uint32_t)d; if (!globals->count(ObjTag(1, t))) continue; }
            else continue;
            uint32_t f = c.rangeOf(site).first; if (f) out.insert(f);
        }
    }
}

void PassObjects(Ctx& c, const std::map<uint32_t, CInfo>& ctors) {
    std::unordered_set<uint32_t> ctorSet; for (auto& kv : ctors) if (kv.second.role == Role::Ctor) ctorSet.insert(kv.first);
    for (auto& kv : c.mem) if (kv.second.role == Role::Ctor && kv.second.evidence.compare(0, 8, "inlined:") != 0) ctorSet.insert(kv.first.first);
    std::set<uint32_t> fns; CallersOf(c, ctorSet, nullptr, fns);
    auto ctorCls = [&](uint32_t t) -> const std::string* { auto it = ctors.find(c.unwrap(t)); return it != ctors.end() && it->second.role == Role::Ctor ? &it->second.cls : nullptr; };
    std::map<int64_t, std::string> glob; std::set<int64_t> globBad;
    std::map<uint32_t, std::map<int64_t, std::string>> local;                  // fn -> object tag -> class
    for (uint32_t f : fns) { const FnScan& S = c.scan(f);
        for (auto& ce : S.calls) { if (!ce.obj) continue; const std::string* k = ctorCls(ce.target); if (!k) continue;
            if (ObjKind(ce.obj) == 1) { auto g = glob.find(ce.obj); if (g == glob.end()) glob[ce.obj] = *k; else if (g->second != *k) globBad.insert(ce.obj); }
            else local[f].emplace(ce.obj, *k); } }
    for (auto t : globBad) glob.erase(t);
    std::set<int64_t> gk; for (auto& kv : glob) gk.insert(kv.first);
    std::set<uint32_t> more; CallersOf(c, {}, &gk, more); for (uint32_t f : more) fns.insert(f);
    std::map<uint32_t, std::map<std::string, std::set<std::pair<uint32_t, uint32_t>>>> votes;      // target -> class -> {(caller, site)}
    std::map<uint32_t, std::string> where;
    for (uint32_t f : fns) { const FnScan& S = c.scan(f);
        for (auto& ce : S.calls) { if (!ce.obj) continue; const std::string* k = nullptr; bool g = ObjKind(ce.obj) == 1;
            if (g) { auto it = glob.find(ce.obj); if (it != glob.end()) k = &it->second; } else { auto l = local.find(f); if (l != local.end()) { auto it = l->second.find(ce.obj); if (it != l->second.end()) k = &it->second; } }
            if (!k) continue; uint32_t t = c.unwrap(ce.target); if (!c.isStart(t) || ctorCls(t) || c.dtorOf.count(t) || c.hasClass(t) || c.scan(t).insns <= 1) continue;
            if (c.opt.useNames && c.nameOf && !c.nameOf(t).empty()) continue;
            votes[t][*k].insert({ f, ce.site }); if (!where.count(t)) { char b[64]; snprintf(b, sizeof b, g ? "a global object (0x%llX)" : "an object built in the caller", (unsigned long long)(c.im.base + (uint32_t)ObjId(ce.obj))); where[t] = b; } } }
    for (auto& tv : votes) {
        const std::string* best = nullptr; size_t bn = 0; bool tie = false;
        for (auto& cv : tv.second) { if (cv.second.size() > bn) { best = &cv.first; bn = cv.second.size(); tie = false; } else if (cv.second.size() == bn) tie = true; }
        if (!best || tie || tv.second.size() > 2) continue;
        std::set<uint32_t> callers; for (auto& p : tv.second[*best]) callers.insert(p.first);
        char ev[160]; snprintf(ev, sizeof ev, "called on %s of the class from %zu function(s)", where[tv.first].c_str(), callers.size());
        c.add(tv.first, *best, Role::Method, "call", callers.size() >= 2 ? "med" : "low", ev); ++c.st.methods;
    }
}

}  // namespace rmcls
