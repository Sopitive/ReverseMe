// cls/InferRefine.cpp -- a method found by call propagation belongs to the class whose FIELDS it touches: a function that only reads
// fields the base class's own members use is a method of the base, even when only derived-class members call it.
#include "cls/InferScan.h"

namespace rmcls {

static std::set<int32_t> ThisOffsets(Ctx& c, uint32_t fn) {
    auto r = c.rangeOf(fn); uint32_t end = r.first == fn ? r.second : fn; std::set<int32_t> out;
    FnScan s = WalkFn(c.im, c.cs, fn, end, c.vtSet, true);
    for (auto& a : s.acc) if (a.kind != 'a' && a.off > 0 && a.off < 0x10000) out.insert(a.off);
    return out;
}

void PassRefine(Ctx& c) {
    std::map<std::string, std::set<int32_t>> own;                                        // offsets touched by the class's own constructors / virtuals
    std::vector<std::pair<uint32_t, std::string>> cand;
    for (auto& kv : c.mem) { const Member& m = kv.second;
        if (m.role == Role::Ctor || m.role == Role::Dtor || m.role == Role::DeletingDtor || (m.role == Role::Virtual && m.src == "rtti")) { auto o = ThisOffsets(c, m.fn); own[m.cls].insert(o.begin(), o.end()); }
        else if (m.role == Role::Method && (m.src == "call" || m.src == "this-type")) cand.push_back({ m.fn, m.cls }); }
    auto chain = [&](const std::string& k) { std::vector<std::string> v; std::set<std::string> seen{ k }; std::string cur = k;
        for (int i = 0; i < 8; ++i) { auto it = c.cls.find(cur); if (it == c.cls.end() || it->second.bases.empty()) break; cur = it->second.bases[0]; if (!seen.insert(cur).second) break; v.push_back(cur); }
        return v; };
    for (auto& fc : cand) {
        auto anc = chain(fc.second); if (anc.empty()) continue;
        std::set<int32_t> offs = ThisOffsets(c, fc.first); if (offs.empty()) continue;
        std::set<int32_t> up; for (auto& a : anc) up.insert(own[a].begin(), own[a].end());
        bool exclusive = false; for (int32_t o : offs) if (own[fc.second].count(o) && !up.count(o)) exclusive = true;
        if (exclusive) continue;
        std::string to;                                                                  // the nearest ancestor whose fields (and its ancestors') cover everything touched
        for (size_t i = 0; i < anc.size() && to.empty(); ++i) { std::set<int32_t> cover = own[anc[i]]; for (size_t j = i + 1; j < anc.size(); ++j) cover.insert(own[anc[j]].begin(), own[anc[j]].end());
            bool all = true, any = false; for (int32_t o : offs) { if (!cover.count(o)) all = false; else any = true; } if (all && any) to = anc[i]; }
        if (to.empty()) continue;
        auto key = std::make_pair(fc.first, fc.second); auto it = c.mem.find(key); if (it == c.mem.end()) continue;
        Member m = it->second; c.mem.erase(it); m.cls = to; m.evidence += "; touches only fields of " + to + ", not of " + fc.second;
        c.mem[{ m.fn, to }] = m;
    }
}

}  // namespace rmcls
