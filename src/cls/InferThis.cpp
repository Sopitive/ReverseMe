// cls/InferThis.cpp -- the `this` graph of the whole module: F -> T when F passes its own `this` on to T (delta 0).
// A function whose `this` goes into several members of one class, or that several members of one class pass their `this` to, is a method of it.
#include "cls/InferScan.h"
#include <thread>
#include <atomic>

namespace rmcls {

struct TEdge { uint32_t from, to; };

static void ScanRange(const Ctx& c, size_t lo, size_t hi, std::vector<TEdge>& out) {
    void* cs = WalkOpen(); if (!cs) return;
    for (size_t i = lo; i < hi; ++i) {
        FnScan s = WalkFn(c.im, cs, c.fns[i].first, c.fns[i].second, c.vtSet);
        for (auto& ce : s.calls) if (ce.thisArg && ce.delta == 0) out.push_back({ s.fn, ce.target });
    }
    WalkClose(cs);
}

void PassThis(Ctx& c) {
    unsigned nt = std::max(1u, std::min(6u, std::thread::hardware_concurrency())); std::vector<std::vector<TEdge>> parts(nt); std::vector<std::thread> th;
    size_t n = c.fns.size(), chunk = (n + nt - 1) / nt;
    for (unsigned t = 0; t < nt; ++t) th.emplace_back([&, t] { ScanRange(c, std::min(n, t * chunk), std::min(n, (t + 1) * chunk), parts[t]); });
    for (auto& t : th) t.join();
    std::map<uint32_t, std::set<uint32_t>> out, in;                               // F -> {T}, T -> {F}
    for (auto& p : parts) for (auto& e : p) { uint32_t t = c.unwrap(e.to); if (t == e.from || !c.isStart(t)) continue; out[e.from].insert(t); in[t].insert(e.from); }
    std::map<uint32_t, std::string> cls;                                          // function -> class, from the structural members
    std::set<uint32_t> special;                                                   // constructors / destructors: edges to them say nothing about the caller's class
    for (auto& kv : c.mem) { const Member& m = kv.second; if (m.role == Role::Ctor || m.role == Role::Dtor || m.role == Role::DeletingDtor || m.role == Role::Thunk) special.insert(m.fn);
        else if (ConfRank(m.conf) >= 2 || m.role == Role::Virtual) cls.emplace(m.fn, m.cls); }
    if (c.opt.useNames && c.nameOf)        // functions the module already names `Class::method` are seeds too (the name pass itself runs when the view is built)
        for (auto& r : c.fns) { std::string nm = c.nameOf(r.first), k, l; if (nm.empty() || cls.count(r.first) || !SplitQualified(nm, k, l) || !c.cls.count(k)) continue; cls.emplace(r.first, k); }
    for (int round = 1; round <= 2; ++round) {
        std::map<uint32_t, std::map<std::string, std::pair<int, int>>> score;     // F -> class -> {down, up}
        for (auto& e : out) for (uint32_t t : e.second) {
            auto from = cls.find(e.first), to = cls.find(t);
            if (from != cls.end() && !special.count(t) && !cls.count(t)) ++score[t][from->second].first;     // a member passes this down to an unclassified t
            if (to != cls.end() && !special.count(e.first) && !cls.count(e.first) && !special.count(t)) ++score[e.first][to->second].second;   // an unclassified e passes its this up into a member
        }
        std::vector<std::pair<uint32_t, std::pair<std::string, std::pair<int, int>>>> pick;
        for (auto& fs : score) {
            uint32_t f = fs.first; if (cls.count(f) || special.count(f) || c.hasClass(f) || c.scan(f).insns <= 1) continue;
            if (c.opt.useNames && c.nameOf && !c.nameOf(f).empty()) continue;
            const std::string* best = nullptr; int bs = 0, second = 0; std::pair<int, int> bp{};
            for (auto& cv : fs.second) { int s = cv.second.first + cv.second.second; if (s > bs) { second = bs; bs = s; best = &cv.first; bp = cv.second; } else if (s > second) second = s; }
            if (!best || bs < c.opt.minEvidence || bs == second || fs.second.size() > 3) continue;
            pick.push_back({ f, { *best, bp } });
        }
        for (auto& p : pick) {
            char ev[160]; snprintf(ev, sizeof ev, "passes this to %d / receives this from %d member(s) of the class (round %d)", p.second.second.second, p.second.second.first, round);
            bool both = p.second.second.first >= 1 && p.second.second.second >= 1;
            c.add(p.first, p.second.first, Role::Method, "this-type", round == 1 && both ? "med" : "low", ev); cls.emplace(p.first, p.second.first); ++c.st.methods;
        }
        if (pick.empty()) break;
    }
}

}  // namespace rmcls
