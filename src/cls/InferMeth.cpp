// cls/InferMeth.cpp -- methods by call propagation: a function the members of a class call with `this` is a method of it.
#include "cls/InferScan.h"

namespace rmcls {

void PassMethods(Ctx& c) {
    std::vector<std::pair<uint32_t, std::string>> seeds;
    for (auto& kv : c.mem) { const Member& m = kv.second;
        if (m.role == Role::Thunk || m.role == Role::Unknown) continue;
        if (m.role == Role::Ctor && m.evidence.compare(0, 8, "inlined:") == 0) continue;
        seeds.push_back({ m.fn, m.cls }); }
    for (int depth = 1; depth <= 2 && !seeds.empty(); ++depth) {
        std::map<uint32_t, std::map<std::string, std::set<uint32_t>>> votes;
        for (auto& sd : seeds) {
            const FnScan& S = c.scan(sd.first);
            for (auto& ce : S.calls) { if (!ce.thisArg || ce.delta != 0) continue;
                uint32_t t = c.unwrap(ce.target); if (!c.isStart(t) || t == sd.first || c.hasClass(t)) continue;
                votes[t][sd.second].insert(sd.first); }
        }
        std::vector<std::pair<uint32_t, std::string>> next;
        for (auto& tv : votes) {
            uint32_t t = tv.first; auto& byC = tv.second; if (byC.size() > 3) continue;
            if (c.scan(t).insns <= 1) continue;
            if (c.opt.useNames && c.nameOf) { std::string nm = c.nameOf(t); if (!nm.empty()) continue; }   // a real name decides (the name pass), not a guess from calls
            const std::string* best = nullptr; size_t bn = 0; bool tie = false;
            for (auto& cv : byC) { if (cv.second.size() > bn) { best = &cv.first; bn = cv.second.size(); tie = false; } else if (cv.second.size() == bn) tie = true; }
            if (tie) {       // a derived class calling its base's method: the base declares it
                const std::string* base = nullptr; bool chain = true;
                for (auto& a : byC) for (auto& b : byC) if (&a != &b && !Related(c, a.first, b.first)) chain = false;
                if (!chain) continue;
                for (auto& a : byC) { bool isBase = true; for (auto& b : byC) if (&a != &b && !Related(c, a.first, b.first)) isBase = false;
                    if (!base || c.cls[a.first].bases.size() < c.cls[*base].bases.size()) base = &a.first; }
                best = base; if (!best) continue;
            }
            size_t n = byC[*best].size();
            char ev[160]; snprintf(ev, sizeof ev, "called with this by %zu member(s) of the class (depth %d)", n, depth);
            c.add(t, *best, Role::Method, "call", depth == 1 && n >= 2 ? "med" : "low", ev);
            ++c.st.methods; next.push_back({ t, *best });
        }
        seeds.swap(next);
    }
}

}  // namespace rmcls
