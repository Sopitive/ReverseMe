#pragma once
// sdk/Tidy2.h -- BuildTidy: class / subsystem spreading and the reading order.
#include "Tidy.h"

namespace sdkverb {

// neighbours that carry information: members, not shared helpers
inline void Nbrs(const sdk::Input& I, const std::vector<uint8_t>& mem, size_t f, std::vector<uint32_t>& nb) {
    nb.clear(); for (uint32_t t : I.out[f]) if (mem[t] && !sdk::IsHub(I, t)) nb.push_back(t); for (uint32_t c : I.in[f]) if (mem[c]) nb.push_back(c);
}

inline void Spread(const sdk::Input& I, const std::vector<uint8_t>& mem, std::vector<std::string>& lab, size_t minTop, double frac, size_t& added) {
    std::vector<uint32_t> nb;
    for (int round = 0; round < 6; ++round) { std::vector<std::pair<size_t, std::string>> set;
        for (size_t f = 0; f < I.n(); ++f) { if (!mem[f] || !lab[f].empty() || I.size(f) <= 8) continue; Nbrs(I, mem, f, nb);
            std::map<std::string, size_t> t; size_t tot = 0; for (uint32_t x : nb) if (!lab[x].empty()) { ++t[lab[x]]; ++tot; }
            std::string best; size_t bv = 0; for (auto& kv : t) if (kv.second > bv) { bv = kv.second; best = kv.first; }
            if (bv >= minTop && (double)bv >= frac * (double)tot) set.push_back({ f, best }); }
        if (set.empty()) break; for (auto& s : set) { lab[s.first] = s.second; ++added; } }
}

inline Tidy BuildTidy(const Ctx& C, const std::map<uint32_t, std::string>& nm, const std::vector<std::string>& cls0) {
    const sdk::Input& I = C.L.in; size_t n = I.n(); Tidy T; T.cls = cls0; T.cls.resize(n); T.sub.assign(n, ""); T.fanIn.assign(n, 0); T.fanOut.assign(n, 0);
    Spread(I, C.isMem, T.cls, 2, 0.6, T.classProp);
    for (size_t f = 0; f < n; ++f) { if (!C.isMem[f]) continue;
        std::string s = T.cls[f].empty() ? "" : KeywordSubsystem(T.cls[f]);
        if (s.empty()) { auto it = nm.find(I.fb[f]); if (it != nm.end()) { std::string p = NamePrefix(it->second); if (!p.empty()) { std::string k = KeywordSubsystem(p); s = k.empty() ? p : k; } } }
        T.sub[f] = s; for (uint32_t c : I.in[f]) if (c != f) ++T.fanIn[f]; for (uint32_t t : I.out[f]) if (t != f) ++T.fanOut[f]; }
    Spread(I, C.isMem, T.sub, 2, 0.5, T.subProp);
    std::map<std::string, size_t> cnt; for (size_t f = 0; f < n; ++f) if (C.isMem[f] && !T.sub[f].empty()) ++cnt[T.sub[f]];
    for (size_t f = 0; f < n; ++f) if (C.isMem[f] && !T.sub[f].empty() && cnt[T.sub[f]] < 4) T.sub[f] = "";                                  // a group of 1-3 functions is not a subsystem
    for (size_t f = 0; f < n; ++f) if (C.isMem[f]) { auto& s = T.subSize[T.sub[f].empty() ? "unclustered" : T.sub[f]]; ++s.first; s.second += I.size(f); }
    // strongly connected components (iterative Tarjan) over the member call graph; Tarjan emits components callees-first = reading order
    T.scc.assign(n, -1); std::vector<int> idx(n, -1), low(n, 0); std::vector<uint8_t> on(n, 0); std::vector<uint32_t> st; int counter = 0, comps = 0;
    for (size_t r = 0; r < n; ++r) { if (!C.isMem[r] || idx[r] >= 0) continue;
        std::vector<std::pair<uint32_t, size_t>> cs; cs.push_back({ (uint32_t)r, 0 }); idx[r] = low[r] = counter++; st.push_back((uint32_t)r); on[r] = 1;
        while (!cs.empty()) { uint32_t v = cs.back().first; size_t& i = cs.back().second;
            if (i < I.out[v].size()) { uint32_t w = I.out[v][i++]; if (!C.isMem[w]) continue;
                if (idx[w] < 0) { idx[w] = low[w] = counter++; st.push_back(w); on[w] = 1; cs.push_back({ w, 0 }); } else if (on[w]) low[v] = std::min(low[v], idx[w]); }
            else { if (low[v] == idx[v]) { std::vector<uint32_t> comp; for (;;) { uint32_t w = st.back(); st.pop_back(); on[w] = 0; T.scc[w] = comps; comp.push_back(w); if (w == v) break; }
                    std::sort(comp.begin(), comp.end()); for (uint32_t w : comp) T.order.push_back(w); ++comps; }
                uint32_t child = v; cs.pop_back(); if (!cs.empty()) low[cs.back().first] = std::min(low[cs.back().first], low[child]); } } }
    return T;
}

} // namespace sdkverb
