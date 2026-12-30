// EmitGroups.cpp — which .c file each function goes in.
//
// Evidence, strongest first (each function records which one decided it):
//   file      a __FILE__/assert path string the function references ("players.cpp:1260", "d:\\...\\fmod.cpp")
//   port      --seed-groups: the group of the matching function in another build (builddiff)
//   callgraph a 2/3 majority of its labelled callers+callees (hubs excluded), within the file's address span
//   address   sandwiched (<= 32 KiB, <= 24 functions) between two functions of the same group
//   name      the provider name's prefix (`Player_SetUnit` -> player) when >= 8 functions share it
//   bucket    fallback: 128 KiB address range
// Hook: the types DB / builddiff port can later supply stronger evidence (a per-function
// file assignment) through the same `group`/`groupHow` maps.
#include "EmitLayout.h"
#include <algorithm>
#include <cstring>
#include <fstream>
#include <unordered_map>

namespace emitall {

// A header's asserts sit in inlined / template code that ends up in every .obj using it, so a
// header group is a real label for the function itself but never spreads to its neighbours.
static bool IsHeaderGroup(const std::string& g) {
    auto ends = [&](const char* x) { size_t l = strlen(x); return g.size() > l && g.compare(g.size() - l, l, x) == 0; };
    return ends("_h") || ends("_hpp") || ends("_inl");
}

void Model::buildGroups(const Ctx& c, const Options& o) {
    // 1. file evidence
    for (auto& [r, f] : fns) {
        if (f.files.empty()) continue;
        std::map<std::string, int> n;
        for (auto& x : f.files) ++n[x];
        // a .cpp/.c file beats any header the function also asserts through
        auto best = std::max_element(n.begin(), n.end(), [](auto& a, auto& b) {
            bool ha = IsHeaderGroup(a.first), hb = IsHeaderGroup(b.first);
            if (ha != hb) return ha;
            return a.second < b.second; });
        group[r] = best->first;
        groupHow[r] = "file " + std::to_string(best->second) + "/" + std::to_string(f.files.size());
    }
    // 1b. seeds from another build (port_groups.py over a builddiff match list); own file evidence wins
    if (!o.seedGroups.empty()) {
        std::ifstream f(o.seedGroups); std::string l;
        while (std::getline(f, l)) {
            auto t = SplitTab(l);
            if (t.size() < 2) continue;
            uint32_t r = (uint32_t)strtoul(t[0].c_str(), nullptr, 16);
            if (!fns.count(r) || group.count(r)) continue;
            group[r] = t[1]; groupHow[r] = t.size() > 2 ? t[2] : "port";
        }
    }
    // 2. call graph (undirected), hubs excluded
    std::unordered_map<uint32_t, std::vector<uint32_t>> nb;
    std::unordered_map<uint32_t, int> indeg;
    for (auto& [r, f] : fns) for (uint32_t t : f.callees) if (t != r && fns.count(t)) ++indeg[t];
    for (auto& [r, f] : fns) for (uint32_t t : f.callees) {
        if (t == r || !fns.count(t) || indeg[t] > 40) continue;
        nb[r].push_back(t); nb[t].push_back(r);
    }
    // A label only travels within its file's seeded address span (+-64 KiB): MSVC lays each .obj
    // out contiguously, so a call edge into a far-away file is a library call, not a sibling.
    std::map<std::string, std::pair<uint32_t, uint32_t>> span;
    for (auto& [r, g] : group) { if (IsHeaderGroup(g)) continue; auto it = span.find(g); if (it == span.end()) span[g] = { r, r }; else { it->second.first = std::min(it->second.first, r); it->second.second = std::max(it->second.second, r); } }
    auto inSpan = [&](const std::string& g, uint32_t r) { auto& s = span[g]; return r + 0x10000 >= s.first && r <= s.second + 0x10000; };
    for (int round = 0; round < 4; ++round) {
        std::map<uint32_t, std::pair<std::string, std::string>> add;
        for (auto& [r, f] : fns) {
            if (group.count(r)) continue;
            std::map<std::string, int> n; int lab = 0;
            for (uint32_t t : nb[r]) { auto g = group.find(t); if (g != group.end() && !IsHeaderGroup(g->second)) { ++n[g->second]; ++lab; } }
            if (!lab) continue;
            auto best = std::max_element(n.begin(), n.end(), [](auto& a, auto& b) { return a.second < b.second; });
            if (best->second * 3 > lab * 2 && inSpan(best->first, r))
                add[r] = { best->first, "callgraph " + std::to_string(best->second) + "/" + std::to_string(lab) };
        }
        if (add.empty()) break;
        for (auto& [r, g] : add) { group[r] = g.first; groupHow[r] = g.second; }
    }
    // 3. address sandwich
    {
        std::vector<uint32_t> order; for (auto& [r, f] : fns) order.push_back(r);
        std::map<uint32_t, std::string> add;
        std::string prevG; size_t prevI = 0; bool have = false;
        for (size_t i = 0; i < order.size(); ++i) {
            auto g = group.find(order[i]);
            if (g == group.end() || IsHeaderGroup(g->second)) continue;
            if (have && g->second == prevG && i > prevI + 1 && i - prevI <= 24 && order[i] - order[prevI] <= 0x8000)
                for (size_t k = prevI + 1; k < i; ++k) add[order[k]] = prevG;
            prevG = g->second; prevI = i; have = true;
        }
        for (auto& [r, g] : add) { group[r] = g; groupHow[r] = "address"; }
    }
    // 4. name prefix
    {
        auto prefix = [&](uint32_t r) -> std::string {
            auto it = c.names.find(r); if (it == c.names.end()) return {};
            const std::string& n = it->second;
            size_t u = n.find('_');
            if (u == std::string::npos || u < 3 || u > 24) return {};
            std::string p;
            for (size_t i = 0; i < u; ++i) { if (!isalnum((unsigned char)n[i])) return {}; p += (char)tolower((unsigned char)n[i]); }
            return p;
        };
        std::map<std::string, int> cnt;
        for (auto& [r, f] : fns) { std::string p = prefix(r); if (!p.empty()) ++cnt[p]; }
        for (auto& [r, f] : fns) {
            if (group.count(r)) continue;
            std::string p = prefix(r);
            if (!p.empty() && cnt[p] >= 8) { group[r] = "name_" + p; groupHow[r] = "name"; }
        }
    }
    // 5. address buckets
    for (auto& [r, f] : fns) if (!group.count(r)) { char b[40]; snprintf(b, sizeof b, "text_%llX", (unsigned long long)(base + (r & ~0x1FFFFu))); group[r] = b; groupHow[r] = "bucket"; }
}

} // namespace emitall
