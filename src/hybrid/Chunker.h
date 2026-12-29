#pragma once
// hybrid/Chunker.h -- cut a function's block list into chunks that fit the available spans, then verify by
// assembling. Port of tools/hybrid/rmh/chunker.py.
#include "AsmParse.h"
#include "Coff.h"
#include "EmitAsm.h"
#include "Toolchain.h"
#include <algorithm>
#include <map>
#include <string>
#include <vector>

namespace hybrid {

inline constexpr long HYBRID_JMP = 5;

// Contiguous chunks. caps[k] = bytes available for chunk k; the last chunk is unbounded once caps runs out.
// Returns false when not even one block fits a bounded span.
inline bool Greedy(const Func& f, const std::vector<long>& sizes, const std::vector<int64_t>& caps,
                   std::vector<std::pair<int, int>>& parts) {
    parts.clear();
    int n = (int)f.blocks.size(), i = 0; size_t k = 0;
    while (i < n) {
        bool bounded = k < caps.size();
        if (!bounded) { parts.push_back({i, n}); break; }
        int64_t cap = caps[k];
        long used = 0;
        int bestAny = -1; long bestAnyNeed = 0;
        int bestTerm = -1; long bestTermNeed = 0;
        for (int j = i; j < n; ++j) {
            used += sizes[j];
            long need = used + ((j == n - 1 || f.blocks[j].terminal()) ? 0 : HYBRID_JMP);
            if (need > cap) break;
            bestAny = j + 1; bestAnyNeed = need;
            if (f.blocks[j].terminal() || j == n - 1) { bestTerm = j + 1; bestTermNeed = need; }
        }
        int pick = bestAny;
        if (bestTerm >= 0 && bestAny >= 0 && bestAnyNeed - bestTermNeed <= std::max<int64_t>(24, cap / 5)) pick = bestTerm;
        if (pick < 0) return false;   // not even one block fits
        parts.push_back({i, pick});
        i = pick; ++k;
    }
    return true;
}

inline std::vector<long> ChunkSizes(const Coff& co, int fi, int nparts) {
    std::vector<long> out;
    for (int ci = 0; ci < nparts; ++ci) {
        auto s = co.section(SecName(fi, ci));
        out.push_back(s.empty() ? 0 : (long)s[0]->size);
    }
    return out;
}

struct SplitResult {
    bool ok = false;
    std::vector<std::pair<int, int>> parts;
    Coff co;
    std::vector<long> act;
};

// Partition function fi against caps (bytes per bounded chunk), proving every chunk fits by assembling it.
inline SplitResult PlanSplit(const std::vector<Func>& funcs, int fi, const std::vector<std::string>& rest,
                             const std::map<int, std::vector<long>>& sizes, const std::vector<int64_t>& caps,
                             const std::string& workdir, const std::string& tag, std::string& err, int rounds = 24) {
    SplitResult res;
    const Func& f = funcs[fi];
    std::vector<int64_t> eff = caps;
    auto sit = sizes.find(fi);
    if (sit == sizes.end()) { err = "PlanSplit: no sizes for function " + std::to_string(fi); return res; }
    for (int r = 0; r < rounds; ++r) {
        std::vector<std::pair<int, int>> parts;
        if (!Greedy(f, sit->second, eff, parts)) return res;   // ok stays false
        std::map<int, std::vector<std::pair<int, int>>> pmap; pmap[fi] = parts;
        std::map<int, std::vector<std::string>> seh;
        std::string text = Render(funcs, rest, pmap, seh);
        std::vector<uint8_t> obj;
        if (!AsmTextToObj(text, workdir, tag + "_r" + std::to_string(r), obj, err)) return res;
        Coff co; if (!co.parse(obj)) { err = co.err; return res; }
        std::vector<long> act = ChunkSizes(co, fi, (int)parts.size());
        std::vector<std::pair<int, long>> over;
        int lim = (int)std::min(parts.size(), caps.size());
        for (int k = 0; k < lim; ++k) if (act[k] > caps[k]) over.push_back({k, act[k] - caps[k]});
        if (over.empty()) { res.ok = true; res.parts = std::move(parts); res.co = std::move(co); res.act = std::move(act); return res; }
        for (auto& [k, d] : over) eff[k] -= d;
    }
    err = "PlanSplit: did not converge in " + std::to_string(rounds) + " rounds";
    return res;
}

}  // namespace hybrid
