#pragma once
// sdk/Grow.h -- seeds -> membership (see Detect.h for the model).
#include "Detect.h"
#include <atomic>
#include <thread>

namespace sdk {

inline bool Mem(const Result& R, size_t f) { return R.conf[f] >= 0.5; }
inline bool Prop(const Result& R, size_t f) { return R.conf[f] >= 0.5 && !R.isolated[f]; }   // may pull others in

// Cluster the strong seeds by address; fill between anchors; extend past the ends along graph links.
inline void FillRuns(const Input& I, const Options& o, const std::vector<uint8_t>& foreign, Result& R) {
    size_t n = I.n(); std::vector<size_t> an;
    for (size_t f = 0; f < n; ++f) if (R.seed[f] && R.conf[f] >= 0.7) an.push_back(f);
    std::vector<uint32_t> nb; std::vector<size_t> wall(n + 1, 0);                  // wall[i] = another SDK's seeds among functions < i
    for (size_t f = 0; f < n; ++f) wall[f + 1] = wall[f] + (foreign[f] == 2 ? 1 : 0);
    for (size_t a = 0; a < an.size();) {
        size_t b = a; while (b + 1 < an.size() && I.fb[an[b + 1]] - I.fe[an[b]] <= o.gapBytes && wall[an[b + 1]] - wall[an[b] + 1] == 0) ++b;
        size_t lo = an[a], hi = an[b], cnt = b - a + 1; size_t a0 = a; a = b + 1;
        bool tight = cnt >= 2 && cnt < o.minAnchors; for (size_t k = a0; k <= b && tight; ++k) if (R.conf[an[k]] < 0.95) tight = false;      // two near-certain anchors (a banner, a source path) are enough for a small library
        if (cnt < o.minAnchors && !tight) { for (size_t k = a0; k <= b; ++k) R.isolated[an[k]] = 1; continue; }
        char d[96]; snprintf(d, sizeof d, "between anchors 0x%X..0x%X (%zu)", I.fb[lo], I.fb[hi], cnt);
        for (size_t f = lo; f <= hi; ++f) if (!foreign[f] && !R.seed[f]) R.add(f, "run", 0.6, d);
        R.rescore();
        std::vector<uint8_t> core(n, 0); for (size_t f = 0; f < n; ++f) core[f] = Prop(R, f);     // extension links to the core only, never to its own growth
        for (int dir = -1; dir <= 1; dir += 2) {                      // extend past either end
            std::vector<size_t> pend; int miss = 0;
            for (long g = dir < 0 ? (long)lo - 1 : (long)hi + 1; g >= 0 && g < (long)n && miss <= o.extMiss; g += dir) {
                if (foreign[(size_t)g]) break;
                Neighbours(I, (size_t)g, nb); size_t inCore = 0; for (uint32_t x : nb) if (core[x]) ++inCore;
                bool link = inCore > 0 && inCore * 3 >= nb.size();
                if (!link) { ++miss; pend.push_back((size_t)g); continue; }
                pend.push_back((size_t)g);
                for (size_t p : pend) if (!R.seed[p]) R.add(p, "extend", 0.5, "adjacent run, linked to members");
                pend.clear(); miss = 0; R.rescore();
            }
        }
    }
}

// Internal helpers (every caller a member) and vtable-mates (most of the table is members).
inline void Closure(const Input& I, const Options& o, const std::vector<uint8_t>& foreign, Result& R) {
    std::vector<uint32_t> near;                                    // addresses of the members found so far by evidence/runs
    for (size_t f = 0; f < I.n(); ++f) if (Prop(R, f)) near.push_back(I.fb[f]);
    auto close = [&](size_t f) { auto it = std::lower_bound(near.begin(), near.end(), I.fb[f]); uint64_t d = ~0ull;
        if (it != near.end()) d = *it - I.fb[f]; if (it != near.begin()) d = std::min<uint64_t>(d, I.fb[f] - *(it - 1)); return d <= o.gapBytes; };
    for (int round = 0; round < 12; ++round) {
        bool ch = false;
        for (size_t f = 0; f < I.n(); ++f) {
            if (Mem(R, f) || foreign[f] || IsHub(I, f) || I.in[f].empty() || I.size(f) <= 8) continue;   // <= 8 bytes: a thunk, not code
            bool all = true; for (uint32_t c : I.in[f]) if (!Prop(R, c)) { all = false; break; }
            if (!all) continue;
            bool nearRun = close(f);
            R.add(f, nearRun ? "callers" : "callers-far", nearRun ? 0.65 : 0.4, std::to_string(I.in[f].size()) + " caller(s), all members" + (nearRun ? "" : "; far from any run")); ch = true;
        }
        for (auto& t : I.tables) {                 // shared stubs (nullsubs, CFG checks) sit in everyone's table: judge by the substantial entries
            size_t big = 0, m = 0; for (uint32_t x : t) if (I.size(x) > 16 && !IsHub(I, x)) { ++big; if (Prop(R, x)) ++m; }
            if (big < 3 || m < 3 || m * 10 < big * 7) continue;
            for (uint32_t x : t) if (I.size(x) > 16 && !IsHub(I, x) && !Mem(R, x) && !foreign[x]) { bool nr = close(x); R.add(x, nr ? "table" : "table-far", nr ? 0.7 : 0.45, std::to_string(m) + "/" + std::to_string(big) + " substantial entries of its table are members" + (nr ? "" : "; far from any run")); ch = true; }
        }
        R.rescore(); if (!ch) break;
    }
}

// A hole between two members that is small and wall-free is part of the same object range: both sides
// are the SDK's and the linker does not interleave a different library's code in a few KB.
inline void Bridge(const Input& I, const Options& o, const std::vector<uint8_t>& foreign, Result& R) {
    size_t prev = (size_t)-1;
    for (size_t f = 0; f < I.n(); ++f) {
        if (!Prop(R, f)) continue;
        if (prev != (size_t)-1 && f > prev + 1 && I.fb[f] - I.fe[prev] <= o.bridgeBytes) {
            bool wall = false; for (size_t g = prev + 1; g < f; ++g) if (foreign[g]) { wall = true; break; }
            if (!wall) for (size_t g = prev + 1; g < f; ++g) R.add(g, "bridge", 0.55, "between members 0x" + [&] { char b[16]; snprintf(b, sizeof b, "%X", I.fb[prev]); return std::string(b); }() + " and 0x" + [&] { char b[16]; snprintf(b, sizeof b, "%X", I.fb[f]); return std::string(b); }());
        }
        prev = f;
    }
    R.rescore();
}

// The whole pipeline for one profile. `all` = every profile's seed Result (computed once by SeedAll);
// the other profiles' strong seeds are walls for this one. all[self] is consumed (moved) and returned grown.
inline std::vector<Result> SeedAll(const Input& I, const std::vector<Profile>& ps, const Options& o, size_t self) {
    std::vector<Result> all(ps.size()); Options none;
    std::atomic<size_t> next{ 0 }; unsigned nt = std::max(1u, std::min<unsigned>(std::thread::hardware_concurrency() / 2, (unsigned)ps.size()));
    std::vector<std::thread> th;                                   // profiles are independent: one regex sweep each
    for (unsigned t = 0; t < nt; ++t) th.emplace_back([&] { for (size_t i; (i = next++) < ps.size();) FindSeeds(I, ps[i], i == self ? o : none, all[i]); });
    for (auto& x : th) x.join();
    return all;
}
inline Result Detect(const Input& I, const Options& o, const std::vector<Result>& all, size_t self) {
    Result R = all[self];
    if (o.noGrow) return R;
    std::vector<const Result*> op; for (size_t i = 0; i < all.size(); ++i) if (i != self) op.push_back(&all[i]);
    std::vector<uint8_t> foreign = ForeignMask(I, op);
    for (size_t f = 0; f < I.n(); ++f) if (R.seed[f] && R.conf[f] >= 0.7) foreign[f] = 0;   // our own evidence wins
    R.foreign = foreign;
    FillRuns(I, o, foreign, R); Closure(I, o, foreign, R); Bridge(I, o, foreign, R); Closure(I, o, foreign, R);
    std::vector<uint32_t> nb;                                   // graph agreement raises a run / extension member
    for (size_t f = 0; f < I.n(); ++f) {
        if (!Mem(R, f) || R.conf[f] >= 0.9) continue;
        Neighbours(I, f, nb); size_t m = 0; for (uint32_t x : nb) if (Prop(R, x)) ++m;
        if (m) R.add(f, "link", 0.3, std::to_string(m) + " of " + std::to_string(nb.size()) + " neighbours are members");
    }
    R.rescore(); return R;
}

} // namespace sdk
