#pragma once
// sdk/Tighten.h -- keeping the C runtime honest. A linker puts the CRT objects in a few contiguous blocks, but its
// functions are called from everywhere, so graph agreement says little about them; what DOES say something is the
// company a function keeps. A function that is claimed for the CRT only by position / closure is released when
//   * it sits inside another SDK's own address span (anchors of that SDK on both sides, close together, no CRT evidence between),
//   * its calls mostly go to game code or to another SDK, or
//   * its callers are mostly another SDK's seeds.
// Funclets (catch$ / dtor$ / filt$ / fin$) inherit the owner of the function whose unwind data names them.
#include "Grow.h"
#include "Funclet.h"

namespace sdk {

struct Spans { std::vector<std::vector<uint32_t>> anchors; };      // by profile: sorted function numbers of strong direct seeds (SDK kind only)

inline Spans BuildSpans(const Input& I, const std::vector<Profile>& ps, const std::vector<Result>& seeds) {
    Spans S; S.anchors.assign(ps.size(), {});
    for (size_t j = 0; j < ps.size(); ++j) { if (ps[j].kind != "sdk" || ps[j].scattered) continue;
        for (size_t f = 0; f < I.n(); ++f) if (seeds[j].seed[f] && seeds[j].conf[f] >= 0.7) S.anchors[j].push_back((uint32_t)f); }
    return S;
}

// is f between two close anchors of an SDK other than `self`, with no direct evidence of `self` between them?
inline bool InForeignSpan(const Input& I, const Spans& S, const std::vector<Result>& seeds, size_t self, size_t f, uint32_t maxGap = 0x10000) {
    for (size_t j = 0; j < S.anchors.size(); ++j) { if (j == self || S.anchors[j].empty()) continue;
        auto& a = S.anchors[j]; auto it = std::lower_bound(a.begin(), a.end(), (uint32_t)f); if (it == a.begin() || it == a.end()) continue;
        uint32_t lo = *(it - 1), hi = *it; if (hi == f || lo == f || I.fb[hi] - I.fe[lo] > maxGap) continue;
        bool own = false; for (size_t g = lo + 1; g < hi && !own; ++g) if (seeds[self].seed[g] && seeds[self].conf[g] >= 0.5) own = true;
        if (!own) return true; }
    return false;
}

inline bool Grown(const Result& R, size_t f) {
    for (auto& e : R.ev[f]) if (e.kind == "string" || e.kind == "path" || e.kind == "name" || e.kind == "sig" || e.kind == "range" || e.kind == "reflection" || e.kind == "fingerprint") return false;
    return !R.ev[f].empty();
}

// release the position-only members of the C runtime that keep the wrong company (see above)
inline void TightenCrt(const Input& I, const Spans& S, const std::vector<Result>& seeds, size_t self, Result& R) {
    size_t n = I.n(); std::vector<uint8_t> mem(n, 0), other(n, 0); for (size_t f = 0; f < n; ++f) mem[f] = R.conf[f] >= 0.5;
    for (size_t j = 0; j < seeds.size(); ++j) if (j != self) for (size_t f = 0; f < n; ++f) if (seeds[j].conf[f] >= 0.7) other[f] = 1;
    std::vector<size_t> drop;
    for (size_t f = 0; f < n; ++f) { if (!mem[f] || !Grown(R, f)) continue;
        if (InForeignSpan(I, S, seeds, self, f)) { drop.push_back(f); continue; }
        size_t lib = 0, bad = 0; for (uint32_t t : I.out[f]) { if (IsHub(I, t) || I.size(t) <= 8) continue; if (mem[t]) ++lib; else ++bad; }
        if (bad >= 2 && bad > lib) { drop.push_back(f); continue; }
        size_t oc = 0; for (uint32_t c : I.in[f]) if (other[c]) ++oc;
        if (!I.in[f].empty() && oc * 2 > I.in[f].size()) drop.push_back(f); }
    for (size_t f : drop) { std::vector<Ev> keep; R.ev[f].swap(keep); R.conf[f] = 0; }
}

} // namespace sdk
