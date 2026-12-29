#pragma once
// sdk/Unknown2.h -- step 2: a localized style token becomes a synthetic profile (`unknown-N`) that is grown
// by the same machinery as a built-in one (runs, closure, bridge), then judged by how SELF-CONTAINED the
// result is: few members called from outside, few calls out to residual game code.
#include "Unknown.h"
#include <unordered_map>
#include <cmath>

namespace sdk {

struct TokInfo { std::vector<uint32_t> fns; std::set<uint32_t> strs; Tok t; };

inline void Metrics(const Input& I, const Attr& A, const std::vector<int>& unkOf, int self, UnkLib& u) {
    size_t entry = 0, outs = 0, outGame = 0;
    for (uint32_t f : u.fns) { bool ext = false; for (uint32_t c : I.in[f]) if (unkOf[c] != self) { ext = true; break; } if (ext) ++entry;
        for (uint32_t t : I.out[f]) { if (IsHub(I, t) || A.owner[t] >= 0) continue; ++outs; if (unkOf[t] != self) ++outGame; } }
    u.entryFrac = u.fns.empty() ? 1 : (double)entry / (double)u.fns.size(); u.outFrac = outs ? (double)outGame / (double)outs : 0;
}

inline std::vector<UnkLib> FindUnknownLibs(const Input& I, const Attr& A, double minConf) {
    size_t n = I.n(); std::unordered_map<std::string, TokInfo> by; std::vector<Tok> tk; std::vector<std::string> root = GameRoot(I, &A.owner);
    for (size_t f = 0; f < n; ++f) { if (A.owner[f] >= 0 || I.size(f) <= 8) continue;
        for (uint32_t s : I.strs[f]) { TokensOf(I.strText[s], tk, &root); for (auto& t : tk) { TokInfo& ti = by[std::string(1, t.kind) + t.key]; ti.t = t; if (ti.fns.empty() || ti.fns.back() != f) ti.fns.push_back((uint32_t)f); ti.strs.insert(s); } } }
    struct Cand { uint32_t lo, hi; std::vector<Tok> toks; std::vector<double> share; size_t strs = 0; };
    std::vector<Cand> cands;
    for (auto& kv : by) { TokInfo& ti = kv.second; if (ti.strs.size() < 4 || ti.fns.size() < 5) continue;
        std::sort(ti.fns.begin(), ti.fns.end()); ti.fns.erase(std::unique(ti.fns.begin(), ti.fns.end()), ti.fns.end());
        size_t bs = 0, bl = 0, s0 = 0;                                         // largest address cluster of the token
        for (size_t i = 1; i <= ti.fns.size(); ++i) if (i == ti.fns.size() || I.fb[ti.fns[i]] - I.fe[ti.fns[i - 1]] > 0x8000) { if (i - s0 > bl) { bl = i - s0; bs = s0; } s0 = i; }
        double share = (double)bl / (double)ti.fns.size(); if (bl < 5 || share < 0.75) continue;
        uint32_t lo = ti.fns[bs], hi = ti.fns[bs + bl - 1]; if (I.fb[hi] - I.fb[lo] > 0x100000) continue;
        bool merged = false; for (auto& c : cands) if (lo <= c.hi + 40 && hi + 40 >= c.lo) { c.lo = std::min(c.lo, lo); c.hi = std::max(c.hi, hi); c.toks.push_back(ti.t); c.share.push_back(share); c.strs += ti.strs.size(); merged = true; break; }
        if (!merged) cands.push_back({ lo, hi, { ti.t }, { share }, ti.strs.size() }); }
    std::sort(cands.begin(), cands.end(), [](const Cand& a, const Cand& b) { return a.lo < b.lo; });
    std::vector<UnkLib> out; std::vector<int> unkOf(n, -1); Options none;
    for (auto& c : cands) {
        Profile p; p.name = "unknown-" + std::to_string(out.size() + 1);
        for (auto& t : c.toks) { Marker m = MakeMarker(TokenRegex(t), t.kind == 'P' ? 0.9 : 0.8, t.kind == 'P'); (t.kind == 'P' ? p.path : p.str).push_back(m); }
        std::vector<Result> all = A.seeds; all.emplace_back(); FindSeeds(I, p, none, all.back());
        for (size_t f = 0; f < n; ++f) if (A.owner[f] >= 0) all.back().conf[f] = 0;            // a library already claimed it
        Result R = Detect(I, none, all, all.size() - 1);
        UnkLib u; u.name = p.name; for (size_t f = 0; f < n; ++f) if (R.conf[f] >= minConf && A.owner[f] < 0 && unkOf[f] < 0 && I.size(f) > 8) u.fns.push_back((uint32_t)f);
        if (u.fns.size() < 6) continue;
        for (uint32_t f : u.fns) { unkOf[f] = (int)out.size(); u.bytes += I.size(f); }
        u.lo = I.fb[u.fns.front()]; u.hi = I.fe[u.fns.back()]; u.strings = c.strs;
        Metrics(I, A, unkOf, (int)out.size(), u);
        double loc = 0; for (double s : c.share) loc += s; loc /= (double)c.share.size();
        u.conf = std::min(0.95, 0.25 + 0.2 * loc + 0.25 * (1 - u.entryFrac) + 0.25 * (1 - u.outFrac) + 0.02 * std::min<size_t>(c.toks.size(), 5));
        for (auto& t : c.toks) { u.tokens.push_back(std::string(1, t.kind) + ":" + t.key);
            const char* kn = t.kind == 'P' ? "source dir" : t.kind == 'N' ? "namespace" : t.kind == 'M' ? "message prefix" : t.kind == 'C' ? "camel prefix" : "identifier prefix"; u.evidence.push_back(std::string(kn) + " `" + t.key + "`"); }
        u.evidence.push_back(std::to_string(u.fns.size()) + " functions in one run; " + std::to_string((int)(u.entryFrac * 100)) + "% called from outside, " + std::to_string((int)(u.outFrac * 100)) + "% of calls go to game code");
        char k0 = c.toks[0].kind; double eMax = k0 == 'P' ? 0.45 : (k0 == 'I' || k0 == 'N') ? 0.35 : 0.25, oMax = k0 == 'P' ? 0.30 : (k0 == 'I' || k0 == 'N') ? 0.20 : 0.12;
        if (u.conf < 0.5 || u.outFrac > oMax || u.entryFrac > eMax || u.fns.size() > 4000) { for (uint32_t f : u.fns) unkOf[f] = -1; continue; }
        out.push_back(u);
    }
    return out;
}

} // namespace sdk
