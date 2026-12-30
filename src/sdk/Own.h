#pragma once
// sdk/Own.h -- AUTO mode core: run every profile, resolve overlaps, and say which library (if any) owns
// each function. A function claimed by two profiles goes to the better evidence (direct > grown, then the
// higher confidence); the loser is kept as `second` so a contested function can be reported.
#include "Grow.h"
#include "Tighten.h"
#include "Names.h"
#include <thread>

namespace sdk {

struct Attr {
    std::vector<Profile> ps; std::vector<Result> res; std::vector<uint8_t> active;     // by profile
    std::vector<int16_t> owner, second;                                               // by function: profile index, -1 none
    std::vector<float> conf; std::vector<std::string> how;                            // winning confidence + its strongest evidence kind
    std::vector<size_t> nStrong, nMem, nBytes;                                       // by profile
    std::vector<std::vector<HkClass>> classes; std::vector<std::vector<NameRec>> names;   // by profile: reflection recovered for profiles that ask for it
    std::vector<Result> seeds;                                                      // by profile: direct evidence only (the walls of later profiles)
    size_t contested = 0, funclets = 0, refunc = 0;   // EH funclets found / whose owner was changed to their parent's
    bool Is(size_t f) const { return owner[f] >= 0; }
    const std::string& Name(size_t f) const { static const std::string none; return owner[f] >= 0 ? ps[(size_t)owner[f]].name : none; }
};

inline int EvRank(const std::string& k) { return (k == "string" || k == "path" || k == "name" || k == "sig" || k == "range" || k == "reflection" || k == "fingerprint" || k == "stub" || k == "handler") ? 2 : (k == "table" || k == "callers" || k == "run") ? 1 : 0; }

inline std::string BestKind(const std::vector<Ev>& ev) { const Ev* b = nullptr; for (auto& e : ev) if (!b || e.w > b->w) b = &e; return b ? b->kind : ""; }

// Havok-style reflection: the recovered class initialisers / vtable slots are direct evidence for their functions.
inline void ReflectEvidence(const Input& I, const Profile& p, Result& R, std::vector<HkClass>& cls, std::vector<NameRec>& names) {
    cls = ScanHkClasses(I, p); names = NameFromClasses(I, cls);
    for (auto& n : names) if (n.kind == "function") { int f = I.fnStart(n.rva);
        if (f >= 0 && R.conf[(size_t)f] < 0.5 && !IsUtilityName(I.nameBy[(size_t)f]) && !IsHub(I, (size_t)f) && I.size((size_t)f) > 8)
            R.add((size_t)f, "reflection", n.conf == "high" ? 0.97 : n.conf == "med" ? 0.9 : 0.85, n.name); }
    R.rescore();
}

// A function that is a member only because of where it sits (run / extension / bridge / closure) but whose calls mostly go
// to GAME code (functions no library owns) is the program's glue, not the library's: a library calls itself, the CRT and
// shared helpers. Direct evidence (string, path, name, signature, reflection) is never revoked.
inline void Refine(const Input& I, Attr& A) {
    for (int round = 0; round < 3; ++round) { size_t dropped = 0; std::vector<size_t> drop;
        for (size_t f = 0; f < I.n(); ++f) { if (A.owner[f] < 0 || EvRank(A.how[f]) >= 2) continue;
            size_t lib = 0, game = 0; for (uint32_t t : I.out[f]) { if (IsHub(I, t) || I.size(t) <= 8) continue; if (A.owner[t] >= 0) ++lib; else ++game; }
            if (game >= 2 && game * 3 >= (lib + game) * 1) drop.push_back(f); }
        for (size_t f : drop) { size_t p = (size_t)A.owner[f]; A.owner[f] = -1; A.conf[f] = 0; A.how[f] = ""; --A.nMem[p]; A.nBytes[p] -= I.size(f); ++dropped; }
        if (!dropped) break; }
}

// A funclet (catch$ / dtor$ / filt$ / fin$) belongs to the owner of the function whose unwind data names it: the game's, an SDK's, or the CRT's own.
inline void InheritFunclets(const Input& I, Attr& A) {
    FuncletMap M = FindFunclets(I); A.funclets = M.funclets;
    for (size_t f = 0; f < I.n(); ++f) { if (M.parents[f].empty()) continue;
        std::set<int> roots; FuncletRoots(M, f, roots); if (roots.count((int)f)) continue;
        int want = A.owner[(size_t)*roots.begin()], r = *roots.begin(); bool same = true;
        for (int x : roots) if (A.owner[(size_t)x] != want) same = false;
        if (!same) want = -1;                                                          // a folded funclet shared by owners that differ: nobody's library
        if (A.owner[f] == want) continue;
        A.owner[f] = (int16_t)want; A.second[f] = -1; A.how[f] = want >= 0 ? "funclet" : ""; A.conf[f] = want >= 0 ? A.conf[(size_t)r] : 0.f; ++A.refunc;
        if (want >= 0) { A.res[(size_t)want].ev[f].push_back({ "funclet", (double)A.conf[(size_t)r], "EH funclet of the function at 0x" + HexS(I.fb[(size_t)r]) }); A.res[(size_t)want].conf[f] = A.conf[(size_t)r]; } }
    std::fill(A.nMem.begin(), A.nMem.end(), 0); std::fill(A.nBytes.begin(), A.nBytes.end(), 0);
    for (size_t f = 0; f < I.n(); ++f) if (A.owner[f] >= 0) { ++A.nMem[(size_t)A.owner[f]]; A.nBytes[(size_t)A.owner[f]] += I.size(f); }
}

inline Attr AttributeAll(const Input& I, const std::vector<Profile>& ps, double minConf, size_t minStrong = 3, const Options* extra = nullptr) {
    Attr A; A.ps = ps; Options none; size_t n = I.n(), np = ps.size();
    std::vector<Result>& seeds = A.seeds; seeds = SeedAll(I, ps, extra ? *extra : none, np);
    Spans SP = BuildSpans(I, ps, seeds);
    A.classes.assign(np, {}); A.names.assign(np, {}); A.res.assign(np, Result()); A.active.assign(np, 0); A.nStrong.assign(np, 0); A.nMem.assign(np, 0); A.nBytes.assign(np, 0);
    for (size_t i = 0; i < np; ++i) { size_t k = 0; for (size_t f = 0; f < n; ++f) if (seeds[i].seed[f] && seeds[i].conf[f] >= 0.7) ++k;
        A.nStrong[i] = k; A.active[i] = k >= (ps[i].scattered ? 1 : minStrong); }
    std::atomic<size_t> next{ 0 }; std::vector<std::thread> th; unsigned nt = std::max(1u, std::min<unsigned>(std::thread::hardware_concurrency() / 2, 8u));
    for (unsigned t = 0; t < nt; ++t) th.emplace_back([&] { for (size_t i; (i = next++) < np;) {
        if (!A.active[i]) continue;
        Options so; so.gapBytes = 0x2000; so.minAnchors = 2; so.bridgeBytes = 0x400; so.extMiss = 3;      // scattered library: only tight local runs
        Options co; co.gapBytes = 0x10000; co.bridgeBytes = 0x1000; co.extMiss = 3;                   // the C runtime is a few contiguous objects, not a 256 KB neighbourhood
        Options sd; sd.noGrow = true;                                                                 // EH helpers / import stubs: direct evidence only
        A.res[i] = Detect(I, ps[i].seedsOnly ? sd : ps[i].scattered ? so : ps[i].kind == "crt" ? co : none, seeds, i);
        if (ps[i].kind == "crt") TightenCrt(I, SP, seeds, i, A.res[i]);
        if (!ps[i].reflect.empty()) ReflectEvidence(I, ps[i], A.res[i], A.classes[i], A.names[i]); } });
    for (auto& x : th) x.join();
    A.owner.assign(n, -1); A.second.assign(n, -1); A.conf.assign(n, 0); A.how.assign(n, "");
    for (size_t f = 0; f < n; ++f) {
        int best = -1, runner = -1; double bs = 0, rs = 0;
        for (size_t i = 0; i < np; ++i) { if (!A.active[i] || A.res[i].conf[f] < minConf) continue;
            std::string k = BestKind(A.res[i].ev[f]); double s = A.res[i].conf[f] + 0.5 * EvRank(k);       // direct evidence outranks grown evidence
            if (EvRank(k) >= 2 && (ps[i].kind == "crt-eh" || ps[i].kind == "thunk")) s += 0.3;          // the specific runtime kind beats the general one
            else if (EvRank(k) < 2 && ps[i].kind == "crt" && InForeignSpan(I, SP, seeds, i, f)) s -= 1.0;                      // grown only, inside another SDK's own address span
            if (s > bs) { runner = best; rs = bs; best = (int)i; bs = s; } else if (s > rs) { runner = (int)i; rs = s; } }
        A.owner[f] = (int16_t)best; A.second[f] = (int16_t)runner;
        if (best >= 0) { A.conf[f] = (float)A.res[(size_t)best].conf[f]; A.how[f] = BestKind(A.res[(size_t)best].ev[f]); ++A.nMem[(size_t)best]; A.nBytes[(size_t)best] += I.size(f); if (runner >= 0) ++A.contested; }
    }
    Refine(I, A);
    InheritFunclets(I, A);
    return A;
}

} // namespace sdk
