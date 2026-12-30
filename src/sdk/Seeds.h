#pragma once
// sdk/Seeds.h -- step 1 of detection: DIRECT evidence. A function is a seed when it references a
// string / source path the profile knows, already carries a name the profile recognises, was matched
// by one of the profile's signature sets, or sits in a range the user named. Each piece of evidence
// has a weight; a function's confidence is the noisy-OR of its distinct pieces.
#include "Input.h"
#include "Profile.h"
#include "Fingerprint2.h"
#include "Funclet.h"
#include <set>

namespace sdk {

struct Ev { std::string kind; double w = 0; std::string detail; };

struct Options {
    std::vector<Marker> seedStr, seedPath, seedName;     // user seeds (--seed-string / --seed-source / --seed-name)
    std::vector<std::pair<uint32_t, uint32_t>> seedRanges;   // --seed-range lo-hi (rva), every function inside
    double minConf = 0.5;        // reporting threshold
    uint32_t gapBytes = 0x40000; // contiguity: most bytes between two strong seeds of one run
    uint32_t bridgeBytes = 0x10000; // a wall-free hole this small between two members is filled
    size_t minAnchors = 3;       // fewest strong seeds a cluster needs before its gaps are filled
    int extMiss = 10;            // extension past a run's end tolerates this many unlinked functions
    bool noGrow = false;         // seeds only
};

inline double OrW(const std::vector<Ev>& v) { double q = 1; for (auto& e : v) q *= 1 - e.w; return 1 - q; }

struct Result {
    std::string sdk;
    std::vector<std::vector<Ev>> ev;       // by function number
    std::vector<double> conf;
    bool scattered = false;                // the profile is linked in pieces all over .text: its seeds are not walls for other SDKs
    std::vector<uint8_t> foreign;          // 1 = CRT / signature-named utility, 2 = another SDK's strong seed (never a member via runs)
    std::vector<uint8_t> isolated;         // 1 = a strong seed outside any cluster of >= minAnchors: a member, but it grows nothing
    std::vector<uint8_t> seed;             // 1 = direct evidence from strings / paths / names / sigs / user ranges
    struct Run { size_t first = 0, last = 0, seeds = 0, members = 0; uint32_t lo = 0, hi = 0; };
    std::vector<Run> runs;
    void add(size_t f, const char* kind, double w, const std::string& detail) {
        for (auto& e : ev[f]) if (e.kind == kind) { if (w > e.w) { e.w = w; e.detail = detail; } return; }
        ev[f].push_back({ kind, w, detail });
    }
    void rescore() { for (size_t i = 0; i < ev.size(); ++i) conf[i] = OrW(ev[i]); }
};

inline std::string Clip(const std::string& s, size_t n = 60) { std::string o; for (char c : s) o += (c == '\n' || c == '\t') ? ' ' : c; return o.size() > n ? o.substr(0, n) + "..." : o; }

// import / delay-load stubs by their bytes: `jmp [rip+d]` (an import thunk) or `lea rax,[rip+d]; jmp rel` (a delay-load stub)
template <class Res> void ThunkSeeds(const Input& I, Res& R) {
    if (!I.rd) return; uint8_t b[16];
    for (size_t f = 0; f < I.n(); ++f) { uint32_t sz = I.size(f); if (sz < 6 || sz > 16 || !I.rd(I.fb[f], b, sz)) continue;
        size_t o = (sz >= 8 && b[0] == 0x48 && b[1] == 0xFF && b[2] == 0x25) ? 1 : 0;
        if (b[o] == 0xFF && b[o + 1] == 0x25 && sz <= 8 + o) R.add(f, "stub", 0.9, "jmp [rip+disp] (import thunk)");
        else if (sz >= 12 && sz <= 16 && b[0] == 0x48 && b[1] == 0x8D && b[2] == 0x05 && b[7] == 0xE9) R.add(f, "stub", 0.85, "lea rax,[rip+disp]; jmp (delay-load stub)"); }
}
// the EH runtime by use: a function that many unwind infos name as their exception handler (__CxxFrameHandler3,
// __C_specific_handler, __GSHandlerCheck*, a custom language handler)
template <class Res> void HandlerSeeds(const Input& I, Res& R) {
    FuncletMap M = FindFunclets(I);
    for (auto& kv : M.handlerUse) { int f = I.fnStart(kv.first); if (f < 0 || kv.second < 3) continue;
        R.add((size_t)f, "handler", kv.second >= 20 ? 0.92 : 0.8, "exception handler of " + std::to_string(kv.second) + " unwind infos"); }
}

inline void FindSeeds(const Input& I, const Profile& p, const Options& o, Result& R) {
    size_t n = I.n(); R.sdk = p.name; R.scattered = p.scattered; R.ev.assign(n, {}); R.conf.assign(n, 0); R.seed.assign(n, 0); R.isolated.assign(n, 0);
    std::vector<std::pair<double, double>> sw(I.strText.size(), { -1, -1 });   // per string: (weight, user weight)
    std::vector<std::string> swhy(I.strText.size());
    for (size_t s = 0; s < I.strText.size(); ++s) {
        const Marker* m = nullptr; double a = Score(p.str, I.strText[s], &m); double b = Score(o.seedStr, I.strText[s]);
        double c = Score(p.path, I.strText[s]), d = Score(o.seedPath, I.strText[s]);
        sw[s] = { a > b ? a : b, c > d ? c : d }; swhy[s] = I.strText[s];
    }
    for (size_t f = 0; f < n; ++f) {
        std::vector<double> sv, pv; std::string sd, pd;
        for (uint32_t s : I.strs[f]) {
            if (sw[s].first > 0) { sv.push_back(sw[s].first); if (sd.empty()) sd = Clip(I.strText[s]); }
            if (sw[s].second > 0) { pv.push_back(sw[s].second); if (pd.empty()) pd = Clip(I.strText[s], 240); }
        }
        auto combine = [](std::vector<double>& v) { std::sort(v.rbegin(), v.rend()); double q = 1; for (size_t i = 0; i < v.size() && i < 3; ++i) q *= 1 - v[i] * (i ? 0.5 : 1); return 1 - q; };
        if (!sv.empty()) R.add(f, "string", std::min(0.97, combine(sv)), sd + (sv.size() > 1 ? " (+" + std::to_string(sv.size() - 1) + ")" : ""));
        if (!pv.empty()) R.add(f, "path", std::min(0.99, combine(pv)), pd);
        if (!I.name[f].empty() && I.nameBy[f].compare(0, 3, "sdk") != 0) {
            double w = Score(p.fname, I.name[f]), u = Score(o.seedName, I.name[f]);
            if (w < u) w = u; if (w > 0) R.add(f, "name", w, I.name[f]);
            for (auto& sg : p.sigs) if (I.nameBy[f] == "sig:" + sg) R.add(f, "sig", 0.9, I.nameBy[f]);
        }
        for (auto& r : o.seedRanges) if (I.fb[f] >= r.first && I.fb[f] < r.second) R.add(f, "range", 0.95, "user range");
        if (!R.ev[f].empty()) R.seed[f] = 1;
    }
    if (p.fprint.find("libjpeg") != std::string::npos) FpSeeds(I, JpegFingerprints(), R);
    if (p.fprint.find("zlib") != std::string::npos) FpSeeds(I, ZlibFingerprints(), R);
    if (p.fprint == "thunks") ThunkSeeds(I, R);
    if (p.fprint == "eh") HandlerSeeds(I, R);
    if (!p.fprint.empty()) for (size_t f = 0; f < n; ++f) if (!R.ev[f].empty()) R.seed[f] = 1;
    R.rescore();
}

} // namespace sdk
