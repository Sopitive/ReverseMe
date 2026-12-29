#pragma once
// sdk/Version2.h -- tier 2 version identification: best match against REFERENCE BUILDS already cached
// under <cache>/refs/<lib>-<version>-... (made by `sdk refbuild`; see docs/release/SDK.md SDKNAMES). Uses
// the SAME T1 exact-byte-match machinery `sdk names --ref` runs first (sdk/RefMatch.h ExactPairs), just
// counts matches per candidate instead of merging a full proposal list, so it stays cheap enough to run
// opportunistically from `sdk detect`/`members`/`auto`. No reference is ever built here: `sdk refbuild` is
// a separate, deliberate, slow step; this only USES whatever is already on disk.
#include "Version.h"
#include "RefMatch.h"
#include <filesystem>

namespace sdkverb {

inline std::string SdkNamesCacheRoot() {
    if (const char* e = getenv("RM_SDKNAMES_CACHE")) return e;
    if (const char* h = getenv("HOME")) return std::string(h) + "/.cache/reverseme-sdknames";
#ifdef _WIN32
    if (const char* h = getenv("USERPROFILE")) return std::string(h) + "/.cache/reverseme-sdknames";
#endif
    return "./.cache/reverseme-sdknames";
}

// Every <cache>/refs/<dir>/ref.meta whose own `profile=` (or `lib=`) field names this library, newest
// directory name first (refbuild's own naming puts the toolset/opt in the name, not an order).
inline std::vector<std::string> FindCachedRefs(const std::string& lib, size_t limit = 6) {
    namespace fs = std::filesystem; std::vector<std::string> out; std::error_code ec;
    fs::path refs = fs::path(SdkNamesCacheRoot()) / "refs";
    if (!fs::is_directory(refs, ec)) return out;
    for (auto& e : fs::directory_iterator(refs, ec)) {
        if (ec || !e.is_directory()) continue;
        fs::path meta = e.path() / "ref.meta"; if (!fs::exists(meta, ec)) continue;
        auto kv = ReadKv(meta.string());
        if (kv["profile"] != lib && kv["lib"] != lib) continue;
        out.push_back(e.path().string());
    }
    std::sort(out.begin(), out.end());
    if (out.size() > limit) out.resize(limit);
    return out;
}

struct Tier2Cand { std::string dir, version, toolset, opt; size_t t1 = 0, refFns = 0; };

// T1 exact-byte-match count of C's current members against ONE reference directory: cheap (only the T1
// pass of `sdk names --ref`, not the full T1..T5 pipeline).
inline bool ScoreRefCandidate(Ctx& C, const std::string& dir, Tier2Cand& out) {
    RefSide R; std::string err; if (!LoadRef(dir, R, err)) return false;
    XSide SA; if (!BuildSide(SA, C, C.isMem)) return false;
    SigMaker sm; const sdk::Input& I = C.L.in;
    std::vector<uint64_t> a0(I.n(), 0), a1(I.n(), 0);
    for (size_t f = 0; f < I.n(); ++f) if (C.isMem[f]) { ByteSigs s = sm.Make(SA.im, I.fb[f], I.fe[f]); a0[f] = s.l0; a1[f] = s.l1; }
    std::vector<RMatch> ex; std::vector<uint8_t> usedA(I.n(), 0), usedB(R.S.fx.size(), 0);
    ExactPairs(SA, C.isMem, a0, a1, R, ex, usedA, usedB);
    out.dir = dir; out.version = R.version.empty() ? "?" : R.version; out.toolset = R.toolset; out.opt = R.opt; out.t1 = ex.size();
    for (size_t g = 0; g < R.want.size(); ++g) out.refFns += R.want[g];
    return true;
}

// Tier 2: score every cached reference, report the best and the runner-up. A "clear" win needs at least
// kMinT1 exact matches; the runner-up is always shown when there is one, so this is honest about how
// close the call was (docs/release/SDK.md "version detection": "report ... with the runner-up's score
// shown too"). Returns false (no opinion) when nothing is cached, or the winner has too few matches to
// mean anything; `why` (when given) always says which, for the "unknown" message in DetectVersionFull.
inline bool VersionTier2(Ctx& C, const std::string& lib, sdk::VerInfo& out, size_t kMinT1 = 3, std::string* why = nullptr) {
    auto dirs = FindCachedRefs(lib);
    if (dirs.empty()) { if (why) *why = "no cached reference build under " + SdkNamesCacheRoot() + "/refs (`sdk refbuild " + lib + "` builds one)"; return false; }
    std::vector<Tier2Cand> scored;
    for (auto& d : dirs) { Tier2Cand c; if (ScoreRefCandidate(C, d, c)) scored.push_back(c); }
    if (scored.empty()) { if (why) *why = std::to_string(dirs.size()) + " cached reference(s) found but none could be loaded"; return false; }
    std::stable_sort(scored.begin(), scored.end(), [](const Tier2Cand& x, const Tier2Cand& y) { return x.t1 > y.t1; });
    const Tier2Cand& best = scored[0];
    if (best.t1 < kMinT1) { if (why) *why = std::to_string(scored.size()) + " cached reference(s) tested (" + best.version +
        " best at " + std::to_string(best.t1) + " exact-byte T1 match(es) of " + std::to_string(best.refFns) +
        "), none with enough matches (need >= " + std::to_string(kMinT1) + ") to call"; return false; }
    out.tier = "probable"; out.value = best.version; out.refDir = best.dir;
    out.evidence = "best match against " + std::to_string(scored.size()) + " candidate(s) tested: " + best.version +
        " (" + best.toolset + "/" + best.opt + ") has " + std::to_string(best.t1) + " exact-byte T1 match(es) of " +
        std::to_string(best.refFns) + " reference function(s) (" + best.dir + ")";
    if (scored.size() > 1) {
        const Tier2Cand& ru = scored[1];
        out.hasRunnerUp = true; out.ruValue = ru.version;
        out.ruEvidence = ru.version + " (" + ru.toolset + "/" + ru.opt + "): " + std::to_string(ru.t1) + " exact-byte T1 match(es) of " +
            std::to_string(ru.refFns) + " reference function(s) (" + ru.dir + ")";
    }
    return true;
}

// The full pipeline for one library, given a Ctx already `Prepare()`d for it (C.isMem = this library's
// membership): tier 1 (string) -> tier 2 (cached reference match) -> tier 3 (era by name) -> unknown.
inline sdk::VerInfo DetectVersionFull(Ctx& C, const std::string& lib) {
    sdk::VerInfo out; const sdk::Input& I = C.L.in;
    auto profs = sdk::VersionProfiles(); const sdk::VersionProfile* P = sdk::FindVersionProfile(profs, lib);
    if (P && sdk::VersionTier1(I, C.isMem, *P, out)) return out;
    std::string t2why; if (VersionTier2(C, lib, out, 3, &t2why)) return out;
    if (P && sdk::VersionEra(I, *P, out)) return out;
    out.tier = "unknown";
    out.evidence = P ? "no version string referenced by a member function; " + t2why + "; and no named legacy/modern symbol to date the design"
                     : "no public source for " + lib + " (no version-string profile, no reference build is possible)";
    return out;
}

// Same pipeline, given only the attribution mask (no Ctx: used from `sdk detect`/`auto`, which build ONE
// combined AutoCtx for every profile at once). `ctxForTier2` is the AutoCtx's own Ctx (sdk/Auto.h: `AutoCtx::C`),
// reused so tier 2 does not reload the module; `mask` is this one library's membership (A.owner[f]==libIdx).
inline sdk::VerInfo DetectVersionFull(Ctx& ctxForTier2, const std::string& lib, const std::vector<uint8_t>& mask) {
    std::vector<uint8_t> save = ctxForTier2.isMem; ctxForTier2.isMem = mask;
    sdk::VerInfo out = DetectVersionFull(ctxForTier2, lib);
    ctxForTier2.isMem = save; return out;
}

} // namespace sdkverb
