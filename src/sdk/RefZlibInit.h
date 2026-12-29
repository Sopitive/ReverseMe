#pragma once
// sdk/RefZlibInit.h -- T3 anchor for zlib: the ABI-compatibility-check
// convention baked into zlib's own public headers (zlib.h):
//
//   #define inflateInit(strm) \
//       inflateInit_((strm), ZLIB_VERSION, (int)sizeof(z_stream))
//   #define inflateInit2(strm, windowBits) \
//       inflateInit2_((strm),(windowBits),ZLIB_VERSION,(int)sizeof(z_stream))
//   #define deflateInit(strm, level) \
//       deflateInit_((strm),(level),ZLIB_VERSION,(int)sizeof(z_stream))
//   #define deflateInit2(strm, level, method, windowBits, memLevel, strategy) \
//       deflateInit2_((strm),(level),(method),(windowBits),(memLevel), \
//                      (strategy), ZLIB_VERSION, (int)sizeof(z_stream))
//
// Every real call site therefore passes the library's OWN detected version
// string and a plausible sizeof(z_stream) immediate as its LAST TWO Win64
// integer arguments. Which argument SLOT the version string lands in (which
// is the same thing as the total argument count) identifies the callee:
//
//   version in rdx (slot 2), size in r8 (slot 3)  -> 3 args -> inflateInit_
//       UNAMBIGUOUS (no other zlib init function takes exactly 3 args)
//   version in r8 (slot 3), size in r9 (slot 4)    -> 4 args -> deflateInit_
//       OR inflateInit2_ -- AMBIGUOUS, same slot shape, same arg count
//   version in [rsp+0x30] (slot 7), size in [rsp+0x38] (slot 8) -> 8 args
//       -> deflateInit2_   UNAMBIGUOUS
//
// The ambiguous 4-arg case is reported as a CANDIDATE SET (conf=low, so
// `--apply` never writes it -- see RefCmd2.h's `p.conf != "low"` gate),
// the same honesty rule this project already uses for devirt's `candidates`
// ("may be: A | B", docs/release/DEVIRT.md): never guess one.
//
// Argument reconstruction reuses pathpp::TraceGp / pathpp::TraceStackArg
// (PathAnalysis.h, the backend of `callsites`): backward, calling-convention
// -aware dataflow over the decoded CFG -- the SAME primitive `callsites`
// uses, not a second, ad hoc byte-pattern matcher. No raw-byte adjacency
// scanning is used anywhere in this file.
#include "RefErr.h"
#include "Version.h"
#include "Boundary.h"
#include <regex>

namespace sdkverb {

struct ZlibInitStats {
    size_t membersScanned = 0, callSitesSeen = 0, callSitesMatched = 0;
    size_t unambiguous = 0, ambiguous = 0, conflicts = 0, dupNames = 0;
};
inline ZlibInitStats& LastZlibInitStats() { static ZlibInitStats s; return s; }

// One call site classified as an Init_ shim call: which slot held the
// version string, which slot held the size, and what those values were.
struct ZInitHit {
    int verSlot = 0, sizeSlot = 0;
    int64_t sizeImm = 0;
    std::string verStr;
    uint64_t siteVa = 0;
    uint32_t callerRva = 0;
};

// The generic zlib version-literal shape (ZLIB_VERSION on any release,
// "1.1.4", "1.2.11", "1.2.11a", ...), used when the library's own detected
// version string (sdk::VersionTier1) isn't available for an exact match.
inline bool ZVersionLike(const std::string& s) {
    static const std::regex re(R"(^\d\.\d(\.\d+)?[a-z]?$)");
    return std::regex_match(s, re);
}

// (verSlot, sizeSlot) -> callee identity. False for any pair that isn't one
// of zlib's three real Init_ shapes (sizeSlot must be the very next slot
// after verSlot: zlib always passes version then size, in that order, as
// its last two arguments -- see the macros above).
inline bool ZClassify(int verSlot, int sizeSlot, std::string& sole,
                      std::vector<std::string>& cands) {
    if (sizeSlot != verSlot + 1) return false;
    if (verSlot == 2) { sole = "inflateInit_"; return true; }
    if (verSlot == 3) { cands = { "deflateInit_", "inflateInit2_" }; return true; }
    if (verSlot == 7) { sole = "deflateInit2_"; return true; }
    return false;
}

// Trace one Win64 integer argument slot (2..8; slot 1 is always the
// z_stream* and never version/size, so it is never asked for here) at a
// call site, reusing the exact backward tracer `callsites` uses.
inline bool ZArgAt(csh h, const PeGeom& g, const guardpp::FnCfg& fn,
                   int blk, size_t idx, int slot, pathpp::ArgVal& out) {
    if (slot == 2) { out = pathpp::TraceGp(h, g, fn, blk, idx, 2, 4); return true; }
    if (slot == 3) { out = pathpp::TraceGp(h, g, fn, blk, idx, 8, 4); return true; }
    if (slot == 4) { out = pathpp::TraceGp(h, g, fn, blk, idx, 9, 4); return true; }
    if (slot >= 5 && slot <= 8) return pathpp::TraceStackArg(h, g, fn, blk, idx, slot, out);
    return false;
}

// Candidate CALLER functions: every zlib member (the shim itself may call a
// sibling), plus every non-member function the boundary shows calling a
// member DIRECTLY (sdk::ComputeBoundary's `entries`). A real `inflateInit`/
// `deflateInit` call site is just as likely to sit in ordinary game/engine
// code that merely links zlib as inside zlib's own object files -- the
// worked example in the task (sub_140E88D70) is itself such a thin, callable
// wrapper, but the SAME callee is also reached directly from outside the
// library (reach_tag_test.exe's sub_14024E190). Bounded by the boundary
// edges already computed for membership, not a whole-binary rescan.
inline std::vector<size_t> ZlibCallerSet(const Ctx& C) {
    const sdk::Input& I = C.L.in;
    std::vector<size_t> out;
    for (size_t f = 0; f < I.n(); ++f) if (C.isMem[f]) out.push_back(f);
    sdk::Boundary B = sdk::ComputeBoundary(I, C.isMem);
    std::set<uint32_t> extra;
    for (auto& e : B.entries) for (uint32_t c : e.callers) extra.insert(c);
    for (uint32_t c : extra) out.push_back((size_t)c);
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

// Scan every zlib member function's call sites, plus every direct boundary
// caller's, and classify the ones shaped like an Init_ shim call. Returns
// hits grouped by CALLEE rva (the function named, not the caller).
inline std::map<uint32_t, std::vector<ZInitHit>>
ZlibInitScan(const Ctx& C, const PeGeom& g, const std::string& exactVer) {
    const sdk::Input& I = C.L.in;
    std::map<uint32_t, std::vector<ZInitHit>> hits;
    csh h = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return hits;
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    ZlibInitStats& st = LastZlibInitStats();
    static const int kVerSlots[3] = { 2, 3, 7 };
    std::vector<size_t> callers = ZlibCallerSet(C);

    for (size_t f : callers) {
        guardpp::FnCfg fn;
        guardpp::DecodeFn(g, I.fb[f], fn);
        if (!fn.ok) continue;
        ++st.membersScanned;
        for (size_t idx = 0; idx < fn.ins.size(); ++idx) {
            const guardpp::Ins& In = fn.ins[idx];
            if (!In.isCall || !In.hasTarget) continue;
            int blk = fn.blockContaining(In.addr);
            if (blk < 0) continue;
            ++st.callSitesSeen;
            if (In.target < g.base) continue;
            uint32_t calleeRva = (uint32_t)(In.target - g.base);

            for (int vs : kVerSlots) {
                pathpp::ArgVal va, vb;
                if (!ZArgAt(h, g, fn, blk, idx, vs, va)) continue;
                if (!ZArgAt(h, g, fn, blk, idx, vs + 1, vb)) continue;
                if (va.kind != "immediate" || !va.haveImm) continue;
                if (vb.kind != "immediate" || !vb.haveImm) continue;
                if ((uint64_t)va.imm < g.base) continue;
                uint32_t srva = (uint32_t)((uint64_t)va.imm - g.base);
                std::string s = I.cstr(srva);
                if (s.empty()) continue;
                bool verOk = (!exactVer.empty() && s == exactVer) || ZVersionLike(s);
                if (!verOk) continue;
                if (vb.imm < 0x30 || vb.imm > 0xC0) continue;

                ZInitHit hit;
                hit.verSlot = vs; hit.sizeSlot = vs + 1; hit.sizeImm = vb.imm;
                hit.verStr = s; hit.siteVa = In.addr; hit.callerRva = I.fb[f];
                hits[calleeRva].push_back(hit);
                ++st.callSitesMatched;
                break;   // one shape matched; the others can't also fit this site
            }
        }
    }
    cs_close(&h);
    return hits;
}

inline std::string ZSiteList(const std::vector<ZInitHit>& hits, size_t max) {
    std::ostringstream o;
    for (size_t i = 0; i < hits.size() && i < max; ++i) {
        if (i) o << ", ";
        char b[32]; std::snprintf(b, sizeof b, "0x%llX", (unsigned long long)hits[i].siteVa);
        o << b;
    }
    if (hits.size() > max) o << ", +" << (hits.size() - max) << " more";
    return o.str();
}

// The public entry point: `AnchorProps` dispatches to this when sdkName ==
// "zlib". Produces one Prop per distinct callee rva, following exactly the
// Prop/evidence/tier/score shape the OpenSSL anchor already produces (same
// `sdk names` JSON, `--apply`, GUI evidence panel: no downstream changes).
inline std::vector<Prop> ZlibInitAnchor(const Ctx& C) {
    std::vector<Prop> out;
    ZlibInitStats& st = LastZlibInitStats(); st = ZlibInitStats();
    const sdk::Input& I = C.L.in;

    PeGeom g;
    g.moduleName = C.L.modName; g.path = C.L.path; g.base = I.base;
    g.img = C.L.img; g.secs = C.L.secs;

    std::string exactVer;
    const sdk::VersionProfile* vp = sdk::FindVersionProfile(sdk::VersionProfiles(), "zlib");
    sdk::VerInfo ver;
    if (vp && sdk::VersionTier1(I, C.isMem, *vp, ver)) exactVer = ver.value;

    std::map<uint32_t, std::vector<ZInitHit>> hits = ZlibInitScan(C, g, exactVer);

    std::map<std::string, std::vector<size_t>> byName;
    for (auto& kv : hits) {
        uint32_t calleeRva = kv.first;
        std::vector<ZInitHit>& hh = kv.second;
        std::set<std::pair<int, int>> shapes;
        for (auto& x : hh) shapes.insert({ x.verSlot, x.sizeSlot });

        std::map<std::pair<int, int>, int> cnt;
        for (auto& x : hh) ++cnt[{ x.verSlot, x.sizeSlot }];
        auto best = std::max_element(cnt.begin(), cnt.end(),
            [](const std::pair<const std::pair<int,int>, int>& a,
               const std::pair<const std::pair<int,int>, int>& b) { return a.second < b.second; });

        std::string sole; std::vector<std::string> cands;
        if (!ZClassify(best->first.first, best->first.second, sole, cands)) continue;
        bool conflict = shapes.size() > 1;
        if (conflict) ++st.conflicts;

        Prop p; p.rva = calleeRva; p.tier = "T3"; p.library = "zlib"; p.kind = "function";
        std::ostringstream ev;
        ev << "T3: " << hh.size() << " call site(s) [" << ZSiteList(hh, 4) << "] pass the zlib "
           << "version string \"" << hh[0].verStr << "\" and a plausible sizeof(z_stream) immediate "
           << "0x" << std::hex << hh[0].sizeImm << std::dec << " as the LAST TWO of "
           << (best->first.second) << " total Win64 integer argument(s) (version in slot "
           << best->first.first << ", size in slot " << best->first.second << ") -- zlib's own "
           << "ABI-compatibility-check convention (the ZLIB_VERSION/sizeof(z_stream) pair every "
           << "Init_ macro passes) identifies the callee from that slot alone";

        if (!cands.empty()) {
            p.name = cands[0] + "|" + cands[1];
            p.conf = "low"; p.score = 0.5; ++st.ambiguous;
            ev << "; this is the 4-argument shape, which deflateInit_(strm,level,version,size) and "
               << "inflateInit2_(strm,windowBits,version,size) share byte-for-byte -- genuinely "
               << "ambiguous from the call site alone (same convention as devirt's `candidates`: "
               << "may be: " << cands[0] << " | " << cands[1] << "; never auto-applied, confidence low)";
        } else {
            p.name = sole; p.conf = "high"; p.score = 0.95; ++st.unambiguous;
            ev << "; unambiguous (no other zlib Init_ function takes this many arguments with the "
               << "version string in this slot)";
        }
        if (conflict) {
            ev << ". NOTE: call sites of this SAME callee disagreed on argument count/slot ("
               << shapes.size() << " distinct shape(s) seen) -- taking the majority shape ("
               << cnt[best->first] << " of " << hh.size() << " site(s)); treat this proposal with "
               << "extra suspicion";
            p.conf = "low"; p.score = 0.3;
        }
        p.evidence = ev.str();
        byName[p.name].push_back(out.size());
        out.push_back(p);
    }

    for (auto& kv : byName) if (kv.second.size() > 1) {
        ++st.dupNames;
        for (size_t i : kv.second) {
            out[i].conf = "low"; out[i].score = 0.4;
            out[i].evidence += " (the same name is claimed by " + std::to_string(kv.second.size()) + " functions)";
        }
    }
    return out;
}

} // namespace sdkverb
