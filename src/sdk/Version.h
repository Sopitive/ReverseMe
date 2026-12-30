#pragma once
// sdk/Version.h -- per-library VERSION identification for a TARGET binary (not the --version a user
// hands `sdk refbuild`): tier 1 direct version strings the library's own member functions reference
// (reusing the string-reference scan sdk/Seeds.h already built: Input.strs / Input.strText), tier 3
// generation/era heuristics when no string survives. Tier 2 (best match against reference builds) is
// sdk/Version2.h: it needs Ctx/XSide/RefSide (sdkverb), which this lower layer does not depend on.
//
// Tiers (docs/release/SDK.md "version detection"): confirmed (tier 1, a version string literally
// embedded and referenced by a member function) > probable (tier 2, reference-build match) > era
// (tier 3, a generation fact with no exact number) > unknown (nothing legitimately inferable).
#include "Seeds.h"
#include <regex>

namespace sdk {

struct VerInfo {
    std::string tier = "unknown";     // confirmed | probable | era | unknown
    std::string value;                // "1.1.1c", "7", "1.2.11", "pre-1.2" ...
    std::string evidence;             // why (the matched string / reasoning), human readable
    std::string refDir;               // tier 2 only: the winning reference's directory (machine-
                                       // readable - the same path `evidence` names in prose - so a
                                       // caller, e.g. the GUI's "Propose names", can reuse the exact
                                       // reference this version match already found, with no need to
                                       // parse it back out of a free-text sentence)
    bool hasRunnerUp = false;
    std::string ruValue, ruEvidence;  // tier 2 only: the runner-up candidate and its score
};

// A single tier-1 pattern: a regex over a whole string literal the library's OWN member functions
// reference; `group` is the capture holding the version token.
struct VerPattern { std::regex re; int group; std::string note; };

inline VerPattern MkVerPat(const char* pat, int group, const char* note) {
    VerPattern v; v.group = group; v.note = note;
    try { v.re = std::regex(pat, std::regex::ECMAScript | std::regex::optimize); }
    catch (const std::exception&) { v.re = std::regex("$^"); }
    return v;
}

// A tier-3 "era" fact: no exact version, but a generation guess from NAMED functions the binary's own
// function-name store already carries (a prior `sdk names --apply`, a signature match, ...) -- never a
// function-count guess: member COUNTS are contaminated by neighbouring code with no marker of its own
// (docs/release/SDK.md: haloreach.dll's zlib run also holds "the neighbouring fiber inflater"), so a
// count-based band would be actively misleading on this project's own measured binaries.
// `legacy`/`modern` are regexes over a function's NAME (not every string): a design-era-specific symbol
// such as zlib's pre-1.2.0 `inflate_blocks`/`inflate_codes`/`huft_build` vs 1.2.x's `inflate_fast`/`inflate_table`.
struct VerEra { std::string legacy, modern, legacyValue, modernValue, why; };

struct VersionProfile {
    std::string lib;
    std::vector<VerPattern> strpat;
    std::vector<VerEra> era;
};

// Built-in version profiles. Generic PUBLIC version-string shapes only (the real headers / release
// banners of these open-source projects), nothing extracted from any particular game binary.
inline std::vector<VersionProfile> VersionProfiles() {
    std::vector<VersionProfile> v;
    { VersionProfile p; p.lib = "libjpeg";
      // JVERSION, e.g. "7  27-Jun-2009" / "80  16-Jan-2000" (jdatasrc.c / the Wrong-JPEG-library-version check
      // in jpeg_CreateCompress/jpeg_CreateDecompress references it literally): "<N>  <DD>-<Mon>-<YYYY>".
      p.strpat.push_back(MkVerPat(R"(^([0-9]{1,2}[a-z]?)[ \t]{1,2}[0-9]{1,2}-[A-Za-z]{3}-(?:19|20)[0-9]{2}$)", 1,
          "the IJG JVERSION banner (\"<release>  DD-Mon-YYYY\"), referenced by jpeg_CreateCompress/jpeg_CreateDecompress's library-version check"));
      v.push_back(p); }
    { VersionProfile p; p.lib = "zlib";
      // "inflate 1.2.11 Copyright 1995-2017 ..." / "deflate 1.2.11 Copyright 1995-2017 ...": ZLIB_VERSION is
      // literally embedded inside the banner strings zlib's own inflate()/deflate() reference.
      p.strpat.push_back(MkVerPat(R"(^(?:inflate|deflate) (\d+\.\d+(?:\.\d+)?[a-z]?) Copyright 1995-)", 1,
          "the zlib inflate()/deflate() \"Copyright 1995-\" banner (ZLIB_VERSION embedded in the string)"));
      // Older zlib (pre-1.2.x, e.g. 1.1.4 - the shape actually seen in this project's own binaries)
      // has no banner at all: zlibVersion() is its own tiny function that just `return ZLIB_VERSION;`,
      // a bare "1.1.4"-shaped literal and nothing else. Anchored so it can't match inside a longer
      // string, and gated (like every tier-1 pattern here) to a string a zlib MEMBER function
      // references - a real miss found by hand: this binary's zlibVersion() sat unrecognised because
      // only the newer banner shape was covered.
      p.strpat.push_back(MkVerPat(R"(^(0\.\d{1,2}|1\.[0-3](?:\.\d{1,2})?[a-z]?)$)", 1,
          "a bare zlib version literal referenced by a zlib member function (ZLIB_VERSION / zlibVersion())"));
      p.era.push_back({ R"(^inflate_(blocks|codes)|^huft_(build|free)$)", R"(^inflate_(fast|table)$)", "pre-1.2", "1.2.x",
          "zlib pre-1.2.0 split inflate into a separate inflate_blocks/inflate_codes state machine built on huft_build/huft_free "
          "Huffman tables; 1.2.0 replaced it with a single inflate() state machine plus inflate_fast/inflate_table. Named this way "
          "only when a prior `sdk names` (or a signature match) already recovered one of these exact symbols -- it is never guessed "
          "from member counts, which this project's own zlib runs show are contaminated by neighbouring unrelated code." });
      v.push_back(p); }
    { VersionProfile p; p.lib = "openssl";
      // "OpenSSL 1.1.1c  28 May 2019" (OPENSSL_VERSION_TEXT; often stripped in a release build, so this is
      // allowed to fail and fall through to tier 2/3/4 -- see docs/release/SDK.md).
      p.strpat.push_back(MkVerPat(R"(OpenSSL (\d+\.\d+\.\d+[a-z]?)\s+\d{1,2} [A-Za-z]{3,9} \d{4})", 1,
          "the OPENSSL_VERSION_TEXT banner (\"OpenSSL X.Y.Zl  DD Mon YYYY\")"));
      v.push_back(p); }
    { VersionProfile p; p.lib = "libpng";
      // PNG_LIBPNG_VER_STRING, referenced as "libpng version 1.6.37 - April 14, 2019" by png_get_header_ver
      // and the warning/error banners.
      p.strpat.push_back(MkVerPat(R"(libpng version (\d+\.\d+\.\d+))", 1, "the PNG_LIBPNG_VER_STRING banner (\"libpng version X.Y.Z\")"));
      v.push_back(p); }
    { VersionProfile p; p.lib = "vorbis";
      // vorbis_version_string() / the comment-generation string: "Xiph.Org libVorbis I 20101101 (Schaufenugget)".
      p.strpat.push_back(MkVerPat(R"(Xiph\.Org libVorbis(?: I)? (\d{8}))", 1, "the libvorbis encoder-comment string (\"Xiph.Org libVorbis I YYYYMMDD\")"));
      // libogg has no such banner of its own; libopus: "libopus 1.3.1" from opus_get_version_string().
      p.strpat.push_back(MkVerPat(R"(libopus (\d+\.\d+(?:\.\d+)?))", 1, "opus_get_version_string()'s \"libopus X.Y.Z\""));
      v.push_back(p); }
    { VersionProfile p; p.lib = "curl";
      // curl_version(): "libcurl/7.68.0 OpenSSL/... zlib/... "
      p.strpat.push_back(MkVerPat(R"(libcurl/(\d+\.\d+\.\d+))", 1, "the curl_version() banner (\"libcurl/X.Y.Z ...\")"));
      v.push_back(p); }
    { VersionProfile p; p.lib = "lua";
      // LUA_COPYRIGHT embeds LUA_RELEASE: "Lua 5.3.5  Copyright (C) 1994-2018 Lua.org, PUC-Rio"
      p.strpat.push_back(MkVerPat(R"(Lua (\d\.\d(?:\.\d+)?)\s+Copyright)", 1, "the LUA_COPYRIGHT banner (\"Lua X.Y[.Z]  Copyright ...\")"));
      v.push_back(p); }
    { VersionProfile p; p.lib = "sqlite";
      // SQLITE_VERSION itself ("3.31.1"): too generic on its own, so this is gated to a string a SQLITE
      // member function references AND shaped like a real sqlite3 release (3.x.y, not 1.x/2.x: those predate
      // the amalgamation this tool's recipes build).
      p.strpat.push_back(MkVerPat(R"(^(3\.\d{1,2}\.\d{1,2})$)", 1, "a bare \"3.Y.Z\" string referenced by a sqlite3 member function (SQLITE_VERSION)"));
      v.push_back(p); }
    return v;
}

inline const VersionProfile* FindVersionProfile(const std::vector<VersionProfile>& v, const std::string& lib) {
    for (auto& p : v) if (p.lib == lib) return &p;
    return nullptr;
}

// Tier 1: scan the strings the library's OWN member functions reference (isMember[f] = A.owner[f]==libIdx,
// or any boolean mask) for the library's direct version patterns. The gate (member functions only, not
// every string in the binary) is what makes a bare "1.2.11"-shaped literal trustworthy.
inline bool VersionTier1(const Input& I, const std::vector<uint8_t>& isMember, const VersionProfile& P, VerInfo& out) {
    for (size_t f = 0; f < I.n(); ++f) { if (!isMember[f]) continue;
        for (uint32_t s : I.strs[f]) { const std::string& t = I.strText[s];
            for (auto& pat : P.strpat) { std::smatch m;
                if (std::regex_search(t, m, pat.re) && (size_t)pat.group < m.size()) {
                    out.tier = "confirmed"; out.value = m[(size_t)pat.group].str();
                    out.evidence = pat.note + ": \"" + Clip(t, 90) + "\""; return true; } } } }
    return false;
}

// Tier 3: a generation/era guess from a function NAME the store already holds (never a member count --
// see VerEra above for why). Scans every function with a real (non-auto, non-"sdk:"-synthetic) name,
// whether or not it is currently a member of this library's run: the symbol itself is the evidence.
inline bool VersionEra(const Input& I, const VersionProfile& P, VerInfo& out) {
    for (auto& e : P.era) { if (e.legacy.empty() && e.modern.empty()) continue;
        std::regex reL(e.legacy.empty() ? "$^" : e.legacy), reM(e.modern.empty() ? "$^" : e.modern);
        std::string legacyHit, modernHit;
        for (size_t f = 0; f < I.n(); ++f) { if (I.name[f].empty()) continue;
            if (legacyHit.empty() && std::regex_search(I.name[f], reL)) legacyHit = I.name[f];
            if (modernHit.empty() && std::regex_search(I.name[f], reM)) modernHit = I.name[f]; }
        if (!legacyHit.empty() && modernHit.empty()) { out.tier = "era"; out.value = e.legacyValue;
            out.evidence = e.why + " Found: `" + legacyHit + "`."; return true; }
        if (!modernHit.empty() && legacyHit.empty()) { out.tier = "era"; out.value = e.modernValue;
            out.evidence = e.why + " Found: `" + modernHit + "`."; return true; } }
    return false;
}

// `JsonEsc` (a static helper in Cli.cpp, defined above `#include "sdk/Run.h"`) is found by ordinary
// outward unqualified lookup from inside `namespace sdk`, the same way every sdk/*.h file already
// calls it from `namespace sdkverb`; no local declaration needed. Lives here (not sdk/Version2.h) so
// the cheap tier-1/tier-3 layer's callers (sdk/Cmds2.h: `sdk members ... --version`) need not pull in
// the heavier Ctx/XSide/RefMatch chain just to print a VerInfo.
inline void PrintVersionJson(const VerInfo& v) {
    std::string val = v.value.empty() ? "null" : ("\"" + JsonEsc(v.value) + "\"");
    std::string ev = v.evidence.empty() ? "null" : ("\"" + JsonEsc(v.evidence) + "\"");
    // ref_dir: tier 2's winning reference directory, machine-readable (the same path `evidence`
    // only names in prose) - so a caller like `sdk names --ref` can reuse the exact reference this
    // version match already found, instead of the two features silently disagreeing on which
    // reference to use (version detection finding one internally while name proposal, given no
    // --ref, finds none).
    std::string rd = v.refDir.empty() ? "null" : ("\"" + JsonEsc(v.refDir) + "\"");
    std::string ru = "null";
    if (v.hasRunnerUp) ru = "{\"value\":\"" + JsonEsc(v.ruValue) + "\",\"evidence\":\"" + JsonEsc(v.ruEvidence) + "\"}";
    printf("{\"tier\":\"%s\",\"value\":%s,\"evidence\":%s,\"ref_dir\":%s,\"runner_up\":%s}", v.tier.c_str(), val.c_str(), ev.c_str(), rd.c_str(), ru.c_str());
}

// one short column for a text table: "confirmed 1.1.1c" / "probable 1.2.11" / "era pre-1.2" / "unknown"
inline std::string VersionBrief(const VerInfo& v) {
    return v.value.empty() ? v.tier : (v.tier + " " + v.value);
}

} // namespace sdk
