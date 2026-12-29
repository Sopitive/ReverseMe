#pragma once
// sdk/Profile.h -- what an embedded SDK looks like from the outside: the evidence markers a profile
// carries (docs/SDK.md). A marker is a regular expression over ONE string literal, a source
// path or an existing function name, with a weight in (0,1]. Profiles contain only generic marker
// text of the public SDKs; nothing here is extracted from any particular binary.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <regex>
#include "Prefilter.h"
#include <string>
#include <vector>

namespace sdk {

struct Marker { std::string pat; double w = 0.9; std::regex re; prefilter::Need need; };

struct Profile {
    std::string name, desc;
    std::vector<Marker> str;        // string literals (class names, messages, version banners)
    std::vector<Marker> path;       // assert / __FILE__ source paths
    std::vector<Marker> fname;      // names the store already holds (regex over the function name)
    std::vector<std::string> sigs;  // signature-set names (`sigs`) whose matches are members
    std::string reflect;            // "" | "hkclass": a recovered class-registration table (sdk/Reflect.h)
    std::string fprint;             // "" | "libjpeg": a built-in fingerprint set (sdk/Fingerprint.h): tables / constants, no strings needed
    bool seedsOnly = false;         // direct evidence only: no address runs, no closure (EH helpers, import thunks)
    bool builtin = false;
    std::string kind = "sdk";       // "sdk" | "crt" (compiler runtime) | "crt-eh" (its exception-handling helpers) | "thunk" (import / delay-load stubs) | "stl" (C++ library): how `sdk residual` reports it
    bool scattered = false;         // linked in pieces all over .text (templates, inline helpers): seeds only, no address runs
};

inline Marker MakeMarker(const std::string& pat, double w, bool icase = false) {
    Marker m; m.pat = pat; m.w = w;
    try { m.re = std::regex(pat, std::regex::ECMAScript | std::regex::optimize | (icase ? std::regex::icase : std::regex::flag_type(0))); }
    catch (const std::exception&) { m.re = std::regex("$^"); return m; }   // never matches: no literal needed
    m.need = prefilter::Build(pat, icase);
    return m;
}
inline void Add(std::vector<Marker>& v, const char* pat, double w) { v.push_back(MakeMarker(pat, w)); }

// strongest weight among the markers that fire on `s` (0 = none); `which` gets the marker's pattern
inline double Score(const std::vector<Marker>& v, const std::string& s, const Marker** which = nullptr) {
    double best = 0; if (which) *which = nullptr;
    static const bool check = getenv("REVERSEME_SDK_PREFILTER_CHECK") != nullptr;   // development: the filter must never reject a match
    if (check) for (auto& m : v) if (!prefilter::May(m.need, s) && std::regex_search(s, m.re)) { fprintf(stderr, "[sdk] prefilter rejected a match: /%s/ on \"%s\"\n", m.pat.c_str(), s.c_str()); abort(); }
    for (auto& m : v) if (m.w > best && prefilter::May(m.need, s) && std::regex_search(s, m.re)) { best = m.w; if (which) *which = &m; }
    return best;
}

// A profile file (--profile FILE), one directive per line, '#' comments:
//   name <sdk>            desc <text>
//   str <weight> <regex>  path|ipath <weight> <regex> (ipath: case-insensitive)  fname <weight> <regex>  sig <set-name>  reflect hkclass  fingerprint libjpeg  kind sdk|crt|crt-eh|thunk|stl
inline bool LoadProfile(const std::string& file, Profile& p, std::string& err) {
    std::ifstream f(file); if (!f) { err = "cannot read " + file; return false; }
    std::string l; int ln = 0;
    while (std::getline(f, l)) {
        ++ln; while (!l.empty() && (l.back() == '\r' || l.back() == ' ')) l.pop_back();
        if (l.empty() || l[0] == '#') continue;
        size_t sp = l.find(' '); std::string k = l.substr(0, sp), rest = sp == std::string::npos ? "" : l.substr(sp + 1);
        if (k == "name") p.name = rest; else if (k == "desc") p.desc = rest;
        else if (k == "sig") p.sigs.push_back(rest);
        else if (k == "reflect") p.reflect = rest;
        else if (k == "fingerprint") p.fprint = rest;
        else if (k == "kind") p.kind = rest;
        else if (k == "str" || k == "path" || k == "ipath" || k == "fname") {
            size_t s2 = rest.find(' '); if (s2 == std::string::npos) { err = file + ":" + std::to_string(ln) + ": need <weight> <regex>"; return false; }
            double w = atof(rest.substr(0, s2).c_str()); if (w <= 0 || w > 1) { err = file + ":" + std::to_string(ln) + ": weight must be in (0,1]"; return false; }
            (k == "str" ? p.str : (k == "path" || k == "ipath") ? p.path : p.fname).push_back(MakeMarker(rest.substr(s2 + 1), w, k == "ipath"));
        } else { err = file + ":" + std::to_string(ln) + ": unknown directive '" + k + "'"; return false; }
    }
    if (p.name.empty()) { err = file + ": no `name` line"; return false; }
    return true;
}

} // namespace sdk
