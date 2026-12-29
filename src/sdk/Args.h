#pragma once
// sdk/Args.h -- command line of `reverseme sdk`.
#include "Grow.h"
#include "help/Help.h"
#include <cstring>

namespace sdkverb {

struct Args {
    std::vector<std::string> pos, seedStr, seedSrc, seedName, seedRange; std::string dll, profileFile, out;
    sdk::Options o;
    bool stitch = true, typed = true, rvasOnly = false, noStubs = false, dropUnknown = false, noUnknown = false, digest = false, holdoutRun = false;
    std::string from, only, without, game, ref, truth, cross; double minSim = 0.55; int rounds = 1; bool noLayout = false, noPropagate = false, noAnchors = false; double holdout = 0.3; int depth = 3;
    bool json = false, apply = false, dry = false, csv = false, ranges = false, compilable = false, noDecompile = false, all = false;
    bool version = false, noVersion = false;   // `--version`: `sdk members <m> <sdk> --version` detail; `--no-version` opts detect/members/auto out of per-library version detection
    std::vector<std::string> explain; double minConf = 0.5; int top = 25, jobs = 0; double timeout = 120;
};

inline int Usage() {
    std::cerr <<
        "usage: reverseme sdk list                                      (the built-in SDK profiles)\n"
        "       reverseme sdk detect  <module> [--json]                 (which SDKs are embedded, how many functions)\n"
        "       reverseme sdk auto    <module> [--out DIR]             (all libraries at once + unknown libraries + the residual)\n"
        "       reverseme sdk residual <module> [--rvas|--csv|--json]  (the functions no library owns: game code to rebuild)\n"
        "       reverseme sdk funclets <module> [--csv|--json]          (EH funclets and the function that owns each)\n"
        "       reverseme sdk types   <module> <sdk> [--out FILE.h]    (reflected classes as a C header for `types import`)\n"
        "       reverseme sdk members <module> <sdk> [--min C] [--ranges] [--csv|--json] [--version]  (--version: just this library's version tier/value/evidence)\n"
        "       reverseme sdk detect|members|auto ... [--no-version]   (skip per-library version detection: faster, omits the `version` field)\n"
        "       reverseme sdk refbuild <lib> [--version V] [--toolset 14.16|14.29|clang] [--out DIR]   (reference build of a public-source library)\n"
        "       reverseme sdk names   <module> <sdk> [--ref DIR] [--from OTHER] [--holdout F] [--apply [--dry-run]]   (class / vtable / function names)\n"
        "       reverseme sdk classes <module> <sdk> [Class]            (reflected classes, struct layouts)\n"
        "       reverseme sdk entry   <module> <sdk> [--top N] [--json|--digest]  (game->SDK entry points, SDK->game callbacks)\n"
        "       reverseme sdk extract <module> <sdk> --out DIR [--min C] [--jobs N] [--no-decompile]\n"
        "   <sdk>: a built-in name, or any name plus --profile FILE / --seed-string RE / --seed-name GLOB|RE / --seed-source RE / --seed-range LO-HI.\n";
    return rmhelp::UsageHint("sdk");
}

// "hk*" -> ^hk.*$ ; anything with regex syntax is taken as a regex as is
inline std::string GlobOrRegex(const std::string& g) {
    if (g.find_first_of("^$()[]+\\|{}") != std::string::npos) return g;
    std::string o = "^"; for (char c : g) { if (c == '*') o += ".*"; else if (c == '?') o += '.'; else { if (c == '.') o += '\\'; o += c; } } return o + "$";
}

inline bool ParseRange(const std::string& s, uint64_t base, uint32_t& lo, uint32_t& hi) {
    size_t d = s.find('-'); if (d == std::string::npos) return false;
    uint64_t a = strtoull(s.c_str(), nullptr, 16), b = strtoull(s.c_str() + d + 1, nullptr, 16);
    if (a >= base) a -= base; if (b >= base) b -= base; lo = (uint32_t)a; hi = (uint32_t)b; return hi > lo;
}

inline void Parse(int argc, char** argv, Args& a) {
    for (int i = 2; i < argc; ++i) { std::string s = argv[i];
        auto nx = [&]() -> std::string { return i + 1 < argc ? std::string(argv[++i]) : std::string(); };
        if (s == "--json") a.json = true; else if (s == "--csv") a.csv = true; else if (s == "--ranges") a.ranges = true;
        else if (s == "--apply") a.apply = true; else if (s == "--dry-run" || s == "-n") a.dry = true;
        else if (s == "--dll") a.dll = nx(); else if (s == "--profile") a.profileFile = nx();
        else if (s == "--seed-string") a.seedStr.push_back(nx()); else if (s == "--seed-source") a.seedSrc.push_back(nx());
        else if (s == "--seed-name") a.seedName.push_back(nx()); else if (s == "--seed-range") a.seedRange.push_back(nx());
        else if (s == "--min") a.minConf = atof(nx().c_str()); else if (s == "--top") a.top = atoi(nx().c_str());
        else if (s == "--out" || s == "-o") a.out = nx(); else if (s == "--jobs" || s == "-j") a.jobs = atoi(nx().c_str());
        else if (s == "--timeout") a.timeout = atof(nx().c_str()); else if (s == "--compilable") a.compilable = true;
        else if (s == "--no-decompile") a.noDecompile = true; else if (s == "--all") a.all = true;
        else if (s == "--gap") a.o.gapBytes = (uint32_t)strtoul(nx().c_str(), nullptr, 0); else if (s == "--min-anchors") a.o.minAnchors = (size_t)atoi(nx().c_str());
        else if (s == "--bridge") a.o.bridgeBytes = (uint32_t)strtoul(nx().c_str(), nullptr, 0);
        else if (s == "--seeds-only") a.o.noGrow = true;
        else if (s == "--no-stitch") a.stitch = false; else if (s == "--no-types") a.typed = false; else if (s == "--rvas") a.rvasOnly = true; else if (s == "--no-stubs") a.noStubs = true; else if (s == "--drop-unknown") a.dropUnknown = true;
        else if (s == "--no-unknown") a.noUnknown = true; else if (s == "--digest") a.digest = true; else if (s == "--from") a.from = nx(); else if (s == "--ref") a.ref = nx(); else if (s == "--truth") a.truth = nx(); else if (s == "--cross") a.cross = nx(); else if (s == "--min-sim") a.minSim = atof(nx().c_str());
        else if (s == "--rounds") a.rounds = atoi(nx().c_str()); else if (s == "--no-layout") a.noLayout = true; else if (s == "--no-propagate") a.noPropagate = true; else if (s == "--no-anchors") a.noAnchors = true;
        else if (s == "--holdout") { a.holdoutRun = true; a.holdout = atof(nx().c_str()); } else if (s == "--only") a.only = nx(); else if (s == "--without") a.without = nx();
        else if (s == "--game") a.game = nx(); else if (s == "--depth") a.depth = atoi(nx().c_str());
        else if (s == "--explain") a.explain.push_back(nx());
        else if (s == "--version") a.version = true; else if (s == "--no-version") a.noVersion = true;
        else a.pos.push_back(s); }
}

} // namespace sdkverb
