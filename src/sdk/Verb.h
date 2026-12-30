#pragma once
// sdk/Verb.h -- `sdk`: find an embedded third-party SDK in a module, name what it can, lift it out
// (docs/SDK.md). Included INTO Cli.cpp after SigsVerb.h; uses its static helpers
// (AnnotTarget, OpenIndexFor, LoadPeImage, JsonEsc, rmnames).
//
//   sdk list                                  the built-in profiles
//   sdk detect  <module>                      which SDKs are embedded, how big, where
//   sdk members <module> <sdk|--profile F>    every function with its membership + confidence
//   sdk names   <module> <sdk> [--apply]      recovered class / global / function names
//   sdk classes <module> <sdk> [Class]        reflected classes and struct layouts
//   sdk entry   <module> <sdk>                boundary: game -> SDK entry points, SDK -> game callbacks
//   sdk extract <module> <sdk> --out DIR      decompile the members into a tidy tree
#include "Args.h"
#include "Builtins.h"
#include "Load.h"
#include "Names.h"
#include "Boundary.h"
#include "Group.h"

namespace sdkverb {

// Everything one subcommand needs: the module, the profile list (self last) and its grown membership.
struct Ctx {
    sdk::Loaded L; std::vector<sdk::Profile> profs; size_t self = 0; sdk::Result R;
    std::vector<uint8_t> isMem; std::vector<sdk::Result> seeds; int rc = 2;
    std::shared_ptr<void> stitched, typesDb;                       // Stitched (Stitch.h) and the in-memory types::Db (TypesApply.h) once built
    std::vector<sdk::HkClass> classes; std::vector<sdk::NameRec> names; sdk::Options o;   // rc: exit code when Prepare fails (1 = bad SDK / seeds, 2 = module)
    const sdk::Profile& P() const { return profs[self]; }
};

inline bool BuildProfile(const Args& a, const std::string& sdkName, sdk::Options& o, uint64_t base, std::vector<sdk::Profile>& profs, size_t& self, std::string& err) {
    std::vector<sdk::Profile> bi = sdk::BuiltinProfiles(); sdk::Profile p; bool found = false;
    if (!a.profileFile.empty()) { if (!sdk::LoadProfile(a.profileFile, p, err)) return false; found = true; }
    else if (const sdk::Profile* b = sdk::FindProfile(bi, sdkName)) { p = *b; found = true; }
    bool custom = !a.seedStr.empty() || !a.seedSrc.empty() || !a.seedName.empty() || !a.seedRange.empty();
    if (!found && !custom) { err = "unknown SDK '" + sdkName + "' (built-in: "; for (auto& b : bi) err += b.name + " "; err += "; or give --profile FILE / --seed-*)"; return false; }
    if (!found) p.name = sdkName;
    for (auto& s : a.seedStr) o.seedStr.push_back(sdk::MakeMarker(s, 0.9));
    for (auto& s : a.seedSrc) o.seedPath.push_back(sdk::MakeMarker(s, 0.95));
    for (auto& s : a.seedName) o.seedName.push_back(sdk::MakeMarker(GlobOrRegex(s), 0.9));
    for (auto& s : a.seedRange) { uint32_t lo, hi; if (!ParseRange(s, base, lo, hi)) { err = "bad --seed-range '" + s + "' (want LO-HI, hex rva or va)"; return false; } o.seedRanges.push_back({ lo, hi }); }
    std::string wo = "," + a.without + ",";
    for (auto& b : bi) if (b.name != p.name && wo.find("," + b.name + ",") == std::string::npos) profs.push_back(b);
    profs.push_back(p); self = profs.size() - 1; return true;
}

inline bool Prepare(const Args& a, const std::string& mod, const std::string& sdkName, Ctx& C) {
    if (!sdk::Load(mod, a.dll, C.L)) return false;
    C.o = a.o; std::string err;
    if (!BuildProfile(a, sdkName, C.o, C.L.in.base, C.profs, C.self, err)) { std::cerr << "[ERROR] " << err << "\n"; C.rc = 1; return false; }
    C.seeds = sdk::SeedAll(C.L.in, C.profs, C.o, C.self); C.R = sdk::Detect(C.L.in, C.o, C.seeds, C.self);
    C.isMem.assign(C.L.in.n(), 0);
    for (size_t f = 0; f < C.L.in.n(); ++f) C.isMem[f] = C.R.conf[f] >= a.minConf;
    if (!C.P().reflect.empty()) {
        C.classes = sdk::ScanHkClasses(C.L.in, C.P()); C.names = sdk::NameFromClasses(C.L.in, C.classes);
        for (auto& n : C.names) if (n.kind == "function") { int f = C.L.in.fnStart(n.rva);
            if (f >= 0 && !C.isMem[(size_t)f] && !sdk::IsUtilityName(C.L.in.nameBy[(size_t)f]) && !sdk::IsHub(C.L.in, (size_t)f) && C.L.in.size((size_t)f) > 8)
                C.R.add((size_t)f, "reflection", n.conf == "high" ? 0.97 : n.conf == "med" ? 0.9 : 0.85, n.name); }
        C.R.rescore(); for (size_t f = 0; f < C.L.in.n(); ++f) C.isMem[f] = C.R.conf[f] >= a.minConf;
    }
    return true;
}

} // namespace sdkverb
