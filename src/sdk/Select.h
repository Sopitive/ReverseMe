#pragma once
// sdk/Select.h -- the function selector the other tools use: `decompile-all --residual` (only game code) and
// `emit --residual` (library functions stay original machine code). Writes two rva lists under the cache dir.
#include "AutoOut2.h"

namespace sdkverb {

// residualFile = game code (one rva per line); libsFile = functions attributed to a library / CRT / STL.
inline bool SelectionFiles(const std::string& mod, bool dropUnknown, std::string& residualFile, std::string& libsFile, std::string& err, const std::string& game = "") {
    Args a; a.game = game; a.dropUnknown = dropUnknown; a.noUnknown = !dropUnknown; AutoCtx X;
    if (!PrepareAuto(a, mod, X)) { err = "cannot attribute the functions of " + mod; return false; }
    const sdk::Input& I = X.L.in; std::string dir = bincache::CacheRoot() + "/sdk-sel"; fs::create_directories(dir);
    residualFile = dir + "/" + X.L.sha.substr(0, 16) + (dropUnknown ? "-residual-nounk" : "-residual") + (game.empty() ? std::string() : "-g" + std::to_string(std::hash<std::string>()(game) % 100000)) + ".rvas"; libsFile = dir + "/" + X.L.sha.substr(0, 16) + (dropUnknown ? "-libs-unk" : "-libs") + (game.empty() ? std::string() : "-g" + std::to_string(std::hash<std::string>()(game) % 100000)) + ".rvas";
    std::ostringstream r, l; for (auto& row : Residual(a, X)) r << Hex(I.fb[row.f]) << "\n";
    std::set<size_t> inRes; for (auto& row : Residual(a, X)) inRes.insert(row.f);
    for (size_t f = 0; f < I.n(); ++f) if (!inRes.count(f)) l << Hex(I.fb[f]) << "\n";
    WriteFile(residualFile, r.str()); WriteFile(libsFile, l.str());
    fprintf(stderr, "[sdk] --residual: %zu game-code function(s), %zu library function(s) of %zu\n", inRes.size(), I.n() - inRes.size(), I.n());
    return true;
}

} // namespace sdkverb
