#pragma once
// sdk/Auto.h -- `sdk auto` / `sdk residual`: attribute EVERY function of a module to a library (or to
// none), and keep the part that is none: the game code a decompile project has to rebuild.
#include "Cmds3.h"
#include "Own.h"
#include "Sigmem.h"
#include "Unknown.h"

namespace sdkverb {

struct AutoCtx {
    Ctx C; sdk::Loaded& L = C.L; sdk::Attr A; sdk::SigMem sm; std::vector<sdk::UnkLib> unk; std::vector<int> unkOf;   // unkOf[f] = index into unk or -1
    std::vector<uint8_t> stub;   // 1 = shared stub / thunk / nullsub (size <= 8 or a hub): not interesting game code
    double minConf = 0.5;
};

inline bool PrepareAuto(const Args& a, const std::string& mod, AutoCtx& X) {
    if (!sdk::Load(mod, a.dll, X.L)) return false;
    X.minConf = a.minConf; X.sm = sdk::ApplySigsInMemory(X.L); const sdk::Input& I = X.L.in;
    std::vector<sdk::Profile> ps = sdk::BuiltinProfiles(); std::string err;
    if (!a.profileFile.empty()) { sdk::Profile p; if (!sdk::LoadProfile(a.profileFile, p, err)) { std::cerr << "[ERROR] " << err << "\n"; X.A.ps.clear(); return false; }
        for (size_t i = 0; i < ps.size(); ++i) if (ps[i].name == p.name) { ps.erase(ps.begin() + (long)i); break; } ps.push_back(p); }
    if (!a.without.empty()) { std::string w = "," + a.without + ","; for (size_t i = ps.size(); i-- > 0;) if (w.find("," + ps[i].name + ",") != std::string::npos) ps.erase(ps.begin() + (long)i); }
    X.A = sdk::AttributeAll(I, ps, a.minConf, a.o.minAnchors);
    if (!a.game.empty()) { std::string g = "," + a.game + ",";                        // --game KINDS (or profile names): count those library functions as game code
        for (size_t f = 0; f < I.n(); ++f) { int o = X.A.owner[f]; if (o < 0) continue;
            if (g.find("," + X.A.ps[(size_t)o].kind + ",") != std::string::npos || g.find("," + X.A.ps[(size_t)o].name + ",") != std::string::npos) {
                --X.A.nMem[(size_t)o]; X.A.nBytes[(size_t)o] -= I.size(f); X.A.owner[f] = -1; } } }
    X.stub.assign(I.n(), 0);
    for (size_t f = 0; f < I.n(); ++f) X.stub[f] = (I.size(f) <= 8 || sdk::IsHub(I, f)) ? 1 : 0;
    X.unkOf.assign(I.n(), -1);
    if (!a.noUnknown) { X.unk = sdk::FindUnknownLibs(I, X.A, a.minConf); for (size_t u = 0; u < X.unk.size(); ++u) for (uint32_t f : X.unk[u].fns) X.unkOf[f] = (int)u; }
    return true;
}

// the library name of function f: a profile, "unknown-N", or "" (game code)
inline std::string OwnerName(const AutoCtx& X, size_t f, bool withUnknown) {
    if (X.A.owner[f] >= 0) return X.A.ps[(size_t)X.A.owner[f]].name;
    if (withUnknown && X.unkOf[f] >= 0) return X.unk[(size_t)X.unkOf[f]].name;
    return "";
}

} // namespace sdkverb
