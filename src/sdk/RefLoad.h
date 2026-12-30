#pragma once
// sdk/RefLoad.h -- a reference build (`sdk refbuild`, sdk/RefBuild.cpp: ref.dll + ref.names.tsv + ref.meta) as a matchable side.
#include "Xfer4.h"
#include "RefSig.h"
#include <fstream>
#include <sstream>

namespace sdkverb {

struct RefSide {
    Ctx C; XSide S; std::string dir, lib, profile, version, toolset, opt;
    std::vector<std::string> sym, obj; std::vector<int> order;          // by function number of the reference image
    std::vector<uint8_t> want;                                         // 1 = a function of the library's own sources
    std::vector<uint64_t> l0, l1; size_t named = 0, unmapped = 0;
};

inline std::map<std::string, std::string> ReadKv(const std::string& path) {
    std::map<std::string, std::string> m; std::ifstream f(path); std::string ln;
    while (std::getline(f, ln)) { size_t e = ln.find('='); if (e != std::string::npos) m[ln.substr(0, e)] = ln.substr(e + 1); }
    return m;
}

inline bool LoadRef(const std::string& dir, RefSide& R, std::string& err) {
    R.dir = dir; std::string img = dir + "/ref.dll", tsv = dir + "/ref.names.tsv";
    { std::ifstream t(tsv); if (!t) { err = "no ref.names.tsv in " + dir + " (build it with `reverseme sdk refbuild`)"; return false; } }
    auto kv = ReadKv(dir + "/ref.meta"); R.lib = kv["lib"]; R.profile = kv["profile"]; R.version = kv["version"]; R.toolset = kv["toolset"]; R.opt = kv["opt"];
    if (!sdk::Load("ref.dll", img, R.C.L, false)) { err = "cannot index " + img; return false; }
    const sdk::Input& I = R.C.L.in; size_t n = I.n();
    R.sym.assign(n, ""); R.obj.assign(n, ""); R.order.assign(n, -1); R.want.assign(n, 0);
    std::ifstream f(tsv); std::string ln; std::getline(f, ln);
    while (std::getline(f, ln)) {
        std::vector<std::string> c; std::stringstream ss(ln); std::string x; while (std::getline(ss, x, '\t')) c.push_back(x);
        if (c.size() < 6) continue;
        int fn = I.fnStart((uint32_t)strtoul(c[0].c_str(), nullptr, 16)); if (fn < 0) { ++R.unmapped; continue; }
        if (!R.sym[(size_t)fn].empty()) continue;
        R.sym[(size_t)fn] = c[2]; R.obj[(size_t)fn] = c[3]; R.order[(size_t)fn] = atoi(c[4].c_str()); R.want[(size_t)fn] = c[5] == "src"; ++R.named;
        R.C.L.in.name[(size_t)fn] = c[2]; R.C.L.in.nameBy[(size_t)fn] = "ref";
    }
    R.C.isMem = R.want;
    if (!BuildSide(R.S, R.C, R.want)) { err = "cannot decode " + img; return false; }
    SigMaker sm; R.l0.assign(n, 0); R.l1.assign(n, 0);
    for (size_t k = 0; k < n; ++k) if (R.want[k]) { ByteSigs s = sm.Make(R.S.im, I.fb[k], I.fe[k]); R.l0[k] = s.l0; R.l1[k] = s.l1; }
    return true;
}

} // namespace sdkverb
