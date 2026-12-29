#pragma once
// sdk/AutoOut.h -- `sdk auto <module> --out DIR`: one directory per library, the unknown libraries, and the
// residual (game code to rebuild), plus index.md that ties them together.
#include "Auto2.h"
#include <sstream>

namespace sdkverb {

inline std::string WorkDir(const AutoCtx& X, const char* tag) {
    std::string d = bincache::CacheRoot() + "/sdk-work/" + X.L.sha.substr(0, 16) + "-" + tag; fs::create_directories(d); return d;
}

inline void SetupCtx(AutoCtx& X, const Args& a, size_t i) {
    Ctx& C = X.C; const sdk::Input& I = X.L.in; C.profs = X.A.ps; C.self = i; C.R = X.A.res[i]; C.o = a.o;
    C.classes = X.A.classes[i]; C.names = X.A.names[i]; C.isMem.assign(I.n(), 0);
    for (size_t f = 0; f < I.n(); ++f) C.isMem[f] = X.A.owner[f] == (int)i;
}

inline void WriteLibTsv(const AutoCtx& X, const std::string& path, const std::vector<size_t>& fns, const char* lib) {
    const sdk::Input& I = X.L.in; std::ostringstream o; o << "rva\tsize\tconf\tname\tlibrary\tevidence\n";
    for (size_t f : fns) o << Hex(I.fb[f]) << "\t" << I.size(f) << "\t" << X.A.conf[f] << "\t" << NameFor(X, f) << "\t" << lib << "\t" << X.A.how[f] << "\n";
    WriteFile(path, o.str());
}

inline std::string ProfileSnippet(const sdk::UnkLib& u) {
    std::ostringstream o; o << "name " << u.name << "\n# paste into a file, rename `name`, run: reverseme sdk members <module> " << u.name << " --profile FILE\n";
    for (auto& t : u.tokens) { char k = t[0]; std::string key = t.substr(2); sdk::Tok tk{ k, key };
        o << (k == 'P' ? "ipath " : "str ") << (k == 'P' ? "0.9 " : "0.8 ") << sdk::TokenRegex(tk) << "\n"; }
    return o.str();
}

} // namespace sdkverb
