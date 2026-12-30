#pragma once
// ppc/PpcCliCommon.h -- shared plumbing of the Xbox 360 verbs: argument parsing, module context, name/address resolution.
#include "PpcAnalysis.h"
#include "PpcDis.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <set>
#include <string>
#include <vector>

namespace ppc {
namespace cli {

struct Args {
    std::string cmd, dll;
    std::vector<std::string> pos;                 // positionals (module first)
    std::set<std::string> flags;                  // --asm --json ...
    std::map<std::string, std::string> opts;      // --max 20
    bool has(const char* f) const { return flags.count(f) != 0; }
    long num(const char* o, long dflt) const { auto it = opts.find(o); return it == opts.end() ? dflt : strtol(it->second.c_str(), nullptr, 0); }
    std::string str(const char* o) const { auto it = opts.find(o); return it == opts.end() ? std::string() : it->second; }
};

Args ParseArgs(int argc, char** argv);

// A resolved module: the analysis plus the names overlay from the annotation store (project / store / map import).
struct Ctx {
    std::string path, mod;
    std::shared_ptr<const Analysis> A;
    uint32_t base() const { return (uint32_t)A->img->base; }
    uint32_t va(uint32_t rva) const { return A->img->va(rva); }
    std::string name(uint32_t rva) const;                 // overlay name, else Analysis::nameOf
    std::string modOff(uint32_t rva) const;               // "mod+0xRVA"
    // function token: VA / RVA / module+0xRVA / name / sub_VA -> rva; prints the error
    bool resolve(const std::string& tok, uint32_t& rva) const;
    // dispName: the module name/token to show in output (e.g. the user's "basic.xex"); empty
    // means derive it from `path`'s basename, which is wrong whenever `path` is a resolved
    // cache file (xex/XexCache's content-addressed `<sha16>.xexpe`) rather than the real name.
    bool open(const std::string& path, std::string& err, const std::string& dispName = "");
};

std::string HexStr(uint32_t v);
std::string JsonEscape(const std::string& s);
bool ParseNum(const std::string& s, uint64_t& v);

// references whose site lies in [b, e)
std::vector<Ref> RefsFrom(const Analysis& A, uint32_t b, uint32_t e);

// verbs (each returns the exit code)
int RunFuncs(Ctx&, const Args&);
int RunEntry(Ctx&, const Args&);
int RunExplain(Ctx&, const Args&);
int RunDigest(Ctx&, const Args&);
int RunXref(Ctx&, const Args&, const std::string& cmd = "xref");
int RunCallers(Ctx&, const Args&, bool callers);
int RunCallTree(Ctx&, const Args&);
int RunCallPath(Ctx&, const Args&);
int RunStrings(Ctx&, const Args&);
int RunFindStr(Ctx&, const Args&);
int RunReadStatic(Ctx&, const Args&);
int RunImports(Ctx&, const Args&);
int RunVtable(Ctx&, const Args&);
int RunClasses(Ctx&, const Args&);
int RunRtti(Ctx&, const Args&);
int RunDis(Ctx&, const Args&);          // `ppc dis` and `func --asm`
int RunReach(Ctx&, const Args&);
int RunLiftStats(Ctx&, const Args&);   // `ppc lift`: decompile a sample, histogram of unmodelled instructions

}  // namespace cli
}  // namespace ppc
