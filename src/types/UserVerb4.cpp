// types/UserVerb4.cpp — the user-type subcommand dispatcher (apply, set-*, unset, applied, header).
#include "types/UserVerb.h"
#include "help/Help.h"
#include <cstdio>
#include <map>

namespace types {

using Rec = std::map<std::string, std::string>;
bool ReadApplyRecs(const std::string& file, std::vector<Rec>& out, std::string& err);   // UserVerb3.cpp
int ImportUserTypes(Inputs& in, const std::string& file, bool force, bool dryRun);     // UserVerb.cpp
std::string UserLower(std::string s);                                                     // UserVerb3.cpp
bool UnsetUser(const Inputs& in, UserStore& s, const std::vector<std::string>& pos, std::string& err);   // UserVerb2.cpp

static std::string Get(const Rec& r, std::initializer_list<const char*> ks) {
    for (auto k : ks) { auto it = r.find(k); if (it != r.end() && !it->second.empty()) return it->second; }
    return "";
}

static int Apply(Inputs& in, UserStore& s, const std::string& file, bool dryRun) {
    std::vector<Rec> recs; std::string err;
    if (!ReadApplyRecs(file, recs, err)) { fprintf(stderr, "[ERROR] %s\n", err.c_str()); return 2; }
    size_t ok = 0, bad = 0; std::map<std::string, size_t> byKind;
    for (size_t i = 0; i < recs.size(); ++i) {
        const Rec& r = recs[i];
        std::string type = Get(r, { "type", "ctype", "c_type", "new_type" });
        std::string fn = Get(r, { "fn", "function", "func", "rva", "address", "addr", "name", "global", "index" });
        std::string arg = Get(r, { "arg", "param", "argument", "parameter" }), var = Get(r, { "var", "local", "variable" });
        std::string kind = UserLower(Get(r, { "kind", "what" }));
        if (kind.empty()) kind = !arg.empty() ? "arg" : !var.empty() ? "local" : "";
        if (kind == "return" || kind == "returns") kind = "ret";
        if (kind == "args" || kind == "param") kind = "arg";
        std::string e;
        if (kind.empty()) e = "no kind (give a kind column, or an arg / var column)";
        else if (type.empty() || fn.empty()) e = "needs a function (or global) and a type";
        if (e.empty() && ApplyOne(in, s, kind, fn, kind == "local" ? var : arg, type, e)) { ++ok; ++byKind[kind]; continue; }
        ++bad;
        if (bad <= 50) printf("record %zu: %s\n", i + 1, e.c_str());
    }
    printf("// apply %s: %zu record(s), %zu applied", file.c_str(), recs.size(), ok);
    for (auto& [k, n] : byKind) printf(", %s %zu", k.c_str(), n);
    printf(", %zu rejected\n", bad);
    if (dryRun) { printf("// --dry-run: nothing stored\n"); return bad ? 1 : 0; }
    if (!SaveUserApplied(in.userDir, s, err)) { fprintf(stderr, "[ERROR] %s\n", err.c_str()); return 3; }
    return bad ? 1 : 0;
}

int RunUserVerb(Inputs& in, const std::string& sub, const std::vector<std::string>& pos, bool json, bool force, bool dryRun) {
    static const char* kSubs[] = { "import", "apply", "set-arg", "set-ret", "set-global", "set-local", "set-tls-block", "unset", "applied", "user-header" };
    bool mine = false; for (auto k : kSubs) if (sub == k) mine = true;
    if (!mine) return -1;
    auto need = [&](size_t n, const char* use) { if (pos.size() >= n) return true; fprintf(stderr, "usage: reverseme types <module> %s\n", use); return false; };
    if (sub == "import") return need(1, "import <file.h|file.json> [--force] [--dry-run]") ? ImportUserTypes(in, pos[0], force, dryRun) : rmhelp::UsageHint("types");
    UserStore s;
    if (!LoadUser(in, s)) return 3;
    if (sub == "applied") {
        if (json) printf("%s", UserAppliedJson(s.a).c_str()); else printf("%s", AppliedText(in, s).c_str());
        return 0;
    }
    if (sub == "user-header") { printf("%s", json ? UserTypesJson(s.t).c_str() : UserHeaderText(s.t, true).c_str()); return 0; }
    // no imported structs is fine: a scalar or pointer-to-scalar type (`double`, `float *`, `unsigned int`) needs none, and
    // ApplyOne says so itself when a type names a struct that is not there (the GUI's Set type reaches this first)
    if (sub == "apply") return need(1, "apply <file.json|file.csv> [--dry-run]") ? Apply(in, s, pos[0], dryRun) : rmhelp::UsageHint("types");
    std::string err; bool ok = true;
    if (sub == "set-arg") { if (!need(3, "set-arg <fn> <argN> \"<C type>\"")) return rmhelp::UsageHint("types"); ok = ApplyOne(in, s, "arg", pos[0], pos[1], pos[2], err); }
    else if (sub == "set-ret") { if (!need(2, "set-ret <fn> \"<C type>\"")) return rmhelp::UsageHint("types"); ok = ApplyOne(in, s, "ret", pos[0], "", pos[1], err); }
    else if (sub == "set-global") { if (!need(2, "set-global <global> \"<C type>\"")) return rmhelp::UsageHint("types"); ok = ApplyOne(in, s, "global", pos[0], "", pos[1], err); }
    else if (sub == "set-local") { if (!need(3, "set-local <fn> <vN> \"<C type>\"")) return rmhelp::UsageHint("types"); ok = ApplyOne(in, s, "local", pos[0], pos[1], pos[2], err); }
    else if (sub == "set-tls-block") { if (!need(2, "set-tls-block <index-cell> \"struct s_tls *\"")) return rmhelp::UsageHint("types"); ok = ApplyOne(in, s, "tls", pos[0], "", pos[1], err); }
    else if (sub == "unset") { if (!need(1, "unset <fn> [aN|ret|vN|all] | unset global <g> | unset tls | unset all")) return rmhelp::UsageHint("types"); ok = UnsetUser(in, s, pos, err); }
    if (!ok) { fprintf(stderr, "[ERROR] %s\n", err.c_str()); return 1; }
    if (dryRun) { printf("// --dry-run: nothing stored\n"); return 0; }
    if (!SaveUserApplied(in.userDir, s, err)) { fprintf(stderr, "[ERROR] %s\n", err.c_str()); return 3; }
    printf("%s", AppliedText(in, s).c_str());
    return 0;
}

} // namespace types
