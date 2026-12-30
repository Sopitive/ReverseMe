// types/UserVerb.cpp — `types <m> import` and the shared helpers of the user-type subcommands.
#include "types/UserVerb.h"
#include "help/Help.h"
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>

namespace types {

bool LoadUser(const Inputs& in, UserStore& s, bool quiet) {
    std::string err;
    if (!LoadUserStore(in.userDir, in.sha256, s, err)) { if (!quiet) fprintf(stderr, "[ERROR] user types: %s\n", err.c_str()); return false; }
    s.module = in.module;
    return true;
}

bool ParseArgIndex(const std::string& tok, int& idx) {
    std::string t = tok;
    if (t.rfind("arg", 0) == 0) t = t.substr(3); else if (!t.empty() && (t[0] == 'a' || t[0] == 'p')) t = t.substr(1);
    if (t.empty() || t.find_first_not_of("0123456789") != std::string::npos) return false;
    idx = atoi(t.c_str()) - 1;
    return idx >= 0 && idx < 64;
}

bool ParseGlobal(const Inputs& in, const std::string& tok, uint32_t& rva) {
    std::string t = tok;
    size_t us = t.rfind('_');
    if (us != std::string::npos && t.find("word_") != std::string::npos) t = t.substr(us + 1);   // dword_180C17B18
    else if (t.rfind("unk_", 0) == 0 || t.rfind("byte_", 0) == 0 || t.rfind("off_", 0) == 0) t = t.substr(t.find('_') + 1);
    char* e = nullptr; unsigned long long v = strtoull(t.c_str(), &e, 16);
    if (e && !*e && !t.empty()) { rva = v >= in.base && in.base ? (uint32_t)(v - in.base) : (uint32_t)v; return true; }
    uint32_t r = 0;   // a name: let the function resolver try (it also knows data names in the store)
    if (in.resolve && in.resolve(tok, r)) { rva = r; return true; }
    return false;
}

static bool ReadFile(const std::string& p, std::string& out) {
    std::ifstream f(p, std::ios::binary); if (!f) return false;
    std::ostringstream ss; ss << f.rdbuf(); out = ss.str(); return true;
}

static size_t FieldCount(const UserTypes& u) {
    size_t n = 0;
    for (auto& S : u.structs) for (auto& m : S.m) if (m.anon < 0) ++n;
    return n;
}

// types <m> import <file.h|file.json> [--force] [--dry-run]
int ImportUserTypes(Inputs& in, const std::string& file, bool force, bool dryRun) {
    std::string text, err;
    if (!ReadFile(file, text)) { fprintf(stderr, "[ERROR] can't read %s\n", file.c_str()); return 2; }
    UserTypes u; std::vector<std::string> diags;
    size_t lead = text.find_first_not_of(" \t\r\n");
    bool isJson = lead != std::string::npos && (text[lead] == '{' || text[lead] == '[');
    bool ok = isJson ? ParseUserTypesJson(text, u, diags, err) : ParseUserHeader(text, u, diags, err);
    if (!ok) { fprintf(stderr, "[ERROR] %s: %s\n", file.c_str(), err.c_str()); return 1; }
    size_t slash = file.find_last_of('/');
    // A JSON document that names its own source (a `user-header --json` export edited and imported back, e.g. by the
    // GUI's type editor) keeps it: re-importing must not turn "import:IDA" into a scratch file name. Headers: the file.
    if (!isJson || u.source.empty()) u.source = slash == std::string::npos ? file : file.substr(slash + 1);
    std::vector<std::string> bad;
    size_t checked = CheckUserAsserts(u, bad);
    size_t named = 0; for (auto& S : u.structs) named += !S.anon;
    printf("// types %s import %s: %zu struct(s), %zu field(s), %zu typedef(s); %zu assert(s) checked, %zu mismatch(es)\n",
           in.module.c_str(), u.source.c_str(), named, FieldCount(u), u.typedefs.size(), checked, bad.size());
    for (auto& d : diags) printf("note: %s\n", d.c_str());
    for (auto& b : bad) printf("ASSERT %s\n", b.c_str());
    if (!bad.empty() && !force) { fprintf(stderr, "[ERROR] the layout disagrees with the header's asserts: not imported (--force imports anyway)\n"); return 1; }
    if (dryRun) { printf("// --dry-run: nothing stored\n"); return 0; }
    UserStore s;
    if (!LoadUser(in, s)) return 3;
    s.t = std::move(u);
    if (!SaveUserTypes(in.userDir, s, err)) { fprintf(stderr, "[ERROR] %s\n", err.c_str()); return 3; }
    // applied types that no longer name an imported type are kept but reported
    size_t stale = 0;
    auto chk = [&](const std::string& t) { UTy x; std::string e; if (!s.t.parseType(t, x, e)) { ++stale; printf("stale: %s (%s)\n", t.c_str(), e.c_str()); } };
    for (auto& [k, t] : s.a.args) chk(t);
    for (auto& [k, t] : s.a.rets) chk(t);
    for (auto& [k, t] : s.a.globals) chk(t);
    for (auto& [k, t] : s.a.locals) chk(t);
    if (s.a.tlsIndex) chk(s.a.tlsType);
    printf("stored %s/%s.types.json (build %s, origin user; replaces this build's user types only)%s\n", in.userDir.c_str(),
           in.sha256.substr(0, 16).c_str(), in.sha256.substr(0, 16).c_str(), stale ? "; some applied types are stale" : "");
    return 0;
}

} // namespace types
