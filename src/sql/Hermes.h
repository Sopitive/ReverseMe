#pragma once
// sql/Hermes.h -- `db --hermes BUNDLE` and `sql --hermes BUNDLE`: glue to the standalone Hermes bundle database
// (src/hermes/HbcDb.cpp, tables in sql/HermesSchema.h, docs/HERMES.md). Included by Query.h; the per-module databases are untouched.
#include "hermes/Run.h"
#include "sql/HermesSchema.h"

namespace sqlq {

inline std::string HermesDbPath(const std::string& bundle) {
    bincache::EnsureCacheDir();
    char b[24]; snprintf(b, sizeof b, "%08zx", std::hash<std::string>()(bundle) & 0xFFFFFFFFu);
    return bincache::CacheRoot() + "/hermes-" + b + ".sqlite";
}

static inline bool WantsHermes(int argc, char** argv) { for (int i = 2; i < argc; ++i) if (!strcmp(argv[i], "--hermes")) return true; return false; }

// db --hermes BUNDLE | --win DIR [--out F] [--quiet] [--json]
inline int RunDbHermes(int argc, char** argv) {
    hbc::HermesDbOpts o; bool json = false; std::string win, err;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--hermes") { if (i + 1 < argc && argv[i + 1][0] != '-') o.bundle = argv[++i]; } else if (a == "--win" && i + 1 < argc) win = argv[++i];
        else if ((a == "--out" || a == "-o") && i + 1 < argc) o.out = argv[++i]; else if (a == "--quiet" || a == "-q") o.quiet = true; else if (a == "--json") json = true;
        else { std::cerr << "[ERROR] db --hermes: unknown or incomplete option " << a << "\n"; return rmhelp::UsageHint("db"); } }
    if (!win.empty() && !hbc::FindXboxBundle(win, o.bundle, err)) { std::cerr << "[ERROR] db --hermes: " << err << "\n"; return 3; }
    if (o.bundle.empty()) { std::cerr << "usage: reverseme db --hermes <bundle> [--win DIR] [--out F]\n"; return rmhelp::UsageHint("db"); }
    if (o.out.empty()) o.out = HermesDbPath(o.bundle);
    int rc = hbc::BuildHermesDb(o, err);
    if (rc) { std::cerr << "[ERROR] db --hermes: " << err << "\n"; return rc; }
    rmsql::Db db; if (!db.open(o.out, SQLITE_OPEN_READONLY, err)) { std::cerr << "[ERROR] " << err << "\n"; return 3; }
    std::error_code ec; auto bytes = std::filesystem::file_size(o.out, ec);
    rmsql::Stmt s; s.prepare(db.get(), "SELECT substr(key,6), value FROM hermes_meta WHERE key LIKE 'rows_%' ORDER BY key", err);
    if (json) { printf("{\"db\":\"%s\",\"bytes\":%llu,\"rows\":{", JsonEsc(o.out).c_str(), (unsigned long long)(ec ? 0 : bytes)); bool f = true;
                while (s.step() == SQLITE_ROW) { printf("%s\"%s\":%s", f ? "" : ",", s.text(0).c_str(), s.text(1).c_str()); f = false; } printf("}}\n"); return 0; }
    printf("// db --hermes %s: %s  (%.1f MB)\n//  ", o.bundle.c_str(), o.out.c_str(), ec ? 0.0 : bytes / 1048576.0);
    while (s.step() == SQLITE_ROW) printf(" %s %s;", s.text(0).c_str(), s.text(1).c_str());
    printf("\n// query it: reverseme sql --hermes %s \"SELECT ...\"   (tables: reverseme help hermes-tables)\n", o.bundle.c_str());
    return 0;
}

} // namespace sqlq
