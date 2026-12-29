#pragma once
// sql/Winapp.h -- `db --winapp DIR` and `sql --winapp DIR`: glue to the standalone Windows app-stack database
// (src/winapp/DbWinapp*.cpp, tables in sql/WinappSchema.h, docs/WINAPP.md). Included by Query.h; nothing here touches
// the per-module databases.
#include "winapp/Run.h"
#include "winapp/Wa.h"
#include "sql/WinappSchema.h"

namespace sqlq {

inline std::string WinappDbPath(const std::string& winDir) {
    bincache::EnsureCacheDir();
    char b[24]; snprintf(b, sizeof b, "%08zx", std::hash<std::string>()(winDir) & 0xFFFFFFFFu);
    return bincache::CacheRoot() + "/winapp-" + b + ".sqlite";
}

static inline bool WantsWinapp(int argc, char** argv) { for (int i = 2; i < argc; ++i) if (!strcmp(argv[i], "--winapp")) return true; return false; }

// db --winapp DIR [--out F] [--only inventory,services,com,winmd,appx,rpc] [--scan DIR]... [--hive F] [--software F] [--jobs N] [--quiet] [--json]
inline int RunDbWinapp(int argc, char** argv) {
    wa::WinappDbOpts o; bool json = false; std::string only;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--winapp" && i + 1 < argc) o.winDir = argv[++i]; else if ((a == "--out" || a == "-o") && i + 1 < argc) o.out = argv[++i];
        else if (a == "--only" && i + 1 < argc) only = argv[++i]; else if (a == "--scan" && i + 1 < argc) o.extraDirs.push_back(argv[++i]);
        else if (a == "--hive" && i + 1 < argc) o.systemHive = argv[++i]; else if (a == "--software" && i + 1 < argc) o.softwareHive = argv[++i];
        else if ((a == "--jobs" || a == "-j") && i + 1 < argc) o.jobs = std::max(1, atoi(argv[++i]));
        else if (a == "--quiet" || a == "-q") o.quiet = true; else if (a == "--json") json = true;
        else { std::cerr << "[ERROR] db --winapp: unknown or incomplete option " << a << "\n"; return rmhelp::UsageHint("db"); } }
    if (o.winDir.empty()) { std::cerr << "usage: reverseme db --winapp <windows-dir> [--out F] [--only inventory,services,com,winmd,appx,rpc] [--scan DIR]...\n"; return rmhelp::UsageHint("db"); }
    if (!only.empty()) { o.inventory = o.services = o.com = o.winmd = o.appx = o.rpc = false;
        for (auto& p : wa::Split(only, ',')) { if (p == "inventory") o.inventory = o.services = true; else if (p == "services") o.services = true; else if (p == "com") o.com = true; else if (p == "winmd") o.winmd = true;
            else if (p == "appx") o.appx = true; else if (p == "rpc") o.rpc = true; else { std::cerr << "[ERROR] db --winapp: --only wants inventory, services, com, winmd, appx, rpc\n"; return 2; } } }
    if (o.out.empty()) o.out = WinappDbPath(o.winDir);
    std::string err; int rc = wa::BuildWinappDb(o, err);
    if (rc) { std::cerr << "[ERROR] db --winapp: " << err << "\n"; return rc; }
    rmsql::Db db; if (!db.open(o.out, SQLITE_OPEN_READONLY, err)) { std::cerr << "[ERROR] " << err << "\n"; return 3; }
    std::error_code ec; auto bytes = std::filesystem::file_size(o.out, ec);
    if (json) { printf("{\"db\":\"%s\",\"bytes\":%llu,\"rows\":{", JsonEsc(o.out).c_str(), (unsigned long long)(ec ? 0 : bytes)); rmsql::Stmt s; s.prepare(db.get(), "SELECT substr(key,6), value FROM wa_meta WHERE key LIKE 'rows_%' ORDER BY key", err); bool f = true;
                 while (s.step() == SQLITE_ROW) { printf("%s\"%s\":%s", f ? "" : ",", s.text(0).c_str(), s.text(1).c_str()); f = false; } printf("}}\n"); return 0; }
    printf("// db --winapp %s: %s  (%.1f MB)\n//  ", o.winDir.c_str(), o.out.c_str(), ec ? 0.0 : bytes / 1048576.0);
    rmsql::Stmt s; s.prepare(db.get(), "SELECT substr(key,6), value FROM wa_meta WHERE key LIKE 'rows_%' ORDER BY key", err);
    while (s.step() == SQLITE_ROW) printf(" %s %s;", s.text(0).c_str(), s.text(1).c_str());
    printf("\n// query it: reverseme sql --winapp %s \"SELECT ...\"   (tables: reverseme help sql)\n", o.winDir.c_str());
    return 0;
}

} // namespace sqlq
