// winapp/InvRun.cpp -- the `inventory` verb: argument parsing and dispatch.
#include "winapp/Inventory.h"
#include <iostream>

namespace wa {

static int Usage() {
    std::cerr << "usage: reverseme inventory <dir|glob>... [-r] [--match S]... [--tag T] [--kind K] [--services [--win DIR | --hive SYSTEM]] [--json|--csv]\n"
                 "       reverseme inventory services [name|glob ...] [--win DIR | --hive SYSTEM] [--by FILE] [--json]\n";
    return 2;
}

int RunInventory(int argc, char** argv) {
    if (argc >= 3 && !strcmp(argv[2], "services")) return RunServices(argc, argv);
    InvOpts o;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i]; auto nx = [&](std::string& dst) { if (i + 1 >= argc) return false; dst = argv[++i]; return true; };
        std::string v;
        if (a == "-r" || a == "--recursive") o.recursive = true;
        else if (a == "--json") o.json = true; else if (a == "--csv") o.csv = true;
        else if (a == "--imports") o.imports = true; else if (a == "--all") o.all = true; else if (a == "--paths") o.paths = true;
        else if (a == "--services") o.services = true; else if (a == "--quiet" || a == "-q") o.quiet = true;
        else if (a == "--match" && nx(v)) o.match.push_back(v);
        else if (a == "--tag" && nx(v)) o.tags.push_back(v);
        else if (a == "--kind" && nx(v)) o.kind = Lower(v);
        else if (a == "--win" && nx(v)) { o.win = v; o.services = true; }
        else if (a == "--hive" && nx(v)) { o.systemHive = v; o.services = true; }
        else if (a == "--software" && nx(v)) o.softwareHive = v;
        else if (a == "--sort" && nx(v)) o.sort = Lower(v);
        else if (a == "--ext" && nx(v)) { o.exts.clear(); for (auto& e : Split(Lower(v), ',')) if (!e.empty()) o.exts.push_back(e[0] == '.' ? e.substr(1) : e); }
        else if ((a == "--jobs" || a == "-j") && nx(v)) o.jobs = std::max(1, atoi(v.c_str()));
        else if (a == "--limit" && nx(v)) o.limit = atol(v.c_str());
        else if (a.size() > 1 && a[0] == '-') { std::cerr << "[ERROR] inventory: unknown or incomplete option " << a << "\n"; return Usage(); }
        else o.patterns.push_back(a); }
    if (o.patterns.empty()) { std::cerr << "[ERROR] inventory: give at least one directory or glob\n"; return Usage(); }
    if (o.json && o.csv) { std::cerr << "[ERROR] inventory: --json and --csv are exclusive\n"; return 2; }
    InvResult R; std::string err;
    bool ok = Gather(o, R, err);
    if (!err.empty() && !o.quiet) std::cerr << err;
    if (!ok) return 3;
    if (R.scanned == 0 && R.rows.empty()) { std::cerr << "[ERROR] inventory: no files matched\n"; return 3; }
    auto key = [&](const InvRow& r, const InvRow& q) {
        if (o.sort == "size") return r.pe.fileSize > q.pe.fileSize;
        if (o.sort == "version") return ShortVersion(r.pe) < ShortVersion(q.pe);
        if (o.sort == "exports") return r.pe.exportCount > q.pe.exportCount;
        if (o.sort == "imports") return r.pe.importDlls.size() > q.pe.importDlls.size();
        return Lower(r.name) < Lower(q.name); };
    std::stable_sort(R.rows.begin(), R.rows.end(), key);
    if (o.limit > 0 && (size_t)o.limit < R.rows.size()) R.rows.resize((size_t)o.limit);
    PrintInventory(o, R);
    return 0;
}

} // namespace wa
