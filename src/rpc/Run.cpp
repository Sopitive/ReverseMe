// rpc/Run.cpp -- `rpc <module> [uuid|name]`.
#include "rpc/Run.h"
#include "winapp/WaPath.h"
#include "rpc/Topo.h"
#include <iostream>
#include <sys/stat.h>

namespace rpcx {

static ModuleResolver g_resolver;
void SetModuleResolver(ModuleResolver r) { g_resolver = std::move(r); }

static bool IsFile(const std::string& p) { struct stat st; return !p.empty() && stat(p.c_str(), &st) == 0 && S_ISREG(st.st_mode); }

bool ResolveModule(const std::string& arg, const std::string& winDir, std::string& path, std::string& err) {
    std::string f = wa::ResolveCI(arg); if (IsFile(f)) { path = f; return true; }
    if (!winDir.empty()) {
        wa::WinRoot w = wa::FindWinRoot(winDir);
        if (!w.ok()) { err = "not a Windows directory (no System32): " + winDir; return false; }
        for (std::string n : { arg, arg + ".dll", arg + ".exe" }) { std::string c = wa::ResolveCI(w.system32 + "/" + n); if (IsFile(c)) { path = c; return true; } }
    }
    std::string name = arg; if (arg.find('.') == std::string::npos) name += ".dll";
    if (g_resolver && g_resolver(name, path)) return true;
    err = "couldn't find " + arg + " on disk (give a path, --win DIR, or set REVERSEME_DLL_ROOTS)"; return false;
}

static int Usage() {
    std::cerr << "usage: reverseme rpc <module|path> [<uuid|name>] [--idl] [--json|--csv] [--calls] [--strings] [--all] [--summary] [--win DIR]\n"
                 "                     [--names [--apply|--dry-run]] [--with <dir|glob>]...\n"
                 "       reverseme rpc topology <dir|glob>... [-r] [--win DIR] [--iface X] [--service S] [--module M] [--proc P] [--procs] [--json|--dot]\n"
                 "       reverseme rpc scan <dir|glob>... [-r] [--win DIR] [--match S] [--procs] [--strings] [--names [--apply]] [--json|--csv] [--limit N] [--jobs N]\n";
    return 2;
}

int RunRpc(int argc, char** argv) {
    if (argc >= 3 && !strcmp(argv[2], "scan")) return RunScan(argc, argv);
    if (argc >= 3 && !strcmp(argv[2], "topology")) return RunTopology(argc, argv);
    OutOpts o; std::string win, mod; bool apply = false, dry = false; std::vector<std::string> pos, with;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i]; auto nx = [&](std::string& d) { if (i + 1 >= argc) return false; d = argv[++i]; return true; };
        if (a == "--json") o.json = true; else if (a == "--csv") o.csv = true; else if (a == "--idl") o.idl = true; else if (a == "--calls") o.calls = true;
        else if (a == "--strings") o.strings = true; else if (a == "--all") o.all = true; else if (a == "--summary") o.summary = true; else if (a == "--names") o.names = true;
        else if (a == "--apply") apply = true; else if (a == "--dry-run") dry = true;
        else if (a == "--win" && nx(win)) {}
        else if (a == "--with") { std::string v; if (!nx(v)) { std::cerr << "[ERROR] rpc: --with needs a path or glob\n"; return 2; } with.push_back(v); }
        else if (a.size() > 1 && a[0] == '-') { std::cerr << "[ERROR] rpc: unknown or incomplete option " << a << "\n"; return Usage(); }
        else pos.push_back(a);
    }
    if (pos.empty() || pos.size() > 2) return Usage();
    if (o.json && o.csv) { std::cerr << "[ERROR] rpc: --json and --csv are exclusive\n"; return 2; }
    std::string path, err; if (!ResolveModule(pos[0], win, path, err)) { std::cerr << "[ERROR] rpc: " << err << "\n"; return 3; }
    Result r; if (!Analyze(path, r, ScanOpts(), err)) { std::cerr << "[ERROR] rpc: " << path << ": " << err << "\n"; return 3; }
    if (!win.empty()) JoinRegistryNames(r, win);
    ScanSet other;                                    // --with: the other modules whose servers / clients share the interfaces (label join)
    if (!with.empty()) {
        std::string e2; if (!ScanFiles(with, false, win, {}, 8, false, other, e2)) { std::cerr << "[ERROR] rpc: --with: " << e2; return 3; }
        other.rows.erase(std::remove_if(other.rows.begin(), other.rows.end(), [&](const ScanRow& w) { return w.path == path; }), other.rows.end());
        std::vector<Result*> rs{ &r }; for (auto& w : other.rows) if (w.analysed) rs.push_back(&w.res);
        JoinLabels(rs);
    }
    for (auto& wmsg : r.warnings) std::cerr << "[warning] rpc: " << wmsg << "\n";
    if (pos.size() == 2) {
        o.select = pos[1];
        if (!Find(r, o.select)) { std::cerr << "[ERROR] rpc: no unique interface matches '" << pos[1] << "' in " << r.module << " (run `rpc " << pos[0] << "` to list them)\n"; return 3; }
    }
    if (o.names || apply || dry) {
        ApplyStats st; bool ok = ApplyNames(r, !apply, st, err); if (!ok) { std::cerr << "[ERROR] rpc: " << err << "\n"; return 4; }
        printf("// rpc names %s: %zu proposed, %zu %s, %zu same, %zu kept (an existing name wins), %zu outside the image\n", r.module.c_str(), st.proposed, st.written,
               apply ? "written (by=rpc)" : "would be written (--apply to write)", st.same, st.keptExisting, st.notInImage);
        for (auto& e : st.examples) printf("//   %s\n", e.c_str());
        if (!other.rows.empty()) return ApplyScanLabels(other, apply);
        return 0;
    }
    if (o.json) { wa::W w; WriteJson(r, o, w); printf("%s\n", w.s.c_str()); return 0; }
    if (o.csv) { PrintCsv(r, o); return 0; }
    if (o.idl) { PrintIdl(r, o); return 0; }
    if (!o.select.empty()) { PrintIface(r, *Find(r, o.select), o); return 0; }
    PrintModule(r, o);
    if (o.calls) PrintCalls(r, o);
    return 0;
}

} // namespace rpcx
