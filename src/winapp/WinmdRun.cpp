// winapp/WinmdRun.cpp -- the `winmd` verb: argument parsing, module loading, cross-module resolution, activation data.
#include "winapp/WinmdRun.h"
#include "winapp/Run.h"
#include <iostream>

namespace wa {

static int Usage() {
    std::cerr << "usage: reverseme winmd <file.winmd|assembly.dll|dir|glob>... [--ns NAMESPACE] [--type NAME] [--find TEXT] [--kind class|interface|enum|struct|delegate|contract]\n"
                 "                       [--members] [--iids] [--activation] [--link] [--summary] [--win DIR] [--json] [--limit N]\n";
    return 2;
}

const WmType* WinmdSet::resolve(const std::string& full) {
    for (auto& m : mods) for (auto& t : m.types) if (IEq(t.full(), full)) return &t;
    std::string ns = full.substr(0, full.rfind('.') == std::string::npos ? 0 : full.rfind('.'));
    std::vector<std::string> dirs; if (!metaDir.empty()) dirs.push_back(metaDir); for (auto& d : extraMeta) dirs.push_back(d);
    for (auto& dir : dirs) for (std::string n = ns; !n.empty();) {
        std::string f = ResolveCI(dir + "/" + n + ".winmd");
        if (!f.empty()) { bool have = false; for (auto& m : mods) if (IEq(m.path, f)) have = true;
                          if (!have) { WmModule m; std::string e; if (LoadWinmd(f, m, e)) { mods.push_back(std::move(m)); for (auto& t : mods.back().types) if (IEq(t.full(), full)) return &t; } } break; }
        size_t d = n.rfind('.'); n = d == std::string::npos ? "" : n.substr(0, d);
    }
    return nullptr;
}

std::string WinmdSet::iidOf(const std::string& text) {
    std::string n = text.substr(0, text.find(' ')); size_t lt = n.find('<'); if (lt != std::string::npos) n = n.substr(0, lt);
    size_t bt = n.find('`'); if (bt != std::string::npos) n = n.substr(0, bt);
    for (auto& m : mods) for (auto& t : m.types) if (t.kind == "interface" && !t.iid.empty() && (IEq(t.full(), n) || (t.name.find('`') != std::string::npos && IEq(t.ns + "." + t.name.substr(0, t.name.find('`')), n)))) return t.iid;
    const WmType* t = resolve(n); return t ? t->iid : "";
}

int RunWinmd(int argc, char** argv) {
    WinmdOpts o;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i]; auto nx = [&](std::string& d) { if (i + 1 >= argc) return false; d = argv[++i]; return true; }; std::string v;
        if (a == "--json") o.json = true; else if (a == "--members") o.members = true; else if (a == "--activation") o.activation = true; else if (a == "--iids") o.iids = true;
        else if (a == "--link") o.link = true; else if (a == "--summary") o.summary = true; else if (a == "--no-packages") o.noPackages = true; else if (a == "--no-registry") o.noReg = true;
        else if (a == "--ns" && nx(o.ns)) {} else if (a == "--type" && nx(o.type)) {} else if (a == "--find" && nx(o.find)) {} else if (a == "--kind" && nx(o.kind)) o.kind = Lower(o.kind);
        else if (a == "--win" && nx(o.win)) {} else if (a == "--software" && nx(o.softwareHive)) {} else if (a == "--hive" && nx(o.systemHive)) {} else if (a == "--packages" && nx(o.packages)) {}
        else if (a == "--meta" && nx(o.metaDir)) {} else if (a == "--limit" && nx(v)) { o.limit = (size_t)atol(v.c_str()); o.limitSet = true; }
        else if (a.size() > 1 && a[0] == '-') { std::cerr << "[ERROR] winmd: unknown or incomplete option " << a << "\n"; return Usage(); }
        else o.inputs.push_back(a); }
    if (o.inputs.empty()) return Usage();
    std::string err; auto files = ExpandPaths(o.inputs, false, err);
    std::vector<std::string> use; const bool literal = o.inputs.size() == 1 && files.size() == 1;                  // one named file is read whatever its extension
    for (auto& f : files) if (literal || IEnds(f, ".winmd") || IEnds(f, ".dll") || IEnds(f, ".exe")) use.push_back(f);
    if (use.empty()) { std::cerr << "[ERROR] winmd: no .winmd/.dll found for " << Join(o.inputs, " ") << "\n" << err; return 3; }
    WinmdSet s; int bad = 0;
    for (auto& f : use) { WmModule m; std::string e; if (LoadWinmd(f, m, e)) s.mods.push_back(std::move(m)); else { std::cerr << "[warn] winmd: " << e << "\n"; ++bad; } }
    if (s.mods.empty()) { std::cerr << "[ERROR] winmd: nothing could be read\n"; return 3; }
    s.metaDir = o.metaDir; if (s.metaDir.empty()) { size_t sl = use[0].find_last_of('/'); s.metaDir = sl == std::string::npos ? "." : use[0].substr(0, sl); }
    if (!o.win.empty()) { s.wr = FindWinRoot(o.win); if (!s.wr.ok()) { std::cerr << "[ERROR] winmd: not a Windows directory (no System32): " << o.win << "\n"; return 3; }
                          std::string wm = ResolveCI(s.wr.system32 + "/WinMetadata"); if (!wm.empty()) s.extraMeta.push_back(wm); }
    if (o.activation || o.link || !o.type.empty()) if (s.wr.ok() || !o.softwareHive.empty()) {
        std::string e; if (!o.noReg) { if (s.act.loadRegistry(s.wr, o.softwareHive, o.systemHive, e)) s.haveAct = true; else std::cerr << "[warn] winmd: " << e << "\n"; }
        std::string pk = !o.packages.empty() ? o.packages : (s.wr.ok() && !o.noPackages ? ResolveCI(s.wr.root + "/Program Files/WindowsApps") : "");
        if (!pk.empty()) { if (s.act.loadPackages(pk, s.wr, e) || s.act.packagesScanned) s.haveAct = true; }
    }
    if (o.json) PrintWinmdJson(o, s); else PrintWinmdText(o, s);
    return 0;
}

} // namespace wa
