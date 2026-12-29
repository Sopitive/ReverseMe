// winapp/AppxRun.cpp -- the `appx` verb: argument parsing and the package / directory dispatch.
#include "winapp/Run.h"
#include "winapp/AppxOut.h"
#include "winapp/AppxRead.h"
#include "winapp/WaPath.h"
#include "winapp/AppxRoots.h"
#include "winapp/AppxTriage.h"
#include "winapp/WaJson.h"
#include <algorithm>
#include <filesystem>
#include <iostream>
#include <map>
namespace fs = std::filesystem;

namespace wa {

static int Usage() {
    std::cerr << "usage: reverseme appx <package.msix|folder|AppxManifest.xml|MicrosoftGame.config|container.xvc|WindowsApps-dir>\n"
                 "                      [--json] [--apps] [--extensions] [--activation] [--caps] [--deps] [--files] [--match S] [--verbose]\n"
                 "                      [--triage] [--volume DIR]...\n"
                 "  a drive root follows its .GamingRoot (XboxGames) and WindowsApps; broken WindowsApps junctions are looked up on the other volumes\n";
    return 2;
}

// --triage: one block per package, one row per executable file
static void PrintTriage(const std::vector<std::string>& dirs, bool json, bool verbose) {
    W w; if (json) w.arr();
    for (auto& d : dirs) {
        std::vector<TriageRow> rows = TriageDir(d);
        std::map<std::string, size_t> n; for (auto& r : rows) ++n[r.status];
        if (json) {
            w.obj().kv("package_dir", d).key("counts").obj(); for (auto& [k, c] : n) w.kv(k, c); w.end();
            w.key("files").arr();
            for (auto& r : rows) { w.obj().kv("file", r.rel).kv("size", (long long)r.size).kv("status", r.status).kv("detail", r.detail); if (!r.packer.empty()) w.kv("packer", r.packer); w.end(); }
            w.end().end();
            continue;
        }
        std::string sum; for (auto& [k, c] : n) sum += (sum.empty() ? "" : ", ") + std::to_string(c) + " " + k;
        printf("// triage: %s\n//   %zu executable file(s): %s\n", d.c_str(), rows.size(), sum.empty() ? "none" : sum.c_str());
        for (auto& r : rows) {
            if (!verbose && r.status == "plain" && r.packer.empty()) continue;
            printf("  %-11s %12llu  %s  -- %s\n", r.status.c_str(), (unsigned long long)r.size, r.rel.c_str(), r.detail.c_str());
        }
        if (!verbose && n["plain"]) printf("  (%zu plain file(s) not listed: --verbose lists them)\n", n["plain"]);
    }
    if (json) { w.end(); printf("%s\n", w.s.c_str()); }
}

int RunAppx(int argc, char** argv) {
    std::string path; AppxView v; bool verbose = false, triage = false; std::vector<std::string> extraVol;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--json") v.json = true;
        else if (a == "--apps") { v.apps = true; v.all = false; } else if (a == "--extensions" || a == "--ext") { v.exts = true; v.all = false; }
        else if (a == "--activation" || a == "--act") { v.act = true; v.all = false; } else if (a == "--caps") { v.caps = true; v.all = false; }
        else if (a == "--deps") { v.deps = true; v.all = false; } else if (a == "--files") { v.files = true; v.all = false; }
        else if (a == "--match" && i + 1 < argc) v.match = argv[++i];
        else if (a == "--verbose" || a == "-v") verbose = true;
        else if (a == "--triage") triage = true;
        else if (a == "--volume" && i + 1 < argc) extraVol.push_back(argv[++i]);
        else if (a.size() > 1 && a[0] == '-') { std::cerr << "[ERROR] appx: unknown option " << a << "\n"; return Usage(); }
        else if (path.empty()) path = a; else { std::cerr << "[ERROR] appx: unexpected argument " << a << "\n"; return Usage(); } }
    if (path.empty()) return Usage();
    std::vector<std::string> vols = WindowsVolumes(extraVol);
    std::string rp = ResolveCI(path); std::error_code ec;
    if (!rp.empty() && (fs::is_directory(rp, ec) || fs::is_symlink(rp, ec))) {
        std::vector<std::string> notes, skipped;
        std::vector<std::string> dirs = PackageDirs(rp, vols, notes, skipped);
        if (verbose || dirs.empty()) for (auto& n : notes) fprintf(stderr, "// %s\n", n.c_str());
        else for (auto& n : notes) if (n.find("broken") != std::string::npos || n.find(".GamingRoot") != std::string::npos) fprintf(stderr, "// %s\n", n.c_str());
        if (dirs.empty()) {
            std::cerr << "[ERROR] appx: " << path << ": no package manifest here, in Content/, or in any subfolder\n";
            for (auto& s : skipped) std::cerr << "//   skipped " << s << "\n";
            return 3;
        }
        if (triage) { PrintTriage(dirs, v.json, verbose); return 0; }
        bool single = dirs.size() == 1 && (PackageDirOf(FollowLink(rp, vols)) == dirs[0]);
        if (single) { path = dirs[0]; }
        else {
            std::vector<AppxPackage> ps;
            for (auto& s : dirs) { AppxPackage p; std::string err;
                if (!LoadAppxPackage(s, p, err)) { skipped.push_back(fs::path(s).filename().string() + ": " + (err.rfind(s + ": ", 0) == 0 ? err.substr(s.size() + 2) : err)); continue; }
                // (the folder name; a GDK game's manifest folder is <game>/Content: its game folder's name too)
                fs::path sp(s); std::string label = sp.filename().string(); if (IEq(label, "Content")) label = sp.parent_path().filename().string() + "/" + label;
                if (AppxMatch(p, v.match) || IContains(label, v.match)) ps.push_back(std::move(p)); }
            if (v.json) PrintAppxTableJson(ps, skipped, v); else { PrintAppxTable(ps, skipped, v); if (verbose) for (auto& s : skipped) printf("//   skipped %s\n", s.c_str()); }
            return 0;
        }
    } else if (triage) {   // a single file
        TriageRow r = TriageFile(rp.empty() ? path : rp);
        printf("  %-11s %12llu  %s  -- %s\n", r.status.c_str(), (unsigned long long)r.size, path.c_str(), r.detail.c_str());
        return 0;
    }
    AppxPackage p; std::string err;
    if (!LoadAppxPackage(path, p, err)) { std::cerr << "[ERROR] appx: " << err << "\n"; return 3; }
    if (v.json) PrintAppxJson(p, v); else PrintAppx(p, v);
    return 0;
}

} // namespace wa
