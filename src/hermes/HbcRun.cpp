// hermes/HbcRun.cpp -- argument parsing, bundle resolution and dispatch for `hermes`.
#include "hermes/HbcRunInt.h"
#include <filesystem>
#include <iostream>
namespace hbc {

bool CompileRe(const std::string& pat, std::regex& re, std::string& err) {
    try { re = std::regex(pat, std::regex::ECMAScript | std::regex::icase | std::regex::optimize); return true; }
    catch (const std::regex_error& e) { err = std::string("bad regular expression '") + pat + "': " + e.what(); return false; }
}

static long VerNum(const std::string& name) {          // Microsoft.GamingApp_2606.1001.29.0_x64__...: a sortable key from the version
    size_t u = name.find('_'); if (u == std::string::npos) return 0;
    long key = 0; size_t p = u + 1; for (int i = 0; i < 3 && p < name.size(); ++i) { key = key * 10000 + atol(name.c_str() + p); p = name.find('.', p); if (p == std::string::npos) break; ++p; }
    return key;
}

bool FindXboxBundle(const std::string& win, std::string& path, std::string& err) {
    namespace fs = std::filesystem; std::error_code ec;
    for (const char* sub : { "", "/WindowsApps", "/Program Files/WindowsApps" }) {
        fs::path root = fs::path(win + sub); if (!fs::is_directory(root, ec)) continue;
        std::string best; long bestKey = -1;
        for (fs::directory_iterator it(root, ec), end; !ec && it != end; it.increment(ec)) {
            std::string n = it->path().filename().string();
            if (n.compare(0, 20, "Microsoft.GamingApp_") != 0) continue;
            fs::path cand = it->path() / "Bundle" / "index.bundle"; if (!fs::is_regular_file(cand, ec)) continue;
            long k = VerNum(n); if (k > bestKey) { bestKey = k; best = cand.string(); }
        }
        if (!best.empty()) { path = best; return true; }
    }
    err = "no Microsoft.GamingApp_*/Bundle/index.bundle under " + win + " (looked in <dir>, <dir>/WindowsApps, <dir>/Program Files/WindowsApps)";
    return false;
}

static bool Parse(int argc, char** argv, int from, Args& a) {
    static const std::set<std::string> withVal = { "--match", "--kind", "--limit", "--module", "--min-size", "--win", "--host", "--context", "--out", "--max-refs" };
    for (int i = from; i < argc; ++i) {
        std::string t = argv[i];
        if (t.size() > 2 && t[0] == '-' && t[1] == '-') {
            std::string k = t, v; size_t eq = t.find('='); if (eq != std::string::npos) { k = t.substr(0, eq); v = t.substr(eq + 1); a.opt[k] = v; continue; }
            if (withVal.count(k)) { if (i + 1 >= argc) { std::cerr << "[ERROR] hermes: " << k << " needs a value\n"; return false; } a.opt[k] = argv[++i]; }
            else a.flags.insert(k);
        } else a.pos.push_back(t);
    }
    return true;
}

int RunHermes(int argc, char** argv) {
    Session s; std::string path, err; int i = 2;
    if (argc < 4 && !(argc == 3 && std::string(argv[2]) == "--help")) { std::cerr << "usage: reverseme hermes <bundle | --win DIR> info|strings|funcs|dis|decomp|xref|modules|urls [options] [--json]   (reverseme help hermes)\n"; return 2; }
    if (std::string(argv[2]) == "--win") {
        if (argc < 5) { std::cerr << "usage: reverseme hermes --win <windows-dir> <verb> ...\n"; return 2; }
        if (!FindXboxBundle(argv[3], path, err)) { std::cerr << "[ERROR] hermes: " << err << "\n"; return 3; }
        i = 4;
    } else { path = argv[2]; i = 3; }
    std::string verb = argv[i]; if (!Parse(argc, argv, i + 1, s.a)) return 2;
    if (!s.b.Load(path, err)) { std::cerr << "[ERROR] hermes: " << err << "\n"; return 3; }
    s.json = s.a.Flag("--json"); s.limit = s.a.Num("--limit", 0);
    if (verb == "info") return CmdInfo(s);
    if (verb == "strings" || verb == "str") return CmdStrings(s);
    if (verb == "funcs" || verb == "functions") return CmdFuncs(s);
    if (verb == "dis" || verb == "disasm") return CmdDis(s);
    if (verb == "decomp" || verb == "pseudo") return CmdDecomp(s);
    if (verb == "xref" || verb == "xrefs") return CmdXref(s);
    if (verb == "modules" || verb == "module") return CmdModules(s);
    if (verb == "urls" || verb == "endpoints") return CmdUrls(s);
    std::cerr << "[ERROR] hermes: unknown verb '" << verb << "' (info, strings, funcs, dis, decomp, xref, modules, urls; reverseme help hermes)\n";
    return 2;
}

} // namespace hbc
