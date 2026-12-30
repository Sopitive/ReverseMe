// rpc/TopoRun.cpp -- `rpc topology <dir|glob>... [--win DIR] [--iface X] [--service S] [--module M] [--proc P] [--json|--dot]`.
#include "rpc/Topo.h"
#include <iostream>

namespace rpcx {

static int Usage() {
    std::cerr << "usage: reverseme rpc topology <dir|glob>... [-r] [--win DIR] [--match S] [--iface <uuid|name>] [--service NAME] [--module DLL] [--proc LABEL]\n"
                 "                              [--procs] [--json|--dot] [--jobs N]\n";
    return 2;
}

int RunTopology(int argc, char** argv) {
    std::vector<std::string> pats, match; std::string win; bool rec = false, json = false, dot = false; int jobs = 8; TopoQuery q;
    for (int i = 3; i < argc; ++i) {
        std::string a = argv[i], v; auto nx = [&](std::string& d) { if (i + 1 >= argc) return false; d = argv[++i]; return true; };
        if (a == "-r") rec = true; else if (a == "--json") json = true; else if (a == "--dot") dot = true; else if (a == "--procs") q.allProcs = true;
        else if (a == "--win" && nx(win)) {} else if (a == "--match" && nx(v)) match.push_back(v);
        else if (a == "--iface" && nx(q.iface)) {} else if (a == "--service" && nx(q.service)) {} else if (a == "--module" && nx(q.module)) {} else if (a == "--proc" && nx(q.proc)) {}
        else if ((a == "--jobs" || a == "-j") && nx(v)) jobs = std::max(1, atoi(v.c_str()));
        else if (a.size() > 1 && a[0] == '-') { std::cerr << "[ERROR] rpc topology: unknown or incomplete option " << a << "\n"; return Usage(); }
        else pats.push_back(a);
    }
    if (pats.empty()) return Usage();
    if (json && dot) { std::cerr << "[ERROR] rpc topology: --json and --dot are exclusive\n"; return 2; }
    ScanSet S; std::string err;
    if (!ScanFiles(pats, rec, win, match, jobs, true, S, err)) { std::cerr << "[ERROR] rpc topology: " << err; return 3; }
    if (S.scanned == 0) { std::cerr << "[ERROR] rpc topology: no files matched\n"; return 3; }
    Graph g; BuildTopology(S, g);
    if (!FilterTopology(g, q, err)) { std::cerr << "[ERROR] rpc topology: " << err << " (" << S.scanned << " file(s) scanned" << (win.empty() ? "; pass --win DIR to join services" : "") << ")\n"; return 3; }
    if (json) PrintTopoJson(g); else if (dot) PrintTopoDot(g, q); else PrintTopoText(g, q);
    return 0;
}

} // namespace rpcx
