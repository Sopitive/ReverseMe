#pragma once
// etw/Args.h -- command-line options of `etw` (shared by the module and scan modes).
#include <cstdlib>
#include <string>
#include <vector>

namespace etw {

struct Args {
    std::vector<std::string> pos;
    bool json = false, csv = false, brief = false, sitesOff = false, manifestOnly = false, tlOnly = false;
    bool names = false, apply = false, dry = false, recursive = false, listProviders = false, listEvents = false, noMessages = false, sitesOn = false;
    std::string msgFile; std::vector<std::string> match; size_t limit = 0; int jobs = 8; std::string bad;
};

inline bool ParseArgs(int argc, char** argv, Args& a) {
    for (int i = 2; i < argc; ++i) { std::string s = argv[i];
        auto val = [&](std::string& dst) { if (i + 1 >= argc) { a.bad = s + " needs a value"; return false; } dst = argv[++i]; return true; };
        if (s == "--json") a.json = true; else if (s == "--csv") a.csv = true; else if (s == "--brief") a.brief = true;
        else if (s == "--no-sites") a.sitesOff = true; else if (s == "--sites") a.sitesOn = true;
        else if (s == "--manifest" || s == "--manifests") a.manifestOnly = true; else if (s == "--tracelogging" || s == "--tl") a.tlOnly = true;
        else if (s == "--names") a.names = true; else if (s == "--apply") { a.apply = true; a.names = true; }
        else if (s == "--dry-run" || s == "-n") a.dry = true; else if (s == "-r" || s == "--recursive") a.recursive = true;
        else if (s == "--providers") a.listProviders = true; else if (s == "--events") a.listEvents = true; else if (s == "--no-messages") a.noMessages = true;
        else if (s == "--messages") { if (!val(a.msgFile)) return false; }
        else if (s == "--match") { std::string v; if (!val(v)) return false; a.match.push_back(v); }
        else if (s == "--limit") { std::string v; if (!val(v)) return false; a.limit = (size_t)atol(v.c_str()); }
        else if (s == "--jobs" || s == "-j") { std::string v; if (!val(v)) return false; a.jobs = atoi(v.c_str()); if (a.jobs < 1) a.jobs = 1; if (a.jobs > 64) a.jobs = 64; }
        else if (s.size() > 1 && s[0] == '-' && s != "-") { a.bad = "unknown option " + s; return false; }
        else a.pos.push_back(s); }
    return true;
}

} // namespace etw
