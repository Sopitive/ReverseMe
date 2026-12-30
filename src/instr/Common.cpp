// instr/Common.cpp — see Common.h.
#include "instr/Common.h"

#include <csignal>
#include <cstdio>
#include <cstdlib>
#ifndef _WIN32
#include <dirent.h>
#include <fstream>
#include <sstream>
#endif

namespace instr {

volatile int g_stop = 0;
static void OnSignal(int) { g_stop = 1; }
void InstallStopHandler() { g_stop = 0; signal(SIGINT, OnSignal); signal(SIGTERM, OnSignal); }

#ifndef _WIN32
// the pids (this user's) whose memory maps contain a file called name (case-insensitive)
static std::vector<int> FindPids(const std::string& name) {
    std::vector<int> out; std::string want = Lower(name);
    DIR* d = opendir("/proc"); if (!d) return out;
    while (dirent* e = readdir(d)) {
        int pid = atoi(e->d_name); if (pid <= 0) continue;
        std::ifstream f("/proc/" + std::string(e->d_name) + "/maps");
        std::string line;
        while (f && std::getline(f, line)) {
            size_t sl = line.find_last_of("/\\"); if (sl == std::string::npos) continue;
            if (Lower(line.substr(sl + 1)) == want) { out.push_back(pid); break; }
        }
    }
    closedir(d); return out;
}
#endif

int Attach(const std::string& target, Attached& out) {
    out.session = live::Session::create();
    if (!out.session) { fprintf(stderr, "[ERROR] live instrumentation is not available in this build (Linux/Proton only for now; see `reverseme help live`)\n"); return 2; }
    int pid = 0; char* e = nullptr; long v = strtol(target.c_str(), &e, 10);
    if (e && !*e && v > 0) pid = (int)v;
#ifndef _WIN32
    else {
        auto pids = FindPids(target);
        if (pids.empty()) { fprintf(stderr, "[ERROR] no running process maps a module named '%s'\n", target.c_str()); return 2; }
        if (pids.size() > 1) {
            fprintf(stderr, "[ERROR] %zu processes map '%s' (", pids.size(), target.c_str());
            for (size_t i = 0; i < pids.size(); ++i) fprintf(stderr, "%s%d", i ? ", " : "", pids[i]);
            fprintf(stderr, "): pass the pid\n"); return 2;
        }
        pid = pids[0];
    }
#else
    else { fprintf(stderr, "[ERROR] pass a pid\n"); return 2; }
#endif
    std::string err;
    if (!out.session->open(pid, err)) { fprintf(stderr, "[ERROR] cannot attach to %d: %s\n", pid, err.c_str()); return 2; }
    out.pid = pid;
    return 0;
}

} // namespace instr
