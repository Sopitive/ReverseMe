// live/ProfileWin.cpp -- `reverseme profile` on Windows: on-CPU sampling (win/SampleWin.cpp) through the shared profile
// core. The Linux verb (LiveLinux.cpp) also has waits, context switches, frame marks, report and diff.
#ifdef _WIN32
#include "LiveLinux.h"
#include "live/LiveTarget.h"
#include "live/PerfSampler.h"
#include "live/Profile.h"
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>

namespace live {
namespace { volatile sig_atomic_t g_stop = 0; void OnInt(int) { g_stop = 1; } }

int Profile(const std::vector<std::string>& args) {
    liveperf::Options po; double dur = 10, minPct = 0.5; std::string target, out;
    auto usage = [] {
        fprintf(stderr, "usage: reverseme profile <exe|pid> [--dur S] [--hz N] [--threads tid,tid] [--max-frames N] [--stack-bytes N]\n"
                        "                         [--min-percent P] [--out DIR]\n"
                        "  on-CPU samples of every thread; writes top.txt, collapsed.txt and flame.svg. Waits, frame marks, report and\n"
                        "  diff are in the Linux build only\n");
        return 2;
    };
    for (size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        bool known = a == "--dur" || a == "--hz" || a == "--threads" || a == "--max-frames" || a == "--stack-bytes" || a == "--min-percent" || a == "--out";
        if (known) {
            if (i + 1 >= args.size()) { fprintf(stderr, "profile: %s needs a value\n", a.c_str()); return 2; }
            std::string v = args[++i];
            if (a == "--dur") { dur = livetgt::Seconds(v); if (dur <= 0) { fprintf(stderr, "profile: bad --dur\n"); return 2; } }
            else if (a == "--hz") po.hz = atoi(v.c_str());
            else if (a == "--max-frames") po.maxFrames = std::max(1, atoi(v.c_str()));
            else if (a == "--stack-bytes") po.stackBytes = atoi(v.c_str());
            else if (a == "--min-percent") minPct = atof(v.c_str());
            else if (a == "--out") out = v;
            else { std::stringstream ss(v); std::string x; while (std::getline(ss, x, ',')) if (!x.empty() && x != "all") po.onlyTids.insert(atoi(x.c_str())); }
        }
        else if (a.size() > 1 && a[0] == '-') { fprintf(stderr, "profile: %s is not available on Windows\n", a.c_str()); return usage(); }
        else if (target.empty()) target = a;
        else return usage();
    }
    if (target.empty()) return usage();
    int pid = FindWinePid(target);
    if (pid <= 0) { fprintf(stderr, "profile: no running process for '%s'\n", target.c_str()); return 2; }
    livetgt::Target t; std::string err;
    if (!t.open(pid, false, err)) { fprintf(stderr, "profile: %s\n", err.c_str()); return 2; }
    fprintf(stderr, "profile: pid %d, %d threads, %d Hz, %.1f s (Ctrl-C ends early)\n", pid, livetgt::TaskCount(pid), std::min(po.hz, 1000), dur);
    signal(SIGINT, OnInt);
    std::vector<liveprof::Sample> samples; std::map<uint64_t, std::pair<uint64_t, std::string>> info;
    uint64_t n = 0, dropped = 0;
    if (!liveperf::Run(pid, po, t.ranges, t.reader(), &g_stop, dur, [&](int tid, uint64_t at, const std::vector<liveunwind::Frame>& fr) {
            liveprof::Sample s; s.tid = tid; s.t_ns = at;
            for (auto& f : fr) { s.pcs.push_back(f.pc); info[f.pc] = { f.func, f.module }; }
            samples.push_back(std::move(s));
        }, n, dropped, err)) { fprintf(stderr, "profile: %s\n", err.c_str()); return 2; }
    std::map<uint64_t, liveprof::FrameSym> syms; for (auto& [pc, i] : info) syms[pc] = t.res.label(pc, i.first, i.second);
    liveprof::Profile prof([&](uint64_t pc) { auto it = syms.find(pc); return it != syms.end() ? it->second : liveprof::FrameSym{}; });
    for (auto& s : samples) prof.add(s);
    liveprof::Options o; o.minPercent = minPct; o.title = target + " (pid " + std::to_string(pid) + ", " + std::to_string(std::min(po.hz, 1000)) + " Hz)";
    std::string top = prof.topText(o); fputs(top.c_str(), stdout);
    if (dropped) printf("%llu samples dropped (no registers or no stack)\n", (unsigned long long)dropped);
    if (out.empty()) out = "profile-" + std::to_string(pid) + "-" + std::to_string((long long)time(nullptr));
    std::error_code ec; std::filesystem::create_directories(out, ec);
    auto put = [&](const char* name, const std::string& s) { std::ofstream f(std::filesystem::path(out) / name, std::ios::binary); f << s; return (bool)f; };
    bool ok = put("top.txt", top); ok &= put("collapsed.txt", prof.collapsed(true)); ok &= put("flame.svg", prof.flameSvg(o));
    if (!ok) { fprintf(stderr, "profile: cannot write into %s\n", out.c_str()); return 1; }
    printf("\nsession: %s  (top.txt collapsed.txt flame.svg)\n", out.c_str());
    return 0;
}
} // namespace live
#endif
