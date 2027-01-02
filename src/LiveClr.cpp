// LiveClr.cpp -- `reverseme clr <exe|pid>`: the MANAGED view of a live .NET (CoreCLR) process under Wine / Proton.
//
// A deadlock between `lock`s, a UI thread stuck on Task.Result, a SemaphoreSlim nobody releases: none of that is visible
// from native memory (gdb and the ptrace agent see futex waits in coreclr.dll). The runtime's own bookkeeping -- managed
// threads, their stacks, which thread holds which monitor -- is read through the target's DAC (mscordaccore.dll) by
// ClrMD, in tools/clrinspect/rmclr.exe, a Windows program. It must run under the target's OWN Wine (same wineserver):
//   * a Proton target (prefix .../compatdata/<appid>/pfx) through `protontricks-launch --appid <appid>`, which enters the
//     running Steam container -- never another Wine against a Proton prefix (it rewrites Proton's own DLLs);
//   * a plain Wine target with its own loader (WINELOADER, else the wine next to its preloader) and WINEPREFIX.
// This file finds the process, picks the launcher, runs rmclr (output to a JSON file under ~/.cache/reverseme/clr) and
// prints a report: deadlock cycles first, then who waits for whom, held locks, and every thread's blocked state and stack.
#include "LiveLinux.h"
#include "rm_json.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <map>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <filesystem>
#include <dirent.h>
#include <unistd.h>
#include <limits.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>

namespace live {
namespace {

std::string ReadFile(const std::string& p) { std::ifstream f(p, std::ios::binary); std::stringstream s; s << f.rdbuf(); return s.str(); }
bool Exists(const std::string& p) { struct stat st; return stat(p.c_str(), &st) == 0; }
std::string Lower(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }

std::map<std::string, std::string> Environ(int pid) {
    std::map<std::string, std::string> m;
    std::string e = ReadFile("/proc/" + std::to_string(pid) + "/environ");
    size_t i = 0;
    while (i < e.size()) {
        size_t z = e.find('\0', i); if (z == std::string::npos) z = e.size();
        std::string kv = e.substr(i, z - i); size_t eq = kv.find('=');
        if (eq != std::string::npos) m[kv.substr(0, eq)] = kv.substr(eq + 1);
        i = z + 1;
    }
    return m;
}

// the Wine process of a Windows exe: its argv[0] is the Windows path (Z:\...\Prog.exe), its exe a wine preloader
struct Target { int pid = 0; std::string exe, winPath; double start = 0; };
std::vector<Target> FindTargets(const std::string& want) {
    std::vector<Target> out;
    const std::string w = Lower(want);
    long hz = sysconf(_SC_CLK_TCK); double btime = 0;
    { std::ifstream st("/proc/stat"); std::string k; while (st >> k) { if (k == "btime") { st >> btime; break; } } }
    DIR* d = opendir("/proc"); if (!d) return out;
    while (dirent* e = readdir(d)) {
        if (!isdigit((unsigned char)e->d_name[0])) continue;
        int pid = atoi(e->d_name);
        std::string cmd = ReadFile("/proc/" + std::to_string(pid) + "/cmdline");
        std::string a0 = cmd.substr(0, cmd.find('\0'));
        std::string base = a0.substr(a0.find_last_of("\\/") + 1);
        bool numeric = !w.empty() && std::all_of(w.begin(), w.end(), ::isdigit);
        if (numeric ? pid != atoi(w.c_str()) : Lower(base) != w && Lower(base) != w + ".exe") continue;
        char buf[PATH_MAX] = {}; ssize_t n = readlink(("/proc/" + std::to_string(pid) + "/exe").c_str(), buf, sizeof buf - 1);
        std::string exe = n > 0 ? std::string(buf, (size_t)n) : "";
        if (exe.find("preloader") == std::string::npos && exe.find("wine") == std::string::npos) continue;   // a launcher script, not the process
        Target t; t.pid = pid; t.exe = exe; t.winPath = a0;
        std::string stat = ReadFile("/proc/" + std::to_string(pid) + "/stat");
        size_t rp = stat.rfind(')');
        if (rp != std::string::npos) {   // field 22 = starttime (clock ticks since boot); fields after ')' start at 3
            std::istringstream is(stat.substr(rp + 2)); std::string f; unsigned long long st = 0;
            for (int i = 3; i <= 22 && (is >> f); ++i) if (i == 22) st = strtoull(f.c_str(), nullptr, 10);
            t.start = btime + (double)st / (double)hz;
        }
        out.push_back(t);
    }
    closedir(d);
    return out;
}

// tools/clrinspect/bin/rmclr.exe, found from this binary's location (build/reverseme -> ../tools/...)
std::string RmclrPath() {
    char buf[PATH_MAX] = {}; ssize_t n = readlink("/proc/self/exe", buf, sizeof buf - 1);
    std::string d = n > 0 ? std::string(buf, (size_t)n) : "";
    for (int up = 0; up < 4 && !d.empty(); ++up) {
        d = d.substr(0, d.find_last_of('/'));
        std::string c = d + "/tools/clrinspect/bin/rmclr.exe";
        if (Exists(c)) return c;
    }
    return "";
}

std::string WinPath(const std::string& unixPath) { std::string w = "Z:" + unixPath; for (auto& c : w) if (c == '/') c = '\\'; return w; }

// run argv with env additions, wait up to `secs`; returns the exit code (-1 = could not run / timed out)
int RunWait(const std::vector<std::string>& argv, const std::map<std::string, std::string>& env, int secs, bool quiet) {
    pid_t c = fork();
    if (c < 0) return -1;
    if (c == 0) {
        setpgid(0, 0);
        for (auto& [k, v] : env) setenv(k.c_str(), v.c_str(), 1);
        if (quiet) { FILE* nul = fopen("/dev/null", "w"); if (nul) { dup2(fileno(nul), 1); dup2(fileno(nul), 2); } }
        std::vector<char*> a; for (auto& s : argv) a.push_back(const_cast<char*>(s.c_str())); a.push_back(nullptr);
        execvp(a[0], a.data());
        _exit(127);
    }
    for (int i = 0; i < secs * 10; ++i) {
        int st = 0; pid_t r = waitpid(c, &st, WNOHANG);
        if (r == c) return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
        usleep(100 * 1000);
    }
    kill(-c, SIGTERM); usleep(500 * 1000); kill(-c, SIGKILL); waitpid(c, nullptr, 0);
    return -2;
}

std::string S(const rmjson::Value& v, const char* k) { const rmjson::Value& x = v[k]; return x.isStr() ? x.str() : ""; }

void Report(const rmjson::Value& d, int frames) {
    printf("CLR %s, pid %d (Windows)%s\n", S(d, "clr").c_str(), (int)d["pid"].num(), S(d, "dump").empty() ? (d["suspended"].boolean() ? ", live, threads suspended while read" : ", live") : ", from a native minidump");
    const auto& dl = d["deadlocks"];
    if (dl.isArr() && dl.size()) {
        printf("\nDEADLOCK%s:\n", dl.size() > 1 ? "S" : "");
        for (size_t c = 0; c < dl.size(); ++c) {
            printf("  cycle %zu:\n", c + 1);
            for (size_t i = 0; i < dl[c].size(); ++i) {
                const auto& e = dl[c][i];
                printf("    %s waits for %s  -- lock %s %s, in %s\n", S(e, "thread").c_str(), S(e, "waits_for").c_str(), S(e, "lock_type").c_str(), S(e, "lock").c_str(), S(e, "at").c_str());
            }
        }
    } else printf("\nno lock cycle among managed monitors\n");
    const auto& ws = d["waits"];
    if (ws.isArr() && ws.size()) {
        printf("\nwaits (thread -> the thread holding the monitor it is entering):\n");
        for (size_t i = 0; i < ws.size(); ++i) printf("  %s -> %s  (%s %s; %s)\n", S(ws[i], "thread").c_str(), S(ws[i], "waits_for").c_str(), S(ws[i], "lock_type").c_str(), S(ws[i], "lock").c_str(), S(ws[i], "how").c_str());
    }
    const auto& lk = d["locks"];
    if (lk.isArr() && lk.size()) {
        printf("\nheld monitors:\n");
        for (size_t i = 0; i < lk.size(); ++i) printf("  %s %-40s owner %s  recursion %d  waiters %d\n", S(lk[i], "object").c_str(), S(lk[i], "type").c_str(), S(lk[i], "owner").c_str(), (int)lk[i]["recursion"].num(), (int)lk[i]["waiters"].num());
    }
    const auto& th = d["threads"];
    printf("\nthreads (%zu):\n", th.isArr() ? th.size() : 0);
    for (size_t i = 0; th.isArr() && i < th.size(); ++i) {
        const auto& t = th[i];
        std::string name = S(t, "name");
        printf("  #%d%s os %d  %s%s%s\n", (int)t["managed_id"].num(), name.empty() ? "" : (" \"" + name + "\"").c_str(), (int)t["os_id"].num(), S(t, "state").c_str(),
               S(t, "blocked").empty() ? "" : ("  BLOCKED " + S(t, "blocked") + " in " + S(t, "blocked_at")).c_str(),
               S(t, "exception").empty() ? "" : ("  exception " + S(t, "exception")).c_str());
        const auto& ow = t["owns"];
        for (size_t j = 0; ow.isArr() && j < ow.size(); ++j) printf("      owns %s\n", ow[j].str().c_str());
        const auto& st = t["stack"];
        for (size_t j = 0; st.isArr() && j < st.size() && (int)j < frames; ++j) printf("      %s\n", st[j].str().c_str());
    }
}

} // namespace

// the newest Wine process running `want` (a .exe name or a Linux pid); 0 = none. Several: a note on stderr.
int FindWinePid(const std::string& want) {
    auto ts = FindTargets(want);
    if (ts.empty()) return 0;
    std::sort(ts.begin(), ts.end(), [](const Target& a, const Target& b) { return a.start > b.start; });
    if (ts.size() > 1) {
        fprintf(stderr, "%zu processes run %s; using the newest (pid %d) -- pass a pid for another:", ts.size(), want.c_str(), ts[0].pid);
        for (auto& t : ts) fprintf(stderr, " %d", t.pid);
        fprintf(stderr, "\n");
    }
    return ts[0].pid;
}

int Clr(const std::vector<std::string>& args) {
    std::string want; bool json = false, noSuspend = false, liveMode = false, keepDump = false; int frames = 12, timeout = 300;
    for (size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        if (a == "--json") json = true;
        else if (a == "--no-suspend") noSuspend = true;
        else if (a == "--live") liveMode = true;
        else if (a == "--keep-dump") keepDump = true;
        else if (a == "--frames" && i + 1 < args.size()) frames = atoi(args[++i].c_str());
        else if (a == "--timeout" && i + 1 < args.size()) timeout = atoi(args[++i].c_str());
        else if (want.empty()) want = a;
        else { fprintf(stderr, "clr: unexpected argument '%s'\n", a.c_str()); return 2; }
    }
    if (want.empty()) { fprintf(stderr, "usage: reverseme clr <Prog.exe | pid> [--json] [--frames N] [--keep-dump] [--live [--no-suspend]] [--timeout S]\n"); return 2; }
    auto ts = FindTargets(want);
    if (ts.empty()) { fprintf(stderr, "clr: no Wine process runs '%s' (match the .exe name, or pass the Linux pid)\n", want.c_str()); return 3; }
    std::sort(ts.begin(), ts.end(), [](const Target& a, const Target& b) { return a.start > b.start; });
    if (ts.size() > 1) {
        fprintf(stderr, "clr: %zu processes run %s; inspecting the newest (pid %d) -- pass a pid for another:", ts.size(), want.c_str(), ts[0].pid);
        for (auto& t : ts) fprintf(stderr, " %d", t.pid);
        fprintf(stderr, "\n");
    }
    const Target& t = ts[0];
    std::string rmclr = RmclrPath();
    if (rmclr.empty()) { fprintf(stderr, "clr: tools/clrinspect/bin/rmclr.exe is not built (bash tools/clrinspect/build.sh)\n"); return 4; }
    auto env = Environ(t.pid);
    std::string prefix = env.count("WINEPREFIX") ? env["WINEPREFIX"] : std::string(getenv("HOME") ? getenv("HOME") : "") + "/.wine";
    std::string exeName = t.winPath.substr(t.winPath.find_last_of("\\/") + 1);

    std::string outDir = std::string(getenv("HOME") ? getenv("HOME") : "/tmp") + "/.cache/reverseme/clr";
    { std::error_code ec; std::filesystem::create_directories(outDir, ec); }
    std::string out = outDir + "/" + std::to_string(t.pid) + ".json";
    unlink(out.c_str());
    std::vector<std::string> argv; std::map<std::string, std::string> setEnv;
    std::string dumpFile;
    if (!liveMode) {
        // default: a minidump written natively (no help from the target's Wine -- it works when its wineserver is gone),
        // analysed by rmclr under reverseme's OWN private prefix with the system Wine: nothing runs in the target's prefix
        dumpFile = outDir + "/" + std::to_string(t.pid) + ".dmp";
        std::string derr, note;
        fprintf(stderr, "clr: dumping pid %d (threads stop while memory is copied)...\n", t.pid);
        if (!WriteMiniDump(t.pid, dumpFile, derr, note)) { fprintf(stderr, "clr: %s\n", derr.c_str()); return 4; }
        fprintf(stderr, "clr: %s\n", note.c_str());
        std::string dac;   // the target runtime's own DAC, beside its coreclr.dll
        for (auto& m : Modules(t.pid)) if (Lower(m.name) == "coreclr.dll" && !m.path.empty()) { std::string c = m.path.substr(0, m.path.find_last_of('/')) + "/mscordaccore.dll"; if (Exists(c)) dac = c; }
        const char* own = getenv("RM_CLR_WINEPREFIX");
        std::string ownPrefix = own && *own ? own : std::string(getenv("HOME") ? getenv("HOME") : "/tmp") + "/.cache/reverseme/clr-prefix";
        if (ownPrefix.find("/compatdata/") != std::string::npos) { fprintf(stderr, "clr: RM_CLR_WINEPREFIX must not be a Proton prefix\n"); return 2; }
        argv = { "wine", rmclr, "--dump", WinPath(dumpFile), "--out", WinPath(out), "--frames", std::to_string(std::max(frames, 40)) };
        if (!dac.empty()) { argv.push_back("--dac"); argv.push_back(WinPath(dac)); }
        setEnv["WINEPREFIX"] = ownPrefix; setEnv["WINEDEBUG"] = "-all";
        if (!Exists(ownPrefix)) fprintf(stderr, "clr: creating reverseme's own Wine prefix %s (first run only, ~30 s)\n", ownPrefix.c_str());
        int rc = RunWait(argv, setEnv, timeout, true);
        if (!keepDump) unlink(dumpFile.c_str());
        else fprintf(stderr, "clr: dump kept: %s\n", dumpFile.c_str());
        std::string text = ReadFile(out);
        if (text.empty()) { fprintf(stderr, "clr: rmclr produced no output (%s)\n", rc == -2 ? "timed out" : rc == 127 ? "wine not found" : ("exit " + std::to_string(rc)).c_str()); return 5; }
        if (json) { fwrite(text.data(), 1, text.size(), stdout); return 0; }
        rmjson::Value d; std::string err;
        if (!rmjson::Parse(text, d, err)) { fprintf(stderr, "clr: unreadable rmclr output (%s): %s\n", err.c_str(), out.c_str()); return 5; }
        if (d["error"].isStr()) { fprintf(stderr, "clr: %s\n", d["error"].str().c_str()); return 5; }
        Report(d, frames);
        return 0;
    }
    // --live: rmclr attaches inside the target's own Wine (needs its wineserver alive)
    char ns[32]; snprintf(ns, sizeof ns, "%.0f", t.start);
    std::vector<std::string> rargs = { "--name", exeName, "--near-start", ns, "--out", WinPath(out), "--frames", std::to_string(std::max(frames, 40)) };
    if (noSuspend) rargs.push_back("--no-suspend");
    size_t cd = prefix.find("/compatdata/");
    if (cd != std::string::npos) {
        // Proton: enter the running Steam container through protontricks (its Proton, its wineserver)
        std::string appid = prefix.substr(cd + 12); appid = appid.substr(0, appid.find('/'));
        argv = { "protontricks-launch", "--appid", appid, rmclr };
        fprintf(stderr, "clr: pid %d is a Proton process (appid %s); running rmclr through protontricks-launch\n", t.pid, appid.c_str());
    } else {
        std::string loader = env.count("WINELOADER") ? env["WINELOADER"] : "";
        if (loader.empty()) {   // the wine next to the target's preloader
            std::string dir = t.exe.substr(0, t.exe.find_last_of('/'));
            for (const char* w : { "/wine", "/wine64" }) if (Exists(dir + w)) { loader = dir + w; break; }
        }
        if (loader.empty()) { fprintf(stderr, "clr: cannot find the target's wine loader (no WINELOADER, nothing next to %s)\n", t.exe.c_str()); return 4; }
        argv = { loader, rmclr };
        setEnv["WINEPREFIX"] = prefix; setEnv["WINEDEBUG"] = "-all";
        if (env.count("WINESERVER")) setEnv["WINESERVER"] = env["WINESERVER"];
        fprintf(stderr, "clr: pid %d runs under %s (prefix %s)\n", t.pid, loader.c_str(), prefix.c_str());
    }
    argv.insert(argv.end(), rargs.begin(), rargs.end());
    int rc = RunWait(argv, setEnv, timeout, true);
    std::string text = ReadFile(out);
    if (text.empty()) {
        fprintf(stderr, "clr: rmclr produced no output (%s)\n", rc == -2 ? "timed out" : rc == 127 ? "launcher not found" : ("exit " + std::to_string(rc)).c_str());
        return 5;
    }
    if (json) { fwrite(text.data(), 1, text.size(), stdout); return 0; }
    rmjson::Value d; std::string err;
    if (!rmjson::Parse(text, d, err)) { fprintf(stderr, "clr: unreadable rmclr output (%s): %s\n", err.c_str(), out.c_str()); return 5; }
    if (d["error"].isStr()) { fprintf(stderr, "clr: %s\n", d["error"].str().c_str()); return 5; }
    Report(d, frames);
    return 0;
}

} // namespace live
