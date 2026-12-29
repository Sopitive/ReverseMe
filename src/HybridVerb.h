#pragma once
// ---------------------------------------------------------------------------
// HybridVerb.h  --  `hybrid <module> <function>[,<function>...] --src <file.c> [options]`
//
// Included INTO Cli.cpp (after NamesVerb.h, so it reuses AnnotTarget + namesverb's
// process/temp-dir helpers, and this TU's own prior includes: <iostream>, <filesystem>,
// <cstring>, <cerrno>, unistd.h / sys/wait.h on POSIX). This is a thin front end: module
// resolution, a couple of hard safety refusals, then the real work (classify/plan/build,
// docs/HYBRID.md) runs NATIVELY in src/hybrid/ (hybrid::Takeover / hybrid::Project*) -- no python.
// The `funcs`/`decompile-all`/`emit` steps self-exec THIS binary. The tools/hybrid/*.py are kept only
// as the test oracle (tests/hybrid.sh / hybrid_project.sh cross-check the native output against them).
// ---------------------------------------------------------------------------
#ifdef _WIN32
#include "compat/win/rm_win_extra.h"
#endif
#include "hybrid/Hybrid.h"    // native single-shot takeover engine (replaces tools/hybrid/takeover.py)
#include "hybrid/Project.h"   // native project engine (replaces tools/hybrid/project_cli.py + rmh/project.py)
#include <algorithm>

namespace hybridverb {

// minimal JSON string escape for the report (names/reasons may carry quotes/backslashes).
inline std::string JEsc(const std::string& s) {
    std::string o; for (char c : s) { if (c == '"' || c == '\\') { o += '\\'; o += c; } else if (c == '\n') o += "\\n"; else o += c; } return o;
}
inline void PrintTakeoverJson(const hybrid::TakeoverReport& rep, bool built) {
    std::string o = "{\"module\": \"" + JEsc(rep.module) + "\", \"out\": ";
    o += (rep.wrote && built) ? ("\"" + JEsc(rep.out) + "\"") : std::string("null");
    o += ", \"functions\": [";
    for (size_t i = 0; i < rep.functions.size(); ++i) {
        auto& f = rep.functions[i]; if (i) o += ", ";
        o += "{\"name\": \"" + JEsc(f.name) + "\", \"status\": \"" + JEsc(f.status) + "\", \"strategy\": ";
        o += f.strategy.empty() ? "null" : ("\"" + JEsc(f.strategy) + "\"");
        o += ", \"bytes\": "; if (f.bytes.empty()) o += "null"; else { o += "["; for (size_t k = 0; k < f.bytes.size(); ++k) { if (k) o += ", "; o += std::to_string(f.bytes[k]); } o += "]"; }
        o += ", \"reason\": "; if (f.reason.empty()) o += "null"; else { o += "["; for (size_t k = 0; k < f.reason.size(); ++k) { if (k) o += ", "; o += "\"" + JEsc(f.reason[k]) + "\""; } o += "]"; }
        o += "}";
    }
    o += "]}";
    printf("%s\n", o.c_str());
}

// Like namesverb::RunProc, but the child's stdout stays OUR stdout: takeover.py's report (or its --json)
// IS this verb's output, not progress noise to push aside.
inline int RunPassthrough(const std::vector<std::string>& args) {
#ifdef _WIN32
    return rmwin::RunWait(args, {}, /*stdoutToStderr*/false);
#else
    fflush(stdout); fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        std::vector<char*> av; for (auto& a : args) av.push_back(const_cast<char*>(a.c_str())); av.push_back(nullptr);
        execvp(av[0], av.data());
        fprintf(stderr, "[ERROR] cannot run %s: %s\n", av[0], strerror(errno));
        _exit(127);
    }
    int st = 0; if (waitpid(pid, &st, 0) < 0) return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
#endif
}

// Captures `args`' stdout into the file at `outPath` (its stderr is left alone -- this run's own progress,
// if anything goes wrong). Used once, for `funcs <module> --all`'s function list.
inline int RunCapturing(const std::vector<std::string>& args, const std::string& outPath) {
#ifdef _WIN32
    return rmwin::RunFiles(args, "NUL", outPath);
#else
    std::ofstream capture(outPath, std::ios::binary);
    if (!capture) return -1;
    int pfd[2]; if (pipe(pfd) != 0) return -1;
    fflush(stdout); fflush(stderr);
    pid_t pid = fork();
    if (pid == 0) {
        close(pfd[0]); dup2(pfd[1], 1); close(pfd[1]);
        std::vector<char*> av; for (auto& a : args) av.push_back(const_cast<char*>(a.c_str())); av.push_back(nullptr);
        execvp(av[0], av.data()); _exit(127);
    }
    close(pfd[1]);
    char buf[65536]; ssize_t n;
    while ((n = read(pfd[0], buf, sizeof buf)) > 0) capture.write(buf, n);
    close(pfd[0]);
    int st = 0; waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
#endif
}

inline std::string SelfExePath() {
#ifdef _WIN32
    return rmwin::ExePath();
#else
    char buf[4096]; ssize_t n = ::readlink("/proc/self/exe", buf, sizeof buf - 1);
    return n > 0 ? std::string(buf, buf + n) : std::string();
#endif
}

// A path a copy may NOT be written to without `--apply` saying so explicitly: the resolved module itself,
// or anywhere that looks like a game install (a Steam library's steamapps/common, or MCC's own tree) -- the
// same rule the hybrid design was written under (never touch the source path or a game folder by default).
inline bool UnsafeOutPath(const std::string& outPath, const std::string& modulePath) {
    std::error_code ec;
    if (std::filesystem::exists(outPath, ec) && std::filesystem::equivalent(outPath, modulePath, ec)) return true;
    std::string lower = outPath; for (auto& c : lower) c = (char)tolower((unsigned char)c);
    return lower.find("steamapps/common") != std::string::npos || lower.find("steamapps\\common") != std::string::npos;
}

inline int Usage() {
    std::cerr << "usage: reverseme hybrid <module> <function>[,<function>...] --src <file.c>\n"
                 "                 [--out <path>] [--syms <emit tree's syms.tsv>] [--map <lld /MAP file>]\n"
                 "                 [--apply] [--json]\n"
                 "   or: reverseme hybrid project init|class-add|add|status|build ...\n"
                 "see `reverseme help hybrid`\n";
    return 2;
}

inline int ProjectUsage() {
    std::cerr << "usage: reverseme hybrid project init      <project-dir> <module> [--dll <path>]\n"
                 "       reverseme hybrid project class-add <project-dir> <name> [--desc TEXT]\n"
                 "       reverseme hybrid project add       <project-dir> <class> <function>[,<function>...]\n"
                 "       reverseme hybrid project status    <project-dir> [--json]\n"
                 "       reverseme hybrid project build     <project-dir> --out <path> [--apply] [--json]\n"
                 "see `reverseme help hybrid`\n";
    return 2;
}

// project.json has exactly one "module_path" string field; a tiny regex is plenty (no general JSON reader
// is wired into this TU, and this is read-only, one field, our own writer's own exact format).
inline std::string ReadProjectModulePath(const std::string& projectDir) {
    std::ifstream f(projectDir + "/project.json");
    if (!f) return "";
    std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    std::smatch m;
    if (!std::regex_search(text, m, std::regex("\"module_path\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\""))) return "";
    std::string raw = m[1].str(), out;
    for (size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == '\\' && i + 1 < raw.size()) out += raw[++i];
        else out += raw[i];
    }
    return out;
}

inline int RunProject(int argc, char** argv) {
    if (argc < 4) return ProjectUsage();
    std::string sub = argv[3];
    std::vector<std::string> pos; std::string dll, desc, out; bool apply = false, json = false;
    for (int i = 4; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dll = argv[++i];
        else if (a == "--desc" && i + 1 < argc) desc = argv[++i];
        else if ((a == "--out" || a == "-o") && i + 1 < argc) out = argv[++i];
        else if (a == "--apply") apply = true;
        else if (a == "--json") json = true;
        else pos.push_back(a); }

    std::string self = SelfExePath();
    if (self.empty()) { std::cerr << "[ERROR] hybrid project: couldn't find my own executable path\n"; return 2; }

    // Native project engine (src/hybrid/Project.h, port of tools/hybrid/project_cli.py + rmh/project.py).
    // The `funcs`/`decompile-all`/`emit` steps self-exec THIS binary (`self`), not python.
    try {
        if (sub == "init") {
            if (pos.size() < 2) return ProjectUsage();
            std::string modName, path, sha; uint64_t base = 0;
            if (!AnnotTarget(pos[1], dll, modName, path, base, sha)) return 2;
            return hybrid::ProjectInit(pos[0], modName, path);
        }
        if (sub == "class-add") {
            if (pos.size() < 2) return ProjectUsage();
            return hybrid::ProjectClassAdd(pos[0], pos[1], desc);
        }
        if (sub == "add") {
            if (pos.size() < 3) return ProjectUsage();
            std::vector<std::string> fns(pos.begin() + 2, pos.end());
            return hybrid::ProjectAdd(pos[0], pos[1], fns, self);
        }
        if (sub == "status") {
            if (pos.empty()) return ProjectUsage();
            return hybrid::ProjectStatus(pos[0], self);
        }
        if (sub == "build") {
            if (pos.empty()) return ProjectUsage();
            if (out.empty()) { std::cerr << "[ERROR] hybrid project build: --out <path> is required\n"; return 2; }
            std::string modulePath = ReadProjectModulePath(pos[0]);
            if (modulePath.empty()) {
                std::cerr << "[ERROR] hybrid project build: couldn't read " << pos[0] << "/project.json (run `init` first)\n";
                return 2;
            }
            if (!apply && UnsafeOutPath(out, modulePath)) {
                std::cerr << "[ERROR] hybrid project build: refusing to write '" << out << "' -- it is the module itself or "
                             "looks like a game install.\n        Pass --out somewhere else, or --apply if you really mean it.\n";
                return 2;
            }
            return hybrid::ProjectBuild(pos[0], out, self, json);
        }
    } catch (const std::exception& e) { std::cerr << "[ERROR] hybrid project: " << e.what() << "\n"; return 2; }
    std::cerr << "[ERROR] hybrid project: unknown subcommand '" << sub << "' (init|class-add|add|status|build)\n";
    return 2;
}

inline int Run(int argc, char** argv) {
    if (argc >= 3 && std::string(argv[2]) == "project") return RunProject(argc, argv);
    std::string dll, src, out, syms, map; bool apply = false, json = false;
    std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dll = argv[++i];
        else if (a == "--src" && i + 1 < argc) src = argv[++i];
        else if ((a == "--out" || a == "-o") && i + 1 < argc) out = argv[++i];
        else if (a == "--syms" && i + 1 < argc) syms = argv[++i];
        else if (a == "--map" && i + 1 < argc) map = argv[++i];
        else if (a == "--apply") apply = true;
        else if (a == "--json") json = true;
        else pos.push_back(a); }
    if (pos.size() < 2 || src.empty()) return Usage();

    std::string modName, path, sha; uint64_t base = 0;
    if (!AnnotTarget(pos[0], dll, modName, path, base, sha)) return 2;
    if (!rmnames::FileExists(src)) { std::cerr << "[ERROR] hybrid: no such source file: " << src << "\n"; return 2; }

    if (out.empty()) {
        size_t dot = path.find_last_of('.');
        out = (dot == std::string::npos ? path : path.substr(0, dot)) + ".hybrid" + (dot == std::string::npos ? "" : path.substr(dot));
    }
    if (!apply && UnsafeOutPath(out, path)) {
        std::cerr << "[ERROR] hybrid: refusing to write '" << out << "' -- it is the module itself or looks like a game "
                     "install.\n        Pass --out somewhere else, or --apply if you really mean it.\n";
        return 2;
    }

    std::string self = SelfExePath();
    if (self.empty()) { std::cerr << "[ERROR] hybrid: couldn't find my own executable path\n"; return 2; }
    std::string work = namesverb::MakeTempDir();
    if (work.empty()) { std::cerr << "[ERROR] hybrid: mkdtemp failed\n"; return 2; }
    std::string funcsTxt = work + "/funcs.txt";
    // this one call's stdout IS data (the function list), not a report -- capture it to a file, same shape
    // as namesverb's tools writing their own JSON, just for a built-in verb that only ever prints to stdout
    if (RunCapturing({ self, "funcs", modName, "--all", "--dll", path }, funcsTxt) < 0) {
        std::cerr << "[ERROR] hybrid: couldn't run '" << self << " funcs'\n"; return 2;
    }

    // `pos[0]` is the module; every positional after it is a function name (comma-separated too, either works)
    std::vector<std::string> functions;
    for (size_t i = 1; i < pos.size(); ++i) {
        std::string a = pos[i], tok;
        for (size_t j = 0; j <= a.size(); ++j) { if (j == a.size() || a[j] == ',') { if (!tok.empty()) functions.push_back(tok); tok.clear(); } else tok += a[j]; }
    }

    // Native takeover engine (src/hybrid/, port of tools/hybrid/takeover.py + rmh/): no python.
    hybrid::TakeoverReport rep; std::string herr;
    bool wrote = false;
    try { wrote = hybrid::Takeover(path, funcsTxt, src, out, functions, syms, map, rep, herr); }
    catch (const std::exception& e) { std::cerr << "[ERROR] hybrid: " << e.what() << "\n"; return 2; }
    if (!herr.empty()) { std::cerr << "[ERROR] hybrid: " << herr << "\n"; return 2; }

    bool built = false; int nbuilt = 0;
    for (auto& f : rep.functions) if (f.status == "built") { built = true; ++nbuilt; }
    if (json) { PrintTakeoverJson(rep, built); }
    else {
        printf("== %s ==\n", rep.module.c_str());
        for (auto& f : rep.functions) printf("  %s\n", f.line.c_str());
        if (!built) printf("nothing to write: every requested function was refused or failed to build\n");
        else if (!wrote) printf("BUILT BUT REFUSED TO WRITE: a safety check (byte-diff / exception table) failed -- see above\n");
        else printf("wrote %s (%d function(s) taken over)\n", out.c_str(), nbuilt);
    }
    return wrote ? 0 : 1;
}

}  // namespace hybridverb

static int RunHybrid(int argc, char** argv) { return hybridverb::Run(argc, argv); }
