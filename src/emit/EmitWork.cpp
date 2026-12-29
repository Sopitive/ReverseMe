// EmitWork.cpp -- the whole-binary decompile as a working loop.
//
//   reverseme rebuild <module> <dir>   decompile, emit, compile, compare, check behaviour; run again after edits, only what changed runs
//   reverseme todo <dir>               what to fix next, most useful first, from the last rebuild's results
//
// `rebuild` runs the verbs themselves (decompile-all, emit, msvcbuild, bytecmp, behavecmp), one process each, so every step can also
// be run by hand with the same result.
#include "EmitAll.h"
#include "EmitUtil.h"
#include <algorithm>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <map>
#include <thread>
#ifndef _WIN32
#include <sys/wait.h>
#include <unistd.h>
#else
#include <process.h>
#endif

namespace emitall {
namespace fs = std::filesystem;

std::string ReadAll(const fs::path& p);
bool WriteAll(const fs::path& p, const std::string& s);
std::vector<std::string> Lines(const std::string& s);
std::string JsonEsc(const std::string& s);

namespace {

// rows.json holds one flat object per line
std::string Field(const std::string& l, const char* k) {
    std::string key = std::string("\"") + k + "\":";
    size_t p = l.find(key); if (p == std::string::npos) return {};
    p += key.size(); while (p < l.size() && l[p] == ' ') ++p;
    if (p < l.size() && l[p] == '"') {
        std::string o;
        for (++p; p < l.size() && l[p] != '"'; ++p) { if (l[p] == '\\' && p + 1 < l.size()) ++p; o += l[p]; }
        return o;
    }
    size_t e = l.find_first_of(",}", p); return l.substr(p, e - p);
}

struct Fn { uint64_t va = 0; std::string name, why; uint32_t size = 0; double sim = 0; bool exact = false, regs = false; std::string behave; };

std::vector<Fn> LoadRows(const fs::path& p) {
    std::vector<Fn> v;
    for (auto& l : Lines(ReadAll(p))) {
        std::string va = Field(l, "va"); if (va.empty()) continue;
        Fn f; f.va = strtoull(va.c_str(), nullptr, 10); f.name = Field(l, "name"); f.why = Field(l, "behave_why"); f.behave = Field(l, "behave");
        f.size = (uint32_t)strtoul(Field(l, "orig").c_str(), nullptr, 10); f.sim = atof(Field(l, "sim").c_str());
        f.exact = Field(l, "exact") == "true" || Field(l, "exact_reloc") == "true"; f.regs = Field(l, "regs_only") == "true";
        v.push_back(std::move(f));
    }
    return v;
}

struct Totals { size_t n = 0, exact = 0, regs = 0, same = 0, partial = 0, differs = 0, unchecked = 0, dropped = 0; uint64_t bytes = 0, doneBytes = 0; };

bool Done(const Fn& f) { return f.exact || (f.behave == "ok"); }   // (registers only is not proof: the behaviour check says)

Totals Count(const std::vector<Fn>& v, size_t dropped) {
    Totals t; t.n = v.size(); t.dropped = dropped;
    for (auto& f : v) {
        t.bytes += f.size; if (Done(f)) t.doneBytes += f.size;
        if (f.exact) ++t.exact;
        else if (f.behave == "ok") ++t.same;
        else if (f.behave == "partial") ++t.partial;
        else if (f.behave == "differs") ++t.differs;
        else ++t.unchecked;
        if (!f.exact && f.regs) ++t.regs;
    }
    return t;
}

// functions the compiler rejected: address -> its error
std::map<uint64_t, std::string> Rejected(const fs::path& build) {
    std::map<uint64_t, std::string> m;
    for (auto& l : Lines(ReadAll(build / "excluded.txt"))) if (!l.empty()) m[strtoull(l.c_str(), nullptr, 16)];
    for (auto& l : Lines(ReadAll(build / "errors.jsonl"))) { auto it = m.find(strtoull(Field(l, "va").c_str(), nullptr, 16)); if (it != m.end()) it->second = Field(l, "error"); }
    return m;
}

fs::path BuildDir(const fs::path& dir) { return fs::exists(dir / "rows.json") && !fs::exists(dir / "build") ? dir : dir / "build"; }

void PrintTotals(const Totals& t, const Totals* was) {
    auto line = [&](const char* what, size_t n, size_t w) {
        printf("  %-34s %7zu", what, n);
        if (was && n != w) printf("  (%+ld)", (long)n - (long)w);
        printf("\n");
    };
    const size_t good = t.exact + t.same, wasGood = was ? was->exact + was->same : 0;
    printf("%zu of %zu compiled functions are right (%.1f%%; %.1f%% of the code)", good, t.n, t.n ? 100.0 * (double)good / (double)t.n : 0.0, t.bytes ? 100.0 * (double)t.doneBytes / (double)t.bytes : 0.0);
    if (was && good != wasGood) printf("  (%+ld since the last rebuild)", (long)good - (long)wasGood);
    printf("\n");
    line("byte-exact", t.exact, was ? was->exact : 0);
    line("other code, behaves the same", t.same, was ? was->same : 0);
    line("behaves differently", t.differs, was ? was->differs : 0);
    line("too little of it ran to tell", t.partial, was ? was->partial : 0);
    line("behaviour not checked", t.unchecked, was ? was->unchecked : 0);
    if (t.dropped || (was && was->dropped)) line("rejected by the compiler", t.dropped, was ? was->dropped : 0);
}

// "call 3 argument 2: 0x18 vs 0x20" and "call 7 argument 2: 0x1 vs 0x2" are one kind of difference
std::string KindOf(const std::string& why) {
    std::string o;
    size_t from = why.compare(0, 5, "seed ") == 0 ? why.find(':') : std::string::npos;
    for (size_t i = from == std::string::npos ? 0 : from + 1; i < why.size() && o.size() < 90; ++i) {
        if (o.empty() && why[i] == ' ') continue;
        if (isdigit((unsigned char)why[i]) && (i == 0 || !isalpha((unsigned char)why[i - 1]))) { o += 'N'; while (i + 1 < why.size() && (isxdigit((unsigned char)why[i + 1]) || why[i + 1] == 'x')) ++i; }
        else if (why[i] == '<') { o += "<name>"; while (i + 1 < why.size() && why[i] != '>') ++i; }
        else o += why[i];
    }
    return o;
}

std::string SelfExe() {
#ifdef _WIN32
    char* p = nullptr; return _get_pgmptr(&p) == 0 && p ? std::string(p) : std::string("reverseme");
#else
    char b[4096]; ssize_t n = readlink("/proc/self/exe", b, sizeof b - 1); return n > 0 ? std::string(b, (size_t)n) : std::string("reverseme");
#endif
}

int RunSelf(const std::vector<std::string>& args) {
    std::string exe = SelfExe();
    std::vector<char*> av; av.push_back(exe.data());
    for (auto& a : args) av.push_back(const_cast<char*>(a.c_str()));
    av.push_back(nullptr);
    fflush(stdout); fflush(stderr);
#ifdef _WIN32
    return (int)_spawnv(_P_WAIT, exe.c_str(), av.data());
#else
    pid_t p = fork();
    if (p == 0) { execv(exe.c_str(), av.data()); _exit(127); }
    int st = 0; if (p < 0 || waitpid(p, &st, 0) < 0) return 127;
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
#endif
}

std::string Took(std::chrono::steady_clock::time_point t0) {
    long s = (long)std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count(); char b[32];
    if (s >= 60) snprintf(b, sizeof b, "%ld min %02ld s", s / 60, s % 60); else snprintf(b, sizeof b, "%ld s", s);
    return b;
}

}  // namespace

int RunTodoVerb(int argc, char** argv) {
    static const char* const kinds[] = { "differs", "rejected", "partial", "unchecked", "near" };
    fs::path dir; std::string only; size_t limit = 10; bool json = false;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--kind" && i + 1 < argc) only = argv[++i];
        else if ((a == "--limit" || a == "-n") && i + 1 < argc) limit = strtoul(argv[++i], nullptr, 10);
        else if (a == "--json") json = true;
        else if (dir.empty() && a[0] != '-') dir = a;
    }
    if (dir.empty()) { fprintf(stderr, "usage: reverseme todo <dir> [--kind differs|rejected|partial|unchecked|near] [--limit N] [--json]\n"); return 1; }
    if (!only.empty() && std::find(std::begin(kinds), std::end(kinds), only) == std::end(kinds)) { fprintf(stderr, "[ERROR] todo: no kind '%s' (differs, rejected, partial, unchecked, near)\n", only.c_str()); return 2; }
    const fs::path build = BuildDir(dir);
    std::vector<Fn> rows = LoadRows(build / "rows.json");
    if (rows.empty()) { fprintf(stderr, "[ERROR] todo: no results in %s: run `reverseme rebuild <module> %s` first\n", build.string().c_str(), dir.string().c_str()); return 2; }
    auto rejected = Rejected(build);
    std::map<std::string, std::vector<Fn>> q;
    for (auto& f : rows) {
        if (f.exact) continue;
        if (rejected.count(f.va)) continue;
        if (f.behave == "differs") q["differs"].push_back(f);
        else if (f.behave == "partial") q["partial"].push_back(f);
        else if (f.behave == "ok") { if (f.sim >= 0.9) q["near"].push_back(f); }
        else q["unchecked"].push_back(f);
    }
    for (auto& [va, err] : rejected) { Fn f; f.va = va; f.why = err; char b[32]; snprintf(b, sizeof b, "sub_%llX", (unsigned long long)va); f.name = b; q["rejected"].push_back(f); }
    auto small = [](const Fn& a, const Fn& b) { return a.size != b.size ? a.size < b.size : a.va < b.va; };
    for (const char* k : { "differs", "partial", "unchecked" }) std::sort(q[k].begin(), q[k].end(), small);
    std::sort(q["near"].begin(), q["near"].end(), [](const Fn& a, const Fn& b) { return a.sim != b.sim ? a.sim > b.sim : a.va < b.va; });
    if (json) {
        for (const char* k : kinds) {
            if (!only.empty() && only != k) continue;
            for (auto& f : q[k]) printf("{\"kind\":\"%s\",\"va\":\"0x%llX\",\"name\":\"%s\",\"size\":%u,\"sim\":%.4f,\"why\":\"%s\"}\n", k, (unsigned long long)f.va, JsonEsc(f.name).c_str(), f.size, f.sim, JsonEsc(f.why).c_str());
        }
        return 0;
    }
    std::string module = ReadAll(dir / "module.txt"); while (!module.empty() && isspace((unsigned char)module.back())) module.pop_back();
    if (module.empty()) module = "<module>";
    if (only.empty()) { PrintTotals(Count(rows, rejected.size()), nullptr); printf("\n"); }
    static const std::map<std::string, const char*> title = {
        { "differs", "Wrong: the C does something else (smallest first)" }, { "rejected", "Not in the build: the compiler rejected the C" },
        { "partial", "Not proven: less than half of the original ran" }, { "unchecked", "Not checked: the behaviour check could not judge these" },
        { "near", "Right, and close to byte-exact (closest first)" } };
    for (const char* k : kinds) {
        auto& v = q[k];
        if ((!only.empty() && only != k) || (only.empty() && v.empty())) continue;
        printf("%s: %zu\n", title.at(k), v.size());
        if (std::string(k) == "differs" || std::string(k) == "rejected") {   // one cause behind many functions is worth more than one function
            std::map<std::string, size_t> why; for (auto& f : v) ++why[KindOf(f.why)];
            std::vector<std::pair<size_t, std::string>> top; for (auto& [w, n] : why) if (n > 2) top.push_back({ n, w });
            std::sort(top.rbegin(), top.rend());
            for (size_t i = 0; i < top.size() && i < 5; ++i) printf("    %6zu x  %s\n", top[i].first, top[i].second.c_str());
        }
        for (size_t i = 0; i < v.size() && i < limit; ++i) {
            printf("  0x%llX  %-28s", (unsigned long long)v[i].va, v[i].name.substr(0, 60).c_str());
            if (v[i].size) printf(" %5u bytes  %3.0f%% alike", v[i].size, 100.0 * v[i].sim);
            if (!v[i].why.empty() && std::string(k) != "near") printf("  %s", v[i].why.substr(0, 150).c_str());
            printf("\n");
        }
        if (v.size() > limit) printf("  ... %zu more: reverseme todo %s --kind %s --limit %zu\n", v.size() - limit, dir.string().c_str(), k, v.size());
        printf("\n");
    }
    printf("Look at one:       reverseme recomp1 %s %s <address> --explain --behave\nAfter your edits:  reverseme rebuild %s %s\n", module.c_str(), dir.string().c_str(), module.c_str(), dir.string().c_str());
    return 0;
}

int RunRebuildVerb(const std::string& module, const std::string& dllPath, int argc, char** argv) {
    fs::path dir; bool all = false; std::string jobs, cc = "8"; std::vector<std::string> build, emit, decomp;
    for (int i = 3; i < argc; ++i) {
        std::string a = argv[i];
        auto val = [&]() -> std::string { return i + 1 < argc ? argv[++i] : ""; };
        if (a == "--decompile") all = true;
        else if (a == "--jobs" || a == "-j") { jobs = val(); cc = jobs; }
        else if (a == "--cl" || a == "--msvc-ver" || a == "--flags") { build.push_back(a); build.push_back(val()); }
        else if (a == "--fresh" || a == "--link") build.push_back(a);
        else if (a == "--types") { decomp.push_back(a); emit.push_back(a); }
        else if (dir.empty() && a[0] != '-') dir = a;
        else { fprintf(stderr, "[ERROR] rebuild: unknown option %s\n", a.c_str()); return 1; }
    }
    if (dir.empty()) { fprintf(stderr, "usage: reverseme rebuild <module> <dir> [--decompile] [--link] [--fresh] [--types] [--jobs N] [--dll PATH] [--cl CL] [--msvc-ver V] [--flags \"...\"]\n"); return 1; }
    std::vector<std::string> dll; if (!dllPath.empty()) { std::error_code e; dll = { "--dll", fs::absolute(dllPath, e).string() }; }
    const std::string d = dir.string(), work = (dir / "build").string(), obj = (dir / "build" / "obj").string();
    const fs::path rows = dir / "build" / "rows.json", prev = dir / "build" / "rows.prev.json";
    const auto t0 = std::chrono::steady_clock::now();
    std::error_code ec;
    int k = 0; const bool first = !fs::is_directory(dir / "src"); const int steps = first || all ? 5 : 3;
    auto step = [&](const char* what, std::vector<std::string> args, bool withDll) -> int {
        auto t = std::chrono::steady_clock::now();
        if (withDll) args.insert(args.end(), dll.begin(), dll.end());
        fprintf(stderr, "\n[rebuild] %d/%d %s\n", ++k, steps, what);
        int rc = RunSelf(args);
        fprintf(stderr, "[rebuild] %d/%d %s: %s, %s\n", k, steps, what, rc == 0 ? "done" : ("exit " + std::to_string(rc)).c_str(), Took(t).c_str());
        return rc;
    };
    if (first || all) {
        std::vector<std::string> a = { "decompile-all", module, "--out", d, "--jobs", jobs.empty() ? std::to_string(std::max(2u, std::thread::hardware_concurrency() / 2)) : jobs };
        a.insert(a.end(), decomp.begin(), decomp.end());
        if (!all) a.push_back("--resume");   // (an interrupted first run goes on)
        if (int rc = step("decompile", a, true)) return rc;
        a = { "emit", module, "--out", d, "--target", "msvc", "--bytes", "none" };
        a.insert(a.end(), emit.begin(), emit.end());
        if (int rc = step("write the C", a, true)) return rc;
    } else fprintf(stderr, "[rebuild] %s has C already: building it as it is (--decompile writes it again; edited functions are kept)\n", d.c_str());
    std::vector<std::string> a = { "msvcbuild", d, work, "--jobs", cc };
    a.insert(a.end(), build.begin(), build.end());
    if (int rc = step("compile", a, false)) return rc;
    // the results so far are what this rebuild is measured against (only a finished check replaces them: an interrupted one has no behaviour)
    if (fs::exists(rows) && ReadAll(rows).find("\"behave\":") != std::string::npos) fs::copy_file(rows, prev, fs::copy_options::overwrite_existing, ec);
    const size_t wasDropped = (size_t)atol(ReadAll(dir / "build" / "rejected.count").c_str());
    if (int rc = step("compare the bytes", { "bytecmp", module, d, obj }, true)) return rc;
    a = { "behavecmp", module, d, obj };
    if (!jobs.empty()) { a.push_back("--jobs"); a.push_back(jobs); }
    const bool gate = fs::exists(prev);
    if (gate) { a.push_back("--baseline"); a.push_back(prev.string()); }
    int rc = step("check the behaviour", a, true);
    if (rc != 0 && rc != 4) return rc;
    const size_t dropped = Rejected(dir / "build").size();
    WriteAll(dir / "build" / "rejected.count", std::to_string(dropped) + "\n");
    std::vector<Fn> now = LoadRows(rows), old = gate ? LoadRows(prev) : std::vector<Fn>();
    Totals tn = Count(now, dropped), to = Count(old, wasDropped);
    printf("\n"); PrintTotals(tn, gate ? &to : nullptr);
    printf("rebuilt in %s. What to fix next: reverseme todo %s\n", Took(t0).c_str(), d.c_str());
    if (rc == 4) printf("Functions that were right before now differ: see REGRESSION above.\n");
    return rc;
}

} // namespace emitall
