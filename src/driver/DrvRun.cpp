// driver/Run.cpp -- `driver <module> [section flags]`, `driver scan <dir|glob>...`.
#include "driver/Run.h"
#include "driver/Analyze.h"
#include "driver/Out.h"
#include "driver/Propose.h"
#include "help/Help.h"
#include "winapp/WaPath.h"
#include <atomic>
#include <cstdio>
#include <mutex>
#include <thread>

namespace drv {

namespace {
struct A {
    std::vector<std::string> pos; Show show; bool names = false, apply = false, dry = false, recursive = false; int jobs = 8; std::string bad;
};
bool Parse(int argc, char** argv, A& a) {
    for (int i = 2; i < argc; ++i) { std::string s = argv[i];
        if (s == "--json") a.show.json = true; else if (s == "--ioctls") { a.show.ioctls = true; a.show.all = false; } else if (s == "--dispatch") { a.show.dispatch = true; a.show.all = false; }
        else if (s == "--callbacks") { a.show.callbacks = true; a.show.all = false; } else if (s == "--imports") { a.show.imports = true; a.show.all = false; }
        else if (s == "--devices") { a.show.names = true; a.show.all = false; } else if (s == "--wdf") { a.show.wdf = true; a.show.all = false; } else if (s == "--filter") { a.show.filter = true; a.show.all = false; }
        else if (s == "--names") a.names = true; else if (s == "--apply") { a.apply = true; a.names = true; } else if (s == "--dry-run" || s == "-n") a.dry = true; else if (s == "-r") a.recursive = true;
        else if ((s == "--jobs" || s == "-j") && i + 1 < argc) { a.jobs = atoi(argv[++i]); if (a.jobs < 1) a.jobs = 1; if (a.jobs > 64) a.jobs = 64; }
        else if (s.size() > 1 && s[0] == '-') { a.bad = "unknown option " + s; return false; } else a.pos.push_back(s); }
    return true;
}
int Usage() { fprintf(stderr, "usage: reverseme driver <module|file.sys> [--json] [--ioctls|--dispatch|--callbacks|--imports|--devices|--wdf|--filter] [--names [--apply]]\n"
                              "       reverseme driver scan <dir|glob>... [-r] [--json]\n"); return rmhelp::UsageHint("driver"); }

int Propose_(const Report& R, const A& a) {
    auto props = BuildProposals(R); pex::Normalize(props);
    size_t named = 0; for (auto& p : props) if (!p.name.empty()) ++named;
    printf("// driver %s: %zu function(s) to annotate, %zu to name%s\n", R.module.c_str(), props.size(), named, a.apply ? "" : "  (--apply writes them as by=driver; an existing name always wins)");
    for (auto& p : props) printf("  +0x%-8X %-34s %s\n", p.rva, p.name.empty() ? "(note only)" : p.name.c_str(), p.note.substr(0, p.note.find('\n')).c_str());
    if (!a.apply) return 0;
    std::string err; pex::ApplyStats st;
    if (!pex::Apply("driver", R.module, R.path, R.imageBase, props, a.dry, st, err)) { fprintf(stderr, "[ERROR] driver: %s\n", err.c_str()); return 3; }
    printf("// %s: %zu named, %zu annotated, %zu unchanged, %zu name(s) kept (function already named), %zu name(s) skipped (already used)\n",
           a.dry ? "--dry-run, nothing written" : "wrote to the annotation store", st.named, st.annotated, st.same, st.keptName, st.nameClash);
    return 0;
}

int Scan(const A& a) {
    std::vector<std::string> pats(a.pos.begin() + 1, a.pos.end()), todo, all; std::string err;
    if (pats.empty()) return Usage();
    all = wa::ExpandPaths(pats, a.recursive, err); if (!err.empty()) fputs(err.c_str(), stderr);
    for (auto& f : all) { std::string l = f; for (auto& ch : l) ch = (char)tolower((unsigned char)ch); if (l.size() > 4 && (l.compare(l.size() - 4, 4, ".sys") == 0)) todo.push_back(f); }
    if (todo.empty()) { fprintf(stderr, "[ERROR] driver scan: no .sys file matched\n"); return 3; }
    std::vector<Report> rs; std::mutex mu; std::atomic<size_t> next{0}, failed{0};
    auto work = [&]() { for (size_t i; (i = next++) < todo.size(); ) { Report R; std::string e; if (!Analyze(todo[i], R, e)) { ++failed; continue; } std::lock_guard<std::mutex> lk(mu); rs.push_back(std::move(R)); } };
    std::vector<std::thread> th; for (int j = 0; j < a.jobs && (size_t)j < todo.size(); ++j) th.emplace_back(work);
    for (auto& t : th) t.join();
    std::sort(rs.begin(), rs.end(), [](const Report& x, const Report& y) { return x.path < y.path; });
    if (a.show.json) { printf("{\"scanned\":%zu,\"failed\":%zu,\"drivers\":[", todo.size(), (size_t)failed); for (size_t i = 0; i < rs.size(); ++i) printf("%s%s", i ? "," : "", ToJson(rs[i], a.show).c_str()); printf("]}\n"); return 0; }
    printf("// driver scan: %zu file(s), %zu analysed, %zu unreadable\n", todo.size(), rs.size(), (size_t)failed);
    printf("%-28s %-18s %-9s %-6s %-7s %-10s %s\n", "driver", "kind", "dispatch", "ioctls", "callbk", "names", "kmdf/filter");
    for (auto& R : rs) { std::string dn; for (auto& n : R.names) if (n.kind == "device") { dn = n.text; break; }
        printf("%-28s %-18s %-9zu %-6zu %-7zu %-10zu %s%s\n", R.module.c_str(), R.primaryKind.substr(0, 18).c_str(), R.dispatch.size(), R.ioctls.size(), R.callbacks.size(), R.names.size(),
               R.wdfTable ? ("KMDF " + std::to_string(R.wdfMajor) + "." + std::to_string(R.wdfMinor) + " ").c_str() : "", R.filter.found ? (std::to_string(R.filter.ops.size()) + " filter op(s) ").c_str() : ""); (void)dn; }
    return 0;
}
} // namespace

int Run(int argc, char** argv, const Resolver& resolve) {
    A a; if (!Parse(argc, argv, a)) { fprintf(stderr, "[ERROR] driver: %s\n", a.bad.c_str()); return Usage(); }
    if (a.pos.empty()) return Usage();
    if (a.pos[0] == "scan") return Scan(a);
    std::string path; const std::string& tok = a.pos[0];
    if (!(tok.find('/') != std::string::npos || tok.find('\\') != std::string::npos) || (path = wa::ResolveCI(tok)).empty()) { if (!resolve(tok, path)) return 2; }
    Report R; std::string err;
    if (!Analyze(path, R, err)) { fprintf(stderr, "[ERROR] driver: %s: %s\n", path.c_str(), err.c_str()); return 3; }
    if (a.names) return Propose_(R, a);
    if (a.show.json) { printf("%s\n", ToJson(R, a.show).c_str()); return 0; }
    Print(R, a.show); return 0;
}

} // namespace drv
