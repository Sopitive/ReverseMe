// rpc/RunScan.cpp -- `rpc scan <dir|glob>...`: which binaries expose which RPC interfaces.
#include "rpc/Run.h"
#include "winapp/Inventory.h"
#include <atomic>
#include <thread>
#include <iostream>

namespace rpcx {

bool ScanFiles(const std::vector<std::string>& patterns, bool recursive, const std::string& win, const std::vector<std::string>& match, int jobs, bool strings,
               ScanSet& out, std::string& err) {
    wa::InvOpts io; io.patterns = patterns; io.recursive = recursive; io.jobs = jobs; io.match = match; io.quiet = true;
    if (!win.empty()) { io.win = win; io.services = true; }
    wa::InvResult R; if (!wa::Gather(io, R, err)) return false;
    out.scanned = R.scanned; out.haveServices = R.haveSet; out.failed = R.failed;
    for (auto& r : R.rows) {
        if (!r.pe.tags.count("rpc") && !r.pe.tags.count("rpc-server") && !r.pe.tags.count("com-server")) { ++out.noRpc; continue; }
        ScanRow w; w.path = r.path; w.name = r.name; for (auto* s : r.svc) w.services.push_back(s->name);
        w.res.module = r.name; w.res.path = r.path; out.rows.push_back(std::move(w));
    }
    std::vector<const wa::InvRow*> src; for (auto& r : R.rows) if (r.pe.tags.count("rpc") || r.pe.tags.count("rpc-server") || r.pe.tags.count("com-server")) src.push_back(&r);
    std::atomic<size_t> next{0};
    auto work = [&] { for (size_t i; (i = next++) < out.rows.size();) { Img m; ScanRow& w = out.rows[i];
        if (!m.load(w.path, src[i]->pe)) { w.err = m.err; continue; }
        ScanOpts so; so.strings = strings; Result res; AnalyzeImg(m, res, so); res.services = w.services; w.res = std::move(res); w.analysed = true; } };
    std::vector<std::thread> th; int n = std::max(1, std::min<int>(jobs, (int)out.rows.size()));
    for (int i = 0; i < n; ++i) th.emplace_back(work); for (auto& t : th) t.join();
    std::vector<Result*> rs; for (auto& w : out.rows) if (w.analysed) rs.push_back(&w.res);
    JoinLabels(rs);                                  // client wrapper labels -> procedures and server routines of the whole set
    return true;
}

// `rpc scan --names [--apply]`: the label-derived names (wrapper functions, server routines) of every module of the set.
int ApplyScanLabels(const ScanSet& S, bool apply) {
    size_t mods = 0, prop = 0, wr = 0, kept = 0, same = 0;
    for (auto& w : S.rows) {
        if (!w.analysed) continue;
        Result r = w.res; r.names.erase(std::remove_if(r.names.begin(), r.names.end(), [](const NameProp& n) { return n.by != "label"; }), r.names.end());
        if (r.names.empty()) continue;
        ApplyStats st; std::string err; if (!ApplyNames(r, !apply, st, err)) { std::cerr << "[ERROR] rpc scan: " << w.name << ": " << err << "\n"; return 4; }
        ++mods; prop += st.proposed; wr += st.written; kept += st.keptExisting; same += st.same;
        printf("// %-28s %zu label name(s): %zu %s, %zu same, %zu kept\n", w.name.c_str(), st.proposed, st.written, apply ? "written (by=label)" : "would be written", st.same, st.keptExisting);
        for (auto& e : st.examples) printf("//   %s\n", e.c_str());
    }
    printf("// rpc scan --names: %zu module(s), %zu proposed, %zu %s, %zu same, %zu kept (an existing name wins)%s\n", mods, prop, wr, apply ? "written" : "would be written", same, kept, apply ? "" : "  (--apply to write)");
    return 0;
}

int RunScan(int argc, char** argv) {
    OutOpts o; bool procs = false, strs = false, rec = false, names = false, apply = false; int jobs = 8; long limit = 0; std::string win;
    std::vector<std::string> pats, match;
    for (int i = 3; i < argc; ++i) {
        std::string a = argv[i]; auto nx = [&](std::string& d) { if (i + 1 >= argc) return false; d = argv[++i]; return true; }; std::string v;
        if (a == "-r") rec = true; else if (a == "--json") o.json = true; else if (a == "--csv") o.csv = true; else if (a == "--procs") procs = true; else if (a == "--names") names = true; else if (a == "--apply") apply = true; else if (a == "--dry-run") names = true; else if (a == "--strings") strs = true;
        else if (a == "--win" && nx(v)) win = v; else if (a == "--match" && nx(v)) match.push_back(v);
        else if (a == "--limit" && nx(v)) limit = atol(v.c_str()); else if ((a == "--jobs" || a == "-j") && nx(v)) jobs = std::max(1, atoi(v.c_str()));
        else if (a.size() > 1 && a[0] == '-') { std::cerr << "[ERROR] rpc scan: unknown or incomplete option " << a << "\n"; return 2; }
        else pats.push_back(a);
    }
    if (pats.empty()) { std::cerr << "usage: reverseme rpc scan <dir|glob>... [-r] [--win DIR] [--match S] [--procs] [--strings] [--names [--apply]] [--json|--csv] [--limit N] [--jobs N]\n"; return 2; }
    ScanSet S; std::string err;
    if (!ScanFiles(pats, rec, win, match, jobs, strs, S, err)) { std::cerr << "[ERROR] rpc scan: " << err; return 3; }
    if (S.scanned == 0) { std::cerr << "[ERROR] rpc scan: no files matched\n"; return 3; }
    if (names || apply) return ApplyScanLabels(S, apply);
    o.limit = limit; o.strings = strs; PrintScan(S, o, procs);
    return 0;
}

} // namespace rpcx
