// etw/Scan.cpp -- see Scan.h.
#include "etw/Scan.h"
#include "etw/Out.h"
#include "etw/Wevt.h"
#include "PeRes.h"
#include "winapp/WaPath.h"
#include <atomic>
#include <cstdio>
#include <mutex>
#include <thread>

namespace etw {

static bool PeExt(const std::string& p) {
    size_t d = p.rfind('.'); if (d == std::string::npos) return false;
    std::string e = p.substr(d + 1); for (auto& c : e) c = (char)tolower((unsigned char)c);
    return e == "dll" || e == "exe" || e == "sys" || e == "mui" || e == "ocx" || e == "drv" || e == "cpl" || e == "scr" || e == "ax" || e == "efi";
}

int RunScan(const Args& a) {
    std::vector<std::string> pats(a.pos.begin() + 1, a.pos.end());
    if (pats.empty()) { fprintf(stderr, "usage: reverseme etw scan <dir|glob>... [-r] [--providers|--events] [--json|--csv] [--match S]\n"); return 2; }
    std::string err; std::vector<std::string> files = wa::ExpandPaths(pats, a.recursive, err);
    if (!err.empty()) fputs(err.c_str(), stderr);
    std::vector<std::string> todo; for (auto& f : files) if (PeExt(f)) todo.push_back(f);
    if (todo.empty()) { fprintf(stderr, "[ERROR] etw scan: no binary matched (directories are searched for dll/exe/sys/mui...; -r descends)\n"); return 3; }
    bool wantEvents = a.listEvents || a.csv || (a.json && !a.brief), wantMsgs = wantEvents && !a.noMessages;
    std::vector<ModuleEtw> hits; std::mutex mu; std::atomic<size_t> next{0}, notPe{0}, failed{0};
    auto work = [&]() {
        for (size_t i; (i = next++) < todo.size(); ) {
            ModuleEtw m; std::string e;
            if (!a.tlOnly) { if (wantMsgs) { if (!LoadManifests(todo[i], a.msgFile, m, e)) { ++notPe; continue; } }
                             else { pefile::Pe pe; if (!pefile::Load(todo[i], pe, e)) { ++notPe; continue; } m.path = todo[i]; size_t sl = m.path.find_last_of("/\\"); m.module = m.path.substr(sl == std::string::npos ? 0 : sl + 1);
                                    std::vector<peres::Res> res; std::string note; peres::Walk(pe, res, note);
                                    for (auto& r : res) if (r.type.isStr && r.type.str == "WEVT_TEMPLATE" && r.inFile) ParseWevt(pe.d.data() + r.off, r.size, m.module, m.providers, e); } }
            if (!a.manifestOnly) { std::string e2; if (!LoadTraceLogging(todo[i], a.sitesOn, m, e2) && m.providers.empty() && a.tlOnly) { ++failed; continue; } }
            if (m.providers.empty() && m.tl.providers.empty()) continue;
            if (!a.match.empty()) { bool ok = false; for (auto& q : a.match) { std::string lq = q; for (auto& c : lq) c = (char)tolower((unsigned char)c);
                auto has = [&](std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s.find(lq) != std::string::npos; };
                ok |= has(m.module); for (auto& p : m.providers) ok |= has(p.name) || has(p.guid); for (auto& p : m.tl.providers) ok |= has(p.name) || has(p.guid); }
                if (!ok) continue; }
            std::lock_guard<std::mutex> lk(mu); hits.push_back(std::move(m));
        }
    };
    std::vector<std::thread> th; for (int j = 0; j < a.jobs && (size_t)j < todo.size(); ++j) th.emplace_back(work);
    for (auto& t : th) t.join();
    std::sort(hits.begin(), hits.end(), [](const ModuleEtw& x, const ModuleEtw& y) { return x.path < y.path; });
    size_t mp = 0, me = 0, tp = 0, te = 0;
    for (auto& m : hits) { mp += m.providers.size(); for (auto& p : m.providers) me += p.events.size(); tp += m.tl.providers.size(); te += m.tl.events.size(); }
    if (a.csv) { CsvHeader(); for (auto& m : hits) CsvRows(m); return 0; }
    OutOpts o; o.json = true; o.brief = !wantEvents;
    if (a.json) {
        printf("{\"scanned\":%zu,\"not_pe\":%zu,\"with_etw\":%zu,\"manifest_providers\":%zu,\"manifest_events\":%zu,\"tracelogging_providers\":%zu,\"tracelogging_events\":%zu,\"modules\":[",
               todo.size(), (size_t)notPe, hits.size(), mp, me, tp, te);
        for (size_t i = 0; i < hits.size(); ++i) printf("%s%s", i ? "," : "", ModuleJson(hits[i], o).c_str());
        printf("]}\n"); return 0; }
    printf("// etw scan: %zu file(s), %zu with ETW metadata: %zu manifest provider(s) / %zu event(s), %zu TraceLogging provider(s) / %zu event(s)%s\n",
           todo.size(), hits.size(), mp, me, tp, te, notPe ? ("; " + std::to_string((size_t)notPe) + " not PE").c_str() : "");
    for (auto& m : hits) { size_t e1 = 0; for (auto& p : m.providers) e1 += p.events.size();
        printf("%-40s manifest %-2zu (%zu events)  tracelogging %-2zu (%zu events)\n", m.module.c_str(), m.providers.size(), e1, m.tl.providers.size(), m.tl.events.size());
        if (a.listProviders || a.listEvents) {
            for (auto& p : m.providers) { printf("    manifest      %-50s {%s}  %zu events\n", p.name.c_str(), p.guid.c_str(), p.events.size());
                if (a.listEvents) for (auto& e : p.events) printf("        %-6u v%u level %u %s\n", e.id, e.version, e.level, e.message.substr(0, 90).c_str()); }
            for (auto& p : m.tl.providers) printf("    tracelogging  %-50s {%s}\n", p.name.c_str(), p.guid.c_str());
            if (a.listEvents) for (auto& e : m.tl.events) printf("        %s\n", e.name.c_str()); } }
    return 0;
}

} // namespace etw
