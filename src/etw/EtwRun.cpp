// etw/Run.cpp -- `etw <module> [provider|event]` and the dispatcher; scan mode is in Scan.cpp.
#include "etw/Run.h"
#include "etw/Args.h"
#include "etw/Out.h"
#include "etw/Propose.h"
#include "etw/Wevt.h"
#include "etw/Scan.h"
#include "help/Help.h"
#include "PeFile.h"
#include "winapp/WaPath.h"
#include <cstdio>

namespace etw {

static std::string Lower(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }
static std::string Bare(std::string g) { std::string o; for (char c : g) if (c != '{' && c != '}') o += (char)tolower((unsigned char)c); return o; }

static bool Matches(const std::string& name, const std::string& guid, const std::string& q) {
    std::string b = Bare(q); return Lower(name).find(Lower(q)) != std::string::npos || (b.size() >= 4 && Bare(guid).compare(0, b.size(), b) == 0);
}

static int Usage() { fprintf(stderr, "usage: reverseme etw <module> [<provider|event>] [--json] [--names [--apply]]\n"
                                    "       reverseme etw scan <dir|glob>... [-r] [--providers|--events] [--json|--csv]\n"); return rmhelp::UsageHint("etw"); }

static int Propose(const ModuleEtw& m, const Args& a) {
    auto props = BuildProposals(m); pex::Normalize(props);
    size_t named = 0; for (auto& p : props) if (!p.name.empty()) ++named;
    printf("// etw %s: %zu function(s) to annotate, %zu to name%s\n", m.module.c_str(), props.size(), named, a.apply ? "" : "  (--apply writes them as by=etw; an existing name always wins)");
    for (auto& p : props) { printf("  +0x%-8X %-44s %s\n", p.rva, p.name.empty() ? "(note only)" : p.name.c_str(), p.note.substr(0, p.note.find('\n')).c_str()); }
    if (!a.apply) return 0;
    pefile::Pe pe; std::string err; if (!pefile::Load(m.path, pe, err)) { fprintf(stderr, "[ERROR] etw: %s\n", err.c_str()); return 3; }
    pex::ApplyStats st; if (!pex::Apply("etw", m.module, m.path, pe.imageBase, props, a.dry, st, err)) { fprintf(stderr, "[ERROR] etw: %s\n", err.c_str()); return 3; }
    printf("// %s: %zu named, %zu annotated, %zu unchanged, %zu name(s) kept (function already named), %zu name(s) skipped (already used)\n",
           a.dry ? "--dry-run, nothing written" : "wrote to the annotation store", st.named, st.annotated, st.same, st.keptName, st.nameClash);
    return 0;
}

int Run(int argc, char** argv, const Resolver& resolve) {
    Args a; if (!ParseArgs(argc, argv, a)) { fprintf(stderr, "[ERROR] etw: %s\n", a.bad.c_str()); return Usage(); }
    if (a.pos.empty()) return Usage();
    if (a.pos[0] == "scan") return RunScan(a);
    std::string path; const std::string& tok = a.pos[0];
    if (!(tok.find('/') != std::string::npos || tok.find('\\') != std::string::npos) || (path = wa::ResolveCI(tok)).empty()) {
        if (!resolve(tok, path)) return 2;
    }
    ModuleEtw m; std::string err;
    if (!LoadManifests(path, a.msgFile, m, err)) { fprintf(stderr, "[ERROR] etw: %s: %s\n", path.c_str(), err.c_str()); return 3; }
    if (a.noMessages) { m.msgs.clear(); m.msgSource.clear(); for (auto& p : m.providers) ResolveMessages(p, m.msgs); }
    bool sites = !a.sitesOff;
    if (!a.manifestOnly) { std::string e2; if (!LoadTraceLogging(path, sites, m, e2) && !m.providers.size()) { fprintf(stderr, "[ERROR] etw: %s: %s\n", path.c_str(), e2.c_str()); return 3; } }
    if (sites && !a.tlOnly && !m.providers.empty()) { std::string e3; if (!LinkManifestSites(path, m, e3)) m.notes.push_back("call-site scan skipped: " + e3); }
    if (a.names) return Propose(m, a);
    OutOpts o; o.json = a.json; o.brief = a.brief; o.sites = sites; o.limit = a.limit;
    if (a.csv) { CsvHeader(); CsvRows(m); return 0; }
    if (a.pos.size() == 1) { PrintSummary(m, o);
        if (!a.json && (m.providers.size() + m.tl.providers.size()) == 1) { if (m.providers.size()) PrintProvider(m, 0, o); else PrintTlProvider(m, 0, o); }
        return 0; }
    const std::string& q = a.pos[1]; int hits = 0;
    if (a.json) { ModuleEtw f = m; f.providers.clear(); f.mregs.clear(); f.msites.clear(); f.tl.providers.clear(); f.tl.events.clear();
        for (size_t i = 0; i < m.providers.size(); ++i) if (Matches(m.providers[i].name, m.providers[i].guid, q)) { f.providers.push_back(m.providers[i]);
            for (auto& s : m.msites) if (s.provider == (int)i) { MSite t = s; t.provider = (int)f.providers.size() - 1; f.msites.push_back(t); }
            for (auto& r : m.mregs) if (r.provider == (int)i) { MReg t = r; t.provider = (int)f.providers.size() - 1; f.mregs.push_back(t); } }
        for (size_t i = 0; i < m.tl.providers.size(); ++i) if (Matches(m.tl.providers[i].name, m.tl.providers[i].guid, q)) { f.tl.providers.push_back(m.tl.providers[i]);
            for (auto e : m.tl.events) if (e.provider == (int)i) { e.provider = (int)f.tl.providers.size() - 1; f.tl.events.push_back(e); } }
        if (f.providers.empty() && f.tl.providers.empty()) { bool found = false; for (auto& e : m.tl.events) if (Lower(e.name).find(Lower(q)) != std::string::npos) { f.tl.events.push_back(e); found = true; }
            for (auto& p : m.providers) for (auto& e : p.events) if (std::to_string(e.id) == q) found = true; if (!found && f.tl.events.empty()) { fprintf(stderr, "[ERROR] etw: no provider or event matches '%s' in %s\n", q.c_str(), m.module.c_str()); return 3; } }
        printf("%s\n", ModuleJson(f, o).c_str()); return 0; }
    for (size_t i = 0; i < m.providers.size(); ++i) if (Matches(m.providers[i].name, m.providers[i].guid, q)) { PrintProvider(m, (int)i, o); ++hits; }
    for (size_t i = 0; i < m.tl.providers.size(); ++i) if (Matches(m.tl.providers[i].name, m.tl.providers[i].guid, q)) { PrintTlProvider(m, (int)i, o); ++hits; }
    if (!hits) { bool found = false; PrintEventById(m, q, o, found); hits = found; }
    if (!hits) { fprintf(stderr, "[ERROR] etw: no provider or event matches '%s' in %s\n", q.c_str(), m.module.c_str()); return 3; }
    return 0;
}

} // namespace etw
