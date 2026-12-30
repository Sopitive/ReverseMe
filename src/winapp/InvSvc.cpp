// winapp/InvSvc.cpp -- `inventory services`: the service table of an offline SYSTEM hive.
#include "winapp/Inventory.h"
#include "winapp/WaJson.h"
#include <iostream>

namespace wa {

static std::string Base(const std::string& p) { size_t s = p.find_last_of("/\\"); return s == std::string::npos ? p : p.substr(s + 1); }

static void Detail(const Service& s) {
    auto line = [](const char* k, const std::string& v) { if (!v.empty()) printf("  %-14s %s\n", k, v.c_str()); };
    printf("%s\n", s.name.c_str());
    line("display", s.display); line("description", s.description); line("type", s.typeName()); line("start", s.startName()); line("account", s.objectName);
    line("image", s.imagePath);
    if (!s.svchostGroup.empty()) line("svchost group", s.svchostGroup + (s.groupMembers.empty() ? "" : Fmt(" (%zu services share it)", s.groupMembers.size())) + (s.splitDisable ? "  [SvcHostSplitDisable]" : ""));
    line("service dll", s.serviceDll); line("service main", s.serviceMain);
    line("implemented by", s.implementation()); line("on disk", !s.dllHost.empty() ? s.dllHost : s.exeHost);
    line("depends on", Join(s.dependOn, ", ")); line("privileges", Join(s.privileges, ", ")); line("triggers", Join(s.triggers, ", ")); line("load group", s.loadGroup);
    line("key written", FileTimeStr(s.lastWrite));
}

static void Enrich(const Service& s, PeInfo& p, bool& ok) {
    const std::string& f = !s.dllHost.empty() ? s.dllHost : s.exeHost; ok = !f.empty() && ReadPe(f, p);
}

int RunServices(int argc, char** argv) {
    std::string win, hive, sw, by; bool json = false, table = false, drv = false; std::vector<std::string> pats; std::string start, type;
    for (int i = 3; i < argc; ++i) { std::string a = argv[i]; auto nx = [&](std::string& d) { if (i + 1 >= argc) return false; d = argv[++i]; return true; };
        if (a == "--json") json = true; else if (a == "--table") table = true; else if (a == "--drivers") drv = true;
        else if (a == "--win" && nx(win)) {} else if (a == "--hive" && nx(hive)) {} else if (a == "--software" && nx(sw)) {} else if (a == "--by" && nx(by)) {}
        else if (a == "--start" && nx(start)) {} else if (a == "--type" && nx(type)) {}
        else if (a.size() > 1 && a[0] == '-') { std::cerr << "[ERROR] inventory services: unknown or incomplete option " << a << "\n"; return 2; }
        else pats.push_back(a); }
    WinRoot wr; if (!win.empty()) { wr = FindWinRoot(win); if (!wr.ok()) { std::cerr << "[ERROR] not a Windows directory (no System32): " << win << "\n"; return 3; } }
    if (win.empty() && hive.empty()) { std::cerr << "usage: reverseme inventory services [name|glob...] (--win DIR | --hive SYSTEM [--software SOFTWARE]) [--by FILE] [--start auto|manual|disabled|boot|system] [--type share|own|driver] [--json] [--table]\n"; return 2; }
    ServiceSet S; std::string err; if (!LoadServices(wr, hive, sw, S, err)) { std::cerr << "[ERROR] " << err << "\n"; return 3; }
    std::vector<const Service*> hit;
    for (auto& s : S.list) {
        bool m = pats.empty(); for (auto& p : pats) if (WildMatch(p, s.name)) m = true;
        if (!m) continue;
        if (!by.empty() && !IEq(Base(s.implementation()), Base(by)) && !IEq(Base(s.exe), Base(by))) continue;
        if (!start.empty() && Lower(s.startName()).find(Lower(start)) != 0) continue;
        if (!type.empty() && s.typeName().find(Lower(type)) == std::string::npos) continue;
        if (drv && !s.isDriver()) continue;
        hit.push_back(&s);
    }
    if (hit.empty()) { std::cerr << "[ERROR] no service matches (" << S.list.size() << " in " << S.controlSet << ")\n"; return 3; }
    if (json) {
        W w; w.obj().kv("control_set", S.controlSet).kv("hive_dirty", S.dirty).kv("count", hit.size()).key("services").arr();
        for (auto* s : hit) { PeInfo p; bool ok; Enrich(*s, p, ok);
            w.obj().kv("name", s->name).kvOpt("display", s->display).kvOpt("description", s->description).kv("type", s->typeName()).kv("start", s->startName()).kvOpt("account", s->objectName)
             .kvOpt("image_path", s->imagePath).kvOpt("exe", s->exe).kvOpt("args", s->args).kvOpt("svchost_group", s->svchostGroup).kvOpt("service_dll", s->serviceDll).kvOpt("service_main", s->serviceMain)
             .kvOpt("implementation", s->implementation()).kvOpt("on_disk", !s->dllHost.empty() ? s->dllHost : s->exeHost).kv("svchost_group_size", s->groupMembers.size());
            w.key("depends_on").arr(); for (auto& d : s->dependOn) w.val(d); w.end(); w.key("privileges").arr(); for (auto& d : s->privileges) w.val(d); w.end();
            w.key("triggers").arr(); for (auto& d : s->triggers) w.val(d); w.end();
            if (ok) w.kvOpt("file_version", ShortVersion(p)).kvOpt("file_description", p.description).kvOpt("file_company", p.company);
            w.end(); }
        w.end().end(); printf("%s\n", w.s.c_str()); return 0;
    }
    if (hit.size() <= 5 && !table) { for (auto* s : hit) { Detail(*s); PeInfo p; bool ok; Enrich(*s, p, ok);
        if (ok) printf("  %-14s %s  %s  %s\n", "file", ShortVersion(p).c_str(), p.description.c_str(), p.company.c_str()); else if (!s->implementation().empty()) printf("  %-14s (not found on disk)\n", "file"); } }
    else for (auto* s : hit) printf("%-34s %-12s %-18s %-20s %-14s %s\n", s->name.c_str(), s->startName().c_str(), s->typeName().c_str(), s->objectName.substr(0, 20).c_str(), s->svchostGroup.c_str(), s->implementation().c_str());
    printf("// %zu of %zu services (%s%s)\n", hit.size(), S.list.size(), S.controlSet.c_str(), S.dirty ? "; hive has unflushed changes in its .LOG files" : "");
    return 0;
}

} // namespace wa
