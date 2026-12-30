// winapp/ComOut.cpp -- text output of `com`.
#include "winapp/ComOut.h"
#include "winapp/PeLite.h"
#include "winapp/Link.h"

namespace wa {

std::string ServerFacts(const std::string& host) {
    PeInfo p; if (host.empty() || !ReadPe(host, p)) return "";
    std::string v = !p.fileVersion.empty() ? p.fileVersion.substr(0, p.fileVersion.find(' ')) : p.fixedVersion; return "  " + v + "  " + p.description;
}

static void Sd(const char* what, const SdInfo& sd) { printf("  %s\n", what); for (auto& l : SdLines(sd)) printf("      %s\n", l.c_str()); }

void TextClass(const ComDb& db, const ComClass& c, const ComOpts& o) {
    if (!c.found) { printf("CLSID %s: not registered (%s view)\n", c.clsid.c_str(), c.view.c_str()); return; }
    printf("CLSID %s  %s\n", c.clsid.c_str(), c.name.c_str());
    if (!c.progId.empty()) printf("  ProgID       %s%s\n", c.progId.c_str(), c.verIndProgId.empty() ? "" : ("   (version independent: " + c.verIndProgId + ")").c_str());
    if (!c.package.empty()) printf("  package      %s  (PackagedCom)\n", c.package.c_str());
    if (!c.appId.empty()) printf("  AppID        %s\n", c.appId.c_str());
    if (!c.typeLib.empty()) printf("  TypeLib      %s\n", c.typeLib.c_str());
    if (!c.treatAs.empty()) printf("  TreatAs      %s\n", c.treatAs.c_str());
    for (auto& s : c.servers) {
        printf("  %-14s %s%s\n", s.kind.c_str(), s.path.c_str(), s.threading.empty() ? "" : ("   [" + s.threading + "]").c_str());
        if (!s.note.empty()) printf("                 %s\n", s.note.c_str());
        if (!s.serviceImpl.empty()) printf("                 service implemented by %s\n", s.serviceImpl.c_str());
        if (!s.host.empty()) printf("                 on disk: %s%s\n", s.host.c_str(), ServerFacts(s.host).c_str());
        if (o.link && !s.host.empty()) printf("%s", LinkClasses(s.host, c.name.empty() ? c.clsid : c.name, "                 ").c_str());
    }
    if (!c.categories.empty()) printf("  categories   %s\n", Join(c.categories, ", ").c_str());
    if (!c.appId.empty()) { ComApp a = db.app(c.appId); if (a.found) TextApp(a, o); }
}

void TextApp(const ComApp& a, const ComOpts& o) {
    printf("  AppID %s  %s\n", a.appId.c_str(), a.name.c_str());
    auto line = [](const char* k, const std::string& v) { if (!v.empty()) printf("    %-16s %s\n", k, v.c_str()); };
    line("LocalService", a.localService); line("ServiceParameters", a.serviceParams); line("RunAs", a.runAs); line("DllSurrogate", a.dllSurrogate); line("RemoteServerName", a.remoteServer);
    line("ActivateAtStorage", a.activateAtStorage); line("AuthenticationLevel", a.authLevel);
    if (a.hasLaunch) { printf("    LaunchPermission  %zu ACE(s)\n", a.launch.dacl.size()); if (o.sd) Sd("LaunchPermission", a.launch); }
    if (a.hasAccess) { printf("    AccessPermission  %zu ACE(s)\n", a.access.dacl.size()); if (o.sd) Sd("AccessPermission", a.access); }
}

void TextIface(const ComDb& db, const ComIface& f, const ComOpts&) {
    if (!f.found) { printf("IID %s: not registered (%s view)\n", f.iid.c_str(), f.view.c_str()); return; }
    printf("IID %s  %s\n", f.iid.c_str(), f.name.c_str());
    if (!f.numMethods.empty()) printf("  NumMethods   %s\n", f.numMethods.c_str());
    if (!f.baseInterface.empty()) printf("  Base         %s\n", f.baseInterface.c_str());
    if (!f.typeLib.empty()) printf("  TypeLib      %s  v%s\n", f.typeLib.c_str(), f.typeLibVer.c_str());
    if (!f.proxyStub.empty()) { printf("  ProxyStub    %s -> %s\n", f.proxyStub.c_str(), f.proxyDll.empty() ? "(no InprocServer32)" : f.proxyDll.c_str());
        if (!f.proxyHost.empty()) printf("                 on disk: %s%s\n", f.proxyHost.c_str(), ServerFacts(f.proxyHost).c_str());
        ComClass ps = db.cls(f.proxyStub); if (ps.found && !ps.name.empty()) printf("                 proxy class: %s\n", ps.name.c_str()); }
}

void TextTypeLib(const ComTypeLib& t) {
    if (!t.found) { printf("TypeLib %s: not registered\n", t.guid.c_str()); return; }
    printf("TypeLib %s  %s\n", t.guid.c_str(), t.name.c_str()); for (auto& e : t.entries) printf("  %s\n", e.c_str());
}

} // namespace wa
