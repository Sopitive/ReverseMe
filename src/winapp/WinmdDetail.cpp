// winapp/WinmdDetail.cpp -- the detail view of one type.
#include "winapp/WinmdDetail.h"
#include "winapp/PeLite.h"

namespace wa {

DllFacts FactsOf(const std::string& host) {
    DllFacts f; PeInfo p; if (host.empty() || !ReadPe(host, p)) return f;
    f.ok = true; f.version = !p.fileVersion.empty() ? p.fileVersion.substr(0, p.fileVersion.find(' ')) : p.fixedVersion; f.description = p.description; f.company = p.company; return f;
}

std::string ActLine(const ActEntry& e) {
    std::string s = e.source + (e.package.empty() ? "" : " " + e.package) + ": " + e.kind;
    if (!e.dll.empty()) s += "  " + e.dll;
    if (!e.server.empty()) s += "  server=" + e.server;
    if (!e.serverService.empty()) s += "  service=" + e.serverService + (e.serverDll.empty() ? "" : " -> " + e.serverDll);
    if (!e.clsid.empty()) s += "  clsid=" + e.clsid;
    if (!e.threading.empty()) s += "  threading=" + e.threading;
    if (!e.trust.empty()) s += "  trust=" + e.trust;
    return s;
}

static void Methods(const WmType& t, const char* indent) {
    for (auto& m : t.methods) {
        if (m.isCtor && t.kind != "class") continue;
        printf("%s%s%s%s\n", indent, m.slot >= 0 ? Fmt("[slot %2d] ", m.slot).c_str() : "", m.sig.c_str(), m.accessor.empty() ? "" : ("   // " + m.accessor).c_str());
    }
    for (auto& f : t.fields) printf("%s%s%s %s%s%s\n", indent, f.isStatic ? "const " : "", f.type.c_str(), f.name.c_str(), f.value.empty() ? "" : " = ", f.value.c_str());
    for (auto& p : t.props) printf("%sproperty %s %s { %s%s }\n", indent, p.type.c_str(), p.name.c_str(), p.getter.empty() ? "" : "get; ", p.setter.empty() ? "" : "set; ");
    for (auto& e : t.events) printf("%sevent %s %s\n", indent, e.type.c_str(), e.name.c_str());
}

void PrintTypeDetail(const WinmdOpts& o, WinmdSet& s, const WmModule& m, const WmType& t) {
    printf("%s %s\n", t.kind.c_str(), t.full().c_str());
    std::string mk = m.winrt ? "WinRT metadata" : (m.runtimeVersion.empty() ? "managed" : "managed, runtime " + m.runtimeVersion);
    printf("  module      %s (%s)\n", m.path.c_str(), mk.c_str());
    if (t.contract.present) printf("  contract    %s\n", t.contract.text().c_str());
    if (t.hasVersion) printf("  version     %u.%u\n", t.version >> 16, t.version & 0xFFFF);
    if (!t.iid.empty()) printf("  %-11s %s\n", t.kind == "class" ? "default IID" : "IID", ("{" + t.iid + "}").c_str());
    if (!t.extends.empty() && t.kind != "interface") printf("  extends     %s\n", t.extends.c_str());
    if (!t.exclusiveTo.empty()) printf("  exclusive   %s\n", t.exclusiveTo.c_str());
    if (!t.enumBase.empty()) printf("  underlying  %s\n", t.enumBase.c_str());
    if (!t.threading.empty() || !t.marshaling.empty()) printf("  apartment   threading=%s marshaling=%s\n", t.threading.c_str(), t.marshaling.c_str());
    if (t.kind == "class") printf("  activation  %s%s%s\n", t.defaultActivatable ? "default constructor" : "", t.factories.empty() ? "" : (std::string(t.defaultActivatable ? ", " : "") + "factories: " + Join(t.factories, ", ")).c_str(), !t.defaultActivatable && t.factories.empty() ? "not activatable (statics / base class)" : "");
    for (auto& i : t.interfaces) { std::string id = s.iidOf(i); printf("  implements  %-70s %s\n", i.c_str(), id.empty() ? "" : ("{" + id + "}").c_str()); }
    for (auto& i : t.statics) { std::string id = s.iidOf(i); printf("  statics     %-70s %s\n", i.c_str(), id.empty() ? "" : ("{" + id + "}").c_str()); }
    for (auto& i : t.factories) { std::string id = s.iidOf(i); printf("  factory     %-70s %s\n", i.c_str(), id.empty() ? "" : ("{" + id + "}").c_str()); }
    for (auto& a : t.attrs) printf("  attribute   %s\n", a.c_str());
    if (t.kind == "class" && s.haveAct) {
        auto hits = s.act.find(t.full());
        if (hits.empty()) printf("  host        (no registry or package registration found for %s)\n", t.full().c_str());
        for (auto* e : hits) { printf("  host        %s\n", ActLine(*e).c_str());
            DllFacts f = FactsOf(e->dllHost); if (!e->dllHost.empty()) printf("              on disk %s%s\n", e->dllHost.c_str(), f.ok ? ("   " + f.version + "  " + f.description).c_str() : "");
            if (o.link && !e->dllHost.empty()) printf("%s", LinkText(o, e->dllHost, t.name).c_str()); }
    }
    printf("  members\n"); Methods(t, "    ");
    if (o.members && t.kind == "class") for (auto& i : t.interfaces) {
        std::string n = i.substr(0, i.find(' ')); n = n.substr(0, n.find('<')); const WmType* it = s.resolve(n);
        if (it) { printf("  -- %s\n", it->full().c_str()); Methods(*it, "    "); }
    }
}

} // namespace wa
