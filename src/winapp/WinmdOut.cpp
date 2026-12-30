// winapp/WinmdOut.cpp -- selection and the text printers of `winmd`.
#include "winapp/WinmdDetail.h"

namespace wa {

static bool NsMatch(const std::string& want, const std::string& ns) {
    if (want.empty()) return true;
    if (want.back() == '*') return IStarts(ns, want.substr(0, want.size() - 1));
    return IEq(ns, want) || (IStarts(ns, want) && ns.size() > want.size() && ns[want.size()] == '.');
}

static bool FindMatch(const std::string& f, const WmType& t) {
    if (f.empty() || IContains(t.full(), f)) return true;
    for (auto& m : t.methods) if (IContains(m.name, f)) return true;
    for (auto& p : t.props) if (IContains(p.name, f)) return true;
    for (auto& e : t.events) if (IContains(e.name, f)) return true;
    for (auto& x : t.fields) if (IContains(x.name, f)) return true;
    return false;
}

std::vector<std::pair<const WmModule*, const WmType*>> Select(const WinmdOpts& o, const WinmdSet& s) {
    std::vector<std::pair<const WmModule*, const WmType*>> r;
    for (auto& m : s.mods) for (auto& t : m.types) {
        if (!NsMatch(o.ns, t.ns)) continue;
        if (!o.kind.empty() && t.kind != o.kind) continue;
        if (!o.type.empty() && !IEq(t.full(), o.type) && !IEq(t.name, o.type) && !IEq(t.display, o.type)) continue;
        if (!FindMatch(o.find, t)) continue;
        r.push_back({ &m, &t });
    }
    return r;
}

static void Summary(const WinmdOpts&, WinmdSet& s) {
    for (auto& m : s.mods) {
        std::map<std::string, size_t> kinds, ns; std::map<std::string, size_t> contracts;
        for (auto& t : m.types) { ++kinds[t.kind]; ++ns[t.ns]; if (t.contract.present) ++contracts[t.contract.text()]; }
        printf("%s\n  assembly %s %s   metadata %s%s   references %zu\n  types %zu:", m.path.c_str(), m.assembly.c_str(), m.version.c_str(), m.runtimeVersion.c_str(), m.winrt ? " (WinRT)" : "", m.references.size(), m.types.size());
        for (auto& k : kinds) printf(" %s %zu;", k.first.c_str(), k.second); printf("\n");
        if (!contracts.empty()) { printf("  contracts:"); for (auto& c : contracts) printf("  %s (%zu)", c.first.c_str(), c.second); printf("\n"); }
        printf("  namespaces (%zu):\n", ns.size()); for (auto& n : ns) printf("    %-64s %zu\n", n.first.c_str(), n.second);
    }
}

static void List(const WinmdOpts& o, WinmdSet& s, const std::vector<std::pair<const WmModule*, const WmType*>>& sel, bool bare = false) {
    size_t n = 0;
    for (auto& [m, t] : sel) {
        if (o.limit && n >= o.limit) break; ++n;
        std::string line = Fmt("%-9s %-70s", t->kind.c_str(), t->full().c_str());
        if (t->contract.present) line += "  " + t->contract.text();
        if (o.iids && !t->iid.empty()) line += "  {" + t->iid + "}";
        printf("%s\n", line.c_str());
        if (o.activation && s.haveAct && t->kind == "class") { auto h = s.act.find(t->full()); if (h.empty()) printf("            (no registration)\n"); for (auto* e : h) printf("            %s\n", ActLine(*e).c_str()); }
        if (!o.find.empty()) { auto hit = [&](const std::string& nm, const std::string& what) { if (IContains(nm, o.find)) printf("            %s %s\n", what.c_str(), nm.c_str()); };
            for (auto& x : t->methods) hit(x.sig, "method"); for (auto& x : t->props) hit(x.name, "property"); for (auto& x : t->events) hit(x.name, "event"); for (auto& x : t->fields) hit(x.name, "field"); }
    }
    printf("// %zu type(s)%s\n", sel.size(), o.limit && sel.size() > o.limit ? Fmt(" (showing %zu)", o.limit).c_str() : "");
    if (bare && o.limit && sel.size() > o.limit) printf("// all of them: --limit 0 (or --json); narrow with --ns N, --kind K, --find TEXT; the namespace table: --summary\n");
}

void PrintWinmdText(const WinmdOpts& o, WinmdSet& s) {
    auto sel = Select(o, s);
    if (!o.type.empty()) {
        if (sel.empty()) { printf("// no type '%s' in %zu module(s)\n", o.type.c_str(), s.mods.size()); return; }
        for (auto& [m, t] : sel) PrintTypeDetail(o, s, *m, *t); return;
    }
    if (o.summary) { Summary(o, s); return; }
    if (o.ns.empty() && o.find.empty() && o.kind.empty() && !o.activation && !o.iids) {
        // no flags: one header line per module (assembly, counts), then the types by namespace / kind / name, up to a default of 100
        for (auto& m : s.mods) { std::map<std::string, size_t> kinds; for (auto& t : m.types) ++kinds[t.kind];
            printf("// %s: assembly %s %s%s, %zu type(s)", m.path.c_str(), m.assembly.c_str(), m.version.c_str(), m.winrt ? " (WinRT)" : "", m.types.size()); for (auto& k : kinds) printf("; %s %zu", k.first.c_str(), k.second); printf("\n"); }
        std::stable_sort(sel.begin(), sel.end(), [](const auto& a, const auto& b) { if (a.second->ns != b.second->ns) return a.second->ns < b.second->ns;
                                                                                   if (a.second->kind != b.second->kind) return a.second->kind < b.second->kind; return a.second->name < b.second->name; });
        WinmdOpts oo = o; if (!oo.limit && !o.limitSet) oo.limit = 100;
        List(oo, s, sel, true); return;
    }
    List(o, s, sel);
}

} // namespace wa
