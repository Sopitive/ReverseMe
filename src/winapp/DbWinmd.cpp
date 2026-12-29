// winapp/DbWinmd.cpp -- wa_winrt_types, wa_winrt_members, wa_winrt_interfaces, wa_activation.
#include "winapp/ActIndex.h"
#include "winapp/DbWinappInt.h"
#include "winapp/Winmd.h"

namespace wa {

static bool Types(DbCtx& c, const std::vector<WmModule>& mods) {
    rmsql::Stmt ty, me, im;
    if (!ty.prepare(c.db.get(), "INSERT INTO wa_winrt_types VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", c.err) || !me.prepare(c.db.get(), "INSERT INTO wa_winrt_members VALUES(?,?,?,?,?,?)", c.err) ||
        !im.prepare(c.db.get(), "INSERT INTO wa_winrt_interfaces VALUES(?,?,?,?)", c.err)) return false;
    std::map<std::string, std::string> iid; for (auto& m : mods) for (auto& t : m.types) if (!t.iid.empty()) iid[t.full()] = t.iid;
    for (auto& m : mods) for (auto& t : m.types) {
        ty.t(1, m.path).t(2, t.ns).t(3, t.name).t(4, t.full()).t(5, t.kind).tn(6, t.iid).tn(7, t.contract.text()).tn(8, t.extends).tn(9, t.defaultInterface).tn(10, t.exclusiveTo).i(11, t.defaultActivatable)
          .tn(12, Join(t.factories, ", ")).tn(13, Join(t.statics, ", "));
        if (!ty.run(c.err)) return false; ++c.rows["wa_winrt_types"];
        for (auto& x : t.methods) { me.t(1, t.full()).t(2, "method").t(3, x.name).t(4, x.sig); if (x.slot >= 0) me.i(5, x.slot); else me.n(5); me.tn(6, x.accessor); if (!me.run(c.err)) return false; ++c.rows["wa_winrt_members"]; }
        for (auto& x : t.props) { me.t(1, t.full()).t(2, "property").t(3, x.name).t(4, x.type).n(5).n(6); if (!me.run(c.err)) return false; ++c.rows["wa_winrt_members"]; }
        for (auto& x : t.events) { me.t(1, t.full()).t(2, "event").t(3, x.name).t(4, x.type).n(5).n(6); if (!me.run(c.err)) return false; ++c.rows["wa_winrt_members"]; }
        for (auto& x : t.fields) { me.t(1, t.full()).t(2, "field").t(3, x.name).t(4, x.value.empty() ? x.type : x.type + " = " + x.value).n(5).n(6); if (!me.run(c.err)) return false; ++c.rows["wa_winrt_members"]; }
        for (auto& i : t.interfaces) { std::string nm = i.substr(0, i.find(' ')), base = nm.substr(0, nm.find('<')); auto it = iid.find(base);
            im.t(1, t.full()).t(2, nm); if (it == iid.end()) im.n(3); else im.t(3, it->second); im.i(4, i.find("[default]") != std::string::npos); if (!im.run(c.err)) return false; ++c.rows["wa_winrt_interfaces"]; }
    }
    return true;
}

bool DbWinmd(DbCtx& c) {
    std::string dir = ResolveCI(c.wr.system32 + "/WinMetadata"); std::string e; std::vector<WmModule> mods;
    if (!dir.empty()) for (auto& f : ExpandPaths({ dir }, false, e)) if (IEnds(f, ".winmd")) { WmModule m; std::string er; if (LoadWinmd(f, m, er)) mods.push_back(std::move(m)); else c.note("winmd: %s", er.c_str()); }
    if (!Types(c, mods)) return false;
    ActIndex act; std::string er;
    if (!act.loadRegistry(c.wr, c.o->softwareHive, c.o->systemHive, er)) c.note("activation: registry skipped (%s)", er.c_str());
    if (c.o->appx) { std::string wa2 = ResolveCI(c.wr.root + "/Program Files/WindowsApps"); if (!wa2.empty()) act.loadPackages(wa2, c.wr, er); }
    rmsql::Stmt a; if (!a.prepare(c.db.get(), "INSERT INTO wa_activation VALUES(?,?,?,?,?,?,?,?,?,?,?)", c.err)) return false;
    for (auto& x : act.all()) { a.t(1, x.cls).t(2, x.source).t(3, x.kind).tn(4, x.dll).tn(5, x.dllHost).tn(6, x.clsid).tn(7, x.server).tn(8, x.serverService).tn(9, x.threading).tn(10, x.trust).tn(11, x.package);
                                if (!a.run(c.err)) return false; ++c.rows["wa_activation"]; }
    c.note("winrt: %zu module(s), %zu type(s), %zu member(s); %zu activation row(s)", mods.size(), c.rows["wa_winrt_types"], c.rows["wa_winrt_members"], c.rows["wa_activation"]);
    return true;
}

} // namespace wa
