// winapp/DbCom.cpp -- wa_com_classes, wa_com_appids, wa_com_interfaces.
#include "winapp/ComDb.h"
#include "winapp/DbWinappInt.h"

namespace wa {

bool DbCom(DbCtx& c) {
    ComDb db; std::string e; if (!db.open(c.wr, c.o->softwareHive, c.o->systemHive, e)) { c.note("com: skipped (%s)", e.c_str()); return true; }
    rmsql::Stmt cl, ap, itf;
    if (!cl.prepare(c.db.get(), "INSERT INTO wa_com_classes VALUES(?,?,?,?,?,?,?,?,?,?,?)", c.err) || !ap.prepare(c.db.get(), "INSERT OR REPLACE INTO wa_com_appids VALUES(?,?,?,?,?,?,?)", c.err) ||
        !itf.prepare(c.db.get(), "INSERT INTO wa_com_interfaces VALUES(?,?,?,?,?,?,?,?)", c.err)) return false;
    for (const char* view : { "native", "wow64" }) {
        std::string base = std::string(view) == "wow64" ? "WOW6432Node\\CLSID" : "CLSID";
        for (auto& id : db.keyNames(base)) {
            ComClass k = db.cls(id, view); if (!k.found) continue;
            if (k.servers.empty()) { cl.t(1, k.clsid).t(2, view).tn(3, k.name).tn(4, k.progId).tn(5, k.appId).tn(6, k.typeLib).n(7).n(8).n(9).n(10).tn(11, k.package); if (!cl.run(c.err)) return false; ++c.rows["wa_com_classes"]; }
            for (auto& s : k.servers) { cl.t(1, k.clsid).t(2, view).tn(3, k.name).tn(4, k.progId).tn(5, k.appId).tn(6, k.typeLib).t(7, s.kind).tn(8, s.path).tn(9, s.threading).tn(10, s.host).tn(11, k.package);
                                         if (!cl.run(c.err)) return false; ++c.rows["wa_com_classes"]; }
        }
        std::string ib = std::string(view) == "wow64" ? "WOW6432Node\\Interface" : "Interface";
        for (auto& id : db.keyNames(ib)) { ComIface f = db.iface(id, view); if (!f.found) continue;
            itf.t(1, f.iid).t(2, view).tn(3, f.name).tn(4, f.proxyStub).tn(5, f.proxyDll).tn(6, f.proxyHost).tn(7, f.numMethods).tn(8, f.typeLib); if (!itf.run(c.err)) return false; ++c.rows["wa_com_interfaces"]; }
    }
    for (auto& cid : db.keyNames("PackagedCom\\ClassIndex")) {                    // classes registered only through packages
        ComClass k = db.cls(cid, "native"); if (!k.found) continue;
        bool known = false; { rmsql::Stmt q; std::string er; if (q.prepare(c.db.get(), "SELECT 1 FROM wa_com_classes WHERE clsid = ? AND view = 'native' LIMIT 1", er)) { q.t(1, k.clsid); known = q.step() == SQLITE_ROW; } }
        if (known) continue;
        for (auto& s : k.servers) { cl.t(1, k.clsid).t(2, "native").tn(3, k.name).n(4).n(5).n(6).t(7, s.kind).tn(8, s.path).tn(9, s.threading).tn(10, s.host).tn(11, k.package); if (!cl.run(c.err)) return false; ++c.rows["wa_com_classes"]; }
    }
    for (auto& id : db.keyNames("AppID")) { if (id.empty() || id[0] != '{') continue; ComApp a = db.app(id); if (!a.found) continue;
        ap.t(1, a.appId).tn(2, a.name).tn(3, a.localService).tn(4, a.runAs).tn(5, a.dllSurrogate).tn(6, a.hasLaunch ? AclText(a.launch) : "").tn(7, a.hasAccess ? AclText(a.access) : ""); if (!ap.run(c.err)) return false; ++c.rows["wa_com_appids"]; }
    c.note("com: %zu server row(s), %zu interface(s), %zu AppID(s)", c.rows["wa_com_classes"], c.rows["wa_com_interfaces"], c.rows["wa_com_appids"]);
    return true;
}

} // namespace wa
