// winapp/DbFiles.cpp -- wa_files, wa_imports, wa_services.
#include "winapp/DbWinappInt.h"
#include "winapp/Inventory.h"

namespace wa {

static std::string Svc(const Service& s) { return !s.dllHost.empty() ? s.dllHost : s.exeHost; }

static bool Services(DbCtx& c, const ServiceSet& S) {
    rmsql::Stmt st; if (!st.prepare(c.db.get(), "INSERT OR REPLACE INTO wa_services VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", c.err)) return false;
    for (auto& s : S.list) {
        st.t(1, s.name).tn(2, s.display).tn(3, s.description).t(4, s.typeName()).t(5, s.startName()).tn(6, s.objectName).tn(7, s.imagePath).tn(8, s.exe).tn(9, s.svchostGroup).tn(10, s.serviceDll).tn(11, s.serviceMain)
          .tn(12, s.implementation()).tn(13, Svc(s)).tn(14, Join(s.dependOn, ", ")).tn(15, Join(s.privileges, ", ")).tn(16, Join(s.triggers, ", ")).i(17, (int64_t)s.groupMembers.size()).i(18, s.splitDisable);
        if (!st.run(c.err)) return false; ++c.rows["wa_services"];
    }
    return true;
}

bool DbFiles(DbCtx& c) {
    const WinappDbOpts& o = *c.o; InvOpts io; io.jobs = o.jobs; io.services = o.services; io.win = o.winDir; io.systemHive = o.systemHive; io.softwareHive = o.softwareHive; io.all = false;
    if (o.inventory) {
        io.patterns = { c.wr.system32, c.wr.system32 + "/drivers", c.wr.system32 + "/WinMetadata" }; for (auto& d : o.extraDirs) io.patterns.push_back(d);
        io.recursive = false; InvResult R; std::string e; if (!Gather(io, R, e) && !R.haveSet) { c.err = e; return false; }
        if (!o.extraDirs.empty()) {                                   // extra folders are walked recursively
            InvOpts ex = io; ex.patterns = o.extraDirs; ex.recursive = true; ex.services = false; InvResult R2; std::string e2; Gather(ex, R2, e2);
            for (auto& r : R2.rows) R.rows.push_back(std::move(r));
        }
        rmsql::Stmt f, im; std::string er;
        if (!f.prepare(c.db.get(), "INSERT OR REPLACE INTO wa_files VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", c.err) || !im.prepare(c.db.get(), "INSERT INTO wa_imports VALUES(?,?,?)", c.err)) return false;
        for (auto& r : R.rows) { const PeInfo& p = r.pe;
            f.t(1, r.path).t(2, r.name).i(3, (int64_t)p.fileSize).tn(4, ShortVersion(p)).tn(5, p.product).tn(6, p.company).tn(7, p.description).tn(8, p.originalName).t(9, p.machineName()).t(10, p.subsystemName())
             .t(11, p.kind()).i(12, p.isDriver).i(13, p.isDll).i(14, p.exportCount).i(15, (int64_t)p.importDlls.size()).t(16, p.signedEmbedded ? "embedded" : "none").i(17, p.dotnet)
             .tn(18, Join(std::vector<std::string>(p.tags.begin(), p.tags.end()), ",")).tn(19, p.pdb).i(20, p.timestamp);
            if (!f.run(c.err)) return false; ++c.rows["wa_files"];
            for (auto& d : p.importDlls) { im.t(1, r.path).t(2, d).i(3, 0); if (!im.run(c.err)) return false; ++c.rows["wa_imports"]; }
            for (auto& d : p.delayDlls) { im.t(1, r.path).t(2, d).i(3, 1); if (!im.run(c.err)) return false; ++c.rows["wa_imports"]; } }
        c.note("wa_files: %zu file(s) (%zu scanned)", R.rows.size(), R.scanned);
        if (o.services && R.haveSet) { if (!Services(c, R.set)) return false; c.note("wa_services: %zu", R.set.list.size()); }
        return true;
    }
    ServiceSet S; std::string e; if (!LoadServices(c.wr, o.systemHive, o.softwareHive, S, e)) { c.err = e; return false; }
    if (!Services(c, S)) return false; c.note("wa_services: %zu", S.list.size()); return true;
}

} // namespace wa
