#pragma once
// sql/Etw.h -- the optional etw_* tables of `reverseme db` (db <m> --etw): ETW provider manifests and TraceLogging metadata of the
// module with the functions that register providers and emit events (docs/release/ETW.md). Included by SqlDb.h after Build.h.
#include "etw/Load.h"
#include "etw/Wevt.h"
#include "etw/Out.h"

namespace sqldb {

inline bool BuildEtw(const Target& T, size_t& nRows, std::string& err) {
    etw::ModuleEtw m;
    if (!etw::LoadManifests(T.path, "", m, err)) return false;
    { std::string e2; etw::LoadTraceLogging(T.path, true, m, e2); }
    { std::string e3; etw::LinkManifestSites(T.path, m, e3); }
    rmsql::Db db; if (!db.open(T.dbPath, SQLITE_OPEN_READWRITE, err) || !db.exec("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; BEGIN", err)) return false;
    for (const char* t : { "etw_providers", "etw_events", "etw_fields", "etw_sites" }) if (!ReplaceTable(db, t, "db --etw", err)) return false;
    rmsql::Stmt sp, se, sf, ss;
    if (!sp.prepare(db.get(), "INSERT INTO etw_providers VALUES(?,?,?,?,?,?,?,?)", err) || !se.prepare(db.get(), "INSERT INTO etw_events VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", err) ||
        !sf.prepare(db.get(), "INSERT INTO etw_fields VALUES(?,?,?,?,?,?,?,?,?,?)", err) || !ss.prepare(db.get(), "INSERT INTO etw_sites VALUES(?,?,?,?,?,?)", err)) return false;
    nRows = 0; int64_t pid = 0, eid = 0;
    std::vector<int64_t> mpid;                                                          // manifest provider index -> pid
    std::vector<std::vector<int64_t>> meid;                                             // manifest provider, event -> eid
    for (size_t pi = 0; pi < m.providers.size(); ++pi) { const etw::Provider& p = m.providers[pi]; mpid.push_back(++pid); meid.emplace_back();
        sp.i(1, pid).t(2, "manifest").t(3, p.guid).t(4, p.name).n(5).t(6, p.source).i(7, (long long)p.events.size()).n(8); if (!sp.run(err)) return false; ++nRows;
        for (size_t ei = 0; ei < p.events.size(); ++ei) { const etw::Event& e = p.events[ei]; const etw::Template* t = p.tmplAt(e.tmplOff); meid[pi].push_back(++eid);
            se.i(1, eid).i(2, pid).t(3, "manifest").i(4, e.id).i(5, e.version).n(6).i(7, e.level).t(8, e.levelName).i(9, e.channel).t(10, e.channelName).i(11, e.opcode).t(12, e.opcodeName)
              .i(13, e.task).t(14, e.taskName).t(15, etw::Hex(e.keywords)).t(16, e.message); if (t) se.t(17, t->guid); else se.n(17); se.n(18); if (!se.run(err)) return false; ++nRows;
            if (t) for (size_t k = 0; k < t->fields.size(); ++k) { const etw::Field& f = t->fields[k];
                sf.i(1, eid).i(2, (long long)k).t(3, f.name).t(4, etw::InTypeName(f.inType)).t(5, etw::OutTypeName(f.outType)); if (f.mapName.empty()) sf.n(6); else sf.t(6, f.mapName);
                sf.i(7, f.flags).i(8, f.count).i(9, f.length).t(10, etw::FieldFlagsText(*t, f)); if (!sf.run(err)) return false; ++nRows; } } }
    for (auto& s : m.msites) { ss.i(1, meid[s.provider][s.event]).i(2, mpid[s.provider]).t(3, "emit").i(4, s.fn).i(5, s.insn).i(6, s.callsWrite ? 1 : 0); if (!ss.run(err)) return false; ++nRows; }
    for (auto& r : m.mregs) { ss.n(1).i(2, mpid[r.provider]).t(3, "register").i(4, r.fn).n(5).i(6, 1); if (!ss.run(err)) return false; ++nRows; }
    std::vector<int64_t> tpid;
    for (auto& p : m.tl.providers) { tpid.push_back(++pid);
        size_t ne = 0, myIdx = (size_t)(&p - &m.tl.providers[0]); for (auto& e : m.tl.events) if (e.provider == (int)myIdx) ++ne;
        sp.i(1, pid).t(2, "tracelogging").t(3, p.guid).t(4, p.name); if (p.group.empty()) sp.n(5); else sp.t(5, p.group); sp.t(6, m.module).i(7, (long long)ne).i(8, p.rva); if (!sp.run(err)) return false; ++nRows; }
    std::vector<int64_t> teid;
    for (auto& e : m.tl.events) { teid.push_back(++eid); int64_t pp = e.provider >= 0 ? tpid[e.provider] : 0;
        se.i(1, eid); if (pp) se.i(2, pp); else se.n(2); se.t(3, "tracelogging").n(4).n(5).t(6, e.name).i(7, e.level).n(8).i(9, e.channel).n(10).i(11, e.opcode).n(12).n(13).n(14).t(15, etw::Hex(e.keyword)).n(16).n(17).i(18, e.rva);
        if (!se.run(err)) return false; ++nRows;
        for (size_t k = 0; k < e.fields.size(); ++k) { const etw::TlField& f = e.fields[k];
            sf.i(1, eid).i(2, (long long)k).t(3, f.name).t(4, etw::TlInName(f.inType)); if (f.hasOut) sf.t(5, etw::TlOutName(f.outType)); else sf.n(5); sf.n(6).i(7, f.inType).i(8, f.count).n(9);
            if ((f.inType & 96) == 32) sf.t(10, "[" + std::to_string(f.count) + "]"); else sf.n(10); if (!sf.run(err)) return false; ++nRows; }
        for (auto& s : e.sites) { ss.i(1, eid); if (pp) ss.i(2, pp); else ss.n(2); ss.t(3, "emit").i(4, s.fn).i(5, s.insn).i(6, s.callsWrite ? 1 : 0); if (!ss.run(err)) return false; ++nRows; } }
    for (size_t i = 0; i < m.tl.providers.size(); ++i) for (uint32_t r : m.tl.providers[i].registerFns) { ss.n(1).i(2, tpid[i]).t(3, "register").i(4, r).n(5).i(6, 1); if (!ss.run(err)) return false; ++nRows; }
    if (!db.exec("CREATE INDEX etw_events_pid ON etw_events(pid)", err) || !db.exec("CREATE INDEX etw_fields_eid ON etw_fields(eid)", err) || !db.exec("CREATE INDEX etw_sites_func ON etw_sites(func)", err)) return false;
    return db.exec("COMMIT", err);
}

} // namespace sqldb
