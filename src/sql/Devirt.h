#pragma once
// sql/Devirt.h -- the optional vcall_sites table of `reverseme db` (db <m> --devirt): every indirect call site with the
// resolution status src/dc/Devirt.cpp reached (docs/release/DEVIRT.md). Included by SqlDb.h after Build.h.
#include "dc/Bridge.h"

namespace sqldb {

inline bool BuildVcallSites(const Target& T, int level, size_t& nRows, std::string& err) {
    nbridge::Target nt;
    if (!nbridge::Open(T.modName, "", nt, false)) { err = "cannot open " + T.modName; return false; }
    std::vector<uint32_t> fns;
    for (auto& f : nt.fns) fns.push_back(f.first);
    std::sort(fns.begin(), fns.end()); fns.erase(std::unique(fns.begin(), fns.end()), fns.end());
    std::vector<dcbridge::VCallRow> rows;
    if (!dcbridge::VirtualCalls(T.path, fns, rows, err, 0, level, &fns, false)) return false;
    const rmnames::Provider& P = rmnames::For(T.modName, T.path, T.base);
    rmsql::Db db; if (!db.open(T.dbPath, SQLITE_OPEN_READWRITE, err)) return false;
    if (!db.exec("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; BEGIN", err)) return false;
    if (!ReplaceTable(db, "vcall_sites", level >= 2 ? "db --devirt (closed world)" : "db --devirt --devirt-local", err)) return false;
    rmsql::Stmt s;
    if (!s.prepare(db.get(), "INSERT INTO vcall_sites VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", err)) return false;
    nRows = 0;
    for (auto& r : rows) {
        std::string cands;
        for (size_t i = 0; i < r.cands.size(); ++i) { char b[16]; snprintf(b, sizeof b, "%s%u", i ? "," : "", r.cands[i]); cands += b; }
        s.i(1, (int64_t)r.ip).i(2, r.func);
        if (r.slot >= 0) s.i(3, r.slot); else s.n(3);
        s.t(4, dcbridge::VStatusName(r.status)).t(5, dcbridge::VHowName(r.how)).t(6, dcbridge::VOriginName(r.origin));
        if (!r.cls.empty()) s.t(7, r.cls); else s.n(7);
        if (r.vt) s.i(8, r.vt); else s.n(8);
        if (r.target) s.i(9, r.target); else s.n(9);
        s.i(10, (int64_t)r.cands.size()).i(11, r.rewritten ? 1 : 0).i(12, r.guard ? 1 : 0);
        if (!r.why.empty()) s.t(13, r.why); else s.n(13);
        if (!cands.empty()) s.t(14, cands); else s.n(14);
        auto e = r.target ? P.find(r.target) : nullptr;
        if (e && !e->name.empty()) s.t(15, e->name); else s.n(15);
        if (!s.run(err)) return false;
        ++nRows;
    }
    if (!db.exec("CREATE INDEX vcall_sites_func ON vcall_sites(func)", err) || !db.exec("CREATE INDEX vcall_sites_target ON vcall_sites(target)", err)) return false;
    return db.exec("COMMIT", err);
}

} // namespace sqldb
