#pragma once
// sql/Driver.h -- the optional drv_* tables of `reverseme db` (db <m> --driver): dispatch table, IOCTLs and registered callbacks of
// a kernel-mode driver (docs/release/DRIVER.md). Included by SqlDb.h after Build.h.
#include "driver/Analyze.h"
#include "driver/Out.h"

namespace sqldb {

inline std::string RvaList(const std::vector<uint32_t>& v) { std::string s; char b[16]; for (size_t i = 0; i < v.size(); ++i) { snprintf(b, sizeof b, "%s%u", i ? "," : "", v[i]); s += b; } return s; }

inline bool BuildDriver(const Target& T, size_t& nRows, std::string& err) {
    drv::Report R; if (!drv::Analyze(T.path, R, err)) return false;
    rmsql::Db db; if (!db.open(T.dbPath, SQLITE_OPEN_READWRITE, err) || !db.exec("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; BEGIN", err)) return false;
    for (const char* t : { "drv_dispatch", "drv_ioctls", "drv_callbacks" }) if (!ReplaceTable(db, t, "db --driver", err)) return false;
    rmsql::Stmt sd, si, sc, sm;
    if (!sd.prepare(db.get(), "INSERT INTO drv_dispatch VALUES(?,?,?,?,?)", err) || !si.prepare(db.get(), "INSERT INTO drv_ioctls VALUES(?,?,?,?,?,?,?,?,?,?,?)", err) ||
        !sc.prepare(db.get(), "INSERT INTO drv_callbacks VALUES(?,?,?,?,?,?)", err) || !sm.prepare(db.get(), "INSERT OR REPLACE INTO meta VALUES(?,?)", err)) return false;
    nRows = 0;
    for (auto& d : R.dispatch) { sd.i(1, d.mj).t(2, d.mjName).i(3, d.handler).i(4, d.insn).i(5, d.fn); if (!sd.run(err)) return false; ++nRows; }
    for (auto& s : R.slots) { sd.i(1, -1).t(2, s.field).i(3, s.handler).i(4, s.insn).i(5, s.fn); if (!sd.run(err)) return false; ++nRows; }
    for (auto& t : R.ioctls) { std::string im; for (size_t k = 0; k < t.imports.size(); ++k) im += (k ? "," : "") + t.imports[k];
        si.i(1, t.code).i(2, t.deviceType).i(3, t.function).i(4, t.method).i(5, t.access).t(6, drv::CtlCodeText(t.code)).i(7, t.handler).i(8, t.fn).t(9, t.source).t(10, RvaList(t.callees)).t(11, im);
        if (!si.run(err)) return false; ++nRows; }
    for (auto& k : R.callbacks) { sc.t(1, k.api).t(2, k.role); if (k.site) sc.i(3, k.site); else sc.n(3); sc.i(4, k.fn); if (k.target) sc.i(5, k.target); else sc.n(5); sc.i(6, k.candidate ? 0 : 1); if (!sc.run(err)) return false; ++nRows; }
    sm.t(1, "driver_kind").t(2, R.primaryKind); if (!sm.run(err)) return false;
    return db.exec("COMMIT", err);
}

} // namespace sqldb
