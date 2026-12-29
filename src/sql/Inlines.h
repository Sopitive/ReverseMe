#pragma once
// sql/Inlines.h -- the optional inline_sites table of `reverseme db` (db <m> --inlines): the module scan of
// src/dc/Inline.* (docs/DECOMPILER.md, "Inlined functions"). Included by SqlDb.h after Build.h.
#include "dc/Bridge.h"

namespace sqldb {

inline bool BuildInlines(const Target& T, size_t& nRows, std::string& err) {
    nbridge::Target nt;
    if (!nbridge::Open(T.modName, "", nt, false)) { err = "cannot open " + T.modName; return false; }
    std::vector<std::pair<uint32_t, uint32_t>> fns;
    for (auto& f : nt.fns) fns.push_back({ f.first, f.second });
    std::sort(fns.begin(), fns.end());
    dc::InlineOptions o; dc::InlineScan S;
    if (!dcbridge::ScanInlines(T.path, fns, o, S, err)) return false;
    const rmnames::Provider& P = rmnames::For(T.modName, T.path, T.base);
    rmsql::Db db; if (!db.open(T.dbPath, SQLITE_OPEN_READWRITE, err)) return false;
    if (!db.exec("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; BEGIN", err)) return false;
    if (!ReplaceTable(db, "inline_sites", "db --inlines", err)) return false;
    rmsql::Stmt s;
    if (!s.prepare(db.get(), "INSERT INTO inline_sites VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", err)) return false;
    nRows = 0;
    for (auto& x : S.sites) {
        auto e = P.find(x.tmpl);
        s.i(1, x.func).i(2, x.start).i(3, x.end).t(4, x.kind == 'c' ? "repeated" : "function").i(5, x.tmpl);
        if (x.kind == 'c') s.i(6, x.tstart); else s.n(6);
        if (e && !e->name.empty()) s.t(7, e->name); else s.n(7);
        s.i(8, x.conf()).i(9, x.tmplLen).i(10, x.matched).i(11, x.skipped).i(12, x.exact).i(13, x.evMatched).i(14, x.evTotal).i(15, x.calls)
         .i(16, x.fuzzy ? 1 : 0).i(17, x.col.ok ? 1 : 0).t(18, x.bindings).i(19, x.tcallers);
        if (!s.run(err)) return false;
        ++nRows;
    }
    if (!db.exec("CREATE INDEX inline_sites_func ON inline_sites(func)", err) || !db.exec("CREATE INDEX inline_sites_template ON inline_sites(template)", err)) return false;
    return db.exec("COMMIT", err);
}

} // namespace sqldb
