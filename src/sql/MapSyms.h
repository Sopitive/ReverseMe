#pragma once
// sql/MapSyms.h -- the optional map_symbols table (link-map attribution): filled automatically from the sidecar that
// `names import-map --apply` leaves in the cache, or replaced from a map file by `db <m> --map FILE`.
// Included by SqlDb.h; FillMapSymbols is declared (forward) in Build.h and called by BuildDb.
#include "xex/MapImport.h"

namespace sqldb {

inline std::string MapSidecarPath(const std::string& sha) { return bincache::BinCacheDir(sha) + "/mapsyms_" + sha.substr(0, 16) + ".tsv"; }

inline bool InsertMapSymbols(rmsql::Db& db, const Target& T, const std::vector<rmmap::MapItem>& items, const std::string& src, size_t& n, std::string& err) {
    if (!ReplaceTable(db, "map_symbols", src, err)) return false;
    const rmnames::Provider& P = rmnames::For(T.modName, T.path, T.base);
    rmsql::Stmt s; if (!s.prepare(db.get(), "INSERT INTO map_symbols VALUES(?,?,?,?,?,?,?,?)", err)) return false;
    n = 0;
    for (auto& it : items) {
        std::string d = P.nameOf(it.rva);
        s.i(1, it.rva).t(2, it.name); if (d.empty() || d == it.name) s.n(3); else s.t(3, d);
        s.t(4, it.flags).t(5, it.obj).t(6, it.lib).i(7, it.size).t(8, it.section);
        if (!s.run(err)) return false; ++n;
    }
    return db.exec("CREATE INDEX IF NOT EXISTS map_symbols_rva ON map_symbols(rva)", err);
}

// called at the end of BuildDb on the new database (inside no transaction)
inline bool FillMapSymbols(rmsql::Db& db, const Target& T, std::string& err) {
    if (db.scalar("SELECT count(*) FROM sqlite_master WHERE name='map_symbols'") == "1" && db.scalar("SELECT count(*) FROM map_symbols") != "0") return true;   // carried over
    std::vector<rmmap::MapItem> items;
    if (!rmmap::LoadSidecar(MapSidecarPath(T.sha), items) || items.empty()) return true;
    size_t n = 0;
    return db.exec("BEGIN", err) && InsertMapSymbols(db, T, items, "names import-map", n, err) && db.exec("COMMIT", err);
}

// db <m> --map FILE
inline bool BuildMapSymbols(const Target& T, const std::string& mapFile, size_t& n, std::string& err) {
    rmmap::MapFile mf; if (!rmmap::ReadMapFile(mapFile, mf, err)) return false;
    std::vector<uint8_t> img; std::vector<ExSec> secs; if (!LoadPeImage(T.path, img, secs)) { err = "can't load " + T.path; return false; }
    std::vector<rmmap::PeSec> ps; for (auto& x : secs) ps.push_back({ x.name, x.va, (std::max)(x.vs, x.rs), (x.ch & 0x20000000u) != 0, x.vs });
    std::map<uint32_t, uint32_t> pd;
    { NativeAnalyze::Report rep; std::string e; if (NativeAnalyze::Analyze(T.path, rep, e)) for (auto& fe : rep.functions) pd[fe.beginRva] = fe.endRva > fe.beginRva ? fe.endRva - fe.beginRva : 0; }
    std::vector<rmmap::MapItem> items; rmmap::MapStats st; rmmap::BuildItems(mf, ps, pd, items, st);
    rmsql::Db db; if (!db.open(T.dbPath, SQLITE_OPEN_READWRITE, err) || !db.exec("BEGIN", err)) return false;
    return InsertMapSymbols(db, T, items, mapFile, n, err) && db.exec("COMMIT", err);
}

} // namespace sqldb
