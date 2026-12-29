// hermes/HbcDb.cpp -- BuildHermesDb: the standalone bundle database (tables in sql/HermesSchema.h).
#include "hermes/HbcRunInt.h"
#include "sql/HermesSchema.h"
#include "sql/Sqlite.h"
#include <chrono>
#include <ctime>
#include <filesystem>
#include <functional>
namespace hbc {

static bool Ins(rmsql::Db& db, const char* sql, std::string& err, const std::function<bool(rmsql::Stmt&)>& rows) {
    rmsql::Stmt s; if (!s.prepare(db.get(), sql, err)) return false;
    return rows(s);
}

int BuildHermesDb(const HermesDbOpts& o, std::string& err) {
    auto t0 = std::chrono::steady_clock::now(); Bundle b; if (!b.Load(o.bundle, err)) return 3;
    Index ix; ix.Build(b); std::vector<UrlEnt> urls = ExtractUrls(b, ix);
    std::string tmp = o.out + "." + std::to_string((long)time(nullptr)) + ".tmp"; std::error_code ec; std::filesystem::remove(tmp, ec);
    rmsql::Db db; if (!db.open(tmp, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, err)) { err = tmp + ": " + err; return 3; }
    std::string ddl = "PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; BEGIN;"; for (auto& t : rmsql::kHermesTables) ddl += std::string(t.ddl) + ";";
    bool ok = db.exec(ddl, err); std::map<std::string, size_t> rows;
    ok = ok && Ins(db, "INSERT INTO hermes_strings VALUES(?,?,?,?,?,?,?)", err, [&](rmsql::Stmt& s) {
        for (uint32_t i = 0; i < b.strs.size(); ++i) { const StrEntry& e = b.strs[i]; s.i(1, i).t(2, e.ident ? "identifier" : "string").i(3, e.utf16).i(4, e.len).i(5, e.off); if (e.ident) s.i(6, e.hash); else s.n(6); s.t(7, b.Str(i));
            if (!s.run(err)) return false;
            ++rows["hermes_strings"]; } return true; });
    ok = ok && Ins(db, "INSERT INTO hermes_funcs VALUES(?,?,?,?,?,?,?,?,?,?)", err, [&](rmsql::Stmt& s) {
        for (const Func& f : b.funcs) { int m = ix.modOf[f.id]; std::string fl = f.strict() ? "strict" : ""; if (f.hasHandler()) fl += (fl.empty() ? "" : ",") + std::string("try"); if (f.overflowed) fl += (fl.empty() ? "" : ",") + std::string("large");
            s.i(1, f.id).tn(2, b.Str(f.nameId)).i(3, f.offset).i(4, f.size).i(5, f.paramCount).i(6, f.frameSize).i(7, f.envSize).tn(8, fl);
            if (m >= 0) s.i(9, ix.mods[m].id); else s.n(9); if (ix.parent[f.id] != Index::kNone) s.i(10, ix.parent[f.id]); else s.n(10);
            if (!s.run(err)) return false;
            ++rows["hermes_funcs"]; } return true; });
    ok = ok && Ins(db, "INSERT INTO hermes_xrefs VALUES(?,?)", err, [&](rmsql::Stmt& s) {
        for (uint64_t k : ix.strRefs) { s.i(1, (int64_t)(k >> 32)).i(2, (int64_t)(k & 0xFFFFFFFFu)); if (!s.run(err)) return false;
            ++rows["hermes_xrefs"]; } return true; });
    ok = ok && Ins(db, "INSERT INTO hermes_modules VALUES(?,?,?,?,?,?,?)", err, [&](rmsql::Stmt& s) {
        for (size_t i = 0; i < ix.mods.size(); ++i) { const Module& m = ix.mods[i]; std::string d; for (uint32_t x : m.deps) d += (d.empty() ? "" : ",") + std::to_string(x);
            s.i(1, m.id).i(2, m.fn).i(3, b.funcs[m.fn].size).i(4, ix.modFuncCount[i]).tn(5, m.hint).t(6, d).i(7, m.depsComplete); if (!s.run(err)) return false;
            ++rows["hermes_modules"]; } return true; });
    ok = ok && Ins(db, "INSERT INTO hermes_deps VALUES(?,?,?)", err, [&](rmsql::Stmt& s) {
        for (const Module& m : ix.mods) for (size_t k = 0; k < m.deps.size(); ++k) { s.i(1, m.id).i(2, (int64_t)k).i(3, m.deps[k]); if (!s.run(err)) return false;
            ++rows["hermes_deps"]; } return true; });
    ok = ok && Ins(db, "INSERT INTO hermes_urls VALUES(?,?,?,?)", err, [&](rmsql::Stmt& s) {
        for (const UrlEnt& u : urls) { s.i(1, u.strId).t(2, u.kind).t(3, u.host).t(4, u.text); if (!s.run(err)) return false;
            ++rows["hermes_urls"]; } return true; });
    if (ok) {
        std::map<std::string, std::string> m = { { "kind", "hermes" }, { "bundle", o.bundle }, { "version", std::to_string(b.h.version) }, { "size", std::to_string(b.size) },
            { "functions", std::to_string(b.funcs.size()) }, { "strings", std::to_string(b.strs.size()) }, { "modules", std::to_string(ix.mods.size()) } };
        char tb[40]; time_t now = time(nullptr); strftime(tb, sizeof tb, "%Y-%m-%d %H:%M:%S UTC", gmtime(&now)); m["built_utc"] = tb;
        m["build_seconds"] = std::to_string(std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count()).substr(0, 6);
        for (auto& r : rows) m["rows_" + r.first] = std::to_string(r.second);
        ok = Ins(db, "INSERT INTO hermes_meta VALUES(?,?)", err, [&](rmsql::Stmt& s) { for (auto& kv : m) { s.t(1, kv.first).t(2, kv.second); if (!s.run(err)) return false; } return true; });
    }
    ok = ok && db.exec("CREATE INDEX hermes_strings_text ON hermes_strings(text); CREATE INDEX hermes_xrefs_s ON hermes_xrefs(string_id); CREATE INDEX hermes_xrefs_f ON hermes_xrefs(func_id); "
                       "CREATE INDEX hermes_funcs_mod ON hermes_funcs(module_id); CREATE INDEX hermes_funcs_name ON hermes_funcs(name); CREATE INDEX hermes_deps_dep ON hermes_deps(dep_id); COMMIT;", err);
    db.close();
    if (!ok) { std::filesystem::remove(tmp, ec); return 4; }
    std::filesystem::remove(o.out, ec);
    (std::filesystem::rename)(tmp, o.out, ec);
    if (ec) { err = "cannot replace " + o.out + ": " + ec.message(); return 4; }
    return 0;
}

} // namespace hbc
