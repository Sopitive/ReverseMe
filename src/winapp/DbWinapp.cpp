// winapp/DbWinapp.cpp -- BuildWinappDb: schema, orchestration, meta.
#include "winapp/DbWinappInt.h"
#include "sql/WinappSchema.h"
#include "sql/Schema.h"
#include <chrono>
#include <cstdarg>
#include <ctime>
#include <filesystem>

namespace wa {

void DbCtx::note(const char* fmt, ...) {
    if (o && o->quiet) return; char b[512]; va_list ap; va_start(ap, fmt); vsnprintf(b, sizeof b, fmt, ap); va_end(ap); fprintf(stderr, "[db] %s\n", b);
}

std::string AclText(const SdInfo& sd) {
    std::vector<std::string> v; for (auto& a : sd.dacl) v.push_back(a.type + " " + a.sid + (a.who.empty() ? "" : " " + a.who) + " " + a.rights); return Join(v, " | ");
}

int BuildWinappDb(const WinappDbOpts& o, std::string& err) {
    DbCtx c; c.o = &o; c.wr = FindWinRoot(o.winDir);
    if (!c.wr.ok()) { err = "not a Windows directory (no System32): " + o.winDir; return 3; }
    std::string tmp = o.out + "." + std::to_string((long)time(nullptr)) + ".tmp"; std::error_code ec; std::filesystem::remove(tmp, ec);
    auto t0 = std::chrono::steady_clock::now();
    if (!c.db.open(tmp, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, c.err)) { err = tmp + ": " + c.err; return 3; }
    std::string ddl = "PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; BEGIN;";
    for (auto& t : rmsql::kWinappTables) ddl += std::string(t.ddl) + ";";
    bool ok = c.exec(ddl);
    if (ok && (o.inventory || o.services)) ok = DbFiles(c);
    if (ok && o.com) ok = DbCom(c);
    if (ok && o.winmd) ok = DbWinmd(c);
    if (ok && o.appx) ok = DbAppx(c);
    if (ok && o.rpc) ok = DbRpc(c);
    if (ok) {
        std::map<std::string, std::string> m = { { "kind", "winapp" }, { "schema_version", std::to_string(rmsql::kSchemaVersion) }, { "win_dir", o.winDir }, { "control_set_note", "CurrentControlSet from SYSTEM\\Select" } };
        char tb[40]; time_t now = time(nullptr); strftime(tb, sizeof tb, "%Y-%m-%d %H:%M:%S UTC", gmtime(&now)); m["built_utc"] = tb;
        m["build_seconds"] = std::to_string(std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count()).substr(0, 6);
        for (auto& r : c.rows) m["rows_" + r.first] = std::to_string(r.second);
        rmsql::Stmt s; ok = s.prepare(c.db.get(), "INSERT INTO wa_meta VALUES(?,?)", c.err);
        for (auto& kv : m) if (ok) { s.t(1, kv.first).t(2, kv.second); ok = s.run(c.err); }
    }
    if (ok) ok = c.exec("CREATE INDEX wa_files_name ON wa_files(name); CREATE INDEX wa_imports_path ON wa_imports(path); CREATE INDEX wa_imports_dll ON wa_imports(dll); "
                        "CREATE INDEX wa_com_classes_clsid ON wa_com_classes(clsid); CREATE INDEX wa_com_classes_server ON wa_com_classes(server); CREATE INDEX wa_com_interfaces_iid ON wa_com_interfaces(iid); "
                        "CREATE INDEX wa_winrt_types_full ON wa_winrt_types(full_name); CREATE INDEX wa_winrt_members_type ON wa_winrt_members(type); CREATE INDEX wa_activation_class ON wa_activation(class); "
                        "CREATE INDEX wa_package_items_pkg ON wa_package_items(package); COMMIT;");
    c.db.close();
    if (!ok) { std::filesystem::remove(tmp, ec); err = c.err; return 4; }
    std::filesystem::remove(o.out, ec);
    (std::filesystem::rename)(tmp, o.out, ec);
    if (ec) { err = "cannot replace " + o.out + ": " + ec.message(); return 4; }
    return 0;
}

} // namespace wa
