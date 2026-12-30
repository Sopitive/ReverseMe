#pragma once
// sql/Query.h -- `reverseme sql <module> "<query>"` and `reverseme db <module>` (docs/SQL.md).
//
// The database is opened READ-ONLY (SQLITE_OPEN_READONLY) with an authorizer that refuses
// ATTACH/DETACH (which is also what VACUUM INTO needs), so a query cannot write the
// database or any other file. --attach loads a CSV into a TEMP table (in memory) first.
// Address columns (Schema.h IsAddressColumn) print as 0x hex; --raw prints plain integers.
//
// Included by Cli.cpp through sql/SqlDb.h, after Build.h.
#include <chrono>
#include <cmath>
#include <iostream>

#include "sql/Winapp.h"
#include "sql/Hermes.h"

namespace sqlq {

// ---- CSV -> TEMP table ------------------------------------------------------------------------
// RFC 4180: quoted fields, "" escapes, newlines inside quotes. Tab-separated when the header
// line has a tab and no comma.
inline bool ReadCsv(const std::string& path, std::vector<std::vector<std::string>>& rows, std::string& err) {
    std::ifstream f(path, std::ios::binary); if (!f) { err = "cannot read " + path; return false; }
    std::stringstream ss; ss << f.rdbuf(); std::string t = ss.str();
    if (t.size() >= 3 && (uint8_t)t[0] == 0xEF && (uint8_t)t[1] == 0xBB && (uint8_t)t[2] == 0xBF) t.erase(0, 3);   // UTF-8 BOM
    size_t nl = t.find('\n'); std::string first = t.substr(0, nl);
    char sep = (first.find('\t') != std::string::npos && first.find(',') == std::string::npos) ? '\t' : ',';
    std::vector<std::string> row; std::string cell; bool q = false, any = false;
    for (size_t i = 0; i <= t.size(); ++i) {
        char c = i < t.size() ? t[i] : '\n';
        if (q) {
            if (c == '"') { if (i + 1 < t.size() && t[i + 1] == '"') { cell += '"'; ++i; } else q = false; }
            else cell += c;
            continue;
        }
        if (c == '"') { q = true; any = true; continue; }
        if (c == sep) { row.push_back(cell); cell.clear(); any = true; continue; }
        if (c == '\r') continue;
        if (c == '\n') {
            if (any || !cell.empty()) { row.push_back(cell); rows.push_back(row); }
            row.clear(); cell.clear(); any = false; continue;
        }
        cell += c; any = true;
    }
    if (rows.empty()) { err = path + ": empty"; return false; }
    return true;
}

inline bool IsHexTok(const std::string& v) {
    if (v.size() < 3 || v[0] != '0' || (v[1] != 'x' && v[1] != 'X')) return false;
    for (size_t i = 2; i < v.size(); ++i) if (!isxdigit((unsigned char)v[i])) return false;
    return v.size() <= 18;
}
inline bool IsIntTok(const std::string& v) {
    size_t i = (!v.empty() && v[0] == '-') ? 1 : 0; if (i >= v.size() || v.size() > 19) return false;
    for (; i < v.size(); ++i) if (!isdigit((unsigned char)v[i])) return false;
    return true;
}
inline bool IsRealTok(const std::string& v) {
    if (v.empty()) return false; char* e = nullptr; strtod(v.c_str(), &e); return e && *e == 0;
}
inline std::string Ident(std::string s) {
    for (auto& c : s) if (!isalnum((unsigned char)c) && c != '_') c = '_';
    if (s.empty() || isdigit((unsigned char)s[0])) s = "c_" + s;
    return s;
}

// Load file as TEMP table `name`. A column whose every non-empty value is 0x-hex becomes
// INTEGER (the original text stays in <col>_text); all-decimal -> INTEGER; numeric -> REAL;
// anything else TEXT. Empty cells are NULL. `info` says what was done, for stderr.
inline bool AttachCsv(rmsql::Db& db, const std::string& name, const std::string& path, std::string& info, std::string& err) {
    std::vector<std::vector<std::string>> rows;
    if (!ReadCsv(path, rows, err)) return false;
    std::vector<std::string> hdr = rows[0];
    size_t nc = hdr.size();
    enum K { HEX, INT, REAL, TEXT };
    std::vector<int> kind(nc, HEX); std::vector<bool> seen(nc, false);
    for (size_t r = 1; r < rows.size(); ++r) for (size_t c = 0; c < nc && c < rows[r].size(); ++c) {
        const std::string& v = rows[r][c]; if (v.empty()) continue; seen[c] = true;
        int k = IsHexTok(v) ? HEX : IsIntTok(v) ? INT : IsRealTok(v) ? REAL : TEXT;
        if (kind[c] == HEX && k != HEX) kind[c] = (k == INT) ? INT : k;
        else if (kind[c] == INT && k != INT) kind[c] = (k == REAL) ? REAL : TEXT;
        else if (kind[c] == REAL && k == TEXT) kind[c] = TEXT;
    }
    std::string ddl = "CREATE TEMP TABLE \"" + name + "\"(", ins = "INSERT INTO \"" + name + "\" VALUES(";
    std::vector<std::string> cols; int nparam = 0;
    for (size_t c = 0; c < nc; ++c) {
        if (!seen[c]) kind[c] = TEXT;
        std::string id = Ident(hdr[c]); for (auto& x : cols) if (x == id) id += "_" + std::to_string(c);
        cols.push_back(id);
        ddl += (c ? ", \"" : "\"") + id + "\" " + (kind[c] == TEXT ? "TEXT" : kind[c] == REAL ? "REAL" : "INTEGER");
        ins += (nparam++ ? ",?" : "?");
        if (kind[c] == HEX) { ddl += ", \"" + id + "_text\" TEXT"; ins += ",?"; ++nparam; }
        info += (c ? ", " : "") + id + (kind[c] == HEX ? " (hex -> integer; text in " + id + "_text)" : kind[c] == INT ? " (integer)" : kind[c] == REAL ? " (real)" : "");
    }
    if (!db.exec(ddl + ")", err)) return false;
    rmsql::Stmt s; if (!s.prepare(db.get(), ins + ")", err)) return false;
    db.exec("BEGIN", err);
    for (size_t r = 1; r < rows.size(); ++r) {
        int p = 1;
        for (size_t c = 0; c < nc; ++c) {
            std::string v = c < rows[r].size() ? rows[r][c] : std::string();
            if (v.empty()) s.n(p++);
            else if (kind[c] == HEX) s.i(p++, (int64_t)strtoull(v.c_str() + 2, nullptr, 16));
            else if (kind[c] == INT) s.i(p++, strtoll(v.c_str(), nullptr, 10));
            else if (kind[c] == REAL) s.d(p++, strtod(v.c_str(), nullptr));
            else s.t(p++, v);
            if (kind[c] == HEX) { if (v.empty()) s.n(p++); else s.t(p++, v); }
        }
        if (!s.run(err)) return false;
    }
    db.exec("COMMIT", err);
    info = std::to_string(rows.size() - 1) + " row(s); " + info;
    return true;
}

// ---- functions every query can use ------------------------------------------------------------
//   tohex(x)    '0x1A2B';  fromhex('0x1a2b') -> 6699 (also takes plain hex);
//   rva(x)      an RVA from an RVA, a VA, a '0x..' string or a sub_<VA> name (NULL otherwise)
inline void FnToHex(sqlite3_context* c, int, sqlite3_value** v) {
    if (sqlite3_value_type(v[0]) == SQLITE_NULL) { sqlite3_result_null(c); return; }
    char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)sqlite3_value_int64(v[0]));
    sqlite3_result_text(c, b, -1, SQLITE_TRANSIENT);
}
inline bool ParseAddr(sqlite3_value* v, uint64_t& out) {
    if (sqlite3_value_type(v) == SQLITE_INTEGER) { out = (uint64_t)sqlite3_value_int64(v); return true; }
    const char* t = (const char*)sqlite3_value_text(v); if (!t) return false;
    std::string s = t; for (const char* pre : { "sub_", "SUB_", "FUN_", "fn_", "loc_", "dword_", "qword_", "unk_", "g_" })
        if (s.rfind(pre, 0) == 0) { s = s.substr(strlen(pre)); break; }
    if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s = s.substr(2);
    if (s.empty() || s.size() > 16) return false;
    for (char ch : s) if (!isxdigit((unsigned char)ch)) return false;
    out = strtoull(s.c_str(), nullptr, 16); return true;
}
inline void FnFromHex(sqlite3_context* c, int, sqlite3_value** v) {
    uint64_t a = 0; if (ParseAddr(v[0], a)) sqlite3_result_int64(c, (int64_t)a); else sqlite3_result_null(c);
}
inline void FnRva(sqlite3_context* c, int, sqlite3_value** v) {
    uint64_t base = *(const uint64_t*)sqlite3_user_data(c), a = 0;
    if (!ParseAddr(v[0], a)) { sqlite3_result_null(c); return; }
    sqlite3_result_int64(c, (int64_t)(base && a >= base ? a - base : a));
}

// ATTACH/DETACH (and VACUUM INTO, which attaches) could create files: refused.
inline int Authorizer(void*, int code, const char*, const char*, const char*, const char*) {
    return (code == SQLITE_ATTACH || code == SQLITE_DETACH) ? SQLITE_DENY : SQLITE_OK;
}

// The code index (`reverseme code index`, code/CodeSchema.h) as schema `code`, read-only, plus TEMP views
// code_files / code_lines / code_symbols / code_refs and fn_text (this module's decompiled functions).
// The FTS tables stay reachable as code.code_fts / code.fn_fts (MATCH needs the table itself).
inline void AttachCodeDb(rmsql::Db& db, const std::string& codeDb, const std::string& sha) {
    struct stat st{}; if (codeDb.empty() || ::stat(codeDb.c_str(), &st) != 0) return;
    std::string uri = "file:";
    for (char c : codeDb) { if (c == '%' || c == '?' || c == '#') { char b[8]; snprintf(b, sizeof b, "%%%02X", (unsigned char)c); uri += b; } else uri += c; }
    std::string err; rmsql::Stmt a;
    if (!a.prepare(db.get(), "ATTACH ?1 AS code", err)) return;
    a.t(1, uri + "?mode=ro");
    if (a.step() != SQLITE_DONE) { fprintf(stderr, "[sql] note: code index %s not attached: %s\n", codeDb.c_str(), sqlite3_errmsg(db.get())); return; }
    db.exec("CREATE TEMP VIEW code_files AS SELECT * FROM code.code_files; CREATE TEMP VIEW code_lines AS SELECT * FROM code.code_lines; "
            "CREATE TEMP VIEW code_symbols AS SELECT * FROM code.code_symbols; CREATE TEMP VIEW code_refs AS SELECT * FROM code.code_refs; "
            "CREATE TEMP VIEW fn_text AS SELECT id, module, rva, name, bytes, lines, text FROM code.fn_text WHERE sha = '" + sha + "'", err);
}

inline bool OpenReadOnly(rmsql::Db& db, const std::string& path, const uint64_t* base, std::string& err,
                         const std::string& codeDb = std::string(), const std::string& sha = std::string()) {
    if (!db.open(path, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, err)) return false;
    db.exec("PRAGMA temp_store=MEMORY", err);
    sqlite3_create_function(db.get(), "tohex", 1, SQLITE_UTF8 | SQLITE_DETERMINISTIC, nullptr, FnToHex, nullptr, nullptr);
    sqlite3_create_function(db.get(), "fromhex", 1, SQLITE_UTF8 | SQLITE_DETERMINISTIC, nullptr, FnFromHex, nullptr, nullptr);
    sqlite3_create_function(db.get(), "rva", 1, SQLITE_UTF8 | SQLITE_DETERMINISTIC, (void*)base, FnRva, nullptr, nullptr);
    AttachCodeDb(db, codeDb, sha);
    sqlite3_set_authorizer(db.get(), Authorizer, nullptr);
    return true;
}

// ---- output ------------------------------------------------------------------------------------
enum class Fmt { Table, Json, Csv };
struct OutOpts { Fmt fmt = Fmt::Table; long limit = -1; bool raw = false; };   // limit -1 = the default

inline std::string Cell(sqlite3_stmt* st, int c, bool addr, bool raw, bool& numeric) {
    int t = sqlite3_column_type(st, c);
    numeric = (t == SQLITE_INTEGER || t == SQLITE_FLOAT);
    if (t == SQLITE_NULL) return std::string();
    if (t == SQLITE_INTEGER && addr && !raw && sqlite3_column_int64(st, c) >= 0) {
        char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)sqlite3_column_int64(st, c)); numeric = false; return b; }
    if (t == SQLITE_FLOAT) { char b[40]; snprintf(b, sizeof b, "%.6g", sqlite3_column_double(st, c)); return b; }
    const unsigned char* p = sqlite3_column_text(st, c);
    return p ? std::string((const char*)p, (size_t)sqlite3_column_bytes(st, c)) : std::string();
}
inline std::string CsvQuote(const std::string& s) {
    if (s.find_first_of(",\"\n\r") == std::string::npos) return s;
    std::string o = "\""; for (char c : s) { if (c == '"') o += '"'; o += c; } return o + "\"";
}
inline std::string JsonVal(sqlite3_stmt* st, int c, bool addr, bool raw) {
    int t = sqlite3_column_type(st, c);
    if (t == SQLITE_NULL) return "null";
    bool num; std::string v = Cell(st, c, addr, raw, num);
    if (t == SQLITE_INTEGER && (raw || !addr || sqlite3_column_int64(st, c) < 0)) return v;
    if (t == SQLITE_FLOAT) { double d = sqlite3_column_double(st, c); return std::isfinite(d) ? v : "null"; }
    return "\"" + JsonEsc(v) + "\"";
}

// Step one prepared statement and print its rows. JSON goes to `json` (one array per
// statement, the caller prints the document); table/CSV print directly.
inline bool Emit(sqlite3_stmt* st, const OutOpts& o, std::vector<std::string>& json, bool& first, std::string& err) {
    const int nc = sqlite3_column_count(st);
    const auto tStart = std::chrono::steady_clock::now();
    auto secs = [&] { return std::chrono::duration<double>(std::chrono::steady_clock::now() - tStart).count(); };
    std::vector<std::string> name(nc); std::vector<bool> addr(nc);
    for (int c = 0; c < nc; ++c) { name[c] = sqlite3_column_name(st, c); addr[c] = rmsql::IsAddressColumn(name[c]); }
    const long cap = o.limit >= 0 ? o.limit : (o.fmt == Fmt::Table ? 200 : 0);
    std::vector<std::vector<std::string>> rows; std::vector<std::vector<bool>> isNum;
    std::string js = "["; long n = 0; int rc;
    if (nc && o.fmt == Fmt::Csv) { if (!first) printf("\n");
        for (int c = 0; c < nc; ++c) printf("%s%s", c ? "," : "", CsvQuote(name[c]).c_str()); printf("\n"); }
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        ++n; if (cap && n > cap) continue;
        if (o.fmt == Fmt::Json) {
            js += (n > 1 ? ",{" : "{");
            for (int c = 0; c < nc; ++c) js += (c ? ",\"" : "\"") + JsonEsc(name[c]) + "\":" + JsonVal(st, c, addr[c], o.raw);
            js += "}"; continue;
        }
        std::vector<std::string> r(nc); std::vector<bool> num(nc);
        for (int c = 0; c < nc; ++c) { bool nm = false; r[c] = Cell(st, c, addr[c], o.raw, nm); num[c] = nm; }
        if (o.fmt == Fmt::Csv) { for (int c = 0; c < nc; ++c) printf("%s%s", c ? "," : "", CsvQuote(r[c]).c_str()); printf("\n"); continue; }
        rows.push_back(std::move(r)); isNum.push_back(std::move(num));
    }
    if (rc != SQLITE_DONE) { err = sqlite3_errmsg(sqlite3_db_handle(st)); return false; }
    if (!nc) return true;                              // a statement with no result columns
    // the count and time go to stderr (`// 5 row(s) in 0.12 s`): stdout stays the data
    auto footer = [&] {
        if (cap && n > cap) fprintf(stderr, "// %ld row(s), first %ld shown (--limit N, --limit 0 for all) in %.2f s\n", n, cap, secs());
        else fprintf(stderr, "// %ld row(s) in %.2f s\n", n, secs()); };
    if (o.fmt == Fmt::Json) { json.push_back(js + "]"); first = false; footer(); return true; }
    if (o.fmt == Fmt::Csv) { first = false; footer(); return true; }
    // aligned table: cells cut at 100 chars, newlines shown as \n, numbers right-aligned
    std::vector<size_t> w(nc);
    for (auto& r : rows) for (int c = 0; c < nc; ++c) {
        std::string& v = r[c]; std::string e; for (char ch : v) { if (ch == '\n') e += "\\n"; else if (ch == '\r') e += "\\r"; else e += ch; }
        if (e.size() > 100) e = e.substr(0, 97) + "...";
        v.swap(e);
    }
    for (int c = 0; c < nc; ++c) { w[c] = name[c].size(); for (auto& r : rows) w[c] = (std::max)(w[c], r[c].size()); }
    if (!first) printf("\n");
    for (int c = 0; c < nc; ++c) printf("%s%-*s", c ? "  " : "", c + 1 < nc ? (int)w[c] : 0, name[c].c_str());
    printf("\n");
    for (int c = 0; c < nc; ++c) printf("%s%s", c ? "  " : "", std::string(w[c], '-').c_str());
    printf("\n");
    for (size_t i = 0; i < rows.size(); ++i) {
        for (int c = 0; c < nc; ++c) {
            if (isNum[i][c]) printf("%s%*s", c ? "  " : "", (int)w[c], rows[i][c].c_str());
            else printf("%s%-*s", c ? "  " : "", c + 1 < nc ? (int)w[c] : 0, rows[i][c].c_str());
        }
        printf("\n");
    }
    footer();
    first = false;
    return true;
}

// ---- statements and dot commands ----------------------------------------------------------------
inline bool RunSqlText(rmsql::Db& db, const std::string& sql, const OutOpts& o, std::vector<std::string>& json, bool& first, std::string& err) {
    const char* p = sql.c_str(); const char* end = p + sql.size();
    while (p < end) {
        sqlite3_stmt* st = nullptr; const char* tail = nullptr;
        if (sqlite3_prepare_v2(db.get(), p, (int)(end - p), &st, &tail) != SQLITE_OK) { err = sqlite3_errmsg(db.get()); return false; }
        p = tail ? tail : end;
        if (!st) continue;                                  // whitespace / comment only
        bool ok = Emit(st, o, json, first, err);
        sqlite3_finalize(st);
        if (!ok) return false;
    }
    return true;
}

inline bool DotCommand(rmsql::Db& db, const std::string& line, const OutOpts& o, std::vector<std::string>& json, bool& first, std::string& err) {
    std::istringstream is(line); std::string cmd, arg; is >> cmd >> arg;
    if (cmd == ".tables") {
        std::string q;
        for (const char* m : { "sqlite_master", "sqlite_temp_master" }) {
            rmsql::Stmt s; if (!s.prepare(db.get(), std::string("SELECT name, type FROM ") + m + " WHERE type IN ('table','view') "
                                         "AND name NOT LIKE 'sqlite_%' ORDER BY type, name", err)) return false;
            while (s.step() == SQLITE_ROW) {
                std::string n = s.text(0), t = s.text(1); bool temp = m[7] == 't';
                q += std::string(q.empty() ? "" : " UNION ALL ") + "SELECT '" + n + "' AS name, '" + (temp ? "temp " : "") + t + "' AS type, "
                   + (t == "table" ? "(SELECT count(*) FROM \"" + n + "\")" : std::string("NULL")) + " AS rows";
            }
        }
        return RunSqlText(db, q.empty() ? "SELECT 'none' AS name" : q, o, json, first, err);
    }
    if (cmd == ".schema") {
        rmsql::Stmt s;
        if (!s.prepare(db.get(), "SELECT name, sql FROM sqlite_master WHERE sql IS NOT NULL AND type IN ('table','view') AND (?1 = '' OR name = ?1) "
                                 "UNION ALL SELECT name, sql FROM sqlite_temp_master WHERE type = 'table' AND (?1 = '' OR name = ?1)", err)) return false;
        s.t(1, arg); bool any = false;
        while (s.step() == SQLITE_ROW) {
            any = true; std::string n = s.text(0);
            if (n.rfind("sqlite_", 0) == 0) continue;
            printf("%s;\n", s.text(1).c_str());
            for (const auto& t : rmsql::kTables) if (n == t.name && !arg.empty()) printf("%s  e.g. %s\n", t.doc, t.example);
        }
        if (!any) { err = arg.empty() ? "no tables" : "no table or view named '" + arg + "' (.tables lists them)"; return false; }
        first = false; return true;
    }
    if (cmd == ".help") {
        printf(".tables            tables and views, with row counts\n"
               ".schema [name]     CREATE statements (with the column notes for one table)\n"
               "functions          tohex(x) -> '0x1A2B'; fromhex('0x1a2b'); rva(x): RVA from an RVA, a VA,\n"
               "                   '0x..' or sub_<VA>\n"
               "full schema        reverseme help sql\n");
        first = false; return true;
    }
    err = "unknown dot command " + cmd + " (.tables, .schema [name], .help)";
    return false;
}

// A query text: SQL statements and dot commands (a line starting with '.') in any order.
inline bool RunScript(rmsql::Db& db, const std::string& text, const OutOpts& o, std::vector<std::string>& json, std::string& err) {
    bool first = true; std::string sql; std::istringstream is(text); std::string line;
    auto flush = [&] { bool ok = RunSqlText(db, sql, o, json, first, err); sql.clear(); return ok; };
    while (std::getline(is, line)) {
        size_t a = line.find_first_not_of(" \t");
        if (a != std::string::npos && line[a] == '.' && (sql.find_first_not_of(" \t\r\n") == std::string::npos || sqlite3_complete(sql.c_str()))) {
            if (!flush() || !DotCommand(db, line.substr(a), o, json, first, err)) return false;
            continue;
        }
        sql += line + "\n";
    }
    return flush();
}

// ---- verbs ----------------------------------------------------------------------------------------
// db <module> [--out F] [--force] [--types | --no-types] [--import-bytecmp F] [--import-semantic F]
//    [--import-equiv F]... [--import-emit DIR|F]... [--insns | --immediates] [--inlines] [--rpc] [--etw] [--map FILE] [--driver] [--devirt [--devirt-local]] [--sdk NAME[,NAME]|auto] [--fieldio DIR [--fieldio-for STRUCT]] [--jobs N] [--quiet]
inline int RunDb(int argc, char** argv) {
    std::string mapFile;   // --map FILE: map_symbols from this MSVC link map
    if (WantsWinapp(argc, argv)) return RunDbWinapp(argc, argv);
    if (WantsHermes(argc, argv)) return RunDbHermes(argc, argv);
    std::string mod, out, bytecmp, semantic, fieldioDir, fieldioFor; std::vector<std::string> equiv, emit; sqldb::Options O; bool json = false, insns = false, imms = false, inlines = false; std::string sdkWhich; bool rpc = false, devirt = false, etwTables = false, driverTables = false; int devirtLevel = 2;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if ((a == "--out" || a == "-o") && i + 1 < argc) out = argv[++i];
        else if (a == "--force" || a == "--rebuild") O.force = true;
        else if (a == "--types") O.wantTypes = true;
        else if (a == "--no-types") O.noTypes = true;
        else if (a == "--import-bytecmp" && i + 1 < argc) bytecmp = argv[++i];
        else if (a == "--import-semantic" && i + 1 < argc) semantic = argv[++i];
        else if (a == "--import-equiv" && i + 1 < argc) equiv.push_back(argv[++i]);
        else if (a == "--import-emit" && i + 1 < argc) emit.push_back(argv[++i]);
        else if (a == "--insns") insns = true;
        else if (a == "--immediates") imms = true;
        else if (a == "--inlines") inlines = true;
        else if (a == "--sdk" && i + 1 < argc) sdkWhich = argv[++i];
        else if (a == "--rpc") rpc = true;
        else if (a == "--devirt") devirt = true;
        else if (a == "--etw") etwTables = true;
        else if (a == "--map" && i + 1 < argc) mapFile = argv[++i];
        else if (a == "--driver") driverTables = true;
        else if (a == "--devirt-local") devirtLevel = 1;
        else if (a == "--fieldio" && i + 1 < argc) fieldioDir = argv[++i];
        else if (a == "--fieldio-for" && i + 1 < argc) fieldioFor = argv[++i];
        else if ((a == "--jobs" || a == "-j") && i + 1 < argc) O.jobs = atoi(argv[++i]);
        else if (a == "--quiet" || a == "-q") O.quiet = true;
        else if (a == "--json") json = true;
        else if (a.size() > 1 && a[0] == '-') { std::cerr << "[ERROR] db: unknown option " << a << "\n"; return rmhelp::UsageHint("db"); }
        else if (mod.empty()) mod = a;
        else { std::cerr << "[ERROR] db: unexpected argument " << a << "\n"; return rmhelp::UsageHint("db"); } }
    if (mod.empty()) { std::cerr << "usage: reverseme db <module> [--out file.sqlite] [--force] [--types|--no-types]\n"
                                    "                    [--import-bytecmp rows.json] [--import-semantic out.txt]\n"
                                    "                    [--import-equiv equiv.jsonl]... [--import-emit emit-tree|manifest.jsonl]...\n"
                                    "                    [--insns | --immediates] [--inlines] [--rpc] [--etw] [--map FILE] [--driver] [--devirt [--devirt-local]] [--sdk name[,name]|auto] [--fieldio typed-tree [--fieldio-for struct]]\n"; return rmhelp::UsageHint("db"); }
    if (!fieldioFor.empty() && fieldioDir.empty()) { std::cerr << "[ERROR] db: --fieldio-for needs --fieldio <decompile-all --types tree>\n"; return rmhelp::UsageHint("db"); }
    sqldb::Target T; if (!sqldb::Resolve(mod, out, T)) return 2;
    bool built = false; std::string err;
    if (!sqldb::Ensure(T, O, built, err)) { std::cerr << "[ERROR] db: " << err << "\n"; return 3; }
    size_t n = 0;
    if (!bytecmp.empty()) { if (!sqldb::ImportBytecmp(T, bytecmp, n, err)) { std::cerr << "[ERROR] --import-bytecmp: " << err << "\n"; return 4; }
                            fprintf(stderr, "[db] bytecmp: %zu row(s) from %s\n", n, bytecmp.c_str()); }
    if (!semantic.empty()) { if (!sqldb::ImportSemantic(T, semantic, n, err)) { std::cerr << "[ERROR] --import-semantic: " << err << "\n"; return 4; }
                             fprintf(stderr, "[db] semantic: %zu row(s) from %s\n", n, semantic.c_str()); }
    if (!equiv.empty()) { if (!sqldb::ImportEquiv(T, equiv, n, err)) { std::cerr << "[ERROR] --import-equiv: " << err << "\n"; return 4; }
                          fprintf(stderr, "[db] equiv: %zu row(s) from %zu file(s)\n", n, equiv.size()); }
    if (!emit.empty()) { if (!sqldb::ImportEmit(T, emit, n, err)) { std::cerr << "[ERROR] --import-emit: " << err << "\n"; return 4; }
                         fprintf(stderr, "[db] emit: %zu row(s) from %zu path(s)\n", n, emit.size()); }
    if (insns || imms) {
        size_t ni = 0, nm = 0; auto t0 = std::chrono::steady_clock::now();
        if (!sqldb::BuildInsns(T, insns, O.jobs, ni, nm, err)) { std::cerr << "[ERROR] --insns: " << err << "\n"; return 4; }
        fprintf(stderr, "[db] %s%zu immediate row(s) in %.1f s\n", insns ? (std::to_string(ni) + " instruction row(s), ").c_str() : "", nm,
                std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
    }
    if (inlines) {
        size_t ns = 0; auto t0 = std::chrono::steady_clock::now();
        if (!sqldb::BuildInlines(T, ns, err)) { std::cerr << "[ERROR] --inlines: " << err << "\n"; return 4; }
        fprintf(stderr, "[db] inline_sites: %zu row(s) in %.1f s\n", ns, std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
    }
    if (!sdkWhich.empty()) {
        size_t ns = 0; auto t0 = std::chrono::steady_clock::now();
        if (!sqldb::BuildSdk(T, sdkWhich, ns, err)) { std::cerr << "[ERROR] --sdk: " << err << "\n"; return 4; }
        fprintf(stderr, "[db] sdk_members: %zu row(s) in %.1f s\n", ns, std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
    }
    if (rpc) {
        size_t ni = 0; auto t0 = std::chrono::steady_clock::now();
        if (!sqldb::BuildRpc(T, ni, err)) { std::cerr << "[ERROR] --rpc: " << err << "\n"; return 4; }
        fprintf(stderr, "[db] rpc_interfaces: %zu row(s) in %.1f s\n", ni, std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
    }
    if (!mapFile.empty()) {
        size_t ns = 0; auto t0 = std::chrono::steady_clock::now();
        if (!sqldb::BuildMapSymbols(T, mapFile, ns, err)) { std::cerr << "[ERROR] --map: " << err << "\n"; return 4; }
        fprintf(stderr, "[db] map_symbols: %zu row(s) in %.1f s\n", ns, std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
    }
    if (etwTables) {
        size_t ns = 0; auto t0 = std::chrono::steady_clock::now();
        if (!sqldb::BuildEtw(T, ns, err)) { std::cerr << "[ERROR] --etw: " << err << "\n"; return 4; }
        fprintf(stderr, "[db] etw_*: %zu row(s) in %.1f s\n", ns, std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
    }
    if (driverTables) {
        size_t ns = 0; auto t0 = std::chrono::steady_clock::now();
        if (!sqldb::BuildDriver(T, ns, err)) { std::cerr << "[ERROR] --driver: " << err << "\n"; return 4; }
        fprintf(stderr, "[db] drv_*: %zu row(s) in %.1f s\n", ns, std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
    }
    if (devirt) {
        size_t ns = 0; auto t0 = std::chrono::steady_clock::now();
        if (!sqldb::BuildVcallSites(T, devirtLevel, ns, err)) { std::cerr << "[ERROR] --devirt: " << err << "\n"; return 4; }
        fprintf(stderr, "[db] vcall_sites: %zu row(s) in %.1f s\n", ns, std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
    }
    if (!fieldioDir.empty()) {
        auto t0 = std::chrono::steady_clock::now();
        if (!sqldb::ImportFieldIo(T, fieldioDir, fieldioFor, n, err)) { std::cerr << "[ERROR] --fieldio: " << err << "\n"; return 4; }
        fprintf(stderr, "[db] field_access: %zu row(s) from %s in %.1f s\n", n, fieldioDir.c_str(), std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
    }
    rmsql::Db db; if (!db.open(T.dbPath, SQLITE_OPEN_READONLY, err)) { std::cerr << "[ERROR] " << err << "\n"; return 3; }
    std::error_code ec; auto bytes = std::filesystem::file_size(T.dbPath, ec);
    if (json) {
        printf("{\"module\":\"%s\",\"db\":\"%s\",\"built\":%s,\"bytes\":%llu,\"meta\":{", JsonEsc(T.modName).c_str(), JsonEsc(T.dbPath).c_str(),
               built ? "true" : "false", (unsigned long long)(ec ? 0 : bytes));
        rmsql::Stmt s; s.prepare(db.get(), "SELECT key, value FROM meta ORDER BY key", err); bool f = true;
        while (s.step() == SQLITE_ROW) { printf("%s\"%s\":\"%s\"", f ? "" : ",", JsonEsc(s.text(0)).c_str(), JsonEsc(s.text(1)).c_str()); f = false; }
        printf("}}\n"); return 0;
    }
    printf("// db %s: %s  (%s, %.1f MB)\n", T.modName.c_str(), T.dbPath.c_str(), built ? "built now" : "up to date", ec ? 0.0 : bytes / 1048576.0);
    printf("//   built %s in %s s; inferred types: %s\n", db.scalar("SELECT value FROM meta WHERE key='built_utc'").c_str(),
           db.scalar("SELECT value FROM meta WHERE key='build_seconds'").c_str(), db.scalar("SELECT value FROM meta WHERE key='types_inferred'").c_str());
    rmsql::Stmt s; s.prepare(db.get(), "SELECT substr(key, 6), value FROM meta WHERE key LIKE 'rows_%' ORDER BY key", err);
    std::string line = "//  ";
    while (s.step() == SQLITE_ROW) { std::string w = " " + s.text(0) + " " + s.text(1) + ";"; if (line.size() + w.size() > 92) { printf("%s\n", line.c_str()); line = "//  "; } line += w; }
    if (line.size() > 4) printf("%s\n", line.c_str());
    for (const char* t : { "bytecmp", "semantic", "equiv", "emit", "insns", "immediates", "inline_sites", "sdk_members", "vcall_sites", "rpc_interfaces", "map_symbols", "field_access" })
        if (!db.scalar(std::string("SELECT value FROM meta WHERE key='import_") + t + "'").empty())
        printf("//   %s: %s row(s) (imported from %s)\n", t, db.scalar(std::string("SELECT count(*) FROM ") + t).c_str(),
               db.scalar(std::string("SELECT value FROM meta WHERE key='import_") + t + "'").c_str());
    printf("// query it: reverseme sql %s \"SELECT ...\"   (schema: reverseme help sql)\n", T.modName.c_str());
    return 0;
}

// sql <module> "<query>"... [-f file.sql] [--json|--csv] [--attach name=file.csv]... [--limit N] [--raw] [--db F]
inline int RunSql(int argc, char** argv) {
    std::string mod, dbFile, text, codeDb = rmcode::DefaultCodeDb(); OutOpts o; sqldb::Options O; O.quiet = false;
    std::vector<std::pair<std::string, std::string>> attach; std::vector<std::string> queries; std::string winappDir, hermesBundle, hermesWin; bool hermesFlag = false;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--winapp" && i + 1 < argc) winappDir = argv[++i];
        else if (a == "--hermes") { hermesFlag = true; if (i + 1 < argc && argv[i + 1][0] != '-') hermesBundle = argv[++i]; }
        else if (a == "--win" && i + 1 < argc) hermesWin = argv[++i];
        else if (a == "--json") o.fmt = Fmt::Json;
        else if (a == "--csv") o.fmt = Fmt::Csv;
        else if (a == "--format" && i + 1 < argc) { std::string f = argv[++i];
            if (f == "json") o.fmt = Fmt::Json; else if (f == "csv") o.fmt = Fmt::Csv; else if (f == "table" || f == "text") o.fmt = Fmt::Table;
            else { std::cerr << "[ERROR] sql: --format wants table, csv or json, got '" << f << "'\n"; return rmhelp::UsageHint("sql"); } }
        else if (a == "--raw") o.raw = true;
        else if ((a == "--limit" || a == "--max") && i + 1 < argc) o.limit = atol(argv[++i]);
        else if (a == "--db" && i + 1 < argc) dbFile = argv[++i];
        else if (a == "--code-db" && i + 1 < argc) codeDb = argv[++i];
        else if (a == "--no-code") codeDb.clear();
        else if ((a == "-f" || a == "--file") && i + 1 < argc) {
            std::ifstream f(argv[++i], std::ios::binary); if (!f) { std::cerr << "[ERROR] cannot read " << argv[i] << "\n"; return 2; }
            std::stringstream ss; ss << f.rdbuf(); queries.push_back(ss.str()); }
        else if (a == "--attach" && i + 1 < argc) {
            std::string v = argv[++i]; size_t eq = v.find('=');
            if (eq == std::string::npos || !eq) { std::cerr << "[ERROR] --attach wants name=file.csv, got '" << v << "'\n"; return rmhelp::UsageHint("sql"); }
            attach.push_back({ Ident(v.substr(0, eq)), v.substr(eq + 1) }); }
        else if (a == "--quiet" || a == "-q") O.quiet = true;
        else if (a == "-") { std::stringstream ss; ss << std::cin.rdbuf(); queries.push_back(ss.str()); }
        else if (a.size() > 1 && a[0] == '-' && a[1] == '-') { std::cerr << "[ERROR] sql: unknown option " << a << "\n"; return rmhelp::UsageHint("sql"); }
        else if (mod.empty()) mod = a;
        else queries.push_back(a); }
    if (hermesFlag || !hermesBundle.empty()) {   // the standalone Hermes bundle database: no module, every positional is a query
        std::string err; if (!mod.empty()) queries.insert(queries.begin(), mod);
        if (hermesBundle.empty() && !hbc::FindXboxBundle(hermesWin, hermesBundle, err)) { std::cerr << "[ERROR] sql --hermes: " << err << "\n"; return 3; }
        if (queries.empty()) { std::cerr << "usage: reverseme sql --hermes <bundle> | --win DIR \"<query>\" [--json|--csv] [--db FILE]\n"; return rmhelp::UsageHint("sql"); }
        std::string path = dbFile.empty() ? HermesDbPath(hermesBundle) : dbFile;
        if (!std::filesystem::exists(path)) {
            hbc::HermesDbOpts ho; ho.bundle = hermesBundle; ho.out = path; ho.quiet = O.quiet; fprintf(stderr, "[sql] %s: not built yet -- running db --hermes\n", path.c_str());
            int rc = hbc::BuildHermesDb(ho, err); if (rc) { std::cerr << "[ERROR] sql --hermes: " << err << "\n"; return rc; } }
        rmsql::Db db; uint64_t zero = 0; if (!OpenReadOnly(db, path, &zero, err)) { std::cerr << "[ERROR] sql: " << err << "\n"; return 3; }
        std::vector<std::string> json; int rc = 0;
        for (auto& q : queries) if (!RunScript(db, q, o, json, err)) { std::cerr << "[ERROR] sql: " << err << "\n"; rc = 1; break; }
        if (o.fmt == Fmt::Json && rc == 0) { if (json.size() == 1) printf("%s\n", json[0].c_str()); else { printf("["); for (size_t i = 0; i < json.size(); ++i) printf("%s%s", i ? "," : "", json[i].c_str()); printf("]\n"); } }
        return rc;
    }
    if (!winappDir.empty()) {                       // the standalone Windows app-stack database: no module, every positional is a query
        if (!mod.empty()) queries.insert(queries.begin(), mod);
        if (queries.empty()) { std::cerr << "usage: reverseme sql --winapp <windows-dir> \"<query>\" [--json|--csv] [--db FILE]\n"; return rmhelp::UsageHint("sql"); }
        std::string path = dbFile.empty() ? WinappDbPath(winappDir) : dbFile; std::string err;
        if (!std::filesystem::exists(path)) {
            wa::WinappDbOpts wo; wo.winDir = winappDir; wo.out = path; wo.quiet = O.quiet; fprintf(stderr, "[sql] %s: not built yet -- running db --winapp\n", path.c_str());
            int rc = wa::BuildWinappDb(wo, err); if (rc) { std::cerr << "[ERROR] sql --winapp: " << err << "\n"; return rc; } }
        rmsql::Db db; uint64_t zero = 0; if (!OpenReadOnly(db, path, &zero, err)) { std::cerr << "[ERROR] sql: " << err << "\n"; return 3; }
        std::vector<std::string> json; int rc = 0;
        for (auto& q : queries) if (!RunScript(db, q, o, json, err)) { std::cerr << "[ERROR] sql: " << err << "\n"; rc = 1; break; }
        if (o.fmt == Fmt::Json && rc == 0) { if (json.size() == 1) printf("%s\n", json[0].c_str()); else { printf("["); for (size_t i = 0; i < json.size(); ++i) printf("%s%s", i ? "," : "", json[i].c_str()); printf("]\n"); } }
        return rc;
    }
    if (mod.empty() || queries.empty()) { std::cerr << "usage: reverseme sql <module> \"<query>\" [--json|--csv] [--attach name=file.csv] [--limit N]\n"; return rmhelp::UsageHint("sql"); }
    sqldb::Target T; if (!sqldb::Resolve(mod, dbFile, T)) return 2;
    bool built = false; std::string err;
    if (!sqldb::Ensure(T, O, built, err)) { std::cerr << "[ERROR] sql: " << err << "\n"; return 3; }
    rmsql::Db db; uint64_t base = T.base;
    if (!OpenReadOnly(db, T.dbPath, &base, err, codeDb, T.sha)) { std::cerr << "[ERROR] sql: " << err << "\n"; return 3; }
    for (auto& [name, file] : attach) {
        std::string info; if (!AttachCsv(db, name, file, info, err)) { std::cerr << "[ERROR] --attach " << name << ": " << err << "\n"; return 4; }
        if (!O.quiet) fprintf(stderr, "[sql] attached %s from %s: %s\n", name.c_str(), file.c_str(), info.c_str());
    }
    std::vector<std::string> json; int rc = 0;
    for (auto& q : queries) if (!RunScript(db, q, o, json, err)) { std::cerr << "[ERROR] sql: " << err << "\n"; rc = 1; break; }
    if (o.fmt == Fmt::Json && rc == 0) {
        if (json.size() == 1) printf("%s\n", json[0].c_str());
        else { printf("["); for (size_t i = 0; i < json.size(); ++i) printf("%s%s", i ? "," : "", json[i].c_str()); printf("]\n"); }
    }
    return rc;
}

} // namespace sqlq
