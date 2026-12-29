#pragma once
// sql/Sqlite.h -- a thin RAII layer over the vendored SQLite (third_party/sqlite) for the
// `db` and `sql` verbs (docs/SQL.md). Nothing here knows about binaries: Build.h fills a
// database through it, Query.h reads one. Errors are returned as text, never thrown.
#include "sqlite3.h"
#include <cstdint>
#include <string>
#include <vector>

namespace rmsql {

class Stmt {
public:
    Stmt() = default;
    Stmt(const Stmt&) = delete;
    Stmt& operator=(const Stmt&) = delete;
    ~Stmt() { if (s_) sqlite3_finalize(s_); }
    bool prepare(sqlite3* db, const std::string& sql, std::string& err) {
        if (s_) { sqlite3_finalize(s_); s_ = nullptr; }
        if (sqlite3_prepare_v2(db, sql.c_str(), (int)sql.size(), &s_, nullptr) != SQLITE_OK) {
            err = sqlite3_errmsg(db); return false; }
        return true;
    }
    // bind by 1-based position; a text of nullptr binds NULL
    Stmt& i(int k, int64_t v) { sqlite3_bind_int64(s_, k, v); return *this; }
    Stmt& d(int k, double v) { sqlite3_bind_double(s_, k, v); return *this; }
    Stmt& t(int k, const std::string& v) { sqlite3_bind_text(s_, k, v.c_str(), (int)v.size(), SQLITE_TRANSIENT); return *this; }
    Stmt& tn(int k, const std::string& v) { if (v.empty()) sqlite3_bind_null(s_, k); else t(k, v); return *this; }   // "" -> NULL
    Stmt& n(int k) { sqlite3_bind_null(s_, k); return *this; }
    // run an INSERT/UPDATE once and reset for the next row
    bool run(std::string& err) {
        int rc = sqlite3_step(s_);
        sqlite3_reset(s_); sqlite3_clear_bindings(s_);
        if (rc != SQLITE_DONE && rc != SQLITE_ROW) { err = sqlite3_errmsg(sqlite3_db_handle(s_)); return false; }
        return true;
    }
    int step() { return sqlite3_step(s_); }
    sqlite3_stmt* get() const { return s_; }
    std::string text(int c) const { const unsigned char* p = sqlite3_column_text(s_, c); return p ? (const char*)p : ""; }
    int64_t int64(int c) const { return sqlite3_column_int64(s_, c); }
private:
    sqlite3_stmt* s_ = nullptr;
};

class Db {
public:
    Db() = default;
    Db(const Db&) = delete;
    Db& operator=(const Db&) = delete;
    ~Db() { close(); }
    void close() { if (h_) { sqlite3_close_v2(h_); h_ = nullptr; } }
    // flags: SQLITE_OPEN_READONLY or SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE
    bool open(const std::string& path, int flags, std::string& err) {
        close();
        if (sqlite3_open_v2(path.c_str(), &h_, flags, nullptr) != SQLITE_OK) {
            err = h_ ? sqlite3_errmsg(h_) : "out of memory"; close(); return false; }
        sqlite3_busy_timeout(h_, 5000);
        return true;
    }
    bool exec(const std::string& sql, std::string& err) {
        char* msg = nullptr;
        if (sqlite3_exec(h_, sql.c_str(), nullptr, nullptr, &msg) != SQLITE_OK) {
            err = msg ? msg : sqlite3_errmsg(h_); sqlite3_free(msg); return false; }
        return true;
    }
    // first column of the first row as text ("" when there is no row)
    std::string scalar(const std::string& sql) {
        Stmt s; std::string err; if (!s.prepare(h_, sql, err)) return "";
        return s.step() == SQLITE_ROW ? s.text(0) : "";
    }
    bool hasTable(const std::string& name) {
        Stmt s; std::string err;
        if (!s.prepare(h_, "SELECT 1 FROM sqlite_master WHERE type IN ('table','view') AND name=?", err)) return false;
        s.t(1, name); return s.step() == SQLITE_ROW;
    }
    sqlite3* get() const { return h_; }
private:
    sqlite3* h_ = nullptr;
};

} // namespace rmsql
