#pragma once
// code/CodeSchema.h -- the code index database (`code.sqlite` in the cache directory), one place.
//
// Why a separate file and not tables of the module database: the module database is rebuilt
// whenever the binary's index, names or types change, and source code belongs to no binary.
// `reverseme sql <module>` ATTACHes this file read-only as `code`, so one query spans both.
#include "code/CodeDoc.h"
#include "sql/Sqlite.h"
#include "BinaryCache.h"
#include <cstdlib>
#include <string>

namespace rmcode {

static const int kCodeSchema = 1;

// REVERSEME_CODE_DB, else <cache>/code.sqlite
inline std::string DefaultCodeDb() {
    const char* e = std::getenv("REVERSEME_CODE_DB");
    if (e && *e) return e;
    bincache::EnsureCacheDir();
    return bincache::CacheRoot() + "/code.sqlite";
}

// Tokens: letters, digits and '_' (so __readgsqword and sub_180001250 are one word each).
#define RM_CODE_TOK "tokenize=\"unicode61 remove_diacritics 0 tokenchars '_'\""

static const char* const kCodeDdl[] = {
    "CREATE TABLE IF NOT EXISTS code_meta(key TEXT PRIMARY KEY, value TEXT)",
    "CREATE TABLE IF NOT EXISTS code_files(id INTEGER PRIMARY KEY, root TEXT, path TEXT UNIQUE, rel TEXT, lang TEXT, "
    "sha TEXT, bytes INTEGER, lines INTEGER, mtime INTEGER, indexed TEXT)",
    "CREATE TABLE IF NOT EXISTS code_lines(file INTEGER, line INTEGER, text TEXT, PRIMARY KEY(file, line)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS code_chunks(id INTEGER PRIMARY KEY, file INTEGER, line_from INTEGER, line_to INTEGER)",
    "CREATE INDEX IF NOT EXISTS code_chunks_file ON code_chunks(file)",
    "CREATE VIRTUAL TABLE IF NOT EXISTS code_fts USING fts5(text, path, " RM_CODE_TOK ")",
    "CREATE TABLE IF NOT EXISTS code_symbols(file INTEGER, line INTEGER, kind TEXT, name TEXT, scope TEXT)",
    "CREATE INDEX IF NOT EXISTS code_symbols_name ON code_symbols(name)",
    "CREATE INDEX IF NOT EXISTS code_symbols_file ON code_symbols(file)",
    "CREATE TABLE IF NOT EXISTS code_refs(file INTEGER, line INTEGER, name TEXT)",
    "CREATE INDEX IF NOT EXISTS code_refs_name ON code_refs(name)",
    "CREATE INDEX IF NOT EXISTS code_refs_file ON code_refs(file)",
    "CREATE TABLE IF NOT EXISTS fn_text(id INTEGER PRIMARY KEY, module TEXT, sha TEXT, rva INTEGER, name TEXT, "
    "bytes INTEGER, lines INTEGER, csha TEXT, text TEXT, UNIQUE(sha, rva))",
    "CREATE VIRTUAL TABLE IF NOT EXISTS fn_fts USING fts5(text, content='fn_text', content_rowid='id', " RM_CODE_TOK ")",
    nullptr };

inline bool OpenCodeDb(rmsql::Db& db, const std::string& path, bool write, std::string& err) {
    if (!write) {
        if (!db.open(path, SQLITE_OPEN_READONLY, err)) return false;
        return true;
    }
    if (!db.open(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, err)) return false;
    if (db.scalar("SELECT sqlite_compileoption_used('ENABLE_FTS5')") != "1") {
        err = "this build of reverseme has no FTS5 (SQLite compiled without SQLITE_ENABLE_FTS5)"; return false; }
    if (!db.exec("PRAGMA journal_mode=DELETE; PRAGMA synchronous=OFF; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-131072", err)) return false;
    for (int i = 0; kCodeDdl[i]; ++i) if (!db.exec(kCodeDdl[i], err)) { err = std::string(kCodeDdl[i]).substr(0, 50) + ": " + err; return false; }
    db.exec("INSERT OR IGNORE INTO code_meta VALUES('schema', '" + std::to_string(kCodeSchema) + "')", err);
    return true;
}

} // namespace rmcode
