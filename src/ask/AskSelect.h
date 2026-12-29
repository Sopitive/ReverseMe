#pragma once
// ask/AskSelect.h -- which functions a run is about: --where "<SQL>", --fns FILE, --names PATTERN,
// --all, or addresses on the command line. Several selectors intersect. The result is always
// restricted to functions the analysis index knows (the digest needs them) and to --min-size /
// --max-size. The SQL runs on the READ-ONLY module database (sqlq::OpenReadOnly), so a --where
// cannot change anything.
#include "sql/Sqlite.h"
#include <algorithm>
#include <fstream>
#include <map>
#include <set>

namespace jask {

struct Selection {
    std::vector<std::string> where, fnTokens; std::string fnsFile, names;
    bool all = false; long minSize = 0, maxSize = 0;
    bool any() const { return !where.empty() || !fnTokens.empty() || !fnsFile.empty() || !names.empty() || all; }
};

struct FnInfo { uint32_t rva = 0; uint32_t size = 0; std::string name; };

inline std::string SqlQuote(const std::string& s) { std::string o = "'"; for (char c : s) { if (c == '\'') o += '\''; o += c; } return o + "'"; }

// `SELECT ...` / `WITH ...` runs as written (its first column is the rva); anything else is a
// WHERE expression over the functions table.
inline std::string WhereToSql(const std::string& w) {
    size_t a = w.find_first_not_of(" \t\r\n"); std::string t = a == std::string::npos ? "" : w.substr(a), l = t;
    for (auto& c : l) c = (char)tolower((unsigned char)c);
    if (l.compare(0, 6, "select") == 0 || l.compare(0, 4, "with") == 0) return t;
    return "SELECT rva FROM functions WHERE (" + t + ")";
}

inline bool RvaSet(rmsql::Db& db, const std::string& sql, const std::vector<std::string>& binds, std::set<uint32_t>& out, std::string& err) {
    rmsql::Stmt s; if (!s.prepare(db.get(), sql, err)) return false;
    for (size_t i = 0; i < binds.size(); ++i) s.t((int)i + 1, binds[i]);
    int rc; while ((rc = s.step()) == SQLITE_ROW) {
        if (sqlite3_column_type(s.get(), 0) == SQLITE_INTEGER) out.insert((uint32_t)s.int64(0));
        else if (sqlite3_column_type(s.get(), 0) != SQLITE_NULL) { err = "the first column of a --where query must be the function's rva (got a non-integer)"; return false; }
    }
    if (rc != SQLITE_DONE) { err = sqlite3_errmsg(db.get()); return false; }
    return true;
}

inline std::string NamesLike(const std::string& p) {
    bool wild = p.find_first_of("*?") != std::string::npos; std::string o = wild ? "" : "%";
    for (char c : p) { if (c == '%' || c == '_' || c == '\\') { o += '\\'; o += c; } else if (c == '*') o += '%'; else if (c == '?') o += '_'; else o += c; }
    return wild ? o : o + "%";
}

// err: the SQL error or a usage problem; `skipped` counts selected rvas the index does not hold
inline bool SelectFns(rmsql::Db& db, const Selection& S, std::vector<FnInfo>& out, size_t& skipped, std::string& err) {
    std::vector<std::set<uint32_t>> sets; skipped = 0;
    for (auto& w : S.where) { std::set<uint32_t> r; if (!RvaSet(db, WhereToSql(w), {}, r, err)) { err = "--where: " + err; return false; } sets.push_back(std::move(r)); }
    if (!S.names.empty()) { std::set<uint32_t> r; std::string p = NamesLike(S.names);
        if (!RvaSet(db, "SELECT rva FROM functions WHERE display LIKE ?1 ESCAPE '\\' OR name LIKE ?1 ESCAPE '\\'", { p }, r, err)) return false; sets.push_back(std::move(r)); }
    std::vector<std::string> toks = S.fnTokens;
    if (!S.fnsFile.empty()) {
        std::istream* in = &std::cin; std::ifstream f;
        if (S.fnsFile != "-") { f.open(S.fnsFile); if (!f) { err = "--fns: cannot read " + S.fnsFile; return false; } in = &f; }
        std::string line; while (std::getline(*in, line)) { size_t h = line.find('#'); if (h != std::string::npos) line.resize(h);
            std::istringstream ls(line); std::string tk; while (ls >> tk) toks.push_back(tk); }
    }
    if (!toks.empty()) {
        std::set<uint32_t> r;
        for (auto& tk : toks) {
            std::set<uint32_t> one;
            if (!RvaSet(db, "SELECT rva FROM functions WHERE rva = rva(?1) OR display = ?1 OR name = ?1", { tk }, one, err)) return false;
            if (one.empty()) { fprintf(stderr, "[ask] note: %s is not a function of this module\n", tk.c_str()); ++skipped; }
            r.insert(one.begin(), one.end());
        }
        sets.push_back(std::move(r));
    }
    if (S.all) { std::set<uint32_t> r; if (!RvaSet(db, "SELECT rva FROM functions WHERE in_index = 1 AND is_thunk = 0 AND is_stub = 0 AND is_import_thunk = 0", {}, r, err)) return false; sets.push_back(std::move(r)); }
    if (sets.empty()) { err = "nothing selected: give --where \"<SQL>\", --names PATTERN, --fns FILE, --all or function addresses"; return false; }
    std::set<uint32_t> res = sets[0];
    for (size_t i = 1; i < sets.size(); ++i) { std::set<uint32_t> t; std::set_intersection(res.begin(), res.end(), sets[i].begin(), sets[i].end(), std::inserter(t, t.begin())); res.swap(t); }
    // the functions the index can digest, with their size and name
    std::map<uint32_t, FnInfo> known; rmsql::Stmt f;
    if (!f.prepare(db.get(), "SELECT rva, size, display FROM functions WHERE in_index = 1", err)) return false;
    while (f.step() == SQLITE_ROW) { FnInfo x; x.rva = (uint32_t)f.int64(0); x.size = (uint32_t)f.int64(1); x.name = f.text(2); known[x.rva] = x; }
    for (uint32_t r : res) {
        auto it = known.find(r); if (it == known.end()) { ++skipped; continue; }
        if (it->second.size < (uint32_t)S.minSize || (S.maxSize > 0 && it->second.size > (uint32_t)S.maxSize)) { ++skipped; continue; }
        out.push_back(it->second);
    }
    return true;
}

} // namespace jask
