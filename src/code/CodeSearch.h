#pragma once
// code/CodeSearch.h -- the read side of `reverseme code`: FTS5 queries over source chunks and
// decompiled functions, symbol and reference lookups, and the hit-line extraction behind --context.
#include "code/CodeSchema.h"
#include "code/CodeScan.h"
#include <algorithm>

namespace rmcode {

struct Hit {
    bool fn = false;                         // decompiled function (else a source chunk)
    std::string path, rel, lang, module, name, snippet;
    int64_t id = 0, file = 0, rva = 0; int from = 0, to = 0;
    double score = 0;                        // bm25, sign flipped: bigger = better
    std::vector<int> lines;                  // lines of the chunk / function that hold a query term
};

// The words of an FTS5 query that a line must contain to be a hit line.
inline std::vector<std::string> QueryTerms(const std::string& q) {
    std::vector<std::string> t; size_t n = q.size();
    for (size_t i = 0; i < n;) {
        if (!IsIdChar(q[i])) { ++i; continue; }
        size_t j = i; while (j < n && IsIdChar(q[j])) ++j;
        std::string w = q.substr(i, j - i);
        bool op = (w == "AND" || w == "OR" || w == "NOT" || w == "NEAR");
        bool col = j < n && q[j] == ':';   // column filter, e.g. path:foo
        bool neg = i > 0 && q[i - 1] == '-';
        if (!op && !col && !neg && !(i > 0 && q[i-1] == '^')) t.push_back(Lower(w));
        i = j;
    }
    return t;
}

// Quote every word: the query that cannot be a syntax error ("foo.bar baz" -> "foo" "bar" "baz").
inline std::string LiteralQuery(const std::string& q) {
    std::string o; size_t n = q.size();
    for (size_t i = 0; i < n;) {
        if (!IsIdChar(q[i]) && (unsigned char)q[i] < 0x80) { ++i; continue; }
        size_t j = i; while (j < n && (IsIdChar(q[j]) || (unsigned char)q[j] >= 0x80)) ++j;
        o += (o.empty() ? "\"" : " \"") + q.substr(i, j - i) + "\""; i = j;
    }
    return o;
}

inline void HitLines(const std::string& text, int firstLine, const std::vector<std::string>& terms, std::vector<int>& out) {
    if (terms.empty()) return;
    int ln = firstLine; size_t i = 0;
    while (i <= text.size()) {
        size_t e = text.find('\n', i); if (e == std::string::npos) e = text.size();
        std::string l = Lower(text.substr(i, e - i));
        for (auto& t : terms) if (l.find(t) != std::string::npos) { out.push_back(ln); break; }
        ++ln; i = e + 1;
    }
}

inline bool SearchSource(rmsql::Db& db, const std::string& query, const std::vector<std::string>& langs, long limit,
                         std::vector<Hit>& hits, std::string& err) {
    std::string sql = "SELECT c.id, c.file, f.path, f.rel, f.lang, c.line_from, c.line_to, -bm25(code_fts, 1.0, 0.3), "
                      "snippet(code_fts, 0, '\x01', '\x02', ' ... ', 40) FROM code_fts JOIN code_chunks c ON c.id = code_fts.rowid "
                      "JOIN code_files f ON f.id = c.file WHERE code_fts MATCH ?1";
    if (!langs.empty()) { sql += " AND f.lang IN ("; for (size_t i = 0; i < langs.size(); ++i) sql += (i ? ",?" : "?") + std::to_string(i + 2); sql += ")"; }
    sql += " ORDER BY bm25(code_fts, 1.0, 0.3) LIMIT " + std::to_string(limit);
    rmsql::Stmt s; if (!s.prepare(db.get(), sql, err)) return false;
    s.t(1, query); for (size_t i = 0; i < langs.size(); ++i) s.t((int)i + 2, Lower(langs[i]));
    int rc; auto terms = QueryTerms(query);
    while ((rc = s.step()) == SQLITE_ROW) {
        Hit h; h.id = s.int64(0); h.file = s.int64(1); h.path = s.text(2); h.rel = s.text(3); h.lang = s.text(4);
        h.from = (int)s.int64(5); h.to = (int)s.int64(6); h.score = sqlite3_column_double(s.get(), 7); h.snippet = s.text(8);
        hits.push_back(std::move(h));
    }
    if (rc != SQLITE_DONE) { err = sqlite3_errmsg(db.get()); return false; }
    for (Hit& h : hits) {   // the hit lines come from code_lines (never truncated beyond 1000 chars)
        rmsql::Stmt l; std::string e; l.prepare(db.get(), "SELECT line, text FROM code_lines WHERE file=?1 AND line BETWEEN ?2 AND ?3 ORDER BY line", e);
        l.i(1, h.file).i(2, h.from).i(3, h.to);
        std::string txt; while (l.step() == SQLITE_ROW) { txt += l.text(1); txt += '\n'; }
        HitLines(txt, h.from, terms, h.lines);
    }
    return true;
}

inline bool SearchFns(rmsql::Db& db, const std::string& query, const std::string& module, long limit,
                      std::vector<Hit>& hits, std::string& err) {
    std::string sql = "SELECT t.id, t.module, t.rva, t.name, -bm25(fn_fts), snippet(fn_fts, 0, '\x01', '\x02', ' ... ', 40), t.text "
                      "FROM fn_fts JOIN fn_text t ON t.id = fn_fts.rowid WHERE fn_fts MATCH ?1";
    if (!module.empty()) sql += " AND (t.module = ?2 COLLATE NOCASE OR t.sha LIKE ?2 || '%')";
    sql += " ORDER BY bm25(fn_fts) LIMIT " + std::to_string(limit);
    rmsql::Stmt s; if (!s.prepare(db.get(), sql, err)) return false;
    s.t(1, query); if (!module.empty()) s.t(2, module);
    auto terms = QueryTerms(query); int rc;
    while ((rc = s.step()) == SQLITE_ROW) {
        Hit h; h.fn = true; h.id = s.int64(0); h.module = s.text(1); h.rva = s.int64(2); h.name = s.text(3);
        h.score = sqlite3_column_double(s.get(), 4); h.snippet = s.text(5); h.lang = "decompiled";
        HitLines(s.text(6), 1, terms, h.lines);
        hits.push_back(std::move(h));
    }
    if (rc != SQLITE_DONE) { err = sqlite3_errmsg(db.get()); return false; }
    return true;
}

inline bool IsFtsSyntaxError(const std::string& e) { return e.find("fts5:") != std::string::npos || e.find("syntax error") != std::string::npos || e.find("no such column") != std::string::npos; }

} // namespace rmcode
