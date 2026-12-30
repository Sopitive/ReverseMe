#pragma once
// code/CodeCmds2.h -- `code symbols`, `code refs`, `code stats` and the RunCode dispatcher.
#include "code/CodeCmds.h"

namespace rmcode {

// substring (case-insensitive) unless the pattern has * or ? (then a LIKE pattern); --exact = whole name
inline std::string LikePattern(const std::string& p, bool exact) {
    std::string o;
    bool wild = p.find_first_of("*?") != std::string::npos;
    if (!wild && !exact) o = "%";
    for (char c : p) { if (c == '%' || c == '_' || c == '\\') { o += '\\'; o += c; } else if (c == '*') o += '%'; else if (c == '?') o += '_'; else o += c; }
    if (!wild && !exact) o += "%";
    return o;
}

inline int CodeSymbolsCmd(CodeArgs& A) {
    if (A.pos.empty()) { fprintf(stderr, "usage: reverseme code symbols <pattern> [--kind K] [--lang L] [--scope S] [--exact] [--in source|decompiled|all]\n"); return rmhelp::UsageHint("code"); }
    rmsql::Db db; if (!OpenForRead(A, db)) return 2; std::string err, pat = LikePattern(A.pos[0], A.exact);
    bool qualified = A.pos[0].find("::") != std::string::npos || A.pos[0].find('.') != std::string::npos;
    std::string expr = qualified ? "(CASE WHEN s.scope IS NULL OR s.scope = '' THEN s.name ELSE s.scope || '::' || s.name END)" : "s.name";
    std::string sql = "SELECT f.path, s.line, s.kind, s.scope, s.name, f.lang FROM code_symbols s JOIN code_files f ON f.id = s.file WHERE " +
                      expr + " LIKE ?1 ESCAPE '\\'";
    if (!A.kind.empty()) sql += " AND s.kind = ?2";
    if (!A.scope.empty()) sql += " AND s.scope LIKE '%' || ?3 || '%'";
    if (!A.langs.empty()) { sql += " AND f.lang IN ("; for (size_t i = 0; i < A.langs.size(); ++i) sql += (i ? ",'" : "'") + Lower(A.langs[i]) + "'"; sql += ")"; }
    sql += " ORDER BY (s.name = ?4) DESC, length(s.name), f.path, s.line LIMIT " + std::to_string(A.limit);
    rmsql::Stmt s; if (!s.prepare(db.get(), sql, err)) { fprintf(stderr, "[ERROR] %s\n", err.c_str()); return 1; }
    s.t(1, pat); s.t(2, A.kind); s.t(3, A.scope); s.t(4, A.pos[0]);
    std::string js = "["; size_t n = 0;
    if (A.in != "decompiled") while (s.step() == SQLITE_ROW) {
        std::string scope = s.text(3), nm = (scope.empty() ? "" : scope + "::") + s.text(4);
        if (A.json) js += (n ? "," : "") + std::string("{\"in\":\"source\",\"path\":") + JsonStr(s.text(0)) + ",\"line\":" + std::to_string(s.int64(1)) + ",\"kind\":" + JsonStr(s.text(2)) + ",\"scope\":" + JsonStr(scope) + ",\"name\":" + JsonStr(s.text(4)) + "}";
        else printf("%s:%lld  %-9s %s\n", ShowPath(s.text(0)).c_str(), (long long)s.int64(1), s.text(2).c_str(), nm.c_str());
        ++n;
    }
    size_t nsrc = n;
    if (A.in != "source" && A.kind.empty() && db.scalar("SELECT count(*) FROM fn_text") != "0") {
        rmsql::Stmt f; f.prepare(db.get(), "SELECT module, rva, name FROM fn_text WHERE name LIKE ?1 ESCAPE '\\' AND (?2 = '' OR module = ?2 COLLATE NOCASE) ORDER BY length(name), rva LIMIT " + std::to_string(A.limit), err);
        f.t(1, LikePattern(A.pos[0], A.exact)).t(2, A.module);
        while (f.step() == SQLITE_ROW) {
            if (A.json) js += (n ? "," : "") + std::string("{\"in\":\"decompiled\",\"module\":") + JsonStr(f.text(0)) + ",\"rva\":\"0x" + [&] { char b[20]; snprintf(b, sizeof b, "%llX", (unsigned long long)f.int64(1)); return std::string(b); }() + "\",\"name\":" + JsonStr(f.text(2)) + "}";
            else printf("%s+0x%llX  function  %s  [decompiled]\n", f.text(0).c_str(), (unsigned long long)f.int64(1), f.text(2).c_str());
            ++n;
        }
    }
    if (A.json) printf("%s]\n", js.c_str()); else printf("// %zu source symbol(s), %zu decompiled function name(s)\n", nsrc, n - nsrc);
    return 0;
}

inline int CodeRefsCmd(CodeArgs& A) {
    if (A.pos.empty()) { fprintf(stderr, "usage: reverseme code refs <name> [--lang L] [--limit N] [--in source|decompiled|all] [--json]\n"); return rmhelp::UsageHint("code"); }
    rmsql::Db db; if (!OpenForRead(A, db)) return 2; std::string err; size_t n = 0; std::string js = "[";
    if (A.in != "decompiled") {
        std::string sql = "SELECT f.path, r.line, l.text, f.lang FROM code_refs r JOIN code_files f ON f.id = r.file JOIN code_lines l ON l.file = r.file AND l.line = r.line WHERE r.name = ?1";
        if (!A.langs.empty()) { sql += " AND f.lang IN ("; for (size_t i = 0; i < A.langs.size(); ++i) sql += (i ? ",'" : "'") + Lower(A.langs[i]) + "'"; sql += ")"; }
        sql += " ORDER BY f.path, r.line LIMIT " + std::to_string(A.limit);
        rmsql::Stmt s; if (!s.prepare(db.get(), sql, err)) { fprintf(stderr, "[ERROR] %s\n", err.c_str()); return 1; }
        s.t(1, A.pos[0]);
        while (s.step() == SQLITE_ROW) {
            if (A.json) js += (n ? "," : "") + std::string("{\"in\":\"source\",\"path\":") + JsonStr(s.text(0)) + ",\"line\":" + std::to_string(s.int64(1)) + ",\"text\":" + JsonStr(Trim(s.text(2))) + "}";
            else printf("%s:%lld:  %s\n", ShowPath(s.text(0)).c_str(), (long long)s.int64(1), Trim(s.text(2)).substr(0, 160).c_str());
            ++n;
        }
        if (!A.json && n == 0 && db.scalar("SELECT count(*) FROM code_refs") == "0") fprintf(stderr, "[code] note: this index was built with --no-refs; `code search` finds the word instead\n");
    }
    size_t nsrc = n;
    if (A.in != "source" && db.scalar("SELECT count(*) FROM fn_text") != "0") {
        std::vector<Hit> hits; if (!SearchFns(db, "\"" + A.pos[0] + "\"", A.module, A.limit, hits, err)) { fprintf(stderr, "[ERROR] %s\n", err.c_str()); return 1; }
        for (auto& h : hits) {
            if (A.json) js += (n ? "," : "") + HitJson(h);
            else printf("%s+0x%llX  %s  [decompiled, line %d]\n", h.module.c_str(), (unsigned long long)h.rva, h.name.c_str(), h.lines.empty() ? 0 : h.lines[0]);
            ++n;
        }
    }
    if (A.json) printf("%s]\n", js.c_str()); else printf("// %zu source reference(s), %zu decompiled function(s)\n", nsrc, n - nsrc);
    return 0;
}

} // namespace rmcode
