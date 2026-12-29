#pragma once
// code/CodeCmds3.h -- `code stats` and the RunCode dispatcher.
#include "code/CodeCmds2.h"

namespace rmcode {

inline int CodeStatsCmd(CodeArgs& A) {
    rmsql::Db db; if (!OpenForRead(A, db)) return 2; std::string path = A.db.empty() ? DefaultCodeDb() : A.db, err;
    std::error_code ec; auto bytes = std::filesystem::file_size(FsP(path), ec);
    auto cnt = [&](const char* t) { return db.scalar(std::string("SELECT count(*) FROM ") + t); };
    if (A.json) {
        printf("{\"db\":%s,\"bytes\":%llu,\"files\":%s,\"lines\":%s,\"chunks\":%s,\"symbols\":%s,\"refs\":%s,\"decompiled_functions\":%s}\n", JsonStr(path).c_str(),
               (unsigned long long)(ec ? 0 : bytes), cnt("code_files").c_str(), cnt("code_lines").c_str(), cnt("code_chunks").c_str(), cnt("code_symbols").c_str(),
               cnt("code_refs").c_str(), cnt("fn_text").c_str());
        return 0;
    }
    printf("// code index %s  (%.1f MB; last source index %s, last decompiled index %s)\n", path.c_str(), ec ? 0.0 : bytes / 1048576.0,
           db.scalar("SELECT value FROM code_meta WHERE key='last_index'").c_str(), db.scalar("SELECT value FROM code_meta WHERE key='last_fn_index'").c_str());
    printf("source:  %s file(s), %s line(s), %s chunk(s), %s symbol(s), %s identifier reference(s)\n", Num(atoll(cnt("code_files").c_str())).c_str(),
           Num(atoll(cnt("code_lines").c_str())).c_str(), Num(atoll(cnt("code_chunks").c_str())).c_str(), Num(atoll(cnt("code_symbols").c_str())).c_str(), Num(atoll(cnt("code_refs").c_str())).c_str());
    rmsql::Stmt s; s.prepare(db.get(), "SELECT f.lang, count(*), sum(f.lines), (SELECT count(*) FROM code_symbols y JOIN code_files g ON g.id = y.file WHERE g.lang = f.lang) "
                                       "FROM code_files f GROUP BY f.lang ORDER BY 3 DESC", err);
    printf("  %-12s %8s %10s %9s\n", "language", "files", "lines", "symbols");
    while (s.step() == SQLITE_ROW) printf("  %-12s %8s %10s %9s\n", s.text(0).c_str(), Num(s.int64(1)).c_str(), Num(s.int64(2)).c_str(), Num(s.int64(3)).c_str());
    rmsql::Stmt r; r.prepare(db.get(), "SELECT root, count(*) FROM code_files GROUP BY root ORDER BY root", err);
    while (r.step() == SQLITE_ROW) printf("  root %s  (%s files)\n", r.text(0).c_str(), Num(r.int64(1)).c_str());
    printf("decompiled: %s function(s)\n", Num(atoll(cnt("fn_text").c_str())).c_str());
    rmsql::Stmt m; m.prepare(db.get(), "SELECT module, substr(sha, 1, 16), count(*), sum(bytes), sum(lines) FROM fn_text GROUP BY sha ORDER BY module", err);
    while (m.step() == SQLITE_ROW) printf("  %-20s %s  %8s function(s)  %s line(s)  %.1f MB of C\n", m.text(0).c_str(), m.text(1).c_str(), Num(m.int64(2)).c_str(), Num(m.int64(4)).c_str(), (double)m.int64(3) / 1048576.0);
    return 0;
}

} // namespace rmcode

// reverseme code index|search|symbols|refs|stats
static int RunCode(int argc, char** argv) {
    rmcode::CodeArgs A; std::string err;
    if (!rmcode::ParseCodeArgs(argc, argv, A, err)) { std::cerr << "[ERROR] code: " << err << "\n"; return rmhelp::UsageHint("code"); }
    if (A.sub == "index") return rmcode::CodeIndexCmd(A);
    if (A.sub == "search" || A.sub == "find") return rmcode::CodeSearchCmd(A);
    if (A.sub == "symbols" || A.sub == "sym") return rmcode::CodeSymbolsCmd(A);
    if (A.sub == "refs" || A.sub == "ref") return rmcode::CodeRefsCmd(A);
    if (A.sub == "stats") return rmcode::CodeStatsCmd(A);
    std::cerr << "[ERROR] code: unknown sub-command '" << A.sub << "' (index, search, symbols, refs, stats)\n";
    return rmhelp::UsageHint("code");
}
