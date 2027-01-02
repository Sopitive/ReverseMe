#pragma once
// code/CodeCmds.h -- the sub-commands of `reverseme code` and its dispatcher RunCode.
#include "code/CodeVerb.h"
#include "TermSafe.h"

namespace rmcode {

inline std::string Num(long long v) { std::string s = std::to_string(v), o; int c = 0; for (size_t i = s.size(); i-- > 0;) { o.insert(o.begin(), s[i]); if (++c % 3 == 0 && i > 0 && s[i - 1] != '-') o.insert(o.begin(), ','); } return o; }

inline int CodeIndexCmd(CodeArgs& A) {
    if (A.pos.empty() && A.decompiled.empty()) { fprintf(stderr, "usage: reverseme code index <dir|file>... [--decompiled <module|dir>] [--lang c,cpp,...] [--exclude GLOB]\n"); return rmhelp::UsageHint("code"); }
    std::string path = A.db.empty() ? DefaultCodeDb() : A.db, err; rmsql::Db db;
    if (!OpenCodeDb(db, path, true, err)) { fprintf(stderr, "[ERROR] code index: %s\n", err.c_str()); return 3; }
    A.io.roots = A.pos; IndexStats st; auto t0 = std::chrono::steady_clock::now();
    auto secs = [&] { return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count(); };
    if (!A.pos.empty()) {
        bool ok = IndexRoots(db, A.io, A.prune, st, err);
        if (!ok) { fprintf(stderr, "[ERROR] code index: %s\n", err.c_str()); return 3; }
        printf("// code index: %zu root(s) -> %s\n", A.pos.size(), path.c_str());
        printf("// files: %s seen, %s new, %s changed, %s unchanged, %s removed; skipped %s ignored, %s binary, %s over %zu bytes, %s other language\n",
               Num(st.seen).c_str(), Num(st.added).c_str(), Num(st.changed).c_str(), Num(st.unchanged).c_str(), Num(st.removed).c_str(),
               Num(st.ignored).c_str(), Num(st.binary).c_str(), Num(st.big).c_str(), A.io.maxBytes, Num(st.wrongLang).c_str());
        printf("// %s line(s), %s chunk(s), %s symbol(s), %s identifier reference(s) written this run\n",
               Num(st.lines).c_str(), Num(st.chunks).c_str(), Num(st.symbols).c_str(), Num(st.refs).c_str());
        if (!err.empty()) fprintf(stderr, "[code] warning: %s\n", err.c_str());
    }
    if (!A.decompiled.empty()) { int rc = IngestDecompiled(db, A, st); if (rc) return rc; }
    std::error_code ec; auto bytes = std::filesystem::file_size(FsP(path), ec);
    printf("// %.1f s; %s is %.1f MB   (search: reverseme code search \"<words>\")\n", secs(), path.c_str(), ec ? 0.0 : bytes / 1048576.0);
    return err.empty() || A.pos.empty() ? 0 : 0;
}

inline bool OpenForRead(const CodeArgs& A, rmsql::Db& db) {
    std::string path = A.db.empty() ? DefaultCodeDb() : A.db, err;
    std::error_code ec;
    if (!std::filesystem::exists(FsP(path), ec)) { fprintf(stderr, "[ERROR] no code index at %s: run `reverseme code index <dir>` first\n", path.c_str()); return false; }
    if (!OpenCodeDb(db, path, false, err)) { fprintf(stderr, "[ERROR] %s\n", err.c_str()); return false; }
    return true;
}

inline int CodeSearchCmd(CodeArgs& A) {
    if (A.pos.empty()) { fprintf(stderr, "usage: reverseme code search \"<fts query>\" [--in source|decompiled|all] [--lang L] [--context N] [--limit N] [--json]\n"); return rmhelp::UsageHint("code"); }
    rmsql::Db db; if (!OpenForRead(A, db)) return 2;
    std::string q; for (size_t i = 0; i < A.pos.size(); ++i) q += (i ? " " : "") + A.pos[i];
    if (A.literal) q = LiteralQuery(q);
    if (A.in != "all" && A.in != "source" && A.in != "decompiled") { fprintf(stderr, "[ERROR] --in wants source, decompiled or all\n"); return 2; }
    bool wantSrc = A.in != "decompiled", wantFn = A.in != "source";
    if (wantFn && db.scalar("SELECT count(*) FROM fn_text") == "0") { wantFn = false; if (A.in == "decompiled") { fprintf(stderr, "[ERROR] no decompiled functions indexed: `reverseme code index --decompiled <module>`\n"); return 2; } }
    if (wantSrc && db.scalar("SELECT count(*) FROM code_files") == "0") { wantSrc = false; if (A.in == "source") { fprintf(stderr, "[ERROR] no source indexed: `reverseme code index <dir>`\n"); return 2; } }
    std::vector<Hit> src, fns; std::string err, qq = q;
    auto run = [&](bool fn, std::vector<Hit>& out) {
        for (int attempt = 0; attempt < 2; ++attempt) {
            out.clear(); err.clear();
            bool ok = fn ? SearchFns(db, qq, A.module, A.limit, out, err) : SearchSource(db, qq, A.langs, A.limit, out, err);
            if (ok) return true;
            if (attempt == 0 && IsFtsSyntaxError(err) && !A.literal) {
                qq = LiteralQuery(q); fprintf(stderr, "[code] not valid FTS5 syntax (%s); searching the words as a literal AND instead: %s\n", err.c_str(), qq.c_str()); continue; }
            return false;
        }
        return false; };
    if ((wantSrc && !run(false, src)) || (wantFn && !run(true, fns))) { fprintf(stderr, "[ERROR] code search: %s\n", err.c_str()); return 1; }
    bool color = !A.json && isatty(1) && *termsafe::Colour("x");
    if (A.json) {
        std::string o = "[";
        for (auto* v : { &src, &fns }) for (auto& h : *v) { o += (o.size() > 1 ? "," : "") + HitJson(h); }
        printf("%s]\n", o.c_str()); return 0;
    }
    int n = 0;
    for (auto& h : src) {
        char sc[24]; snprintf(sc, sizeof sc, "%.2f", h.score);
        printf("%2d. %s:%d  [%s]  score %s  (lines %d-%d)\n", ++n, ShowPath(h.path).c_str(), h.lines.empty() ? h.from : h.lines[0], h.lang.c_str(), sc, h.from, h.to);
        if (A.ctx >= 0) PrintContext(db, h, A.ctx, color); else PrintSnippet(h.snippet, color);
    }
    if (wantSrc) printf("// %zu source hit(s)%s\n", src.size(), (long)src.size() >= A.limit ? " (--limit N for more)" : "");
    n = 0;
    for (auto& h : fns) {
        char sc[24]; snprintf(sc, sizeof sc, "%.2f", h.score);
        printf("%2d. %s+0x%llX  %s  [decompiled]  score %s\n", ++n, h.module.c_str(), (unsigned long long)h.rva, h.name.c_str(), sc);
        if (A.ctx >= 0) PrintContext(db, h, A.ctx, color); else PrintSnippet(h.snippet, color);
    }
    if (wantFn) printf("// %zu decompiled function hit(s)%s\n", fns.size(), (long)fns.size() >= A.limit ? " (--limit N for more)" : "");
    return 0;
}

} // namespace rmcode
