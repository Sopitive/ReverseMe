#pragma once
// code/CodeIndex.h -- the two indexing entry points: source trees (IndexRoots) and a module's
// decompiled functions (IngestFnDir). Both are incremental: unchanged files / functions are skipped.
#include "code/CodeWalk.h"
#include "rm_json.h"

namespace rmcode {

inline std::string GitRootChain(const std::string& root, std::vector<IgnLayer>& layers) {
    // .gitignore files of the directories above `root` up to the repository root (outermost first)
    std::vector<std::string> chain; std::filesystem::path p = FsP(root).parent_path();
    std::error_code ec; bool found = false;
    for (int i = 0; i < 12 && !p.empty(); ++i, p = p.parent_path()) {
        chain.push_back(U8s(p));
        if (std::filesystem::exists(p / ".git", ec)) { found = true; break; }
        if (p == p.parent_path()) break;
    }
    if (!found) return "";
    for (size_t i = chain.size(); i-- > 0;) LoadIgnoreFile(chain[i] + "/.gitignore", chain[i], layers);
    return chain.back();
}

inline bool IndexRoots(rmsql::Db& db, const IndexOpts& O, bool prune, IndexStats& st, std::string& err) {
    CodeWriter W(db); if (!W.prepare()) { err = W.err; return false; }
    Walker w(db, O, st, W); std::string e;
    w.force = db.scalar("SELECT value FROM code_meta WHERE key='scanner'") != std::to_string(kScannerVersion);
    db.exec("BEGIN", e);
    for (const std::string& r0 : O.roots) {
        std::error_code ec; std::filesystem::path ap = std::filesystem::absolute(FsP(r0), ec).lexically_normal();
        if (ap.filename().empty()) ap = ap.parent_path();
        std::string root = U8s(ap);
        if (!std::filesystem::exists(ap, ec)) { err = "no such file or directory: " + r0; db.exec("ROLLBACK", e); return false; }
        w.have.clear(); w.seenPaths.clear();
        { rmsql::Stmt s; s.prepare(db.get(), "SELECT path, id, bytes, mtime, sha FROM code_files WHERE root=?1", e); s.t(1, root);
          while (s.step() == SQLITE_ROW) w.have[s.text(0)] = { s.int64(1), s.int64(2), s.int64(3), s.text(4) }; }
        std::vector<IgnLayer> layers; if (O.useIgnore) GitRootChain(root, layers);
        if (std::filesystem::is_directory(ap, ec)) { if (!w.dir(root, root, layers)) { err = w.err; db.exec("ROLLBACK", e); return false; } }
        else { std::string nm = U8s(ap.filename()); std::string lang = LangOfName(nm, true);
               if (!w.file(U8s(ap.parent_path()), root, nm, lang)) { err = w.err; db.exec("ROLLBACK", e); return false; } }
        for (auto& kv : w.have) {
            bool gone = !std::filesystem::exists(FsP(kv.first), ec);
            if (gone || (prune && !w.seenPaths.count(kv.first))) { W.drop(std::get<0>(kv.second), false); ++st.removed; }
        }
    }
    db.exec("INSERT OR REPLACE INTO code_meta VALUES('last_index', '" + NowUtc() + "')", e);
    db.exec("INSERT OR REPLACE INTO code_meta VALUES('scanner', '" + std::to_string(kScannerVersion) + "')", e);
    if (!db.exec("COMMIT", err)) return false;
    if (w.capHit) err = "stopped at --max-files " + std::to_string(O.maxFiles) + " (" + std::to_string(st.capped) + " more file(s) not indexed)";
    return true;
}

// <dir>/fn/<RVA8>.c (a `decompile-all` tree) or <dir>/<RVA>.c. Names come from manifest.jsonl when there is one.
inline bool IngestFnDir(rmsql::Db& db, const std::string& dir, const std::string& module, const std::string& sha,
                        bool quiet, IndexStats& st, std::string& err, bool prune = true) {
    std::error_code ec; std::string fnDir = std::filesystem::is_directory(FsP(dir + "/fn"), ec) ? dir + "/fn" : dir;
    std::map<uint32_t, std::string> names;
    { std::ifstream mf(FsP(dir + "/manifest.jsonl")); std::string line;
      while (std::getline(mf, line)) { rmjson::Value v; std::string pe; if (!rmjson::Parse(line, v, pe) || !v.isObj()) continue;
          uint32_t r = (uint32_t)strtoul(v["rva"].str("0").c_str(), nullptr, 16); if (r) names[r] = v["name"].str(); } }
    std::map<uint32_t, std::pair<int64_t, std::string>> have;
    std::string e; rmsql::Stmt q; q.prepare(db.get(), "SELECT rva, id, csha FROM fn_text WHERE sha=?1", e); q.t(1, sha);
    while (q.step() == SQLITE_ROW) have[(uint32_t)q.int64(0)] = { q.int64(1), q.text(2) };
    rmsql::Stmt ins, fts, del, ftsDel;
    if (!ins.prepare(db.get(), "INSERT INTO fn_text(module, sha, rva, name, bytes, lines, csha, text) VALUES(?,?,?,?,?,?,?,?)", err) ||
        !fts.prepare(db.get(), "INSERT INTO fn_fts(rowid, text) VALUES(?,?)", err) ||
        !ftsDel.prepare(db.get(), "INSERT INTO fn_fts(fn_fts, rowid, text) SELECT 'delete', id, text FROM fn_text WHERE id=?", err) ||
        !del.prepare(db.get(), "DELETE FROM fn_text WHERE id=?", err)) return false;
    std::vector<std::filesystem::path> files;
    for (auto& f : std::filesystem::directory_iterator(FsP(fnDir), ec)) if (f.path().extension() == ".c") files.push_back(f.path());
    std::sort(files.begin(), files.end());
    if (files.empty()) { err = "no <rva>.c files under " + fnDir; return false; }
    auto t0 = std::chrono::steady_clock::now(); size_t n = 0; std::set<uint32_t> seen;
    db.exec("BEGIN", e);
    for (auto& fp : files) {
        std::string stem = U8s(fp.stem()); char* endp = nullptr; unsigned long rva = strtoul(stem.c_str(), &endp, 16);
        if (!endp || *endp) continue;
        ++n; seen.insert((uint32_t)rva);
        std::ifstream f(fp, std::ios::binary); std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        std::string csha = rm_sha256_hex(text.data(), text.size());
        auto it = have.find((uint32_t)rva);
        if (it != have.end() && it->second.second == csha) { ++st.fnsUnchanged; continue; }
        if (it != have.end()) { ftsDel.i(1, it->second.first).run(e); del.i(1, it->second.first).run(e); }
        size_t lines = 0; for (char c : text) if (c == '\n') ++lines;
        auto nm = names.find((uint32_t)rva); char dflt[24]; snprintf(dflt, sizeof dflt, "sub_%lX", rva);
        ins.t(1, module).t(2, sha).i(3, (int64_t)rva).t(4, nm != names.end() ? nm->second : std::string(dflt)).i(5, (int64_t)text.size()).i(6, (int64_t)lines).t(7, csha).t(8, text);
        if (!ins.run(err)) { db.exec("ROLLBACK", e); return false; }
        fts.i(1, sqlite3_last_insert_rowid(db.get())).t(2, text); if (!fts.run(err)) { db.exec("ROLLBACK", e); return false; }
        ++st.fns; st.lines += lines;
        if (st.fns % 4000 == 0) { db.exec("COMMIT", e); db.exec("BEGIN", e); }
        if (!quiet && st.fns % 2000 == 0)
            fprintf(stderr, "[code] %6.1fs  %zu / %zu decompiled function(s) indexed\n", std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count(), n, files.size());
    }
    if (prune) for (auto& kv : have) if (!seen.count(kv.first)) { ftsDel.i(1, kv.second.first).run(e); del.i(1, kv.second.first).run(e); ++st.fnsRemoved; }
    db.exec("INSERT OR REPLACE INTO code_meta VALUES('last_fn_index', '" + NowUtc() + "')", e);
    return db.exec("COMMIT", err);
}

} // namespace rmcode
