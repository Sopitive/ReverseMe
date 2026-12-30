#pragma once
// code/CodeWrite.h -- inserting one source file into the code index (and removing it again).
#include "code/CodeScan.h"
#include "code/CodeSchema.h"
#include <chrono>
#include <ctime>

namespace rmcode {

struct IndexStats {
    size_t seen = 0, added = 0, changed = 0, unchanged = 0, removed = 0, ignored = 0, binary = 0, big = 0, wrongLang = 0;
    size_t lines = 0, chunks = 0, symbols = 0, refs = 0, capped = 0, fns = 0, fnsUnchanged = 0, fnsRemoved = 0;
};

inline std::string NowUtc() {
    time_t now = time(nullptr); struct tm g; char b[32] = "?";
    if (gmtime_s(&g, &now) == 0) strftime(b, sizeof b, "%Y-%m-%dT%H:%M:%SZ", &g);
    return b;
}

inline void SplitLines(const std::string& text, std::vector<std::string>& lines) {
    size_t i = 0, n = text.size();
    while (i < n) {
        size_t e = text.find('\n', i); if (e == std::string::npos) e = n;
        size_t le = e; if (le > i && text[le - 1] == '\r') --le;
        lines.push_back(text.substr(i, le - i));
        i = e + 1;
    }
}

struct CodeWriter {
    rmsql::Db& db; std::string err;
    rmsql::Stmt insFile, insLine, insChunk, insFts, insSym, insRef, touch;
    rmsql::Stmt delLines, delFts, delChunks, delSyms, delRefs, delFile;
    explicit CodeWriter(rmsql::Db& d) : db(d) {}

    bool prepare() {
        std::string e;
        bool ok = insFile.prepare(db.get(), "INSERT INTO code_files(root, path, rel, lang, sha, bytes, lines, mtime, indexed) VALUES(?,?,?,?,?,?,?,?,?)", e)
            && insLine.prepare(db.get(), "INSERT INTO code_lines VALUES(?,?,?)", e)
            && insChunk.prepare(db.get(), "INSERT INTO code_chunks(file, line_from, line_to) VALUES(?,?,?)", e)
            && insFts.prepare(db.get(), "INSERT INTO code_fts(rowid, text, path) VALUES(?,?,?)", e)
            && insSym.prepare(db.get(), "INSERT INTO code_symbols VALUES(?,?,?,?,?)", e)
            && insRef.prepare(db.get(), "INSERT INTO code_refs VALUES(?,?,?)", e)
            && touch.prepare(db.get(), "UPDATE code_files SET mtime=?, indexed=? WHERE id=?", e)
            && delLines.prepare(db.get(), "DELETE FROM code_lines WHERE file=?", e)
            && delFts.prepare(db.get(), "DELETE FROM code_fts WHERE rowid IN (SELECT id FROM code_chunks WHERE file=?)", e)
            && delChunks.prepare(db.get(), "DELETE FROM code_chunks WHERE file=?", e)
            && delSyms.prepare(db.get(), "DELETE FROM code_symbols WHERE file=?", e)
            && delRefs.prepare(db.get(), "DELETE FROM code_refs WHERE file=?", e)
            && delFile.prepare(db.get(), "DELETE FROM code_files WHERE id=?", e);
        if (!ok) err = e; return ok;
    }

    // the rows of a file; keepRow: leave code_files for re-use of the id (a re-index)
    bool drop(int64_t id, bool keepRow) {
        std::string e;
        delFts.i(1, id).run(e); delChunks.i(1, id).run(e); delLines.i(1, id).run(e);
        delSyms.i(1, id).run(e); delRefs.i(1, id).run(e);
        if (!keepRow) delFile.i(1, id).run(e);
        return true;
    }

    bool add(const std::string& root, const std::string& path, const std::string& rel, const std::string& lang,
             const std::string& sha, int64_t bytes, int64_t mtime, const std::vector<std::string>& lines, bool refs,
             IndexStats& st, int64_t reuseId = 0) {
        std::string e; int64_t id = reuseId;
        if (!id) {
            insFile.t(1, root).t(2, path).t(3, rel).t(4, lang).t(5, sha).i(6, bytes).i(7, (int64_t)lines.size()).i(8, mtime).t(9, NowUtc());
            if (!insFile.run(err)) return false;
            id = sqlite3_last_insert_rowid(db.get());
        } else {
            db.exec("UPDATE code_files SET lang='" + lang + "', sha='" + sha + "', bytes=" + std::to_string(bytes) + ", lines=" +
                    std::to_string(lines.size()) + ", mtime=" + std::to_string(mtime) + ", indexed='" + NowUtc() + "' WHERE id=" + std::to_string(id), e);
        }
        std::vector<Sym> syms; ScanSymbols(lang, lines, syms);
        std::vector<std::string> store; store.reserve(lines.size());
        for (size_t i = 0; i < lines.size(); ++i) {
            store.push_back(lines[i].size() > 1000 ? lines[i].substr(0, 1000) + "..." : lines[i]);
            insLine.i(1, id).i(2, (int64_t)i + 1).t(3, store.back()); if (!insLine.run(err)) return false;
        }
        for (const Chunk& c : MakeChunks(store, syms)) {
            insChunk.i(1, id).i(2, c.from).i(3, c.to); if (!insChunk.run(err)) return false;
            int64_t cid = sqlite3_last_insert_rowid(db.get()); std::string txt;
            for (int l = c.from; l <= c.to; ++l) { txt += store[l - 1]; txt += '\n'; }
            insFts.i(1, cid).t(2, txt).t(3, rel); if (!insFts.run(err)) return false;
            ++st.chunks;
        }
        for (const Sym& s : syms) { insSym.i(1, id).i(2, s.line).t(3, s.kind).t(4, s.name).tn(5, s.scope); if (!insSym.run(err)) return false; ++st.symbols; }
        if (refs && HasSymbols(lang) && lang != "md")
            for (size_t i = 0; i < store.size(); ++i)
                ForEachIdent(store[i], [&](const std::string& w) { insRef.i(1, id).i(2, (int64_t)i + 1).t(3, w); insRef.run(err); ++st.refs; });
        st.lines += lines.size();
        return true;
    }
};

} // namespace rmcode
