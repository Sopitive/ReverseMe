#pragma once
// code/CodeWalk.h -- `code index <dir>...`: walk, filter, hash, and (re)index only what changed.
#include "code/CodeIgnore.h"
#include "code/CodeWrite.h"
#include "sha256.h"
#include <filesystem>
#include <functional>
#include <map>
#include <set>
#include <tuple>
#include <sys/stat.h>

namespace rmcode {

struct IndexOpts {
    std::vector<std::string> roots, excludes, langs;
    bool refs = true, useIgnore = true, allText = false, quiet = false;
    size_t maxFiles = 200000, maxBytes = 2u << 20;
};

inline std::filesystem::path FsP(const std::string& s) { return std::filesystem::path(std::u8string(s.begin(), s.end())); }
inline std::string U8s(const std::filesystem::path& p) { auto s = p.generic_u8string(); return std::string(s.begin(), s.end()); }

struct Walker {
    rmsql::Db& db; const IndexOpts& O; IndexStats& st; CodeWriter& W;
    std::string err; bool capHit = false, force = false; double lastNote = 0;
    std::map<std::string, std::tuple<int64_t, int64_t, int64_t, std::string>> have;   // path -> id, bytes, mtime, sha
    std::set<std::string> seenPaths;
    std::chrono::steady_clock::time_point t0 = std::chrono::steady_clock::now();
    Walker(rmsql::Db& d, const IndexOpts& o, IndexStats& s, CodeWriter& w) : db(d), O(o), st(s), W(w) {}

    double secs() const { return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count(); }
    void progress(const std::string& what) {
        if (O.quiet || secs() - lastNote < 2.0) return;
        lastNote = secs();
        fprintf(stderr, "[code] %6.1fs  %zu file(s) seen, %zu indexed, %zu unchanged  %s\n", secs(), st.seen, st.added + st.changed, st.unchanged, what.c_str());
    }
    bool langWanted(const std::string& lang) const {
        if (O.langs.empty()) return true;
        for (auto& l : O.langs) if (Lower(l) == lang) return true;
        return false;
    }
    bool excluded(const std::string& rel, const std::string& name) const {
        for (auto& g : O.excludes) {
            if (GlobMatch(g.c_str(), name.c_str()) || GlobMatch(g.c_str(), rel.c_str())) return true;
            if (g.find('/') != std::string::npos && GlobMatch(("**/" + g).c_str(), rel.c_str())) return true;
        }
        return false;
    }

    bool file(const std::string& root, const std::string& abs, const std::string& rel, const std::string& lang0) {
        ++st.seen; seenPaths.insert(abs);
        struct stat sb {}; if (::stat(abs.c_str(), &sb) != 0) return true;
        if ((size_t)sb.st_size > O.maxBytes) { ++st.big; return true; }
        int64_t mt = (int64_t)sb.st_mtime;
        auto it = have.find(abs);
        if (!force && it != have.end() && std::get<1>(it->second) == (int64_t)sb.st_size && std::get<2>(it->second) == mt) { ++st.unchanged; return true; }
        std::ifstream f(FsP(abs), std::ios::binary); if (!f) return true;
        std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        if (text.find('\0', 0) != std::string::npos && text.find('\0') < 8000) { ++st.binary; return true; }
        std::string sha = rm_sha256_hex(text.data(), text.size());
        std::string lang = lang0;
        if (lang0 == "c" && rel.size() > 2 && rel.compare(rel.size() - 2, 2, ".h") == 0) lang = SniffHeaderLang(text);
        if (!force && it != have.end() && std::get<3>(it->second) == sha) { W.touch.i(1, mt).t(2, NowUtc()).i(3, std::get<0>(it->second)); W.touch.run(err); ++st.unchanged; return true; }
        std::vector<std::string> lines; SplitLines(text, lines);
        bool re = it != have.end();
        if (re) { W.drop(std::get<0>(it->second), true); ++st.changed; } else ++st.added;
        if (!W.add(root, abs, rel, lang, sha, (int64_t)sb.st_size, mt, lines, O.refs, st, re ? std::get<0>(it->second) : 0)) { err = W.err; return false; }
        if (((st.added + st.changed) % 500) == 0) { db.exec("COMMIT", err); db.exec("BEGIN", err); }   // resumable: a killed run keeps its first N files
        progress(rel);
        return true;
    }

    bool dir(const std::string& root, const std::string& abs, std::vector<IgnLayer> layers) {
        if (O.useIgnore) LoadIgnoreFile(abs + "/.gitignore", abs, layers);
        std::error_code ec; std::vector<std::filesystem::directory_entry> ents;
        for (auto& e : std::filesystem::directory_iterator(FsP(abs), std::filesystem::directory_options::skip_permission_denied, ec)) ents.push_back(e);
        std::sort(ents.begin(), ents.end(), [](const auto& a, const auto& b) { return a.path() < b.path(); });
        for (auto& e : ents) {
            std::string name = U8s(e.path().filename()), full = abs + "/" + name;
            std::string rel = full.size() > root.size() ? full.substr(root.size() + 1) : name;
            std::error_code e2; bool isDir = e.is_directory(e2), isReg = e.is_regular_file(e2);
            if (e.is_symlink(e2)) continue;
            if (name == ".git" || name == ".hg" || name == ".svn") continue;
            if (O.useIgnore && IsIgnored(layers, full, isDir)) { ++st.ignored; continue; }
            if (excluded(rel, name)) { ++st.ignored; continue; }
            if (isDir) { if (!dir(root, full, layers)) return false; continue; }
            if (!isReg) continue;
            std::string lang = LangOfName(name, O.allText);
            if (lang.empty() || !langWanted(lang)) { ++st.wrongLang; continue; }
            if (st.seen >= O.maxFiles) { capHit = true; ++st.capped; continue; }
            if (!file(root, full, rel, lang)) return false;
        }
        return true;
    }
};

} // namespace rmcode
