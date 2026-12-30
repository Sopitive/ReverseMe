// winapp/WaPath.cpp -- see WaPath.h.
#include "winapp/WaPath.h"
#include <filesystem>
#include <map>
#include <mutex>
namespace fs = std::filesystem;

namespace wa {

// Directory listings are cached (lower-case name -> real name): a case-sensitive mount needs a listing per component
// whenever the spelling differs, and thousands of registry paths resolve into the same few folders.
static std::string ChildCI(const std::string& dir, const std::string& name) {
    static std::mutex mu; static std::map<std::string, std::map<std::string, std::string>> cache;
    std::error_code ec;
    std::string direct = dir.empty() ? name : (dir.back() == '/' ? dir + name : dir + "/" + name);
    if (fs::exists(direct, ec)) return direct;
    std::lock_guard<std::mutex> lk(mu);
    auto it = cache.find(dir);
    if (it == cache.end()) {
        auto& m = cache[dir];
        for (fs::directory_iterator d(dir.empty() ? "." : dir, ec), e; !ec && d != e; d.increment(ec)) { std::string n = d->path().filename().string(); m.emplace(Lower(n), n); }
        it = cache.find(dir);
    }
    auto f = it->second.find(Lower(name)); if (f == it->second.end()) return "";
    return dir.empty() ? f->second : (dir.back() == '/' ? dir + f->second : dir + "/" + f->second);
}

std::string ResolveCI(const std::string& path) {
    std::error_code ec;
    if (fs::exists(path, ec)) return path;
    std::string cur = !path.empty() && path[0] == '/' ? "/" : "";
    for (auto& part : Split(path, '/')) {
        if (part.empty()) continue;
        cur = ChildCI(cur, part);
        if (cur.empty()) return "";
    }
    return cur;
}

bool WildMatch(const std::string& pat, const std::string& s) {
    size_t p = 0, i = 0, star = std::string::npos, mark = 0;
    while (i < s.size()) {
        if (p < pat.size() && (pat[p] == '?' || IEq(pat.substr(p, 1), s.substr(i, 1)))) { ++p; ++i; }
        else if (p < pat.size() && pat[p] == '*') { star = p++; mark = i; }
        else if (star != std::string::npos) { p = star + 1; i = ++mark; }
        else return false;
    }
    while (p < pat.size() && pat[p] == '*') ++p;
    return p == pat.size();
}

static void Walk(const std::string& dir, bool rec, std::vector<std::string>& out) {
    std::error_code ec;
    std::vector<std::string> subs;
    for (fs::directory_iterator it(dir, fs::directory_options::skip_permission_denied, ec), e; !ec && it != e; it.increment(ec)) {
        std::error_code e2; std::string p = it->path().string();
        if (it->is_directory(e2)) { if (rec && !it->is_symlink(e2)) subs.push_back(p); } else if (it->is_regular_file(e2)) out.push_back(p);
    }
    for (auto& s : subs) Walk(s, rec, out);
}

static void ExpandOne(const std::string& base, const std::vector<std::string>& parts, size_t i, std::vector<std::string>& out) {
    if (i == parts.size()) { out.push_back(base); return; }
    const std::string& c = parts[i];
    std::string sep = base.empty() ? "" : (base.back() == '/' ? "" : "/");
    if (c.find_first_of("*?") == std::string::npos) {
        std::string nx = ChildCI(base.empty() ? "" : base, c); if (!nx.empty()) ExpandOne(nx, parts, i + 1, out); return;
    }
    std::error_code ec; std::vector<std::string> names;
    for (fs::directory_iterator it(base.empty() ? "." : base, ec), e; !ec && it != e; it.increment(ec)) {
        std::string n = it->path().filename().string(); if (WildMatch(c, n)) names.push_back(n);
    }
    std::sort(names.begin(), names.end());
    for (auto& n : names) ExpandOne(base + sep + n, parts, i + 1, out);
}

std::vector<std::string> ExpandPaths(const std::vector<std::string>& patterns, bool recursive, std::string& err) {
    std::vector<std::string> out;
    for (auto& pat : patterns) {
        if (pat.empty()) { err += "empty path (an unmatched shell glob?)\n"; continue; }
        std::vector<std::string> hits; std::string b = pat;
        if (b.find_first_of("*?") == std::string::npos) { std::string r = ResolveCI(b); if (!r.empty()) hits.push_back(r); }
        else { std::vector<std::string> parts; for (auto& x : Split(b, '/')) if (!x.empty() || parts.empty()) parts.push_back(x);
               std::string base = b[0] == '/' ? "/" : ""; if (b[0] == '/' && !parts.empty()) parts.erase(parts.begin());
               ExpandOne(base == "/" ? "/" : "", parts, 0, hits); }
        if (hits.empty()) { err += "no match: " + pat + "\n"; continue; }
        for (auto& h : hits) { std::error_code ec; if (fs::is_directory(h, ec)) Walk(h, recursive, out); else out.push_back(h); }
    }
    std::sort(out.begin(), out.end()); out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

} // namespace wa
