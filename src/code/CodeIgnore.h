#pragma once
// code/CodeIgnore.h -- glob matching and .gitignore rules for the `code index` walker.
// Supports what real .gitignore files use: * ? [..] **, leading / (anchored), trailing /
// (directories only), ! (re-include), # comments. Last matching rule wins, deeper files override.
#include <fstream>
#include <string>
#include <vector>

namespace rmcode {

// glob: '*' = any run without '/', '**' = any run, '?' = one non-'/' char, [a-z] / [!a]
inline bool GlobMatch(const char* p, const char* s) {
    while (*p) {
        if (*p == '*') {
            bool star2 = p[1] == '*';
            while (*p == '*') ++p;
            if (!*p) { if (star2) return true; return strchr(s, '/') == nullptr; }
            for (const char* t = s;; ++t) {
                if (GlobMatch(p, t)) return true;
                if (!*t || (!star2 && *t == '/')) return false;
            }
        }
        if (!*s) return false;
        if (*p == '?') { if (*s == '/') return false; ++p; ++s; continue; }
        if (*p == '[') {
            const char* q = p + 1; bool neg = (*q == '!' || *q == '^'); if (neg) ++q;
            bool hit = false, first = true;
            while (*q && (*q != ']' || first)) {
                first = false;
                if (q[1] == '-' && q[2] && q[2] != ']') { if (*s >= q[0] && *s <= q[2]) hit = true; q += 3; }
                else { if (*s == *q) hit = true; ++q; }
            }
            if (*q != ']') { if (*s != '[') return false; ++p; ++s; continue; }   // not a class: literal '['
            if (hit == neg || *s == '/') return false;
            p = q + 1; ++s; continue;
        }
        if (*p == '\\' && p[1]) ++p;
        if (*p != *s) return false;
        ++p; ++s;
    }
    return !*s;
}

struct IgnRule { std::string pat; bool neg = false, dirOnly = false, anchored = false; };

struct IgnLayer { std::string base; std::vector<IgnRule> rules; };   // base: directory of the .gitignore

inline void LoadIgnoreFile(const std::string& file, const std::string& base, std::vector<IgnLayer>& out) {
    std::ifstream f(file); if (!f) return;
    IgnLayer L; L.base = base; std::string line;
    while (std::getline(f, line)) {
        while (!line.empty() && (line.back() == '\r' || (line.back() == ' ' && (line.size() < 2 || line[line.size() - 2] != '\\')))) line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        IgnRule r;
        if (line[0] == '!') { r.neg = true; line.erase(0, 1); }
        if (!line.empty() && line.back() == '/') { r.dirOnly = true; line.pop_back(); }
        if (!line.empty() && line[0] == '/') { r.anchored = true; line.erase(0, 1); }
        else if (line.find('/') != std::string::npos) r.anchored = true;
        if (line.empty()) continue;
        r.pat = line; L.rules.push_back(r);
    }
    if (!L.rules.empty()) out.push_back(std::move(L));
}

// Is `abs` (under the root being walked) ignored by the layers collected on the way down?
inline bool IsIgnored(const std::vector<IgnLayer>& layers, const std::string& abs, bool isDir) {
    bool ignored = false;
    size_t sl = abs.find_last_of('/'); std::string name = sl == std::string::npos ? abs : abs.substr(sl + 1);
    for (const IgnLayer& L : layers) {
        if (abs.size() <= L.base.size() || abs.compare(0, L.base.size(), L.base) != 0) continue;
        std::string rel = abs.substr(L.base.size() + (abs[L.base.size()] == '/' ? 1 : 0));
        for (const IgnRule& r : L.rules) {
            if (r.dirOnly && !isDir) continue;
            bool m = r.anchored ? GlobMatch(r.pat.c_str(), rel.c_str()) : GlobMatch(r.pat.c_str(), name.c_str());
            if (m) ignored = !r.neg;
        }
    }
    return ignored;
}

} // namespace rmcode
