#pragma once
// sdk/Unknown.h -- libraries NO profile covers. Step 1: style tokens. A library tends to label what it
// says in one style: a source directory (`...\xyz\src\...`), an identifier prefix (`png_`, `ov_`, `hk`),
// a C++ namespace (`Foo::`), a message prefix (`inflate: `). A token is interesting when the functions
// that mention it are few, numerous enough, and all sit in ONE address cluster (Unknown2.h).
#include "Own.h"
#include <regex>

namespace sdk {

struct UnkLib {
    std::string name; std::vector<uint32_t> fns; uint32_t lo = 0, hi = 0; size_t bytes = 0, strings = 0;
    double conf = 0, entryFrac = 0, outFrac = 0; std::vector<std::string> evidence, tokens;
};

struct Tok { char kind; std::string key; };

inline bool GenericDir(const std::string& d) {
    static const char* g[] = { "src", "source", "sources", "include", "inc", "lib", "libs", "common", "core", "util", "utils", "base", "win32", "windows", "x64", "x86",
        "release", "debug", "build", "projects", "main", "private", "public", "internal", "detail", "platform", "code", "engine", "game", "shared", "libraries", "third_party", "thirdparty", "external", "d:", "c:", "e:", "z:", ".." , "." };
    for (auto x : g) if (d == x) return true; return d.empty() || d.size() < 3;
}

// the source path inside a string: `[rec] c:/a/b.cpp (12)` -> `c:/a/b.cpp` (whole string when there is no drive)
inline std::string PathOf(const std::string& t) {
    size_t st = 0;
    for (size_t i = 0; i + 2 < t.size(); ++i) if (isalpha((unsigned char)t[i]) && t[i + 1] == ':' && (t[i + 2] == '\\' || t[i + 2] == '/')) { st = i; break; }
    size_t e = st + (st || (t.size() > 2 && t[1] == ':') ? 3 : 0);
    while (e < t.size() && t[e] != ' ' && t[e] != '"' && t[e] != '(' && t[e] != '|' && t[e] != ',') ++e;
    return t.substr(st, e - st);
}

inline bool SourceFileName(const std::string& f) {
    size_t d = f.rfind('.'); if (d == std::string::npos || d == 0 || f.size() - d > 5) return false; std::string e = f.substr(d + 1);
    return e == "c" || e == "cc" || e == "cpp" || e == "cxx" || e == "h" || e == "hpp" || e == "inl" || e == "s" || e == "asm" || e == "ipp" || e == "hxx";
}

inline bool ThirdPartyDir(const std::string& d) {
    static const char* g[] = { "third_party", "thirdparty", "3rdparty", "external", "extern", "vendor", "libraries", "deps", "contrib", "middleware", "redist", "sdk" };
    for (auto x : g) if (d == x) return true; return false;
}

// The module's own source root: the longest directory prefix shared by at least half of all the source paths
// its strings mention (`d:/projects/game/main/`). Paths under it are the game's own code unless they pass
// through a third-party directory (`.../libraries/xyz/`).
inline std::vector<std::string> GameRoot(const Input& I, const std::vector<int16_t>* owner = nullptr) {
    std::vector<std::vector<std::string>> ps; std::vector<uint8_t> use(I.strText.size(), owner ? 0 : 1);
    if (owner) for (size_t f = 0; f < I.n(); ++f) if ((*owner)[f] < 0) for (uint32_t id : I.strs[f]) use[id] = 1;     // the game's paths: strings its own (unattributed) functions mention
    for (size_t si = 0; si < I.strText.size(); ++si) { if (!use[si]) continue; std::string t = PathOf(I.strText[si]); if (t.size() < 6 || t.size() > 200 || (t.find('\\') == std::string::npos && t.find('/') == std::string::npos)) continue;
        std::vector<std::string> c; std::string cur; for (char ch : t) { if (ch == '/' || ch == '\\') { c.push_back(cur); cur.clear(); } else cur += (char)tolower((unsigned char)ch); }
        if (SourceFileName(cur) && c.size() >= 3) ps.push_back(c); }
    std::vector<std::string> root; std::vector<size_t> alive(ps.size()); for (size_t i = 0; i < ps.size(); ++i) alive[i] = i;
    for (size_t d = 0; d < 12; ++d) { std::map<std::string, std::vector<size_t>> ch; for (size_t i : alive) if (ps[i].size() > d + 1) ch[ps[i][d]].push_back(i);
        const std::vector<size_t>* b = nullptr; std::string bk; for (auto& kv : ch) if (!b || kv.second.size() > b->size()) { b = &kv.second; bk = kv.first; }
        if (d > 0 && (root.back() == "source" || root.back() == "src" || root.back() == "sources")) break;
        if (!b || b->size() * (d == 0 ? 3 : 2) < (d == 0 ? ps.size() : alive.size())) break; root.push_back(bk); alive = *b; }
    return root;
}

inline void TokensOf(const std::string& s0, std::vector<Tok>& out, const std::vector<std::string>* root = nullptr) {
    out.clear(); if (s0.size() < 5 || s0.size() > 240) return;
    std::string s = (s0.find('/') != std::string::npos || s0.find('\\') != std::string::npos) ? PathOf(s0) : s0;
    bool sep = s.find('/') != std::string::npos || s.find('\\') != std::string::npos;
    if (sep) {
        std::vector<std::string> c; std::string cur;
        for (char ch : s) { if (ch == '/' || ch == '\\') { c.push_back(cur); cur.clear(); } else cur += (char)tolower((unsigned char)ch); }
        bool file = SourceFileName(cur);
        bool own = root && !root->empty() && c.size() >= root->size(); if (own) for (size_t k = 0; k < root->size(); ++k) if (c[k] != (*root)[k]) { own = false; break; }
        if (own) for (auto& d : c) if (ThirdPartyDir(d)) { own = false; break; }
        if (file && c.size() >= 2 && !own) {                                         // every run of 1..3 neighbouring non-generic directories
            for (size_t k = 0; k + 1 < c.size(); ++k) { std::string key;
                for (size_t j = k; j + 1 < c.size() && j < k + 3; ++j) { if (GenericDir(c[j])) break; key += (j > k ? "/" : "") + c[j]; out.push_back({ 'P', key }); } } }
        return;
    }
    if (s.find(' ') == std::string::npos) {
        static const std::regex pre(R"(^([A-Za-z][A-Za-z0-9]{1,6}_)[A-Za-z0-9_]{3,}$)"), ns(R"(^([A-Za-z_][A-Za-z0-9_]{2,30})::)"), cam(R"(^([a-z]{2,4})[A-Z][a-z0-9]+[A-Za-z0-9]*$)");
        std::smatch m;
        if (std::regex_search(s, m, pre)) out.push_back({ 'I', m[1].str() });
        else if (std::regex_search(s, m, ns)) out.push_back({ 'N', m[1].str() });
        else if (std::regex_search(s, m, cam)) out.push_back({ 'C', m[1].str() });
    } else { static const std::regex msg(R"(^([a-zA-Z0-9_]{3,16}): [A-Za-z%])"), br(R"(^\[([A-Za-z0-9_]{3,16})\] )"); std::smatch m;
        if (std::regex_search(s, m, msg) || std::regex_search(s, m, br)) out.push_back({ 'M', m[1].str() }); }
}

inline std::string TokenRegex(const Tok& t) {
    auto esc = [](const std::string& x) { std::string o; for (char c : x) { if (strchr(".^$|()[]{}*+?\\", c)) o += '\\'; o += c; } return o; };
    if (t.kind == 'P') { std::string o = "[\\\\/]"; for (char c : t.key) { if (c == '/') o += "[\\\\/]"; else { if (strchr(".^$|()[]{}*+?\\", c)) o += '\\'; o += c; } } return o + "[\\\\/]"; }
    if (t.kind == 'N') return "^" + esc(t.key) + "::";
    if (t.kind == 'M') return "^" + esc(t.key) + ": |^\\[" + esc(t.key) + "\\] ";
    if (t.kind == 'C') return "^" + esc(t.key) + "[A-Z][a-z0-9]";
    return "^" + esc(t.key) + "[A-Za-z0-9_]{3,}$";
}

} // namespace sdk
#include "Unknown2.h"
