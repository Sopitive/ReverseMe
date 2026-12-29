#pragma once
// code/CodeOut.h -- printing hits for `code search` / `code symbols` / `code refs`.
#include "code/CodeSearch.h"
#include <cstdio>
#include <unistd.h>

namespace rmcode {

inline std::string ShowPath(const std::string& abs) {   // relative to the working directory when under it
    std::error_code ec; std::string cwd = U8s(std::filesystem::current_path(ec));
    if (!cwd.empty() && abs.size() > cwd.size() + 1 && abs.compare(0, cwd.size(), cwd) == 0 && abs[cwd.size()] == '/') return abs.substr(cwd.size() + 1);
    return abs;
}

// raw snippet (\x01 hit \x02) -> display text: ANSI bold on a terminal, guillemets elsewhere
inline std::string Mark(const std::string& s, bool color) {
    std::string o;
    for (char c : s) {
        if (c == '\x01') o += color ? "\x1b[1;33m" : "\xC2\xAB";
        else if (c == '\x02') o += color ? "\x1b[0m" : "\xC2\xBB";
        else o += c;
    }
    return o;
}

inline void PrintSnippet(const std::string& snip, bool color) {
    std::string m = Mark(snip, color), line;
    for (size_t i = 0; i <= m.size(); ++i) {
        if (i == m.size() || m[i] == '\n') { if (!Trim(line).empty()) printf("      %s\n", line.c_str()); line.clear(); }
        else line += m[i];
    }
}

inline std::string JsonStr(const std::string& s) {
    std::string o = "\"";
    for (unsigned char c : s) {
        if (c == '"') o += "\\\""; else if (c == '\\') o += "\\\\"; else if (c == '\n') o += "\\n"; else if (c == '\r') o += "\\r";
        else if (c == '\t') o += "\\t"; else if (c == 1) o += "\xC2\xAB"; else if (c == 2) o += "\xC2\xBB";
        else if (c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04x", c); o += b; } else o += (char)c;
    }
    return o + "\"";
}

inline std::string HitJson(const Hit& h) {
    std::string o = "{";
    if (h.fn) {
        char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)h.rva);
        o += "\"in\":\"decompiled\",\"module\":" + JsonStr(h.module) + ",\"rva\":\"" + b + "\",\"name\":" + JsonStr(h.name);
    } else {
        o += "\"in\":\"source\",\"path\":" + JsonStr(h.path) + ",\"lang\":" + JsonStr(h.lang) + ",\"line_from\":" + std::to_string(h.from) +
             ",\"line_to\":" + std::to_string(h.to);
    }
    char sc[32]; snprintf(sc, sizeof sc, "%.4f", h.score);
    o += std::string(",\"score\":") + sc + ",\"hit_lines\":[";
    for (size_t i = 0; i < h.lines.size(); ++i) o += (i ? "," : "") + std::to_string(h.lines[i]);
    return o + "],\"snippet\":" + JsonStr(h.snippet) + "}";
}

// Context lines around the hit lines of a source chunk / decompiled function.
inline void PrintContext(rmsql::Db& db, const Hit& h, int ctx, bool color) {
    std::string e; std::vector<std::pair<int, std::string>> ls; int lo, hi;
    if (h.fn) {
        rmsql::Stmt s; s.prepare(db.get(), "SELECT text FROM fn_text WHERE id=?1", e); s.i(1, h.id);
        if (s.step() != SQLITE_ROW) return;
        std::string t = s.text(0), l; int n = 0;
        for (size_t i = 0; i <= t.size(); ++i) { if (i == t.size() || t[i] == '\n') { if (i < t.size() || !l.empty()) ls.push_back({ ++n, l }); l.clear(); } else l += t[i]; }
        lo = 1; hi = n;
    } else {
        rmsql::Stmt s; s.prepare(db.get(), "SELECT line, text FROM code_lines WHERE file=?1 AND line BETWEEN ?2 AND ?3 ORDER BY line", e);
        s.i(1, h.file).i(2, h.from).i(3, h.to);
        while (s.step() == SQLITE_ROW) ls.push_back({ (int)s.int64(0), s.text(1) });
        lo = h.from; hi = h.to;
    }
    auto terms = QueryTerms(""); (void)terms;
    std::set<int> hitSet(h.lines.begin(), h.lines.end()), show; int last = -1;
    for (int l : h.lines) for (int k = std::max(lo, l - ctx); k <= std::min(hi, l + ctx); ++k) show.insert(k);
    for (auto& pr : ls) {
        if (!show.count(pr.first)) continue;
        if (last >= 0 && pr.first != last + 1) printf("      --\n");
        printf("    %s%5d%s  %s\n", hitSet.count(pr.first) ? (color ? "\x1b[1;33m" : ">") : " ", pr.first, hitSet.count(pr.first) && color ? "\x1b[0m" : " ", pr.second.c_str());
        last = pr.first;
    }
}

} // namespace rmcode
