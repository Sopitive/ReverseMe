#pragma once
// ResourcesVerb.h -- `resources`: PE resource directory inspection (docs/RESOURCES.md).
//
// Included INTO Cli.cpp after SigsVerb.h, so it uses that TU's static AnnotTarget. Parsing is in
// PeFile.h / PeRes.h / PeResDecode.h (also used by the SQL `resources` and `rich_header` tables).
//
//   reverseme resources <module> [list|tree|version|manifest|strings|icons|rich] [--type T] [--json]
//   reverseme resources <module> extract <index | type/name[/lang]> --out FILE
#include "PeResDecode.h"
#include "help/Help.h"

namespace resverb {

inline std::string Esc(const std::string& s) {
    std::string o; char b[8];
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += (char)c; }
        else if (c == '\n') o += "\\n"; else if (c == '\r') o += "\\r"; else if (c == '\t') o += "\\t";
        else if (c < 0x20) { snprintf(b, sizeof b, "\\u%04x", c); o += b; }
        else o += (char)c;
    }
    return o;
}
inline std::string Lower(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }

struct Ctx {
    pefile::Pe pe; std::vector<peres::Res> res; std::string module, path, note;
    bool json = false; std::string typeFilter;
};

inline bool TypeMatches(const peres::Id& t, const std::string& want) {
    std::string w = Lower(want);
    if (w.compare(0, 3, "rt_") == 0) w = w.substr(3);
    if (!w.empty() && w[0] == '#') w = w.substr(1);
    if (!t.isStr && w == std::to_string(t.id)) return true;
    return Lower(peres::TypeName(t)) == w;
}
inline bool NameMatches(const peres::Id& n, const std::string& want) {
    if (!n.isStr && want == std::to_string(n.id)) return true;
    return n.isStr && Lower(n.str) == Lower(want);
}
inline bool LangMatches(const peres::Id& l, const std::string& want) {
    if (want == "*" || want.empty()) return true;
    char* e = nullptr; unsigned long v = strtoul(want.c_str(), &e, 0);
    return e && !*e && !l.isStr && l.id == v;
}
inline std::string LangStr(const peres::Id& l) {
    if (l.isStr) return l.str; char b[16]; snprintf(b, sizeof b, "0x%04X", l.id); return b;
}

inline std::string Row(const Ctx& c, size_t i, bool json) {
    const peres::Res& r = c.res[i]; char b[512];
    if (json) {
        snprintf(b, sizeof b, "{\"index\":%zu,\"type\":\"%s\",\"type_id\":%s,\"name\":%s%s%s,\"lang\":%u,\"rva\":\"0x%X\",\"size\":%u,\"codepage\":%u}",
                 i, Esc(peres::TypeName(r.type)).c_str(), r.type.isStr ? "null" : std::to_string(r.type.id).c_str(),
                 r.name.isStr ? "\"" : "", Esc(peres::IdName(r.name)).c_str(), r.name.isStr ? "\"" : "", r.lang.id, r.rva, r.size, r.codepage);
        return b;
    }
    snprintf(b, sizeof b, "%4zu  %-14s %-12s %-8s  0x%08X %9u  %u", i, peres::TypeName(r.type).c_str(), peres::IdName(r.name).c_str(),
             LangStr(r.lang).c_str(), r.rva, r.size, r.codepage);
    return b;
}

inline int List(const Ctx& c) {
    size_t shown = 0, types = 0; std::string last;
    for (auto& r : c.res) { std::string t = peres::TypeName(r.type); if (t != last && (last = t).size()) ++types; }
    if (c.json) {
        printf("{\"module\":\"%s\",\"resources\":[", Esc(c.module).c_str());
        for (size_t i = 0; i < c.res.size(); ++i) { if (!c.typeFilter.empty() && !TypeMatches(c.res[i].type, c.typeFilter)) continue;
            printf("%s%s", shown++ ? "," : "", Row(c, i, true).c_str()); }
        printf("],\"count\":%zu}\n", shown); return 0;
    }
    printf("// resources %s: %zu resource(s) in %zu type(s)%s%s\n", c.module.c_str(), c.res.size(), types, c.note.empty() ? "" : "  -- ", c.note.c_str());
    if (c.res.empty()) return 0;
    printf("   #  %-14s %-12s %-8s  %-10s %9s  codepage\n", "type", "name", "lang", "rva", "size");
    for (size_t i = 0; i < c.res.size(); ++i) { if (!c.typeFilter.empty() && !TypeMatches(c.res[i].type, c.typeFilter)) continue;
        printf("%s\n", Row(c, i, false).c_str()); ++shown; }
    if (!shown) printf("  (no resource of type %s)\n", c.typeFilter.c_str());
    return 0;
}

inline int Tree(const Ctx& c) {
    if (c.json) return List(c);                // the flat rows carry the same path; JSON has no tree of its own
    printf("// resources %s: tree (type > name > language)\n", c.module.c_str());
    std::string lt, ln;
    for (size_t i = 0; i < c.res.size(); ++i) { const peres::Res& r = c.res[i];
        if (!c.typeFilter.empty() && !TypeMatches(r.type, c.typeFilter)) continue;
        std::string t = peres::TypeName(r.type), n = peres::IdName(r.name);
        if (t != lt) { printf("%s%s%s\n", t.c_str(), r.type.isStr ? "" : "  (id ", r.type.isStr ? "" : (std::to_string(r.type.id) + ")").c_str()); lt = t; ln.clear(); }
        if (n != ln) { printf("  %s\n", n.c_str()); ln = n; }
        printf("    lang %s  rva 0x%X  %u bytes  codepage %u\n", LangStr(r.lang).c_str(), r.rva, r.size, r.codepage);
    }
    return 0;
}

// <index> or type/name[/lang]. Returns the index into c.res, or -1 with `why` set.
inline long Select(const Ctx& c, const std::string& sel, std::string& why) {
    if (sel.empty()) { why = "extract wants an index (the # column of `list`) or type/name[/lang]"; return -1; }
    if (sel.find('/') == std::string::npos) {
        char* e = nullptr; unsigned long v = strtoul(sel.c_str(), &e, 10);
        if (e && !*e && v < c.res.size()) return (long)v;
        why = "no resource #" + sel + " (" + std::to_string(c.res.size()) + " resource(s); run `list`)"; return -1;
    }
    std::vector<std::string> p; size_t a = 0;
    while (true) { size_t s = sel.find('/', a); p.push_back(sel.substr(a, s == std::string::npos ? std::string::npos : s - a)); if (s == std::string::npos) break; a = s + 1; }
    if (p.size() < 2 || p.size() > 3) { why = "selector is type/name[/lang]"; return -1; }
    for (size_t i = 0; i < c.res.size(); ++i)
        if (TypeMatches(c.res[i].type, p[0]) && NameMatches(c.res[i].name, p[1]) && LangMatches(c.res[i].lang, p.size() > 2 ? p[2] : "*")) return (long)i;
    why = "no resource matches " + sel; return -1;
}

inline int Extract(const Ctx& c, const std::string& sel, const std::string& out) {
    std::string why; long i = Select(c, sel, why);
    if (i < 0) { fprintf(stderr, "[ERROR] resources extract: %s\n", why.c_str()); return 2; }
    if (out.empty()) { fprintf(stderr, "[ERROR] resources extract: --out FILE is required\n"); return rmhelp::UsageHint("resources"); }
    const peres::Res& r = c.res[(size_t)i];
    if (!r.inFile) { fprintf(stderr, "[ERROR] resources extract: resource #%ld data (rva 0x%X, %u bytes) is outside the file\n", i, r.rva, r.size); return 3; }
    FILE* f = fopen(out.c_str(), "wb"); if (!f) { fprintf(stderr, "[ERROR] resources extract: cannot write %s\n", out.c_str()); return 3; }
    size_t w = fwrite(c.pe.d.data() + r.off, 1, r.size, f); fclose(f);
    if (w != r.size) { fprintf(stderr, "[ERROR] resources extract: short write to %s\n", out.c_str()); return 3; }
    if (c.json) printf("{\"extracted\":%s,\"out\":\"%s\",\"bytes\":%u}\n", Row(c, (size_t)i, true).c_str(), Esc(out).c_str(), r.size);
    else printf("// wrote %u byte(s) of %s/%s lang %s to %s\n", r.size, peres::TypeName(r.type).c_str(), peres::IdName(r.name).c_str(), LangStr(r.lang).c_str(), out.c_str());
    return 0;
}

} // namespace resverb
#include "ResourcesVerb2.h"
