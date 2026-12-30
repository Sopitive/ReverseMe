#pragma once
// sdk/Group.h -- which file of the extracted tree a member function goes to:
//   class      the reflected class it belongs to (recovered name / vtable slot / works on its fields)
//   source     the SDK source directory named by an assert path string in the function
//   range      otherwise, the contiguous address block (<= 64 KB per file) it sits in
#include "Boundary.h"
#include "Names.h"

namespace sdk {

struct GroupOf { std::vector<std::string> kind, name; };

inline std::string SourceDir(const std::string& path, int depth = 3) {
    std::vector<std::string> c; std::string cur;
    for (char ch : path) { if (ch == '\\' || ch == '/') { if (!cur.empty()) c.push_back(cur); cur.clear(); } else cur += ch; }
    if (c.size() < 2) return ""; c.pop_back();                                   // the file name
    size_t start = 0; for (size_t i = 0; i < c.size(); ++i) if (c[i] == "source" || c[i] == "src" || c[i] == "Source") start = i + 1;
    if (start == 0 && c.size() > (size_t)depth) start = c.size() - (size_t)depth;
    std::string o; for (size_t i = start; i < c.size() && i < start + (size_t)depth; ++i) { if (!o.empty()) o += "_"; o += c[i]; }
    for (auto& ch : o) if (!isalnum((unsigned char)ch) && ch != '_') ch = '_';
    return o;
}

inline GroupOf AssignGroups(const Input& I, const Result& R, const std::vector<uint8_t>& isMem, const std::vector<NameRec>& names,
                            const std::vector<HkClass>& cls, const std::vector<FieldHit>& attr) {
    GroupOf g; size_t n = I.n(); g.kind.assign(n, ""); g.name.assign(n, "");
    std::map<uint32_t, std::string> clsOf; for (auto& r : names) if (!r.cls.empty()) clsOf[r.rva] = r.cls;
    uint32_t blockLo = 0; bool open = false;
    for (size_t f = 0; f < n; ++f) {
        if (!isMem[f]) { open = false; continue; }
        auto it = clsOf.find(I.fb[f]);
        if (it != clsOf.end()) { g.kind[f] = "classes"; g.name[f] = Ident(it->second); }
        else if (attr.size() == n && attr[f].cls >= 0 && attr[f].hits >= 4) { g.kind[f] = "classes"; g.name[f] = Ident(cls[(size_t)attr[f].cls].name); }
        else { std::string dir; for (auto& e : R.ev[f]) if (e.kind == "path") dir = SourceDir(e.detail);
               if (!dir.empty()) { g.kind[f] = "source"; g.name[f] = dir; } }
        if (!g.kind[f].empty()) continue;
        if (!open || I.fb[f] - blockLo >= 0x10000) { blockLo = I.fb[f]; open = true; }
        char b[32]; snprintf(b, sizeof b, "%06X", blockLo); g.kind[f] = "ranges"; g.name[f] = b;
    }
    return g;
}

} // namespace sdk
