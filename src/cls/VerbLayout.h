#pragma once
// cls/VerbLayout.h -- `class --layout`: fields (by offset) read and written by the class's members and its primary-base chain.
#include "cls/Layout.h"
#include "cls/VerbShow.h"

namespace clsv {

struct LayoutRow { rmcls::FieldUse f; std::string owner; };

inline bool ComputeLayout(Tgt& t, const Db& db, const ClassRec& c, std::vector<FieldUse>& rows, std::map<uint32_t, std::string>& owner) {
    std::vector<uint32_t> fns; std::string cur = c.name; std::set<std::string> seen;
    for (int i = 0; i < 8 && seen.insert(cur).second; ++i) {
        for (const Member* m : db.of(cur)) if (m->role != Role::Thunk && !owner.count(m->fn)) { owner[m->fn] = cur; fns.push_back(m->fn); }
        auto ci = db.classes.find(cur); if (ci == db.classes.end() || ci->second.bases.empty()) break; cur = ci->second.bases[0];
    }
    std::string err; if (!LayoutFns(t.path, Ranges(t), fns, rows, err)) { std::cerr << "[ERROR] layout: " << err << "\n"; return false; }
    return true;
}
inline std::string FnShort(Tgt& t, uint32_t fn) { std::string n = Display(t, fn); size_t p = n.rfind("::"); return p == std::string::npos ? n : n.substr(p + 2); }

inline void LayoutText(Tgt& t, const Db& db, const ClassRec& c) {
    std::vector<FieldUse> rows; std::map<uint32_t, std::string> owner; if (!ComputeLayout(t, db, c, rows, owner)) return;
    if (rows.empty()) { printf("  no [this+off] accesses found in the members\n"); return; }
    printf("  %-8s %4s %5s %5s  %s\n", "offset", "size", "reads", "writes", "accessed by (r/w)");
    for (auto& r : rows) {
        std::string who; size_t k = 0;
        for (auto& kv : r.fns) { if (k++ >= 6) { who += " ..."; break; } who += (who.empty() ? "" : ", ") + FnShort(t, kv.first) + "(" + kv.second + ")" + (owner[kv.first] != c.name ? "<" + owner[kv.first] + ">" : ""); }
        printf("  +0x%-5X %4u %5u %5u  %s%s\n", r.off, r.size, r.reads, r.writes, r.addr ? "[addr taken] " : "", who.c_str());
    }
}
inline void LayoutJson(Tgt& t, const Db& db, const ClassRec& c, std::ostringstream& o) {
    std::vector<FieldUse> rows; std::map<uint32_t, std::string> owner; ComputeLayout(t, db, c, rows, owner);
    o << "{\"fields\":[";
    for (size_t i = 0; i < rows.size(); ++i) { auto& r = rows[i]; o << (i ? "," : "") << "{\"offset\":" << r.off << ",\"size\":" << r.size << ",\"reads\":" << r.reads << ",\"writes\":" << r.writes << ",\"addr\":" << r.addr << ",\"accessors\":[";
        size_t k = 0; for (auto& kv : r.fns) o << (k++ ? "," : "") << "{\"fn\":\"" << Hex(kv.first) << "\",\"kinds\":\"" << kv.second << "\",\"class\":\"" << annot::Esc(owner[kv.first]) << "\"}"; o << "]}"; }
    o << "]}";
}

}  // namespace clsv
