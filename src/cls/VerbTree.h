#pragma once
// cls/VerbTree.h -- `class --tree`: ancestors above the class, every derived class below it.
#include "cls/VerbShow.h"

namespace clsv {

inline void TreeDown(const Db& db, const std::string& n, const std::string& pad, int depth, int& budget, std::set<std::string>& seen) {
    auto d = db.derived.find(n); if (d == db.derived.end()) return;
    for (size_t i = 0; i < d->second.size(); ++i) {
        const std::string& k = d->second[i]; bool last = i + 1 == d->second.size(); ClassCounts c = Count(db, k);
        if (budget-- <= 0) { printf("%s... (tree capped)\n", pad.c_str()); return; }
        printf("%s%s%s  (%zu members)\n", pad.c_str(), last ? "`-- " : "|-- ", k.c_str(), c.methods);
        if (depth < 8 && seen.insert(k).second) TreeDown(db, k, pad + (last ? "    " : "|   "), depth + 1, budget, seen);
    }
}
inline void TreeText(const Db& db, const std::string& name) {
    std::vector<std::string> chain; std::set<std::string> seen{ name }; std::string cur = name;
    for (int i = 0; i < 12; ++i) { auto c = db.classes.find(cur); if (c == db.classes.end() || c->second.bases.empty()) break; cur = c->second.bases[0]; if (!seen.insert(cur).second) break; chain.push_back(cur); }
    std::string pad;
    for (size_t i = chain.size(); i-- > 0;) { printf("%s%s\n", pad.c_str(), chain[i].c_str()); pad += "  "; }
    auto c = db.classes.find(name); printf("%s%s  <== this\n", pad.c_str(), name.c_str());
    if (c != db.classes.end() && c->second.bases.size() > 1) { printf("%s  also derives from:", pad.c_str()); for (size_t i = 1; i < c->second.bases.size(); ++i) printf(" %s", c->second.bases[i].c_str()); printf("\n"); }
    int budget = 200; std::set<std::string> s2{ name }; TreeDown(db, name, pad + "  ", 0, budget, s2);
}
inline void TreeJsonNode(const Db& db, const std::string& n, std::ostringstream& o, int depth, std::set<std::string>& seen) {
    o << "{\"name\":\"" << annot::Esc(n) << "\",\"derived\":["; auto d = db.derived.find(n);
    if (d != db.derived.end() && depth < 8 && seen.insert(n).second) for (size_t i = 0; i < d->second.size(); ++i) { if (i) o << ","; TreeJsonNode(db, d->second[i], o, depth + 1, seen); }
    o << "]}";
}
inline void TreeJson(const Db& db, const std::string& name, std::ostringstream& o) {
    o << "{\"ancestors\":["; std::string cur = name; std::set<std::string> seen{ name }; bool first = true;
    for (int i = 0; i < 12; ++i) { auto c = db.classes.find(cur); if (c == db.classes.end() || c->second.bases.empty()) break; cur = c->second.bases[0]; if (!seen.insert(cur).second) break; o << (first ? "" : ",") << "\"" << annot::Esc(cur) << "\""; first = false; }
    o << "],\"root\":"; std::set<std::string> s2; TreeJsonNode(db, name, o, 0, s2); o << "}";
}

}  // namespace clsv
