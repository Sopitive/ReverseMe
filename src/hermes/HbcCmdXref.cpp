// hermes/HbcCmdXref.cpp -- `hermes <bundle> xref <string-regex>`: which functions load matching strings, with context.
#include "hermes/HbcRunInt.h"
namespace hbc {

// the pseudo statements of function `fn` that mention string `sid` (up to 3)
static std::vector<std::string> Context(Session& s, std::map<uint32_t, Pseudo>& cache, uint32_t fn, uint32_t sid) {
    auto it = cache.find(fn); if (it == cache.end()) it = cache.emplace(fn, s.Dec().Run(fn)).first;
    std::vector<std::string> r;
    for (const PLine& l : it->second.lines) {
        bool has = false; for (uint32_t x : l.strs) if (x == sid) has = true;
        if (has && r.size() < 3) r.push_back(l.text);
    }
    return r;
}

int CmdXref(Session& s) {
    if (s.a.pos.empty()) { std::cerr << "usage: reverseme hermes <bundle> xref <string-regex> [--max-refs N] [--limit N] [--no-context] [--json]\n"; return 2; }
    std::regex re; std::string err; if (!CompileRe(s.a.pos[0], re, err)) { std::cerr << "[ERROR] hermes: " << err << "\n"; return 2; }
    const Bundle& b = s.b; const Index& ix = s.Ix(); long maxRefs = s.a.Num("--max-refs", 8), shown = 0; bool ctx = !s.a.Flag("--no-context");
    std::map<uint32_t, Pseudo> cache; wa::W w; if (s.json) w.arr(); long nMatch = 0;
    for (uint32_t id = 0; id < b.strs.size(); ++id) {
        if (!std::regex_search(b.Str(id), re)) continue;
        ++nMatch;
        if (s.limit && shown >= s.limit) continue;
        ++shown;
        std::vector<uint32_t> fs = ix.FuncsOf(id);
        if (s.json) w.obj().kv("string", id).kv("kind", b.KindName(id)).kv("text", b.Str(id)).kv("references", (long long)fs.size()).key("functions").arr();
        else printf("%u %s %s   (%zu function%s)\n", id, b.KindName(id).c_str(), EscShort(b.Str(id), 200).c_str(), fs.size(), fs.size() == 1 ? "" : "s");
        long n = 0;
        for (uint32_t f : fs) {
            if (n++ >= maxRefs) { if (!s.json) printf("    ... %zu more (--max-refs)\n", fs.size() - (size_t)maxRefs); break; }
            std::vector<std::string> c; if (ctx) c = Context(s, cache, f, id);
            if (s.json) { w.obj().key("function"); FuncObj(s, w, f); w.key("module_label").val(ix.modOf[f] >= 0 ? ix.ModLabel(b, ix.modOf[f]) : ""); w.key("context").arr(); for (auto& l : c) w.val(l); w.end().end(); }
            else { printf("    %s\n", FuncDesc(b, &ix, f).c_str()); for (auto& l : c) printf("        | %s\n", l.c_str()); }
        }
        if (s.json) w.end().end();
    }
    if (s.json) { w.end(); printf("%s\n", w.s.c_str()); }
    else { if (!nMatch) printf("no string matches /%s/\n", s.a.pos[0].c_str()); else if (s.limit && nMatch > shown) fprintf(stderr, "// %ld of %ld matching strings shown (--limit)\n", shown, nMatch); }
    return 0;
}

} // namespace hbc
