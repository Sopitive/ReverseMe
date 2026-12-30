// hermes/HbcCmdStrings.cpp -- `hermes <bundle> strings [--match RE] [--kind identifier|string] [--refs] [--full]`.
#include "hermes/HbcRunInt.h"
namespace hbc {

void FuncObj(Session& s, wa::W& w, uint32_t id) {
    const Index& ix = s.Ix(); const Func& f = s.b.funcs[id];
    w.obj().kv("id", id).kv("name", s.b.Str(f.nameId)); int m = ix.modOf[id]; if (m >= 0) w.kv("module", ix.mods[m].id); else w.key("module").nul(); w.end();
}

int CmdStrings(Session& s) {
    std::regex re; std::string err, pat = s.a.Opt("--match"), kind = s.a.Opt("--kind");
    if (!pat.empty() && !CompileRe(pat, re, err)) { std::cerr << "[ERROR] hermes: " << err << "\n"; return 2; }
    if (!kind.empty() && kind != "identifier" && kind != "string") { std::cerr << "[ERROR] hermes: --kind wants identifier or string\n"; return 2; }
    bool refs = s.a.Flag("--refs"), full = s.a.Flag("--full"); const Bundle& b = s.b; long shown = 0, total = 0;
    wa::W w; if (s.json) w.arr();
    for (uint32_t id = 0; id < b.strs.size(); ++id) {
        const StrEntry& e = b.strs[id]; if (!kind.empty() && (kind == "identifier") != e.ident) continue;
        if (!pat.empty() && !std::regex_search(b.Str(id), re)) continue;
        ++total; if (s.limit && shown >= s.limit) continue; ++shown;
        std::vector<uint32_t> fs; if (refs) fs = s.Ix().FuncsOf(id);
        if (s.json) {
            w.obj().kv("id", id).kv("kind", e.ident ? "identifier" : "string").kv("encoding", e.utf16 ? "utf16" : "utf8/ascii").kv("length", e.len).kv("offset", e.off).kv("overflow", e.overflow);
            if (e.ident) w.kv("hash", e.hash);
            w.kv("text", b.Str(id));
            if (refs) { w.key("functions").arr(); for (uint32_t f : fs) FuncObj(s, w, f); w.end(); } w.end(); continue;
        }
        printf("%6u %-10s %s\n", id, e.ident ? "identifier" : "string", EscShort(b.Str(id), full ? 0 : 160).c_str());
        if (refs) for (uint32_t f : fs) printf("         <- %s\n", FuncDesc(b, &s.Ix(), f).c_str());
    }
    if (s.json) { w.end(); printf("%s\n", w.s.c_str()); }
    else if (s.limit && total > shown) fprintf(stderr, "// %ld of %ld strings shown (--limit)\n", shown, total);
    return 0;
}

} // namespace hbc
