// hermes/HbcCmdFuncs.cpp -- `hermes <bundle> funcs [--match NAME] [--module ID] [--min-size N]`, `dis`, `decomp`.
#include "hermes/HbcRunInt.h"
namespace hbc {

static std::string Flags(const Func& f) {
    std::string o; if (f.strict()) o += "strict "; if (f.hasHandler()) o += "try "; if (f.hasDebug()) o += "dbg "; if (f.overflowed) o += "large ";
    if ((f.flags & 3) == 0) o += "no-call "; else if ((f.flags & 3) == 1) o += "no-new "; if (!o.empty()) o.pop_back(); return o;
}

int CmdFuncs(Session& s) {
    std::regex re; std::string err, pat = s.a.Opt("--match"); const Bundle& b = s.b; const Index& ix = s.Ix();
    if (!pat.empty() && !CompileRe(pat, re, err)) { std::cerr << "[ERROR] hermes: " << err << "\n"; return 2; }
    long modWant = s.a.opt.count("--module") ? s.a.Num("--module", -1) : -1, minSize = s.a.Num("--min-size", 0), shown = 0, total = 0;
    wa::W w; if (s.json) w.arr();
    for (const Func& f : b.funcs) {
        const std::string& nm = b.Str(f.nameId); int m = ix.modOf[f.id];
        if (!pat.empty() && !std::regex_search(nm.empty() ? "fn" + std::to_string(f.id) : nm, re)) continue;
        if (modWant >= 0 && (m < 0 || (long)ix.mods[m].id != modWant)) continue;
        if ((long)f.size < minSize) continue;
        ++total; if (s.limit && shown >= s.limit) continue; ++shown;
        if (s.json) {
            w.obj().kv("id", f.id).kv("name", nm).kv("offset", f.offset).kv("size", f.size).kv("params", f.paramCount).kv("frame", f.frameSize).kv("env_size", f.envSize).kv("flags", Flags(f));
            if (m >= 0) w.kv("module", ix.mods[m].id); else w.key("module").nul();
            if (ix.parent[f.id] != Index::kNone) w.kv("parent", ix.parent[f.id]); else w.key("parent").nul(); w.end(); continue;
        }
        printf("fn%-6u %-28s @0x%08x %6u B  params %-2u frame %-3u %-12s %s\n", f.id, nm.empty() ? "-" : nm.c_str(), f.offset, f.size, f.paramCount, f.frameSize, Flags(f).c_str(), m >= 0 ? ("module #" + std::to_string(ix.mods[m].id)).c_str() : "");
    }
    if (s.json) { w.end(); printf("%s\n", w.s.c_str()); } else if (s.limit && total > shown) fprintf(stderr, "// %ld of %ld functions shown (--limit)\n", shown, total);
    return 0;
}

int CmdDis(Session& s) {
    std::string err; uint32_t id;
    if (s.a.pos.empty()) { std::cerr << "usage: reverseme hermes <bundle> dis <function id | name> [--json]\n"; return 2; }
    if (!ResolveFn(s.b, s.a.pos[0], id, err)) { std::cerr << "[ERROR] hermes: " << err << "\n"; return 2; }
    const Bundle& b = s.b; const Func& f = b.funcs[id]; const Index& ix = s.Ix(); Insn in; uint32_t off = 0;
    wa::W w;
    if (s.json) { w.obj().kv("id", id).kv("name", b.Str(f.nameId)).kv("offset", f.offset).kv("size", f.size).kv("params", f.paramCount).kv("frame", f.frameSize).key("instructions").arr(); }
    else printf("// %s  @0x%x  %u bytes  params %u  frame %u registers\n", FuncDesc(b, &ix, id).c_str(), f.offset, f.size, f.paramCount, f.frameSize);
    while (off < f.size && b.Decode(f, off, in)) {
        std::string t = InsnText(b, f, in), c = InsnComment(b, f, in);
        if (s.json) { w.obj().kv("off", in.off).kv("op", in.Info().name).kv("text", t); if (!c.empty()) w.kv("comment", c); w.end(); }
        else printf("%6u  %s%s%s\n", in.off, t.c_str(), c.empty() ? "" : "    ; ", c.c_str());
        if (in.bad) break;
        off += in.len;
    }
    for (const Handler& h : f.handlers) { if (s.json) continue; printf("// try [%u, %u) -> handler %u\n", h.start, h.end, h.target); }
    if (s.json) { w.end().end(); printf("%s\n", w.s.c_str()); }
    return 0;
}

int CmdDecomp(Session& s) {
    std::string err; uint32_t id;
    if (s.a.pos.empty()) { std::cerr << "usage: reverseme hermes <bundle> decomp <function id | name> [--json]\n"; return 2; }
    if (!ResolveFn(s.b, s.a.pos[0], id, err)) { std::cerr << "[ERROR] hermes: " << err << "\n"; return 2; }
    const Bundle& b = s.b; const Func& f = b.funcs[id]; const Index& ix = s.Ix(); Pseudo p = s.Dec().Run(id);
    std::string nm = b.Str(f.nameId); std::string params = "this"; for (uint32_t k = 1; k < f.paramCount; ++k) params += ", " + s.Dec().ParamName(id, k);
    std::string head = "function " + (nm.empty() ? "fn" + std::to_string(id) : nm) + "(" + params + ") {";
    if (s.json) {
        wa::W w; w.obj().kv("id", id).kv("name", nm).kv("label", "pseudo-JS level 1 (best effort, not exact)").kv("header", head).key("notes").arr(); for (auto& n : p.notes) w.val(n);
        w.end().key("imports").arr(); for (auto& im : p.imports) w.obj().kv("name", im.first).kv("module", im.second).end();
        w.end();
        w.key("lines").arr(); for (auto& l : p.lines) { w.obj().kv("off", l.off).kv("indent", l.indent).kv("text", l.text); w.key("strings").arr(); for (uint32_t x : l.strs) w.val(x); w.end(); w.end(); } w.end().end();
        printf("%s\n", w.s.c_str()); return 0;
    }
    printf("// pseudo-JS level 1 (BEST EFFORT, not exact): %s   %u bytecode bytes\n%s\n%s}\n", FuncDesc(b, &ix, id).c_str(), f.size, head.c_str(), p.Text().c_str());
    return 0;
}

} // namespace hbc
