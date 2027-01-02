// dwarf/DwVerb.cpp -- `dwarf <file>`: what the DWARF debug data of a program says. Same options as `pdb` where both have them.
#include "dwarf/DwOpen.h"
#include <algorithm>
#include <cstdio>
#include <iostream>
#include <regex>
#include <set>

namespace rmdwarf {
namespace {

const char* Lang(uint16_t l) {
    switch (l) { case 1: case 2: case 0xC: case 0x1D: case 0x2C: case 0x3E: return "C"; case 4: case 0x11: case 0x1A: case 0x21: case 0x2B: case 0x3A: case 0x3B: return "C++"; case 0x1C: case 0x9000: return "Rust"; case 0x16: return "Go"; case 0x1E: return "Swift";
        case 0x10: return "Objective-C"; case 0x12: return "Objective-C++"; case 0x13: return "D"; case 7: case 8: case 0xE: case 0x22: case 0x23: case 0x2D: return "Fortran"; case 3: case 0xD: case 0x2E: case 0x2F: return "Ada"; case 0x8001: case 0x31: return "assembly"; case 0x27: return "Zig"; }
    return "another language";
}
bool Has(const std::string& s, const std::string& t) {
    return t.empty() || std::search(s.begin(), s.end(), t.begin(), t.end(), [](char a, char b) { return tolower((unsigned char)a) == tolower((unsigned char)b); }) != s.end();
}
int Usage() {
    fprintf(stderr,
        "usage: reverseme dwarf <file> [--funcs|--globals|--types|--udts|--decls|--func <name>|--lines|--line <address>...|--sections]\n"
        "                       [--match TEXT] [--debug-file FILE] [--no-verify] [--full-path]\n"
        "  native DWARF 2-5 reader for ELF, Mach-O (also .dSYM) and PE files: function prototypes, globals, struct/union/enum\n"
        "  layouts, source lines. Data kept in a separate file is found by build-id, .gnu_debuglink or beside the program.\n");
    return 1;
}

struct Show {
    Opened& o; Model& m; Dwarf& dw; std::string match; bool fullPath = false; std::unordered_set<uint64_t> seen; std::unordered_set<std::string> names; size_t n = 0, dropped = 0, untyped = 0;
    Show(Opened& x) : o(x), m(*x.m), dw(*x.dw) {}
    unsigned long long rva(uint64_t va) const { return (unsigned long long)(va - o.prog->base); }
    bool live(uint64_t va) const { return o.prog->code.empty() || o.prog->isCode(va); }
    template <class F> void units(F fn) { for (size_t i = 0; i < dw.unitCount(); ++i) { Unit& u = dw.unitAt(i); if (dw.root(u)) fn(u); } }
    template <class F> void entries(F fn) { units([&](Unit& h) { Unit* u = dw.full(h); if (!u) return; auto x = m.index(*u); Die e; for (auto& k : x->v) if (dw.parse(*u, u->off + k.off, e)) fn(*u, k, e); }); }
    template <class F> void functions(bool locals, F fn) {
        seen.clear(); entries([&](Unit& u, const Model::Ent& k, Die& e) { FuncInfo f; if (k.tag != T_subprogram || e.flag(A_declaration) || !m.function(u, e, f, locals)) return;
            if (!live(f.lo)) { ++dropped; return; } if (f.name.empty() || !seen.insert(f.lo).second) return; fn(f); }); }
    template <class F> void globals(F fn) {
        seen.clear(); entries([&](Unit& u, const Model::Ent& k, Die& e) { GlobalInfo g; if (k.tag != T_variable || !m.variable(u, e, g)) return; if (!g.tls) { if (g.va <= o.prog->base) { ++dropped; return; } if (!seen.insert(g.va).second) return; } fn(g); }); }
    template <class F> void types(F fn) {
        names.clear(); entries([&](Unit& u, const Model::Ent& k, Die& e) { if ((k.tag != T_struct && k.tag != T_class && k.tag != T_union && k.tag != T_enum && k.tag != T_interface) || e.flag(A_declaration) || e.get(A_signature)) return;
            const Ref r = MakeRef(u.space, e.off); const std::string s = m.nameOf(r); if (!Has(s, match) || !names.insert(s).second) return; TypeInfo t; if (m.type(r, t)) fn(t); }); }
    template <class F> void typedefs(F fn) {
        names.clear(); entries([&](Unit& u, const Model::Ent& k, Die& e) { if (k.tag != T_typedef) return; const std::string s = m.nameOf(MakeRef(u.space, e.off)); const Attr* a = e.get(A_type); const Ref t = a ? dw.ref(u, *a) : kNone;
            const std::string d = m.spell(t, Style::Source, s); if (Has(s, match) && names.insert(d).second) fn(s, t, d); }); }

    void funcs() { printf("\n  functions\n"); functions(false, [&](const FuncInfo& f) { const std::string p = m.prototype(f); if (!Has(p, match)) return; printf("  0x%08llX  %5llu  %s%s\n", rva(f.lo), (unsigned long long)(f.hi - f.lo), f.external ? "" : "static ", p.c_str()); ++n; untyped += f.untyped; for (auto& r : f.parts) if (r.lo != f.lo) printf("  0x%08llX  %5llu    part of %s\n", rva(r.lo), (unsigned long long)(r.hi - r.lo), f.name.c_str()); }); count("functions"); if (untyped) printf("// note: %zu function(s) shown as `? name(?)` are in files compiled without types (-g1 or similar)\n", untyped); }
    void vars() { printf("\n  globals\n"); globals([&](const GlobalInfo& g) { const std::string t = m.spell(g.type, Style::Source, g.name); if (!Has(t, match)) return; if (g.tls) printf("  thread-local  %s%s\n", g.external ? "" : "static ", t.c_str()); else printf("  0x%08llX  %s%s\n", rva(g.va), g.external ? "" : "static ", t.c_str()); ++n; }); count("globals"); }
    void count(const char* what) { printf("  %s: %zu", what, n); if (dropped) printf("  (%zu more were left out of the program by the linker)", dropped); printf("\n"); n = dropped = 0; }
    void layout(const TypeInfo& t) {
        if (t.tag == T_enum) { printf("  enum %s : %s {  // size 0x%llX\n", t.name.c_str(), t.under == kNone ? "int" : m.spell(t.under).c_str(), (unsigned long long)t.size); for (auto& v : t.values) printf("      %s = %lld\n", v.first.c_str(), (long long)v.second); printf("  }\n"); return; }
        printf("  %s %s  // size 0x%llX\n", t.tag == T_union ? "union" : "struct", t.name.c_str(), (unsigned long long)t.size);
        for (auto& k : t.members) {
            if (k.dynamic) { printf("      (place known at run time)  %s%s\n", m.spell(k.type, Style::Source, k.name).c_str(), k.base ? "  // virtual base" : ""); continue; }
            printf("      +0x%llX", (unsigned long long)k.off); if (k.bit) printf(":%d", k.bitOff);
            printf("  %s", m.spell(k.type, Style::Source, k.name).c_str()); if (k.bit) printf(" : %d", k.bitSize);
            if (k.base) printf("  // base class"); if (!k.when.empty()) printf("  // when the discriminant is %s", k.when.c_str()); printf("\n");
        }
        for (auto& v : t.methods) { FuncInfo f; m.declaration(v.fn, f); f.name = v.name; printf("      [vtbl +0x%llX]  %s\n", (unsigned long long)v.slot, m.prototype(f, Style::Source, false).c_str()); }
    }
    void allTypes() { printf("\n  types\n"); types([&](const TypeInfo& t) { layout(t); ++n; }); count("types"); }
    void allTypedefs() { printf("\n  typedefs\n"); typedefs([&](const std::string&, Ref, const std::string& d) { printf("  typedef %s\n", d.c_str()); ++n; }); count("typedefs"); }
    void declaration(const TypeInfo& t) {
        if (t.tag == T_enum) { printf("enum %s {\n", t.name.c_str()); for (size_t i = 0; i < t.values.size(); ++i) printf("    %s = %lld%s\n", t.values[i].first.c_str(), (long long)t.values[i].second, i + 1 < t.values.size() ? "," : ""); printf("};\n\n"); return; }
        printf("%s %s {\n", t.tag == T_union ? "union" : "struct", t.name.c_str());
        for (auto& k : t.members) { const std::string s = m.spell(k.type, Style::Source, k.name); if (k.dynamic) printf("    // virtual base %s\n", s.c_str()); else if (k.base) printf("    // +0x%llX: base class %s\n", (unsigned long long)k.off, s.c_str()); else if (k.bit) printf("    %s : %d;\n", s.c_str(), k.bitSize); else printf("    %s;\n", s.c_str()); }
        printf("};  // sizeof = 0x%llX\n\n", (unsigned long long)t.size);
    }
    void decls() {
        types([&](const TypeInfo& t) { declaration(t); }); typedefs([&](const std::string&, Ref, const std::string& d) { printf("typedef %s;\n", d.c_str()); }); printf("\n");
        globals([&](const GlobalInfo& g) { if (!g.tls && Has(g.name, match)) printf("extern %s;   // 0x%08llX\n", m.spell(g.type, Style::Source, g.name).c_str(), rva(g.va)); }); printf("\n");
        functions(false, [&](const FuncInfo& f) { if (Has(f.name, match)) printf("%s;   // 0x%08llX\n", m.prototype(f).c_str(), rva(f.lo)); });
    }
    int one(const std::string& want) {
        functions(true, [&](const FuncInfo& f) {
            const size_t c = f.name.size() > want.size() + 1 ? f.name.size() - want.size() : 0;
            if (f.name != want && f.linkage != want && !(c > 1 && !f.name.compare(c, std::string::npos, want) && f.name[c - 1] == ':')) return;
            ++n; printf("// %s  @ 0x%08llX  (%llu bytes)%s%s%s\n", f.name.c_str(), rva(f.lo), (unsigned long long)(f.hi - f.lo), f.file.empty() ? "" : "  ", f.file.c_str(), f.file.empty() || !f.line ? "" : (":" + std::to_string(f.line)).c_str());
            for (auto& r : f.parts) if (r.lo != f.lo) printf("// also 0x%08llX  (%llu bytes)\n", rva(r.lo), (unsigned long long)(r.hi - r.lo));
            for (auto& p : f.params) if (!p.at.text.empty()) printf("//   %s: %s\n", p.name.empty() ? "(unnamed)" : p.name.c_str(), p.at.text.c_str());
            if (f.changed) printf("// the compiler changed the parameters of this copy; the prototype is the one in the source\n");
            printf("%s\n{\n", m.prototype(f).c_str());
            for (auto& v : f.locals) { const std::string s = v.at.k == Place::Addr ? "static, at 0x" + [&] { char b[24]; snprintf(b, sizeof b, "%llX", rva(v.at.addr)); return std::string(b); }() : v.at.k == Place::None ? "optimized out" : v.at.text; printf("    %s;   // %s\n", m.spell(v.type, Style::Source, v.name).c_str(), s.c_str()); }
            printf("}\n"); });
        if (!n) { fprintf(stderr, "dwarf: no function '%s'\n", want.c_str()); return 1; }
        return 0;
    }
    void lines() {
        printf("\n  lines\n"); std::set<uint64_t> done; size_t rows = 0, dead = 0;
        units([&](Unit& u) { if (!u.hasLine || u.kind == 2 || !done.insert(u.line).second) return; LineHead h; if (!dw.lineHead(u, h)) return;
            std::map<uint32_t, std::string> name; bool start = true, on = false;
            dw.lineRows(h, [&](const Row& r) { if (start) { on = live(r.addr); start = false; if (!on) ++dead; } if (r.end) { start = true; return; } if (!on) return;
                auto i = name.find(r.file); if (i == name.end()) i = name.emplace(r.file, dw.filePath(u, h, r.file, fullPath)).first;
                if (!Has(i->second, match)) return; printf("  0x%08llX  %s:%u\n", rva(r.addr), i->second.empty() ? "?" : i->second.c_str(), r.line); ++rows; }); });
        printf("  lines: %zu", rows); if (dead) printf("  (%zu runs belong to code the linker left out)", dead); printf("\n");
    }
    void summary() {
        printf("DWARF  %s  (%s)\n", o.dbg->path.c_str(), o.dbg->what().c_str());
        if (o.dbg != o.prog) printf("  for          %s\n", o.prog->path.c_str());
        printf("  found        %s\n", o.how.c_str());
        if (!o.prog->id.empty()) printf("  %s     %s\n", o.prog->kind == DwFile::MachO ? "uuid    " : "build-id", o.prog->id.c_str());
        printf("  image base   0x%llX  (addresses below are relative to it)\n", (unsigned long long)o.prog->base);
        std::map<int, size_t> ver; std::map<std::string, size_t> lang, prod; size_t tu = 0, split = 0, bad = 0;
        for (size_t i = 0; i < dw.unitCount(); ++i) { Unit& u = dw.unitAt(i); if (!dw.root(u)) { ++bad; continue; } ++ver[u.ver]; if (u.kind == 2 || u.kind == 6) { ++tu; continue; } if (u.lang) ++lang[Lang(u.lang)]; split += !u.dwo.empty(); if (!u.producer.empty() && (prod.size() < 1000 || prod.count(u.producer))) ++prod[u.producer]; }
        printf("  units        %zu:", dw.unitCount()); for (auto& v : ver) printf(" %zu of version %d", v.second, v.first); if (tu) printf(", %zu of them type units", tu); if (split) printf(", %zu with their data in .dwo files", split); if (bad) printf(", %zu unreadable", bad); printf("\n");
        for (auto& l : lang) printf("  language     %s (%zu)\n", l.first.c_str(), l.second);
        size_t k = 0; for (auto& p : prod) { if (k++ == 6) { printf("  compiler     ... +%zu more\n", prod.size() - 6); break; } printf("  compiler     %s (%zu)\n", p.first.substr(0, 160).c_str(), p.second); }
    }
    void frames(uint64_t va, const std::string& in) {
        const auto v = m.frames(va, fullPath); if (v.empty()) { printf("%s??\n", in.c_str()); return; }
        for (auto& f : v) printf("%s%s\n", in.c_str(), text(f).c_str());
    }
    static std::string text(const Frame& f) {
        std::string t = f.name.empty() ? "(no function)" : f.name; if (!f.inlined && f.offset && !f.name.empty()) { char b[24]; snprintf(b, sizeof b, "+0x%llX", (unsigned long long)f.offset); t += b; }
        if (!f.file.empty()) t += "  " + f.file + ":" + std::to_string(f.line); if (f.inlined) t += "   (inlined)"; return t;
    }
};
bool Address(const std::string& s, uint64_t base, uint64_t& va) {
    std::string a = s; if (const size_t p = a.find('+'); p != std::string::npos) a = a.substr(p + 1);
    if (a.empty()) return false; char* e = nullptr; errno = 0; const uint64_t v = strtoull(a.c_str(), &e, 16); if (!e || *e || errno) return false;
    va = base && v >= base ? v : base + v; return true;
}
void Notes(Dwarf& d) {
    for (auto& n : d.allNotes()) fprintf(stderr, "// note: %s\n", n.c_str());
    if (d.dwoMissing) fprintf(stderr, "// note: %zu units keep their data in .dwo files that were not found\n", d.dwoMissing);
}
}  // namespace

int RunDwarf(int argc, char** argv) {
    std::string path, debug, one, match; bool funcs = false, globals = false, types = false, udts = false, decls = false, lines = false, sections = false, line = false, noVerify = false, full = false; std::vector<std::string> at;
    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--funcs") funcs = true; else if (a == "--globals") globals = true; else if (a == "--types") types = true; else if (a == "--udts" || a == "--typedefs") udts = true;
        else if (a == "--decls") decls = true; else if (a == "--lines") lines = true; else if (a == "--sections") sections = true; else if (a == "--line") line = true;
        else if (a == "--no-verify") noVerify = true; else if (a == "--full-path") full = true;
        else if (a == "--func" && i + 1 < argc) one = argv[++i]; else if (a == "--match" && i + 1 < argc) match = argv[++i]; else if (a == "--debug-file" && i + 1 < argc) debug = argv[++i];
        else if (a[0] == '-') { fprintf(stderr, "dwarf: unknown option '%s'\n", a.c_str()); return Usage(); }
        else if (path.empty()) path = a; else if (line) at.push_back(a); else { fprintf(stderr, "dwarf: unexpected '%s'\n", a.c_str()); return Usage(); }
    }
    if (path.empty() || (line && at.empty())) return Usage();
    Opened o; std::string err; int rc; if (!OpenFor(path, debug, noVerify, o, err, rc)) { fprintf(stderr, "[ERROR] %s\n", err.c_str()); return rc; }
    Show s(o); s.match = match; s.fullPath = full; rc = 0;
    if (!decls && one.empty() && !line) s.summary();
    if (sections) printf("\n%s", o.dbg->sectionTable().c_str());
    if (funcs) s.funcs();
    if (globals) s.vars();
    if (types) s.allTypes();
    if (udts) s.allTypedefs();
    if (lines) s.lines();
    if (decls) s.decls();
    if (!one.empty()) rc = s.one(one);
    if (line) for (auto& a : at) { uint64_t va; if (!Address(a, o.prog->base, va)) { fprintf(stderr, "dwarf: '%s' is not an address\n", a.c_str()); rc = 1; continue; } printf("0x%llX\n", s.rva(va)); s.frames(va, "  "); }
    fflush(stdout); Notes(*o.dw);
    if (o.m->conflicts) fprintf(stderr, "// note: %zu type name(s) stand for more than one layout; the others are shown with `__2`, `__3`, ...\n", o.m->conflicts);
    if (o.m->tooDeep) fprintf(stderr, "// note: types nested more than 64 deep were cut off (`?`)\n");
    return rc;
}

int SymbolizeDwarf(int argc, char** argv) {
    std::string path, debug, find; bool noVerify = false, ret = false, full = false; std::vector<std::string> at;
    for (int i = 2; i < argc; ++i) { const std::string a = argv[i];
        if (a == "--pdb" && i + 1 < argc) debug = argv[++i]; else if (a == "--find" && i + 1 < argc) find = argv[++i]; else if (a == "--no-verify") noVerify = true;
        else if (a == "--ret" || a == "--return-address") ret = true; else if (a == "--full-path") full = true; else if (path.empty()) path = a; else at.push_back(a); }
    if (path.empty()) return -1;
    if (debug.size() > 4 && debug.compare(debug.size() - 4, 4, ".pdb") == 0) return -1;
    { const std::string in = DsymInside(path); DwFile f; std::string e; if (!f.open(in.empty() ? path : in, e)) return -1; if (f.kind == DwFile::Pe && !f.hasDwarf() && f.link.empty() && debug.empty()) return -1; }
    Opened o; std::string err; int rc; if (!OpenFor(path, debug, noVerify, o, err, rc)) { std::cerr << "[ERROR] " << err << "\n"; return 3; }
    std::cerr << "// symbols: " << o.dbg->path << " (" << o.how << ")\n";
    Show s(o); s.fullPath = full; const size_t sl = path.find_last_of("/\\"); const std::string name = sl == std::string::npos ? path : path.substr(sl + 1);
    if (!find.empty()) { size_t n = 0; s.functions(false, [&](const FuncInfo& f) { if (Has(f.name, find) && ++n <= 40) printf("%s+0x%llX  len 0x%llX  %s\n", name.c_str(), s.rva(f.lo), (unsigned long long)(f.hi - f.lo), f.name.c_str()); }); if (n > 40) printf("... +%zu more\n", n - 40); if (!n) std::cerr << "no function matching '" << find << "'\n"; return n ? 0 : 1; }
    if (!at.empty()) { int bad = 0; for (auto& a : at) { uint64_t va; if (!Address(a, o.prog->base, va)) { std::cerr << "bad address '" << a << "'\n"; ++bad; continue; } printf("%s+0x%llX\n", name.c_str(), s.rva(va)); s.frames(ret && va ? va - 1 : va, "  "); } return bad ? 2 : 0; }
    // standard input: name every `<module>+0x<hex>`
    const std::regex tok(std::regex_replace(name, std::regex(R"([.^$|()\[\]{}*+?\\])"), R"(\$&)") + R"(\+0x([0-9A-Fa-f]{1,16}))"); std::string ln;
    while (std::getline(std::cin, ln)) { std::string out; size_t last = 0; for (auto i = std::sregex_iterator(ln.begin(), ln.end(), tok); i != std::sregex_iterator(); ++i) { const size_t end = (size_t)(i->position(0) + i->length(0)); out += ln.substr(last, end - last); last = end;
            const uint64_t va = o.prog->base + strtoull((*i)[1].str().c_str(), nullptr, 16); const auto v = s.m.frames(ret && va ? va - 1 : va, full); std::string t; for (auto& f : v) t += (t.empty() ? "" : " <- ") + Show::text(f); if (!t.empty()) out += " {" + t + "}"; }
        printf("%s\n", (out + ln.substr(last)).c_str()); }
    return 0;
}

}  // namespace rmdwarf
