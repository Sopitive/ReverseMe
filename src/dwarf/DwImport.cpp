// dwarf/DwImport.cpp -- DWARF -> the rm-import-v1 document the IDA, Ghidra and PDB importers use (import/Doc.h).
#include "dwarf/DwOpen.h"
#include "dwarf/DwAbi.h"
#include <algorithm>

namespace rmdwarf {

bool OpenFor(const std::string& path, const std::string& debugFile, bool force, Opened& o, std::string& err, int& rc) {
    o = Opened{}; rc = 2; const std::string in = DsymInside(path);
    o.prog = std::make_shared<DwFile>(); if (!o.prog->open(in.empty() ? path : in, err)) return false;
    if (!debugFile.empty()) {
        const std::string bin = DsymInside(debugFile); o.dbg = std::make_shared<DwFile>(); if (!o.dbg->open(bin.empty() ? debugFile : bin, err)) return false;
        std::string why; const int same = SameBuild(*o.prog, *o.dbg, why); o.proven = same > 0; o.how = o.dbg->path + "; " + why;
        if (same < 0) { if (!force) { err = o.dbg->path + " was not made from this build of the program: " + why; rc = 5; return false; } o.how += " (used anyway)"; }
    } else {
        Found f = FindDebug(o.prog); o.dbg = f.file; o.how = f.how; o.proven = true;
        if (!o.dbg) {
            err = path + " has no DWARF debug data, and no matching debug file was found"; for (auto& t : f.tried) err += "\n        " + t;
            if (o.prog->debugMap) err += "\n        Its debug data is still in the object files it was linked from: run `dsymutil` on it where it was built.";
            if (o.prog->kind == DwFile::Elf && !o.prog->id.empty()) err += "\n        `symstore fetch` can ask a debuginfod server for it (it prints what would be asked first).";
            rc = 3; return false; }
    }
    o.dw = std::make_unique<Dwarf>(); if (!o.dw->open(o.dbg, o.prog, err)) { rc = o.dbg->hasDwarf() ? 2 : 3; return false; }
    o.m = std::make_unique<Model>(*o.dw); o.prog->loadSymbols(); if (o.dbg && o.dbg != o.prog) o.dbg->loadSymbols();
    rc = 0; return true;
}

namespace {
struct Maker {
    Model& m; Dwarf& dw; const DwFile& p; rmimport::Doc& d;
    std::unordered_set<uint32_t> fnAt, dataAt; std::unordered_set<std::string> done; std::map<std::string, size_t> unplaced;
    size_t untyped = 0, dropped = 0, tls = 0, parts = 0, unnamed = 0, locals = 0, missing = 0;
    Maker(Opened& o, rmimport::Doc& x) : m(*o.m), dw(*o.dw), p(*o.prog), d(x) {}

    bool rva(uint64_t va, uint32_t& r) const { if (va < p.base || va - p.base > 0xFFFFFFFFull) return false; r = (uint32_t)(va - p.base); return true; }

    void flatten(const TypeInfo& t, int64_t at, rmimport::StructRec& s, int depth) {
        for (auto& k : t.members) {
            if (k.dynamic) continue;                                         // a virtual base has no fixed place
            TypeInfo in; const Ref r = m.strip(k.type);
            if (k.name.empty() && !k.bit && !k.base && depth < 16 && m.type(r, in) && in.tag != T_enum) { flatten(in, at + k.off, s, depth + 1); continue; }      // struct { union { int a; float b; }; }
            if (k.base && m.type(r, in) && in.members.empty() && in.methods.empty()) continue;      // takes no room
            if (k.bit && k.name.empty()) continue;
            rmimport::Member x; x.name = k.base ? "base_" + m.nameOf(r).substr(0, 200) : k.name; x.type = m.spell(k.type, Style::Import); x.off = at + k.off; x.size = (int64_t)k.size;
            x.bitfield = k.bit; x.bitOff = k.bitOff; x.bitSize = k.bitSize; x.baseclass = k.base;
            if (k.bit && k.bitSize <= 64) {                                  // packed structs: a storage unit must not reach into its neighbours
                auto hits = [&](int64_t lo, int64_t n) { if (lo + n > (int64_t)t.size) return true; for (auto& z : t.members) if (!z.bit && !z.dynamic && z.size && lo < z.off + (int64_t)z.size && z.off < lo + n) return true; return false; };
                if (hits(k.off, x.size)) { const int64_t a = k.off * 8 + k.bitOff, b = a + k.bitSize; for (int64_t n = 1; n <= 8; n *= 2) { const int64_t lo = a / 8 / n * n; if (b > (lo + n) * 8) continue; x.size = n; x.off = at + lo; x.bitOff = (int)(a - lo * 8); break; } }
            }
            s.members.push_back(std::move(x));
        }
    }
    // own virtual methods over those of the class it extends at offset 0: they share the table
    void methods(Ref r, std::map<int64_t, rmimport::VMethodRec>& v, int depth) {
        TypeInfo t; if (depth > 32 || !m.type(m.strip(r), t)) return;
        for (auto& k : t.members) if (k.base && !k.dynamic && k.off == 0) { methods(k.type, v, depth + 1); break; }
        for (auto& k : t.methods) {
            FuncInfo f; rmimport::VMethodRec x; x.name = k.name; x.slot = k.slot;
            if (m.declaration(k.fn, f)) { std::string a; for (size_t i = 1; i < f.params.size(); ++i) a += (i > 1 ? ", " : "") + m.spell(f.params[i].type, Style::Import); x.proto = m.spell(f.ret, Style::Import) + " (" + a + ")"; x.nargs = (int)f.params.size(); }
            v[k.slot] = x;
        }
    }
    void addType(Ref r) {
        const std::string n = m.importName(m.nameOf(r)); if (n.empty() || !done.insert(n).second) return;
        TypeInfo t; if (!m.type(r, t)) return;
        if (t.tag == T_enum) {
            if (t.values.empty()) return;
            rmimport::EnumRec e; e.name = n; e.width = t.size ? (int64_t)t.size : 4; for (auto& v : t.values) { rmimport::EnumVal x; x.name = v.first; x.value = (uint64_t)v.second; e.values.push_back(std::move(x)); } d.enums.push_back(std::move(e)); return;
        }
        rmimport::StructRec s; s.name = n; s.isUnion = t.tag == T_union; s.size = (int64_t)t.size; flatten(t, 0, s, 0);
        std::map<int64_t, rmimport::VMethodRec> v; methods(r, v, 0); for (auto& k : v) s.vmethods.push_back(k.second);
        d.structs.push_back(std::move(s));
    }
    void addFunction(Unit& u, Die& e) {
        FuncInfo f; if (!m.function(u, e, f, true)) return;
        uint32_t lo, hi; if ((!p.code.empty() && !p.isCode(f.lo)) || !rva(f.lo, lo) || !rva(f.hi, hi)) { ++dropped; return; }
        if (f.name.empty() || !fnAt.insert(lo).second) return;
        rmimport::FuncRec r; r.start = lo; r.end = hi; r.name = f.name; r.hasName = r.userName = true; parts += f.parts.size() - 1;
        r.variadic = f.variadic; r.noreturn = f.noReturn; r.hasProto = r.userProto = !f.untyped && (f.prototyped || !f.params.empty()); r.prototype = m.prototype(f); untyped += f.untyped;
        std::string why; const bool win = p.kind == DwFile::Pe;
        if (r.hasProto && (!p.isX64() ? (why = "not an x86-64 program", false) : PlaceParams(m, f, win, r.params, r.ret, why))) {}
        else if (r.hasProto) { r.usercall = true; r.params.clear(); ++unplaced[why]; }      // (kept as a note: see import/ApplyProtos.cpp)
        for (auto& v : f.locals) if (v.at.k != Place::None && v.at.k != Place::Addr && v.at.k != Place::Tls && !v.at.text.empty()) { if (r.locals.size() == 200) { r.locals.push_back({ "(more)", "", "", "", {} }); break; } rmimport::Local l; l.name = v.name; l.type = m.spell(v.type); l.loc.kind = v.at.text; r.locals.push_back(std::move(l)); ++locals; }
        rmimport::NameRec n; n.rva = lo; n.name = f.name; n.kind = "function"; if (f.linkage != f.name) n.decorated = f.linkage; d.names.push_back(std::move(n));
        if (!f.file.empty()) { rmimport::CommentRec c; c.rva = lo; c.kind = "function"; c.text = "source: " + f.file + (f.line ? ":" + std::to_string(f.line) : ""); d.comments.push_back(std::move(c)); }
        d.funcs.push_back(std::move(r));
    }
    void addGlobal(Unit& u, Die& e) {
        GlobalInfo g; if (!m.variable(u, e, g)) return;
        if (g.tls) { ++tls; return; }
        uint32_t r; if (!g.va || !rva(g.va, r) || (!r && p.base)) { ++dropped; return; }
        if (!dataAt.insert(r).second) return;
        rmimport::GlobalRec x; x.rva = r; x.name = g.name; x.type = m.spell(g.type, Style::Import); x.size = (int64_t)m.sizeOf(g.type); d.globals.push_back(std::move(x));
        rmimport::NameRec n; n.rva = r; n.name = g.name; n.kind = "data"; if (g.linkage != g.name) n.decorated = g.linkage; d.names.push_back(std::move(n));
    }
    void unit(Unit& u) {
        auto x = m.index(u); Die e; std::vector<Ref> later;
        for (auto& k : x->v) {
            if (k.tag != T_subprogram && k.tag != T_variable && k.tag != T_typedef && k.tag != T_struct && k.tag != T_class && k.tag != T_union && k.tag != T_enum && k.tag != T_interface) continue;
            if (!dw.parse(u, u.off + k.off, e)) continue;
            const Ref r = MakeRef(u.space, e.off);
            if (k.tag == T_subprogram) { if (!e.flag(A_declaration)) addFunction(u, e); }
            else if (k.tag == T_variable) addGlobal(u, e);
            else if (k.tag == T_typedef) { if (k.parent == ~0u || x->v[k.parent].tag == T_namespace) m.spell(r, Style::Import); }      // (those inside classes only when something uses them)
            else if (e.flag(A_declaration) || e.get(A_signature)) continue;
            else if (!e.get(A_name)) later.push_back(r);
            else addType(r);
        }
        // types without a name of their own: the ones something refers to (the others were folded into the struct around them)
        for (bool more = true; more;) { more = false; for (Ref& r : later) if (r != kNone && m.unnamedUsed.count(r)) { addType(r); r = kNone; more = true; } }
        for (Ref r : later) unnamed += r != kNone;
        m.unnamedUsed.clear();
    }
};
}  // namespace

bool ParseDwarfToDoc(const std::string& module, const std::string& given, bool force, rmimport::Doc& d, std::string& src, std::string& err, int& rc) {
    std::string path = OriginalOfConverted(module), debug = given; bool lost = false;
    if (path.empty()) { path = module; lost = module.size() > 6 && module.compare(module.size() - 6, 6, ".elfpe") == 0; }
    if (lost) { if (given.empty()) { err = "the ELF program this module was read from is no longer where it was; name the debug file, or the program itself"; rc = 2; return false; } path = given; debug.clear(); }
    Opened o; if (!OpenFor(path, debug, force, o, err, rc)) return false;
    Maker k(o, d); d.format = "rm-import-v1"; d.tool = "ReverseMe native DWARF reader"; d.from = "dwarf"; d.database = o.dbg->path; d.haveBase = false;      // (addresses below are RVAs)
    std::map<int, size_t> vers;
    for (size_t i = 0; i < o.dw->unitCount(); ++i) { Unit& u = o.dw->unitAt(i); if (!o.dw->root(u)) continue; ++vers[u.ver]; Unit* f = o.dw->full(u); if (f) k.unit(*f); }
    for (auto& t : o.m->typedefs) { rmimport::TypedefRec r; r.name = t.first; r.type = t.second; if (r.type != "struct " + r.name && r.type != "union " + r.name && r.type != "enum " + r.name) d.typedefs.push_back(std::move(r)); }
    for (const char* s : { "names", "funcs", "protos", "types", "locals", "comments" }) d.parts.insert(s);
    std::string v; for (auto& x : vers) v += (v.empty() ? "" : ", ") + std::to_string(x.second) + " of version " + std::to_string(x.first);
    auto N = [](size_t n) { return std::to_string(n); };
    d.notes.push_back("DWARF units: " + v + "; " + N(d.funcs.size()) + " functions, " + N(d.globals.size()) + " globals, " + N(d.structs.size()) + " structs/unions, " + N(d.enums.size()) + " enums, " + N(d.typedefs.size()) + " typedefs");
    if (lost) d.notes.push_back("the original program was not at hand: that this debug file belongs to it was NOT checked"); else if (!o.proven) d.notes.push_back("that the debug file belongs to this program could not be proven (" + o.how + ")");
    if (k.untyped) d.notes.push_back(N(k.untyped) + " functions are in files compiled without types (-g1 or similar): name and address only");
    if (k.dropped) d.notes.push_back(N(k.dropped) + " functions or variables have no address in the program (the linker left them out)");
    if (k.parts) d.notes.push_back(N(k.parts) + " split-off parts of functions are not listed on their own");
    if (k.tls) d.notes.push_back(N(k.tls) + " thread-local variables have no fixed address and were left out");
    for (auto& w : k.unplaced) d.notes.push_back(N(w.second) + " prototypes kept as a note, not applied: " + w.first);
    if (o.m->conflicts) d.notes.push_back(N(o.m->conflicts) + " type names stand for more than one layout; the others got `__2`, `__3`, ...");
    if (!o.m->typedefClash.empty()) d.notes.push_back(N(o.m->typedefClash.size()) + " typedef names mean different things in different files; the later ones were written out");
    if (k.unnamed) d.notes.push_back(N(k.unnamed) + " unnamed types are not listed on their own (nothing outside their struct refers to them)");
    if (o.dw->dwoMissing) d.notes.push_back(N(o.dw->dwoMissing) + " units keep their data in .dwo files that were not found");
    for (auto& n : o.dw->allNotes()) d.notes.push_back(n);
    src = "DWARF of " + o.dbg->path + " (" + o.how + ")"; return true;
}

}  // namespace rmdwarf
