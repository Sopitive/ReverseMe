// dwarf/DwModel.cpp -- names, spelling and sizes of types (see DwModel.h).
#include "dwarf/DwModel.h"
#include "import/TypeMap.h"
#include "types/UserParse.h"
#include <algorithm>

namespace rmdwarf {
namespace {
constexpr int kDeep = 64;             // types nested deeper than this are damaged data that refers to itself
bool IsTag(uint16_t t) { return t == T_struct || t == T_class || t == T_union || t == T_enum || t == T_interface; }
bool Kept(uint16_t t) {
    switch (t) { case T_array: case T_pointer: case T_reference: case T_rvalue: case T_subroutine: case T_ptrmember: case T_base: case T_const: case T_volatile: case T_restrict: case T_atomic:
        case T_member: case T_param: case T_enumerator: case T_lexical: case T_inlined: case T_variadic: case T_inherit: case T_subrange: return false; }
    return IsTag(t) || t == T_typedef || t == T_subprogram || t == T_variable || t == T_namespace || t == T_module;
}
std::string FileStem(std::string s) { const size_t a = s.find_last_of("/\\"); if (a != std::string::npos) s.erase(0, a + 1); for (char& c : s) if (!isalnum((unsigned char)c)) c = '_'; return s; }
}  // namespace

std::shared_ptr<Model::Index> Model::index(Unit& u) {
    if (auto i = cache_.find(&u); i != cache_.end()) {
        if (i->second.first->space == u.space && i->second.first->at == u.off) { lru_.splice(lru_.begin(), lru_, i->second.second); return i->second.first; }
        cached_ -= i->second.first->v.size() + 1000; lru_.erase(i->second.second); cache_.erase(i);      // a .dwo file that is closed: its memory was used again
    }
    auto x = std::make_shared<Index>(); x->space = u.space; x->at = u.off; std::vector<uint32_t> up; Die e;
    if (d.root(u) && u.end - u.off < 0xFFFFFFFFull) {
        if (d.parse(u, u.die, e) && e.kids) {
            up.push_back(~0u);
            for (uint64_t at = e.next; at < u.end && !up.empty();) {
                if (!d.parse(u, at, e)) { if (u.bad) break; at = e.next; up.pop_back(); continue; }
                at = e.next; uint32_t me = up.back();
                switch (e.tag) { case 0x01: case 0x02: case 0x04: case 0x05: case 0x0F: case 0x10: case 0x13: case 0x15: case 0x16: case 0x17: case 0x24: case 0x26: case 0x35: case 0x3B: case 0x3D: case 0x42: x->typed = true; break; default: break; }
                if (Kept(e.tag)) { if (me == ~0u || !(e.tag == T_variable && x->v[me].tag == T_subprogram && !e.get(A_location) && !e.get(A_const_value))) { x->v.push_back({ (uint32_t)(e.off - u.off), me, e.tag }); me = (uint32_t)x->v.size() - 1; } }
                if (e.kids) { if (e.tag == T_array || e.tag == T_subroutine || e.tag == T_enum) at = d.skip(u, e); else up.push_back(me); }
            }
        }
    } else if (!u.bad) d.note("a unit larger than 4 GB is not read");
    // keep what fits about 400 MB: cross-unit references (LTO, dwz) come back to the same units
    while (!lru_.empty() && cached_ + x->v.size() > 30000000) { auto i = cache_.find(lru_.back()); cached_ -= i->second.first->v.size() + 1000; cache_.erase(i); lru_.pop_back(); }
    lru_.push_front(&u); cache_[&u] = { x, lru_.begin() }; cached_ += x->v.size() + 1000; return x;
}

int Model::find(Index& x, uint32_t off) const {
    auto i = std::lower_bound(x.v.begin(), x.v.end(), off, [](const Ent& e, uint32_t o) { return e.off < o; });
    return i != x.v.end() && i->off == off ? (int)(i - x.v.begin()) : -1;
}

bool Model::via(Unit& u, const Die& e, uint16_t at, Unit*& ou, Attr& a) {
    if (const Attr* x = e.get(at)) { ou = &u; a = *x; return true; }
    Die cur = e; Unit* cu = &u;
    for (int i = 0; i < 8; ++i) {
        const Attr* l = cur.get(A_origin); if (!l) l = cur.get(A_specification); if (!l) return false;
        const Ref r = d.ref(*cu, *l); Die n; Unit* nu; if (!d.dieAt(r, n, nu)) return false;
        cur = std::move(n); cu = nu; if (const Attr* x = cur.get(at)) { ou = cu; a = *x; return true; }
    }
    return false;
}

std::string Model::scopeOf(Unit& u, uint64_t off, int depth) {
    auto x = index(u); const int i = find(*x, (uint32_t)(off - u.off)); if (i < 0 || x->v[i].parent == ~0u || depth > kDeep) return "";
    const uint32_t p = x->v[i].parent; if (auto s = x->scope.find(p); s != x->scope.end()) return s->second;
    Die e; std::string s; if (d.parse(u, u.off + x->v[p].off, e)) s = plain(u, e, depth + 1);
    x->scope[p] = s; return s;
}

std::string Model::source(Unit& u, uint64_t file, bool full) {
    auto x = index(u); if (!x->lineState) x->lineState = d.lineHead(u, x->line) ? 1 : 2;
    return x->lineState == 1 ? d.filePath(u, x->line, file, full) : "";
}

// Qualified name from the tree: namespaces, classes, and the function a local type belongs to.
std::string Model::plain(Unit& u, const Die& e, int depth) {
    if (depth > kDeep) { ++tooDeep; return ""; }
    for (uint16_t l : { A_specification, A_origin }) if (const Attr* a = e.get(l)) {      // the declaration sits in the right scope
        Die n; Unit* nu; if (d.dieAt(d.ref(u, *a), n, nu) && n.off != e.off) return plain(*nu, n, depth + 1);
    }
    if (const Attr* a = e.get(A_signature); a && !e.get(A_name)) { Die n; Unit* nu; if (d.dieAt(d.ref(u, *a), n, nu) && !n.get(A_signature)) return plain(*nu, n, depth + 1); }      // only a pointer to a type unit
    std::string n; if (const Attr* a = e.get(A_name)) n = d.str(u, *a);
    if (n.empty()) {
        if (e.tag == T_namespace) n = "(anonymous namespace)";
        else if (IsTag(e.tag)) {
            auto x = index(u);                                                            // `typedef struct { } name;`
            if (!x->typedefs) { x->typedefs = true; Die t; for (auto& k : x->v) if (k.tag == T_typedef && d.parse(u, u.off + k.off, t)) if (const Attr* y = t.get(A_type)) { const Ref r = d.ref(u, *y); if (r != kNone && r >> 48 == u.space) x->byTypedef.emplace((uint32_t)((r & 0xFFFFFFFFFFFFull) - u.off), k.off); } }
            if (auto t = x->byTypedef.find((uint32_t)(e.off - u.off)); t != x->byTypedef.end()) { Die y; if (d.parse(u, u.off + t->second, y)) return plain(u, y, depth + 1); }
            const Attr *f = e.get(A_decl_file), *l = e.get(A_decl_line); std::string s = scopeOf(u, e.off, depth);
            n = "unnamed"; if (f && s.empty()) n += "_" + FileStem(source(u, f->u, false));
            n += l ? "_" + std::to_string(l->u) : "_at_" + std::to_string(e.off - u.off);
        } else return "";
    }
    const std::string s = scopeOf(u, e.off, depth); return s.empty() ? n : s + "::" + n;
}

// What tells two types with one name apart: size, member names, places and kinds. Not the names of the member types.
uint64_t Model::layoutHash(Unit& u, const Die& e) {
    uint64_t h = 1469598103934665603ull; auto mix = [&](uint64_t v) { for (int i = 0; i < 8; ++i) { h ^= v >> (8 * i) & 255; h *= 1099511628211ull; } };
    auto text = [&](const Attr* a, Unit& w) { if (a) { for (char c : d.str(w, *a)) { h ^= (uint8_t)c; h *= 1099511628211ull; } } mix(0x5A); };
    if (const Attr* a = e.get(A_byte_size)) mix(a->u);
    mix(e.tag == T_class ? (uint64_t)T_struct : e.tag);
    d.children(u, e, [&](Die& m) {
        if (m.tag == T_enumerator) { text(m.get(A_name), u); if (const Attr* a = m.get(A_const_value)) mix(a->u); return true; }
        if (m.tag != T_member && m.tag != T_inherit) return true;
        if (m.flag(A_external) || m.flag(A_declaration)) return true;                     // a static member: no place in the object
        text(m.get(A_name), u); for (uint16_t k : { A_member_loc, A_data_bit_offset, A_bit_offset, A_bit_size }) if (const Attr* a = m.get(k)) { mix(k); mix(Dwarf::isBlock(*a) ? a->len : a->u); }
        if (const Attr* t = m.get(A_type)) { const Ref r = strip(d.ref(u, *t)); Die y; Unit* yu; if (d.dieAt(r, y, yu)) { mix(y.tag == T_class ? (uint64_t)T_struct : y.tag); if (const Attr* a = y.get(A_byte_size)) mix(a->u); if (const Attr* a = y.get(A_encoding)) mix(a->u); } }
        return true;
    });
    return h;
}

std::string Model::nameOf(Ref r) {
    Die e; Unit* u; if (!d.dieAt(r, e, u)) return "";
    auto x = index(*u); const uint32_t key = (uint32_t)(e.off - u->off); if (auto i = x->names.find(key); i != x->names.end()) return i->second;
    std::string n;
    if (const Attr* a = e.get(A_signature)) { const Ref s = d.ref(*u, *a); if (s != kNone && s != r) n = nameOf(s); }      // the definition is in a type unit
    if (n.empty()) n = plain(*u, e);
    if (IsTag(e.tag) && !e.flag(A_declaration) && !e.get(A_signature)) {
        auto& l = layouts_[n]; const uint64_t h = layoutHash(*u, e); size_t k = 0; while (k < l.size() && l[k] != h) ++k;
        if (k == l.size()) { l.push_back(h); if (k && e.get(A_name)) ++conflicts; }
        if (k) n += "__" + std::to_string(k + 1);
    }
    x->names[key] = n; return n;
}

Ref Model::strip(Ref r) {
    Die e; Unit* u;
    for (int i = 0; i < kDeep; ++i) {
        if (!d.dieAt(r, e, u)) return kNone;
        if (e.tag != T_typedef && e.tag != T_const && e.tag != T_volatile && e.tag != T_restrict && e.tag != T_atomic && e.tag != T_immutable) return r;
        const Attr* a = e.get(A_type); if (!a) return kNone; r = d.ref(*u, *a);
    }
    return kNone;
}

uint64_t Model::sizeOf(Ref r) {
    Die e; Unit* u; uint64_t times = 1;
    for (int i = 0; i < kDeep; ++i) {
        r = strip(r); if (!d.dieAt(r, e, u)) return 0;
        if (const Attr* a = e.get(A_byte_size); a && Dwarf::isConst(*a)) return a->u > ~0ull / std::max<uint64_t>(times, 1) ? 0 : a->u * times;
        if (const Attr* s = e.get(A_signature)) { r = d.ref(*u, *s); continue; }
        if (e.tag == T_pointer || e.tag == T_reference || e.tag == T_rvalue) return u->addr * times;
        if (e.tag == T_ptrmember) { const Attr* a = e.get(A_type); Die t; Unit* tu; return (a && d.dieAt(strip(d.ref(*u, *a)), t, tu) && t.tag == T_subroutine ? 2 : 1) * u->addr * times; }
        if (e.tag == T_array) { bool open = false; d.children(*u, e, [&](Die& s) { if (s.tag != T_subrange) return true; uint64_t n = 0; if (const Attr* c = s.get(A_count); c && Dwarf::isConst(*c)) n = c->u; else if (const Attr* h = s.get(A_upper); h && Dwarf::isConst(*h)) { const Attr* l = s.get(A_lower); n = h->u - (l && Dwarf::isConst(*l) ? l->u : 0) + 1; } else open = true; if (n && times > (1ull << 48) / n) n = 0; times *= n; return true; }); if (open || !times) return 0; }
        else if (e.tag != T_subrange && e.tag != T_enum) return 0;
        const Attr* a = e.get(A_type); if (!a) return 0; r = d.ref(*u, *a);
    }
    return 0;
}

// The mapper reads a type name as one token only when it is made of identifiers, `::` and balanced <...> without brackets in them.
std::string Model::importName(const std::string& n) {
    if (auto i = safe_.find(n); i != safe_.end()) return i->second;
    std::string s; int ang = 0; bool fine = true;
    for (size_t i = 0; i < n.size(); ++i) {
        const char c = n[i]; if (c == '<') ++ang; else if (c == '>') { if (!ang) fine = false; else --ang; }
        const bool id = isalnum((unsigned char)c) || c == '_' || c == '$', in = ang > 0 && (c == ' ' || c == ',' || c == '*' || c == ':');
        s += id || c == '<' || c == '>' || in || (c == ':' && ((i && n[i - 1] == ':') || (i + 1 < n.size() && n[i + 1] == ':'))) ? c : '_';
    }
    if (ang || !fine) for (char& c : s) if (!isalnum((unsigned char)c) && c != '_' && c != '$') c = '_';
    if (!s.empty() && isdigit((unsigned char)s[0])) s = "_" + s;
    std::string t = s; for (int k = 2; safeUsed_.count(t); ++k) t = s + "__" + std::to_string(k);
    safeUsed_.insert(t); return safe_[n] = t;
}

// C declarations are read from the inside out: `inner` grows around the name, `out` receives the finished text.
void Model::spellInto(Ref r, Style st, std::string& in, int depth, std::string& out) {
    const bool imp = st == Style::Import; auto done = [&](const std::string& b) { out = in.empty() ? b : in[0] == '[' ? b + (imp ? "" : " ") + in : b + " " + in; };
    if (depth > kDeep) { ++tooDeep; done("?"); return; }
    if (r == kNone) { done("void"); return; }
    Die e; Unit* u; if (!d.dieAt(r, e, u)) { done("?"); return; }
    auto target = [&] { const Attr* a = e.get(A_type); return a ? d.ref(*u, *a) : kNone; };
    auto onward = [&] { const Attr* a = e.get(A_type); const Ref t = target(); if (a && t == kNone) { done("?"); return; } spellInto(t, st, in, depth + 1, out); };      // (unresolved is not void)
    switch (e.tag) {
    case T_pointer: case T_reference: case T_rvalue: {
        // a name on a pointer type: Rust's fat pointers are structs, `&T` is a pointer with its own name; C has none
        Die t; Unit* tu; const char* mark = e.tag == T_pointer ? "*" : e.tag == T_reference ? "&" : imp ? "*" : "&&";
        in = mark + in; Ref q = target(); for (int i = 0; i < kDeep && d.dieAt(q, t, tu) && (t.tag == T_const || t.tag == T_volatile || t.tag == T_restrict); ++i) { const Attr* a = t.get(A_type); q = a ? d.ref(*tu, *a) : kNone; if (!a) break; }
        if (d.dieAt(q, t, tu) && (t.tag == T_array || t.tag == T_subroutine)) in = "(" + in + ")";
        onward(); return; }
    case T_const: case T_volatile: case T_restrict: case T_atomic: case T_immutable: {
        const char* w = e.tag == T_const || e.tag == T_immutable ? "const" : e.tag == T_volatile ? "volatile" : e.tag == T_restrict ? "restrict" : "_Atomic";
        if (imp && e.tag != T_const) { onward(); return; }
        Die t; Unit* tu; if (d.dieAt(target(), t, tu) && (t.tag == T_pointer || t.tag == T_reference || t.tag == T_rvalue || t.tag == T_restrict || t.tag == T_const || t.tag == T_volatile)) { if (!imp) in = std::string(w) + (in.empty() || in[0] == ')' || in[0] == ',' ? "" : " ") + in; onward(); return; }
        onward(); if (out.compare(0, 6, "const ") || std::string(w) != "const") out = std::string(w) + " " + out; return; }
    case T_array: {
        std::string dims; if (imp && e.get(A_gnu_vector)) dims = "[" + std::to_string(sizeOf(r)) + "]";
        else d.children(*u, e, [&](Die& s) {
            if (s.tag == T_enum) { dims += "[?]"; return true; }
            if (s.tag != T_subrange) return true;
            const Attr *c = s.get(A_count), *h = s.get(A_upper), *l = s.get(A_lower); uint64_t n = 0; bool known = true;
            if (c && Dwarf::isConst(*c)) n = c->u; else if (h && Dwarf::isConst(*h)) n = h->u - (l && Dwarf::isConst(*l) ? l->u : 0) + 1; else known = false;
            dims += known ? "[" + std::to_string(n) + "]" : "[]"; return dims.size() < 4096; });
        if (imp && e.get(A_gnu_vector)) { in += dims; done("uint8_t"); return; }
        in += dims.empty() ? "[]" : dims; onward(); return; }
    case T_subroutine: {
        std::string a; size_t n = 0; d.children(*u, e, [&](Die& p) {
            if (p.tag == T_variadic) { a += n++ ? ", ..." : "..."; return true; }
            if (p.tag != T_param || (!imp && p.flag(A_artificial))) return true;
            const Attr* t = p.get(A_type); std::string i, o; spellInto(t ? d.ref(*u, *t) : kNone, st, i, depth + 1, o); a += (n++ ? ", " : "") + o; return a.size() < 20000; });
        if (!n && (u->cxx() || e.flag(A_prototyped))) a = "void";
        in += "(" + a + ")"; onward(); return; }
    case T_ptrmember: {
        std::string c; if (const Attr* a = e.get(0x1D)) c = nameOf(d.ref(*u, *a));
        Die t; Unit* tu; const bool fn = d.dieAt(target(), t, tu) && t.tag == T_subroutine;
        if (imp) { if (fn) { in += "[2]"; done("uint64_t"); } else done("int64_t"); return; }
        in = c + "::*" + in; if (fn) in = "(" + in + ")"; onward(); return; }
    case T_base: {
        const Attr *n = e.get(A_name), *k = e.get(A_encoding); const uint64_t z = sizeOf(r), c = k ? k->u : 0; std::string nm = n ? d.str(*u, *n) : "";
        if (!imp) { done(nm.empty() ? "unnamed_base_type" : nm); return; }
        const std::string bits = std::to_string(z * 8); std::string b = "unsupported_base_" + bits + "_bit"; const bool whole = z == 1 || z == 2 || z == 4 || z == 8;
        if (c == 4) { if (z == 4) b = "float"; else if (z == 8) b = "double"; }
        else if (!whole) {} else if (c == 2) b = z == 1 ? "bool" : "uint" + bits + "_t";
        else if (c == 6 || c == 8) b = nm == "char" && z == 1 ? "char" : c == 6 ? "int" + bits + "_t" : "uint" + bits + "_t";
        else if (c == 5) b = "int" + bits + "_t"; else if (c == 7 || c == 0x10 || c == 1) b = "uint" + bits + "_t";
        done(b); return; }
    case T_unspecified: { const Attr* n = e.get(A_name); const std::string nm = n ? d.str(*u, *n) : ""; if (nm.find("nullptr") != std::string::npos) { if (imp) { in = "*" + in; done("void"); } else done(nm); } else done("void"); return; }
    case T_subrange: if (const Attr* n = e.get(A_name); n && !imp) { done(d.str(*u, *n)); return; } onward(); return;
    case T_typedef: {
        if (!imp) { done(plain(*u, e)); return; }
        const std::string nm = importName(plain(*u, e)); if (rmimport::IsCompilerBuiltin(nm)) { done(nm); return; }
        std::string none, t; { const Attr* a = e.get(A_type); const Ref q = target(); if (a && q == kNone) t = "?"; else spellInto(q, st, none, depth + 1, t); }
        bool use = true; std::string voc; auto x = index(*u);
        if (rmimport::Mapper::Scalar(nm, voc)) { uint8_t z = 0; bool fl = false, sg = false; use = voc.find('*') == std::string::npos && !voc.empty() && types::ScalarInfo(voc, z, fl, sg) && z == sizeOf(r); Die y; Unit* yu; if (use) use = d.dieAt(strip(r), y, yu) && y.tag == T_base && fl == (y.get(A_encoding) && y.get(A_encoding)->u == 4); if (use) { done(nm); return; } }
        if (!x->tagged) { x->tagged = true; Die y; for (auto& k : x->v) if (IsTag(k.tag) && k.parent == ~0u && d.parse(*u, u->off + k.off, y)) if (const Attr* a = y.get(A_name)) x->tags.insert(d.str(*u, *a)); }
        if (use && x->tags.count(nm) && t != "struct " + nm && t != "union " + nm && t != "enum " + nm) use = false;     // C: a tag of the same name is something else
        if (use) { auto k = typedefs.emplace(nm, t); if (!k.second && k.first->second != t) { use = false; typedefClash.insert(nm); } }     // another unit means something else by it
        if (use) { done(nm); return; }
        onward(); return; }
    case T_struct: case T_class: case T_interface: case T_union: case T_enum: {
        const std::string n = nameOf(r); const char* kw = e.tag == T_union ? "union " : e.tag == T_enum ? "enum " : "struct ";
        if (imp && !e.get(A_name)) unnamedUsed.insert(r);
        if (imp) done(kw + importName(n)); else done(u->cxx() || u->rust() ? n : kw + n); return; }
    }
    if (const Attr* n = e.get(A_name)) { done(imp ? "?" : d.str(*u, *n)); return; }
    done("?");
}

std::string Model::spell(Ref r, Style s, const std::string& name) { std::string in = name, out; spellInto(r, s, in, 0, out); return out; }

std::string Model::prototype(const FuncInfo& f, Style s, bool names) {
    if (f.untyped) return "? " + f.name + "(?)";
    std::string a; for (auto& p : f.params) { if (!a.empty()) a += ", "; a += spell(p.type, s, names ? p.name : ""); }
    if (f.variadic) a += a.empty() ? "..." : ", ..."; else if (a.empty() && f.prototyped) a = "void";
    return spell(f.ret, s, f.name + "(" + a + ")");
}

}  // namespace rmdwarf
