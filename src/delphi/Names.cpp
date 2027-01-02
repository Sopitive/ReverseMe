// delphi/Names.cpp -- one name for each function, class layouts as C, and everything as an import document.
#include "Layout.h"
#include "import/Doc.h"
#include <algorithm>
#include <cstdio>
#include <set>

namespace delphi {

static std::string Ident(const std::string& s) { std::string o; for (unsigned char c : s) o += isalnum(c) && c < 128 ? (char)c : '_'; return o.empty() || isdigit((unsigned char)o[0]) ? "_" + o : o; }

// Class names as used in front of a method: with the unit only where two classes share the name.
static std::vector<std::string> ClassNames(const Program& p) {
    std::map<std::string, int> n; for (auto& c : p.classes) ++n[Lower(c.name)]; std::vector<std::string> v; std::set<std::string> used;
    for (auto& c : p.classes) { std::string s = n[Lower(c.name)] > 1 && !c.unit.empty() ? c.unit + "::" + c.name : c.name; std::string b = s; for (int i = 2; !used.insert(Lower(s)).second; ++i) s = b + "_" + std::to_string(i); v.push_back(s); }
    return v;
}

std::vector<Function> Functions(const Program& p) {
    std::map<uint64_t, Function> at; const auto names = ClassNames(p); std::map<uint64_t, std::set<int>> claims;
    auto inherits = [&](int a, int b) { for (; a >= 0; a = p.classes[a].parent) if (a == b) return true; return false; };
    auto add = [&](uint64_t va, int c, const std::string& n, bool real, const std::string& note) -> Function* { if (!va) return nullptr; auto r = at.insert({ va, Function() }); Function& f = r.first->second; if (!r.second) return nullptr; f.va = va; f.cls = c; f.name = names[c] + "::" + n; f.real = real; f.note = note; return &f; };
    // 1. methods the program describes by name
    for (size_t c = 0; c < p.classes.size(); ++c) for (size_t i = 0; i < p.classes[c].methods.size(); ++i) { auto& m = p.classes[c].methods[i]; if (m.abstract || !m.va) continue; if (auto f = add(m.va, (int)c, m.name, true, m.vis == Published ? "published method" : "extended RTTI")) { f->method = (int)i; if (m.typed) f->declaration = p.declaration(m); } else { auto& o = at[m.va]; if (o.name != names[c] + "::" + m.name) o.note += "; also " + names[c] + "::" + m.name; } }
    // 2. the event handlers' signatures
    for (auto& fm : p.forms) for (auto& e : fm.events) if (auto f = at.find(e.va); e.va && f != at.end()) { if (f->second.event < 0) f->second.event = e.type; auto& c = fm.components[e.component]; if (f->second.note.size() < 300) f->second.note += "; " + fm.name + (e.component ? "." + c.name : "") + "." + e.property; }
    // 3. virtual and message methods whose names are known from a parent
    for (size_t c = 0; c < p.classes.size(); ++c) { auto& k = p.classes[c]; for (auto& s : k.slots) if (s.own && !s.shared && !s.unsure && s.real) add(s.va, (int)c, s.name, true, "virtual method, named by the class that introduces it"); for (auto& m : k.messages) if (!m.name.empty()) add(m.va, (int)c, m.name, true, "message / dynamic method"); }
    // 4. the functions behind properties. Several classes can list one: it belongs to the nearest parent they share, or above
    struct Acc { int c; std::string name; bool several = false; }; std::map<uint64_t, Acc> acc;
    for (size_t c = 0; c < p.classes.size(); ++c) for (auto& q : p.classes[c].props) for (int w = 0; w < 3; ++w) { auto& a = w == 0 ? q.get : w == 1 ? q.set : q.stored; if (a.how != ByStatic) continue; std::string n = (w == 0 ? "get_" : w == 1 ? "set_" : "stored_") + q.name; auto r = acc.insert({ a.v, { (int)c, n } }); if (r.second) continue; auto& o = r.first->second; if (o.name != n) o.several = true; while (o.c >= 0 && !inherits((int)c, o.c)) o.c = p.classes[o.c].parent; }
    for (auto& [va, a] : acc) if (a.c >= 0 && !a.several && a.c > 0) add(va, a.c, a.name, false, "accessor of a property of " + p.classes[a.c].name + "; the name is made from the property's");
    // 5. virtual and message methods nobody names
    for (size_t c = 0; c < p.classes.size(); ++c) { auto& k = p.classes[c]; for (auto& s : k.slots) if (s.own && !s.shared && !s.unsure) { if (s.name.empty()) { char n[40]; snprintf(n, sizeof n, "virtual_%X", (unsigned)(s.index * p.img.P)); add(s.va, (int)c, n, false, "virtual method at +0x" + std::string(n + 8) + " of the class record; its name is not in the program"); } else add(s.va, (int)c, s.name, false, "virtual accessor of a property; the name is made from the property's"); }
        for (auto& m : k.messages) if (m.name.empty()) { char n[40]; std::string w = m.index > 0 ? MessageName(m.index) : ""; if (w.empty()) { snprintf(n, sizeof n, m.index > 0 ? "message_%X" : "dynamic_%d", m.index > 0 ? m.index : -m.index); w = n; } add(m.va, (int)c, "on_" + w, false, m.index > 0 ? "handles window message " + Hex(m.index) : "dynamic method " + std::to_string(m.index)); } }
    std::vector<Function> v; std::map<std::string, int> seen; for (auto& [va, f] : at) { if (!p.img.code(va)) continue; if (int k = seen[f.name]++) { f.name += "_" + std::to_string(k + 1); } v.push_back(f); }
    return v;
}

namespace {
struct CMember { std::string name, type, pas; uint32_t off = 0, size = 0, count = 0; };
struct CStruct { std::string name; std::vector<CMember> members; uint32_t size = 0; };

// a value's C type and size; "" = not known or not one value
std::string CType(const Program& p, const std::vector<CStruct>& s, int t, uint64_t cls, uint32_t& size, uint32_t& count) {
    const uint32_t P = (uint32_t)p.img.P; size = P; count = 0; int c = cls ? p.classAt(cls) : -1; if (c >= 0) return "struct " + s[c].name + " *"; if (t < 0) { if (cls) return "void *"; size = 0; return ""; } const Type& y = p.types[t]; size = y.size;
    auto num = [&](bool sgn) { return std::string(sgn ? "int" : "uint") + std::to_string(size * 8) + "_t"; };
    switch (y.kind) {
        case KInteger: case KChar: return num(!(y.ord & 1)); case KEnum: case KBool: return size == 1 && Lower(y.name) == "boolean" ? "bool" : num(!(y.ord & 1)); case KInt64: return "int64_t"; case KWChar: return "uint16_t";
        case KFloat: if (y.ord == 0) return "float"; if (y.ord == 1 || (y.ord == 2 && size == 8)) return "double"; if (y.ord > 2) return "int64_t"; count = size; return "uint8_t";
        case KSet: if (size == 1 || size == 2 || size == 4) return num(false); count = size; return size ? "uint8_t" : "";
        case KUnicodeString: case KWideString: return "wchar_t *"; case KAnsiString: return "char *"; case KClass: case KInterface: case KDynArray: case KClassRef: case KPointer: case KProcedure: return "void *";
        case KRecord: case KArray: case KVariant: case KMethod: case KShortString: count = size; return size ? "uint8_t" : "";
        default: size = 0; return ""; }
}

std::vector<CStruct> Structs(const Program& p) {
    std::vector<CStruct> v(p.classes.size()); const auto names = ClassNames(p); std::set<std::string> used; for (size_t i = 0; i < v.size(); ++i) { std::string b = Ident(names[i]), n = b; for (int k = 2; !used.insert(n).second; ++k) n = b + "_" + std::to_string(k); v[i].name = n; v[i].size = p.classes[i].size; }
    for (size_t i = 0; i < v.size(); ++i) { auto& c = p.classes[i]; auto& s = v[i]; std::map<uint32_t, CMember> at;                 // parents first, so a parent's members are there to copy
        if (c.parent >= 0) for (auto& m : v[c.parent].members) at[m.off] = m; else at[0] = { "vmt", "void *", "the class", 0, (uint32_t)p.img.P, 0 };
        for (int pass = 0; pass < 2; ++pass) for (auto& f : c.fields) { if ((f.from == FromPublished || f.from == FromExtended) != (pass == 0)) continue; CMember m; m.off = f.off; m.pas = f.type; if (f.from == FromInterface) { m.type = "void *"; m.size = (uint32_t)p.img.P; m.name = "intf_" + Ident(f.type); } else { m.type = CType(p, v, f.ty, f.cls, m.size, m.count); m.name = f.name.empty() ? "field_" + Hex(f.off).substr(2) : Ident(f.name); }
            if (!m.size || m.type.empty() || (uint64_t)m.off + m.size > c.size) continue; if (m.count) m.size = 1; if (!at.count(m.off)) at[m.off] = m; }
        uint32_t pos = 0; std::set<std::string> seen; for (auto& [o, m] : at) { if (o < pos) continue; std::string b = m.name; for (int k = 2; !seen.insert(m.name).second; ++k) m.name = b + "_" + std::to_string(k); pos = o + m.size * std::max(1u, m.count); s.members.push_back(m); if (s.members.size() > 20000) break; } }
    return v;
}
} // namespace

std::string CHeader(const Program& p, const std::string& match) {
    const auto all = Structs(p); const std::string lm = Lower(match); std::string o = "#pragma pack(push, 1)\n"; char h[200]; std::set<int> want, done; for (size_t i = 0; i < all.size(); ++i) if (lm.empty() || Lower(p.full(p.classes[i])).find(lm) != std::string::npos) want.insert((int)i);
    for (int i : want) { auto& s = all[i]; snprintf(h, sizeof h, ", 0x%X bytes\n", s.size); o += "struct " + s.name + " { // " + p.full(p.classes[i]) + h; uint32_t pos = 0; auto pad = [&](uint32_t to) { if (to > pos) { snprintf(h, sizeof h, "    uint8_t _pad_%X[%u];\n", pos, to - pos); o += h; pos = to; } };
        for (auto& m : s.members) { pad(m.off); snprintf(h, sizeof h, "// +0x%X ", m.off); o += "    " + m.type + (m.type.back() == '*' ? "" : " ") + m.name + (m.count ? "[" + std::to_string(m.count) + "]" : "") + "; " + h + m.pas; while (o.back() == ' ') o.pop_back(); o += "\n"; pos = m.off + m.size * std::max(1u, m.count); } pad(s.size); o += "};\n"; }
    return o + "#pragma pack(pop)\n";
}

// How 64-bit Windows code gets the arguments: Self, where a result that is not in a register goes (or, for a constructor or destructor, a
// byte that says whether to allocate / release), then the parameters in order. false: something in it is not known.
static bool Prototype(const Program& p, const std::vector<CStruct>& s, int cls, const std::vector<Param>& ps, int ret, bool hasRet, MethodIs is, bool recorded, rmimport::FuncRec& f) {
    uint32_t n = 0, cnt = 0; std::vector<rmimport::Param> a; rmimport::Param result; bool indirect = false; const std::string self = "struct " + s[cls].name + " *";
    if (is != IsStatic) a.push_back({ is == IsConstructor ? "SelfOrClass" : is == IsClassMethod ? "SelfClass" : "Self", is == IsConstructor || is == IsClassMethod ? "void *" : self, {} });
    if (is == IsConstructor) a.push_back({ "Alloc", "uint8_t", {} }); if (is == IsDestructor) a.push_back({ "Free", "uint8_t", {} }); const size_t at = a.size();
    for (auto& x : ps) {
        if (x.name == "Self" && &x == &ps[0]) continue; const TypeKind k = x.ty < 0 ? KUnknown : p.types[x.ty].kind; std::string t = CType(p, s, x.ty, x.ty < 0 ? 0 : p.types[x.ty].cls, n, cnt);
        const bool big = k == KRecord || k == KArray || k == KVariant || k == KMethod || k == KShortString || (k == KSet && cnt); if (big && !recorded && !(x.flags & (1 | 32))) return false; if (x.flags & 64) { indirect = true; result = { "Result", t.empty() || cnt || big ? "void *" : t + (t.back() == '*' ? "*" : " *"), {} }; continue; }
        if (x.flags & 4) { a.push_back({ Ident(x.name), t.empty() || cnt ? "void *" : t + (t.back() == '*' ? "*" : " *"), {} }); a.push_back({ Ident(x.name) + "_High", "int32_t", {} }); continue; }
        if (x.flags & (1 | 16 | 32)) { a.push_back({ Ident(x.name), t.empty() || cnt ? "void *" : t + (t.back() == '*' ? "*" : " *"), {} }); continue; }
        if (x.ty < 0) { if (!(x.flags & 2)) return false; t = "void *"; } else if (big) { uint32_t z = p.types[x.ty].size; if (z != 1 && z != 2 && z != 4 && z != 8) return false; t = "uint" + std::to_string(z * 8) + "_t"; } if (t.empty() || cnt) { if (!big) return false; } a.push_back({ Ident(x.name), t, {} }); }
    if (indirect) a.insert(a.begin() + at, result);
    if (is == IsConstructor) f.ret = self; else if (!hasRet) f.ret = "void"; else if (indirect) f.ret = result.type; else { const TypeKind k = ret < 0 ? KUnknown : p.types[ret].kind; if (ret < 0) return false; f.ret = CType(p, s, ret, p.types[ret].cls, n, cnt); if (k == KRecord && (n == 1 || n == 2 || n == 4 || n == 8)) f.ret = "uint" + std::to_string(n * 8) + "_t"; else if (f.ret.empty() || cnt) return false; if (k == KAnsiString || k == KWideString || k == KUnicodeString || k == KInterface || k == KDynArray || k == KVariant || k == KMethod) return false; }
    f.params = std::move(a); return true;
}

void ToDoc(const Program& p, rmimport::Doc& d) {
    d.format = "rm-import-v1"; d.tool = "ReverseMe Delphi reader"; d.from = "delphi"; d.parts = { "names", "funcs", "protos", "types", "comments" }; const uint64_t base = p.img.base; const auto s = Structs(p); const auto fns = Functions(p); const auto names = ClassNames(p); const bool x64 = p.img.P == 8 && p.img.machine == 0x8664 && p.img.pe;
    for (auto& f : fns) {
        rmimport::NameRec n; n.rva = (uint32_t)(f.va - base); n.name = f.name; n.kind = "function"; d.names.push_back(n); rmimport::CommentRec c; c.rva = c.fn = n.rva; c.kind = "function"; c.text = f.note; d.comments.push_back(c);
        rmimport::FuncRec r; r.start = n.rva; r.name = f.name; r.hasName = r.userName = true; const Method* m = f.method < 0 ? nullptr : &p.classes[f.cls].methods[f.method]; bool whole = false;
        if (x64 && m && m->typed) { whole = Prototype(p, s, f.cls, m->params, m->ret, m->ret >= 0, m->is, true, r); r.prototype = f.declaration; }
        else if (x64 && m && f.event >= 0 && p.types[f.event].typed) { auto& t = p.types[f.event]; whole = !t.function && Prototype(p, s, f.cls, t.params, -1, false, IsMethod, false, r); r.prototype = p.signature(t) + "  (" + t.name + ")"; }
        if (whole) r.hasProto = r.userProto = true; else { r.params.clear(); r.ret.clear(); r.prototype.clear();
            if (x64 && f.real && (!m || m->is == IsMethod || m->is == IsUnknown) && !(m && m->is == IsUnknown && !p.fpc)) { rmimport::Param a; a.name = "Self"; a.type = "struct " + s[f.cls].name + " *"; a.loc.kind = "reg"; a.loc.reg = "rcx"; if (!m && (f.name.find("::NewInstance") != std::string::npos)) a.type = "void *"; r.params.push_back(a); r.usercall = r.hasProto = r.userProto = true; } }      // only the first argument is known
        d.funcs.push_back(std::move(r)); }
    for (size_t i = 0; i < p.classes.size(); ++i) { auto& c = p.classes[i]; const std::string id = s[i].name; rmimport::NameRec n; n.kind = "data"; n.rva = (uint32_t)(c.va - base); n.name = "VMT_" + id; d.names.push_back(n); if (c.type >= 0) { n.rva = (uint32_t)(p.types[c.type].va - base); n.name = "TypeInfo_" + id; d.names.push_back(n); }
        rmimport::StructRec r; r.name = id; r.comment = p.full(c); r.size = c.size; for (auto& m : s[i].members) { rmimport::Member x; x.name = m.name; x.type = p.img.P == 4 && m.type.back() == '*' ? "uint32_t" : m.type; x.off = m.off; x.size = m.size * std::max(1u, m.count); if (m.count) x.dims = { m.count }; r.members.push_back(std::move(x)); }
        for (auto& q : c.slots) if (!q.name.empty() && (q.index >= 0)) { rmimport::VMethodRec v; v.name = q.name; v.slot = (int64_t)q.index * p.img.P; r.vmethods.push_back(std::move(v)); } d.structs.push_back(std::move(r)); }
}

} // namespace delphi
