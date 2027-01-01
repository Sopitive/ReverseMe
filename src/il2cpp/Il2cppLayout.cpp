// il2cpp/Il2cppLayout.cpp -- C structs for C# classes, the C header, and everything as an import document.
#include "Layout.h"
#include "import/Doc.h"
#include <algorithm>
#include <cstdio>

namespace il2cpp {

static std::string Ident(const std::string& s) { std::string o; for (unsigned char c : s) o += (isalnum(c) && c < 128) ? (char)c : '_'; return o.empty() || isdigit((unsigned char)o[0]) ? "_" + o : o; }
static std::string Member(const std::string& s) {                      // <Name>k__BackingField is the field behind property Name
    static const std::set<std::string> kw = { "auto","break","case","char","class","const","continue","default","delete","do","double","else","enum","extern","float","for","goto","if","inline","int","long","new","operator","private","protected","public","register","return","short","signed","sizeof","static","struct","switch","template","this","throw","try","typedef","union","unsigned","virtual","void","volatile","while","bool","true","false","namespace","using","typename","friend","catch","explicit","mutable","asm","_int8","_int16","_int32","_int64","_asm","_try","_except","_finally","_leave" };
    size_t e = s.find(">k__BackingField"); std::string n = Ident(s.size() > 1 && s[0] == '<' && e != std::string::npos ? s.substr(1, e - 1) : s); return kw.count(n) ? n + "_" : n;
}

Ty Layouts::resolve(const Type& t, int32_t cls, const Env* c, const Env* m, int32_t method, int depth) const {
    Ty r; r.k = t.kind; r.ref = t.byref; if (depth > 8) { r.k = Object; return r; } Type e;
    auto param = [&](int32_t g, const Env* env) { if (!env || g < 0 || (size_t)g >= p.generics.size()) return false; int64_t i = (int64_t)t.data - p.generics[g].start; if (i < 0 || (size_t)i >= env->size()) return false; bool ref = r.ref; r = (*env)[i]; r.ref |= ref; return true; };
    switch (t.kind) {
        case Var: if (cls >= 0) param(p.classes[cls].generic, c); break;
        case MVar: if (method >= 0) param(p.methods[method].generic, m); break;
        case Ptr: case SzArray: if (p.typeAt(t.data, e)) r.a.push_back(resolve(e, cls, c, m, method, depth + 1)); break;
        case Array: if (p.typeAt(p.img.word(t.data), e)) r.a.push_back(resolve(e, cls, c, m, method, depth + 1)); break;
        case GenericInst: { r.cls = p.classOf(t); if (r.cls < 0) { r.k = Object; break; } r.k = p.classes[r.cls].isValue() ? ValueType : Class; uint64_t l = p.img.word(t.data + p.img.P), n = p.img.word(l) & 0xffffffff, a = p.img.word(l + p.img.P);
            for (uint64_t i = 0; i < n && i < 64; ++i) if (p.typeAt(p.img.word(a + i * p.img.P), e)) r.a.push_back(resolve(e, cls, c, m, method, depth + 1)); break; }
        default: r.cls = p.classOf(t);
    }
    return r;
}
Layouts::Env Layouts::list(uint64_t l) const { Env v; uint64_t n = p.img.word(l) & 0xffffffff, a = p.img.word(l + p.img.P); Type e; for (uint64_t i = 0; l && i < n && i < 64; ++i) if (p.typeAt(p.img.word(a + i * p.img.P), e)) v.push_back(resolve(e, -1, nullptr, nullptr)); return v; }

std::string Layouts::key(const Ty& t) const { std::string s = std::to_string(t.k) + (t.ref ? "&" : "") + ":" + std::to_string(t.cls); if (!t.a.empty()) { s += "<"; for (auto& x : t.a) s += key(x) + ","; s += ">"; } return s; }
std::string Layouts::cs(const Ty& t) const {
    if (t.k == SzArray || t.k == Array) return (t.a.empty() ? "?" : cs(t.a[0])) + "[]"; if (t.k == Ptr) return (t.a.empty() ? "void" : cs(t.a[0])) + "*"; if (t.k == Var || t.k == MVar) return "T";
    Type x; x.kind = t.k; if (t.k != ValueType && t.k != Class) { x.data = t.cls < 0 ? 0 : (uint64_t)t.cls; return p.typeName(x); }
    std::string s = t.cls < 0 ? "?" : p.className(t.cls, ".", 1); if (!t.a.empty()) { s += "<"; for (size_t i = 0; i < t.a.size(); ++i) s += (i ? ", " : "") + cs(t.a[i]); s += ">"; } return s;
}
std::string Layouts::plain(const Ty& t) const {
    if (t.k == SzArray || t.k == Array) return (t.a.empty() ? "" : plain(t.a[0]) + "_") + "array"; if (t.k == Ptr) return (t.a.empty() ? "void" : plain(t.a[0])) + "_ptr"; if (t.k == Var || t.k == MVar) return "T";
    if (t.k != ValueType && t.k != Class && t.k != Object && t.k != String) { Type x; x.kind = t.k; return p.typeName(x); }
    std::string s = t.cls < 0 ? "Unknown" : p.className(t.cls, ".", 1); for (auto& x : t.a) { std::string q = plain(x); if (x.cls >= 0 && x.k != Object && x.k != String) { size_t d = q.rfind('.'); if (d != std::string::npos) q = q.substr(d + 1); } s += "_" + (x.k == Object ? "object" : x.k == String ? "string" : q); } return s;
}
std::string Layouts::name(const Ty& t) {
    auto& n = names[key(t)]; if (!n.empty()) return n; std::string b = Ident(plain(t)); n = b; for (int i = 2; !used.insert(n).second; ++i) n = b + "_" + std::to_string(i); return n;
}

CText Layouts::text(const Ty& t) {
    const uint32_t P = (uint32_t)p.img.P; auto num = [](const char* s, uint32_t n) { CText c; c.text = s; c.size = c.align = n; return c; };
    auto ptr = [&](const Ty& to) { CText c; c.text = "struct " + name(to) + " *"; c.size = c.align = P; want(to); return c; };
    if (t.ref || t.k == Ptr) { Ty e = t.ref ? t : t.a.empty() ? Ty() : t.a[0]; if (t.ref) e.ref = false; if (e.k == Void || e.k == Var || e.k == MVar || (t.k == Ptr && t.a.empty())) return num("void *", P); CText c = text(e); if (!c.size) return num("void *", P); c.text += c.text.back() == '*' ? "*" : " *"; c.size = c.align = P; c.needs.clear(); return c; }
    switch (t.k) {
        case Bool: case U1: return num("uint8_t", 1); case I1: return num("int8_t", 1); case Char: case U2: return num("uint16_t", 2); case I2: return num("int16_t", 2); case I4: return num("int32_t", 4); case U4: return num("uint32_t", 4);
        case I8: return num("int64_t", 8); case U8: return num("uint64_t", 8); case R4: return num("float", 4); case R8: return num("double", 8); case I: return num(P == 8 ? "int64_t" : "int32_t", P); case U: return num(P == 8 ? "uint64_t" : "uint32_t", P);
        case FnPtr: return num("void *", P); case Void: { CText c; c.text = "void"; return c; }
        case SzArray: case Array: return t.a.empty() ? num("void *", P) : ptr(t); case String: case Object: case Class: return t.cls < 0 ? num("void *", P) : ptr(t);
        case ValueType: { if (t.cls < 0) break; const Class_& k = p.classes[t.cls]; if (k.isEnum()) for (int i = 0; i < k.nfields; ++i) { Type e; if (p.type(p.fields[k.fields + i].type, e) && !(e.attrs & 0x10)) return text(resolve(e, t.cls, &t.a, nullptr)); }
            const CStruct& s = layout(t); if (!s.ok || !s.size) break; CText c; c.text = "struct " + s.name; c.size = s.size; c.align = s.align; c.needs = key(t); return c; }
        default: break;
    }
    return CText();
}

void Layouts::want(const Ty& t) { Ty e = t; e.ref = false; if (queued.insert(key(e)).second) queue.push_back(e); }

// rules: ignore the program's own offsets
void Layouts::build(const Ty& t, CStruct& s, bool rules) {
    const uint32_t P = (uint32_t)p.img.P, H = p.header(); s.name = name(t); s.title = cs(t);
    auto head = [&] { std::string r = record(t); s.members.push_back({ "klass", r.empty() ? "void *" : "struct " + r + " *", "", 0, P, 0 }); s.members.push_back({ "monitor", "void *", "", P, P, 0 }); s.align = P; };
    if (t.k == SzArray || t.k == Array) {
        head(); s.members.push_back({ "bounds", "void *", "", 2 * P, P, 0 }); s.members.push_back({ "max_length", P == 8 ? "uint64_t" : "uint32_t", "", 3 * P, P, 0 }); s.size = 4 * P;
        CText e = text(t.a[0]); if (e.size) { s.members.push_back({ "items", e.text, "", 4 * P, e.size, 1 }); s.size += e.size; } return; }
    const Class_& k = p.classes[t.cls]; const bool value = k.isValue(), generic = k.generic >= 0; uint32_t end = 0; std::set<std::string> seen = { "klass", "monitor" };
    if (!value) { Type b; int32_t up = p.type(k.parent, b) ? p.classOf(b) : -1; if (up >= 0 && up != t.cls) { Ty bt = resolve(b, t.cls, &t.a, nullptr); const CStruct& f = layout(bt); s.members = f.members; if (std::string r = record(t); !s.members.empty()) s.members[0].type = r.empty() ? "void *" : "struct " + r + " *"; s.align = f.align; if (!f.ok) s.ok = false; end = f.size; for (auto& m : s.members) seen.insert(m.name); } else { head(); end = H; } }
    for (int i = 0; i < k.nfields; ++i) {
        const Field& f = p.fields[k.fields + i]; Type ft; if (!p.type(f.type, ft) || (ft.attrs & 0x10)) continue;
        Ty r = resolve(ft, t.cls, &t.a, nullptr); CText c = text(r); CMember m; m.name = Member(f.name); for (std::string b = m.name; !seen.insert(m.name).second;) m.name = b + "_" + std::to_string(seen.size()); m.type = c.text; m.cs = cs(r); m.size = c.size;
        const bool known = !rules && !generic && f.offset >= (int32_t)H;
        if (known) m.off = (uint32_t)f.offset - (value ? H : 0); else { if (!c.size || (!rules && !generic)) { s.ok = false; break; } m.off = (end + c.align - 1) / c.align * c.align; }
        s.align = std::max(s.align, c.align); end = std::max(end, m.off + m.size); s.members.push_back(m);
    }
    std::stable_sort(s.members.begin(), s.members.end(), [](auto& a, auto& b) { return a.off < b.off; });
    s.size = !generic && !rules && k.size >= H ? k.size - (value ? H : 0) : std::max<uint32_t>(1, (end + s.align - 1) / s.align * s.align);
}
const CStruct& Layouts::layout(const Ty& t) {
    std::string k = key(t); auto f = done.find(k); if (f != done.end()) return f->second; CStruct& s = done[k];
    if (!busy.insert(k).second || busy.size() > 200) { s.ok = false; return s; } CStruct n; build(t, n, false); busy.erase(k); return done[k] = std::move(n);
}
bool Layouts::natural(int32_t c, std::vector<uint32_t>& o) { CStruct s; build(of(c), s, true); for (auto& m : s.members) o.push_back(m.off); return s.ok; }

void Layouts::place(const CStruct& s) {
    if (!placed.insert(s.name).second) return; for (auto& m : s.members) if (!m.type.compare(0, 7, "struct ") && m.type.back() != '*') for (auto& [k, v] : done) if (v.name == m.type.substr(7)) { place(v); break; }
    order.push_back(&s);
}

std::string Layouts::record(const Ty& q) {
    if (q.cls < 0 || (!p.staticsAt && !p.vtableAt && !p.readyAt)) return ""; Ty t = q; t.ref = false; std::string k = key(t); auto f = records.find(k); if (f != records.end()) return f->second;
    const Class_& c = p.classes[t.cls]; bool any = !c.isInterface() && (p.readyAt || (p.vtableAt && t.k != ValueType)); for (int i = 0; !any && p.staticsAt && i < c.nfields; ++i) { Type x; any = p.type(p.fields[c.fields + i].type, x) && (x.attrs & 0x50) == 0x10; }
    std::string n = any ? name(t) + "_class" : ""; if (any) { while (!used.insert(n).second) n += "_"; pending.push_back(t); } return records[k] = n;
}
void Layouts::describe(const Ty& t) {
    const uint32_t P = (uint32_t)p.img.P; const Class_& k = p.classes[t.cls]; CStruct r; r.name = records[key(t)]; r.title = "the class record of " + cs(t); r.align = P;
    if (p.staticsAt) {                                                    // static fields: a block of their own
        CStruct s; s.name = r.name.substr(0, r.name.size() - 6) + "_statics"; while (!used.insert(s.name).second) s.name += "_"; s.title = "static fields of " + cs(t); uint32_t end = 0; std::set<std::string> seen;
        for (int i = 0; i < k.nfields; ++i) { const Field& f = p.fields[k.fields + i]; Type ft; if (!p.type(f.type, ft) || (ft.attrs & 0x50) != 0x10) continue; if (k.generic < 0 && f.offset < 0) continue;      // one per thread
            Ty ty = resolve(ft, t.cls, &t.a, nullptr); CText x = text(ty); CMember m; m.name = Member(f.name); for (std::string b = m.name; !seen.insert(m.name).second;) m.name = b + "_" + std::to_string(seen.size()); if (!x.size) { if (k.generic >= 0) break; continue; }
            m.type = x.text; m.cs = cs(ty); m.size = x.size; m.off = k.generic < 0 ? (uint32_t)f.offset : (end + x.align - 1) / x.align * x.align; end = std::max(end, m.off + m.size); s.members.push_back(m); }
        std::stable_sort(s.members.begin(), s.members.end(), [](auto& a, auto& b) { return a.off < b.off; }); s.size = std::max(end, k.generic < 0 ? k.statics : 0);
        if (!s.members.empty()) { std::string n = s.name; done["statics " + n] = std::move(s); r.members.push_back({ "static_fields", "struct " + n + " *", "", p.staticsAt, P, 0 }); } }
    if (p.readyAt) { r.members.push_back({ "cctor_finished", "uint32_t", "", p.readyAt, 4, 0 }); }
    if (p.vtableAt && !k.isInterface()) {
        std::map<uint16_t, std::string> v; int32_t c = t.cls; for (int depth = 0; c >= 0 && depth < 64; ++depth) { const Class_& x = p.classes[c]; for (int i = 0; i < x.nmethods; ++i) { auto& m = p.methods[x.methods + i]; if (m.slot != 0xffff && (m.flags & 0x40)) v.insert({ m.slot, m.name }); } Type b; int32_t up = p.type(x.parent, b) ? p.classOf(b) : -1; c = up == c ? -1 : up; }
        std::set<std::string> seen = { "static_fields", "cctor_finished" }; for (auto& [slot, n] : v) { std::string m = Member(n.find('.') == std::string::npos ? n : n.substr(n.rfind('.') + 1)); for (std::string b = m; !seen.insert(m).second || !seen.insert(m + "_info").second;) m = b + "_" + std::to_string(slot); r.members.push_back({ m, "void *", "", p.vtableAt + 16u * slot, 8, 0 }); r.members.push_back({ m + "_info", "void *", "", p.vtableAt + 16u * slot + 8, 8, 0 }); } }
    r.size = r.members.empty() ? P : r.members.back().off + r.members.back().size; done["record " + r.name] = std::move(r);
}
std::vector<const CStruct*> Layouts::finish() { for (size_t i = 0, j = 0; i < queue.size() || j < pending.size();) if (i < queue.size()) { Ty t = queue[i++]; layout(t); } else { Ty t = pending[j++]; describe(t); } for (auto& [k, s] : done) if (!s.name.empty()) place(s); return order; }

static std::string EnumText(const Program& p, Layouts& l, int32_t c) {
    std::string n = l.name(l.of(c)), s = "enum " + n + " { // " + p.className(c) + "\n"; const Class_& k = p.classes[c]; int64_t v; bool any = false;
    for (int i = 0; i < k.nfields; ++i) { auto& f = p.fields[k.fields + i]; if (p.integer(f, v)) { s += "    " + n + "_" + Ident(f.name) + " = " + std::to_string(v) + ",\n"; any = true; } } return any ? s + "};\n" : "";
}

std::string CHeader(const Program& p, const std::vector<int32_t>& want) {
    Layouts l(p); std::string out = "#pragma pack(push, 1)\n", enums, body; char h[96];
    for (int32_t c : want) { const Class_& k = p.classes[c]; if (k.isEnum()) { enums += EnumText(p, l, c); continue; } if (k.generic >= 0 || k.isInterface()) continue; l.want(l.of(c)); l.record(l.of(c)); }
    auto all = l.finish();
    for (auto s : all) {
        if (!s->ok) { body += "struct " + s->name + "; // " + s->title + ": layout not known\n"; continue; }
        snprintf(h, sizeof h, ", 0x%X bytes\n", s->size); body += "struct " + s->name + " { // " + s->title + h; uint32_t pos = 0; auto pad = [&](uint32_t to) { if (to > pos) { snprintf(h, sizeof h, "    uint8_t _pad_%X[%u];\n", pos, to - pos); body += h; pos = to; } };
        for (auto& m : s->members) { if (!m.size || m.off < pos) continue; pad(m.off); snprintf(h, sizeof h, "// +0x%X ", m.off); body += "    " + m.type + (m.type.back() == '*' ? "" : " ") + m.name + (m.count ? "[" + std::to_string(m.count) + "]" : "") + "; " + h + m.cs; while (body.back() == ' ') body.pop_back(); body += "\n"; pos = m.off + m.size * std::max(1u, m.count); }
        pad(s->size); body += "};\n"; }
    return enums + out + body + "#pragma pack(pop)\n";
}

// ---- for the importer
void ToDoc(const Program& p, rmimport::Doc& d) {
    Layouts l(p); const uint64_t base = p.img.base; const uint32_t P = (uint32_t)p.img.P; d.format = "rm-import-v1"; d.tool = "ReverseMe IL2CPP reader"; d.from = "il2cpp"; d.database = p.metadataPath; d.haveBase = false;
    // one name for each address: a method itself first, then a generic method for given types (`object` when several share the code)
    struct At { int32_t m; const Instance* i; size_t others; bool same = true; std::string also; }; std::map<uint64_t, At> at;
    auto also = [&](At& a, int32_t m, uint64_t c, uint64_t g) { if (++a.others <= 12) a.also += (a.also.empty() ? "" : ", ") + p.methodName(m, c, g); if (p.methods[m].name != p.methods[a.m].name) a.same = false; };
    for (size_t i = 0; i < p.methods.size(); ++i) if (uint64_t v = p.methods[i].va) { auto r = at.insert({ v, { (int32_t)i, nullptr, 0 } }); if (!r.second) also(r.first->second, (int32_t)i, 0, 0); }
    auto objects = [&](const Instance& x) { for (uint64_t a : { x.cls, x.args }) for (auto& t : l.list(a)) if (t.k != Object && t.k <= R8) return false; else if (t.k != Object) return false; return true; };
    for (auto& x : p.instances) { auto r = at.insert({ x.va, { x.method, &x, 0 } }); auto& o = r.first->second; if (r.second || !o.i) continue; if (o.m != x.method) also(o, x.method, x.cls, x.args); else if (!objects(*o.i) && objects(x)) o.i = &x; }
    // an argument as the machine code gets it: a struct of 1, 2, 4 or 8 bytes in a register, any other by address (64-bit Windows)
    auto arg = [&](const Ty& t) { CText c = l.text(t); if (c.needs.empty()) return c.text; return c.size == 1 || c.size == 2 || c.size == 4 || c.size == 8 ? std::string("uint") + std::to_string(c.size * 8) + "_t" : c.text + " *"; };
    std::map<std::string, int> taken;
    for (auto& [va, a] : at) {
        const Method& m = p.methods[a.m]; rmimport::FuncRec f; f.start = (uint32_t)(va - base); f.name = p.methodName(a.m, a.i ? a.i->cls : 0, a.i ? a.i->args : 0); f.hasName = f.userName = true;
        if (a.others) {                                                   // equal code the linker merged: not one method, so not one method's name
            rmimport::CommentRec note; note.rva = note.fn = f.start; note.kind = "function"; note.text = "Equal code merged into one function: " + f.name + ", " + a.also + (a.others > 12 ? " and " + std::to_string(a.others - 12) + " more" : ""); const uint8_t* q = p.img.at(va, 4); char h[40]; snprintf(h, sizeof h, "merged_%X", f.start);
            const uint32_t w = q ? (uint32_t)Image::rd(q, 4) : 0; f.name = (w & 0xff) == 0xc3 || (w & 0xffffff) == 0xc2 ? "do_nothing" : (w & 0xffffff) == 0xc3c033 ? "return_0" : (w & 0xffffff) == 0xc3c032 ? "return_false" : (w & 0xffffff) == 0xc301b0 ? "return_true" : w == 0xc3c18b48 ? "return_this" : a.same ? "merged_" + Ident(m.name[0] == '.' ? m.name.substr(1) : m.name) : h; if (int k = taken[f.name]++) f.name += "_" + std::to_string(k + 1); d.comments.push_back(note); }
        rmimport::NameRec n; n.rva = f.start; n.name = f.name; n.kind = "function"; d.names.push_back(n);
        if (P == 8 && p.img.machine == 0x8664 && !a.others && m.cls >= 0) {
            Layouts::Env c, g; if (a.i) { c = l.list(a.i->cls); g = l.list(a.i->args); } auto ty = [&](int32_t i) { Type t; return p.type(i, t) ? l.resolve(t, m.cls, &c, &g, a.m) : Ty(); };
            Ty ret = ty(m.ret); CText rt = l.text(ret); f.ret = arg(ret); if (f.ret.empty()) f.ret = "void *";
            if (!rt.needs.empty() && f.ret.back() == '*') f.params.push_back({ "result", f.ret, {} });
            if (!m.isStatic()) { Ty t = l.of(m.cls); t.a = c; std::string s = "void *"; if (p.classes[m.cls].isValue()) { if (p.version >= 27) { CText x = l.text(t); if (x.size) s = x.text + " *"; } } else s = l.text(t).text; f.params.push_back({ "this", s, {} }); }
            for (int i = 0; i < m.nparams && m.params >= 0 && (size_t)(m.params + i) < p.params.size(); ++i) { std::string s = arg(ty(p.params[m.params + i].type)); f.params.push_back({ Member(p.params[m.params + i].name), s.empty() ? "void *" : s, {} }); }
            f.params.push_back({ "method", "void *", {} }); f.hasProto = f.userProto = true; f.prototype = p.declaration(a.m); }
        d.funcs.push_back(std::move(f)); }
    for (auto& [va, n] : p.helpers) if (!at.count(va)) { rmimport::NameRec r; r.rva = (uint32_t)(va - base); r.name = n; r.kind = "function"; d.names.push_back(r); }
    for (auto& [va, m] : p.flags) { rmimport::NameRec r; r.rva = (uint32_t)(va - base); r.name = Ident(p.className(p.methods[m].cls, "_") + "_" + (p.methods[m].name[0] == '.' ? p.methods[m].name.substr(1) : p.methods[m].name)) + "_loaded"; if (int k = taken[r.name]++) r.name += "_" + std::to_string(k + 1); r.kind = "data"; d.names.push_back(r); }
    std::set<uint64_t> named; std::map<std::string, int> uses; std::string strs;
    for (auto& s : p.slots) if (named.insert(s.va).second) { rmimport::NameRec n; n.rva = (uint32_t)(s.va - base); n.name = p.slotName(s); if (int k = uses[n.name]++) n.name += "_" + std::to_string(k + 1); n.kind = "data"; d.names.push_back(n); }
    for (auto& s : p.slots) { std::string t; Type ty; if (s.kind == SlotText) { for (size_t c = 0; c < p.classes.size() && strs.empty(); ++c) if (p.classes[c].ns == "System" && p.classes[c].name == "String") strs = l.text(l.of((int32_t)c)).text; t = strs; } else if (s.kind == SlotClass && p.type((int32_t)s.index, ty)) { t = l.record(l.resolve(ty, -1, nullptr, nullptr)); if (!t.empty()) t = "struct " + t + " *"; }
        if (!t.empty()) { rmimport::GlobalRec g; g.rva = (uint32_t)(s.va - base); g.name = p.slotName(s); g.type = t; g.size = P; d.globals.push_back(g); } }
    for (size_t c = 0; c < p.classes.size(); ++c) { const Class_& k = p.classes[c]; if (k.generic >= 0 || k.isInterface()) continue;
        if (k.isEnum()) { rmimport::EnumRec e; e.name = l.name(l.of((int32_t)c)); int64_t v; for (int i = 0; i < k.nfields; ++i) if (p.integer(p.fields[k.fields + i], v)) e.values.push_back({ e.name + "_" + Ident(p.fields[k.fields + i].name), (uint64_t)v }); Ty t = l.of((int32_t)c); e.width = std::max(1u, l.text(t).size); if (!e.values.empty()) d.enums.push_back(std::move(e)); continue; }
        l.want(l.of((int32_t)c)); l.record(l.of((int32_t)c)); }
    auto all = l.finish();
    for (auto s : all) { if (!s->ok) { d.forward.push_back(s->name); continue; } rmimport::StructRec r; r.name = s->name; r.comment = s->title; r.size = s->size; uint32_t pos = 0;
        for (auto& m : s->members) { if (!m.size || m.off < pos) continue; rmimport::Member x; x.name = m.name; x.type = m.type; x.off = m.off; x.size = m.size * std::max(1u, m.count); if (m.count) x.dims = { m.count }; pos = m.off + (uint32_t)x.size; r.members.push_back(std::move(x)); } d.structs.push_back(std::move(r)); }
    d.parts = { "names", "funcs", "protos", "types", "comments" };
}

} // namespace il2cpp
