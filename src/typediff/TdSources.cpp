// typediff/TdSources.cpp -- declared types from Unity IL2CPP metadata, .NET metadata and the user's own headers.
#include "Td.h"
#include "il2cpp/Il2cpp.h"
#include "types/User.h"
#include "winapp/MdMeta.h"
#include <map>

namespace td {

namespace {
// <>c, <Run>d__5, <PrivateImplementationDetails>: the compiler numbers these anew in every build
bool CompilerMade(const std::string& n) { for (size_t i = 0; i < n.size(); ++i) if (n[i] == '<' && (!i || n[i - 1] == '.' || n[i - 1] == '/' || n[i - 1] == '+')) return true; return n.find("__StaticArrayInitTypeSize=") != std::string::npos; }
void Skipped(Model& m, size_t n) { if (n) m.notes.push_back(std::to_string(n) + " types made by the compiler are not compared: their names are new in every build"); }
}

Model FromIl2cpp(const il2cpp::Program& p) {
    Model r; r.source = "Unity IL2CPP"; size_t skipped = 0; const int64_t H = p.header();
    for (size_t c = 0; c < p.classes.size(); ++c) {
        auto& k = p.classes[c]; Type t; t.name = p.className((int32_t)c); if (CompilerMade(t.name) || t.name == "<Module>") { ++skipped; continue; }
        t.kind = k.isEnum() ? "enum" : k.isInterface() ? "interface" : k.isValue() ? "struct" : "class"; t.byValue = k.isValue(); if (k.image >= 0 && (size_t)k.image < p.modules.size()) t.scope = p.modules[(size_t)k.image].name;
        if (k.parent >= 0 && !k.isEnum() && !k.isValue()) t.base = p.typeName(k.parent, true); if (k.size && k.generic < 0 && !k.isEnum() && !k.isInterface()) t.size = k.isValue() ? (int64_t)k.size - H : k.size; if (t.size < 0) t.size = -1;
        for (int i = 0; i < k.nfields; ++i) { auto& f = p.fields[(size_t)k.fields + (size_t)i]; il2cpp::Type ft; if (!p.type(f.type, ft)) continue; const bool lit = ft.attrs & 0x40, st = ft.attrs & 0x10; int64_t v;
            if (lit) { if (p.integer(f, v)) (k.isEnum() ? t.values : t.consts).push_back({ f.name, v }); else if (!k.isEnum()) t.members.push_back({ f.name, "const " + p.typeName(ft, true) + " = " + p.constant(f), -1, 0, -1, true }); continue; }
            if (k.isEnum()) { t.base = p.typeName(ft, true); continue; }
            const int64_t off = f.offset < 0 || (k.generic >= 0 && !st) ? -1 : k.isValue() && !st ? f.offset - H : f.offset; t.members.push_back({ f.name, p.typeName(ft, true), off, 0, -1, st }); }
        for (int i = 0; i < k.nmethods; ++i) { auto& m = p.methods[(size_t)k.methods + (size_t)i]; std::string s = (m.isStatic() ? "static " : "") + p.typeName(m.ret, true) + " " + m.name + p.genericArgs(m.generic) + "("; for (int a = 0; a < m.nparams; ++a) s += (a ? ", " : "") + (m.params < 0 || (size_t)m.params + (size_t)a >= p.params.size() ? std::string("?") : p.typeName(p.params[(size_t)m.params + (size_t)a].type, true));
            t.methods.push_back({ m.name, s + ")", m.slot == 0xffff ? -1 : m.slot }); }
        r.types.push_back(std::move(t)); }
    Skipped(r, skipped); return r; }

Model FromNet(const wa::Metadata& md) {
    Model r; r.source = ".NET"; r.managed = true; size_t skipped = 0, total = 0; using namespace wa; r.notes.push_back("fields have a fixed place only in types that ask for one: the runtime lays out the others, and code finds them by name");
    std::map<uint32_t, uint32_t> at, size, konst; for (uint32_t i = 1; i <= md.rows(T_FieldLayout); ++i) at[md.cell(T_FieldLayout, i, 1)] = md.cell(T_FieldLayout, i, 0); for (uint32_t i = 1; i <= md.rows(T_ClassLayout); ++i) size[md.cell(T_ClassLayout, i, 2)] = md.cell(T_ClassLayout, i, 1);
    for (uint32_t i = 1; i <= md.rows(T_Constant); ++i) { int tb; uint32_t row; md.decode(1, md.cell(T_Constant, i, 1), tb, row); if (tb == T_Field) konst[row] = i; }
    std::map<uint32_t, std::vector<std::pair<uint32_t, std::string>>> gt, gm; for (uint32_t i = 1; i <= md.rows(T_GenericParam); ++i) { const uint32_t o = md.cell(T_GenericParam, i, 2); ((o & 1) ? gm : gt)[o >> 1].push_back({ md.cell(T_GenericParam, i, 0), md.str(md.cell(T_GenericParam, i, 3)) }); }
    auto end = [&](int tb, uint32_t row, int col, int child) { return std::min(row < md.rows(tb) ? md.cell(tb, row + 1, col) : md.rows(child) + 1, md.rows(child) + 1); };
    for (uint32_t row = 2; row <= md.rows(T_TypeDef); ++row) {                              // row 1 is <Module>
        int deep = 0; for (uint32_t e = row; (e = md.enclosingOf(e)) && ++deep < 64;) {} if (deep >= 64) { r.notes.push_back("damaged metadata: types nested in a circle"); break; }
        Type t; t.name = md.typeName(T_TypeDef, row); if (CompilerMade(t.name)) { ++skipped; continue; } const uint32_t fl = md.cell(T_TypeDef, row, 0); int tb; uint32_t pr; md.decode(0, md.cell(T_TypeDef, row, 3), tb, pr); const std::string base = tb < 0 ? "" : md.typeDisplay(tb, pr);
        t.kind = (fl & 0x20) ? "interface" : base == "System.Enum" ? "enum" : base == "System.ValueType" ? "struct" : "class"; if (t.kind == "class") t.base = base; t.byValue = t.kind == "struct"; if (size.count(row) && size[row]) t.size = size[row];
        std::vector<std::string> gen; for (auto& g : gt[row]) { if (g.first > 255) continue; if (gen.size() <= g.first) gen.resize(g.first + 1); gen[g.first] = g.second; } const auto* gp = gen.empty() ? nullptr : &gen;
        for (uint32_t f = md.cell(T_TypeDef, row, 4); f && f < end(T_TypeDef, row, 4, T_Field); ++f, ++total) { const uint32_t a = md.cell(T_Field, f, 0); const std::string n = md.str(md.cell(T_Field, f, 1)), ty = md.fieldSig(md.blob(md.cell(T_Field, f, 2)), gp); if (t.kind == "enum" && !(a & 0x10)) { t.base = ty; continue; }
            if ((a & 0x40) && konst.count(f)) { const uint32_t c = konst[f]; const auto b = md.blob(md.cell(T_Constant, c, 2)); const int k = (int)(md.cell(T_Constant, c, 0) & 0xFF);
                if (k >= 2 && k <= 11 && !b.empty() && b.size() <= 8) { uint64_t v = 0; for (size_t i = 0; i < b.size(); ++i) v |= (uint64_t)b[i] << (8 * i); if ((k == 4 || k == 6 || k == 8) && b.size() < 8 && (v >> (8 * b.size() - 1) & 1)) v |= ~0ull << (8 * b.size()); (t.kind == "enum" ? t.values : t.consts).push_back({ n, (int64_t)v }); }
                else { std::string s = "const " + ty + " = "; char h[4]; for (uint8_t x : b) { snprintf(h, sizeof h, "%02X", x); s += h; } if (ty == "String" || ty == "string") s = "const " + ty + " = \"" + Utf16To8(b.data(), b.size() / 2) + "\""; t.members.push_back({ n, s, -1, 0, -1, true }); }
                continue; }
            t.members.push_back({ n, ty, at.count(f) ? (int64_t)at[f] : -1, 0, -1, (a & 0x10) != 0 }); }
        for (uint32_t m = md.cell(T_TypeDef, row, 5); m && m < end(T_TypeDef, row, 5, T_MethodDef); ++m, ++total) { const std::string n = md.str(md.cell(T_MethodDef, m, 3)); const auto s = md.methodSig(md.blob(md.cell(T_MethodDef, m, 4)), gp); if (CompilerMade(n)) continue;
            std::string x = (s.hasThis ? "" : "static ") + s.ret + " " + n + (s.genericCount ? "`" + std::to_string(s.genericCount) : "") + "("; for (size_t i = 0; i < s.params.size(); ++i) x += (i ? ", " : "") + s.params[i]; t.methods.push_back({ n, s.ok ? x + ")" : "", -1 }); }
        r.types.push_back(std::move(t)); if (total > 20000000) { r.notes.push_back("more than 20 million members: the metadata is damaged, and the rest was not read"); break; } }
    Skipped(r, skipped); return r; }

Model FromUser(const types::UserTypes& u) {
    Model r; r.source = "your own types"; std::map<std::string, size_t> at;
    auto spell = [&](const types::UMember& m) { std::string s = u.spell(m.ty); for (uint32_t d : m.dims) s += "[" + std::to_string(d) + "]"; return s; };
    struct Walk { const types::UserTypes& u; decltype(spell)& sp; void go(const types::UStruct& s, const std::string& in, int64_t off, Type& t, int depth) { if (depth > 16) return;
        for (auto& m : s.m) { const int sub = m.anon >= 0 ? m.anon : m.ty.isStructVal() && u.structs[(size_t)m.ty.sid].anon ? m.ty.sid : -1; const std::string n = in + m.name;
            if (sub < 0) { t.members.push_back({ n, sp(m), off + m.off, 0, (int64_t)m.total(), false }); continue; }
            auto& x = u.structs[(size_t)sub]; if (!m.name.empty()) { std::string d = x.isUnion ? "union" : "struct"; for (uint32_t k : m.dims) d += "[" + std::to_string(k) + "]"; t.members.push_back({ n, d, off + m.off, 0, (int64_t)m.total(), false }); }      // its parts follow
            go(x, m.name.empty() ? in : n + ".", off + m.off, t, depth + 1); } } } walk{ u, spell };
    for (auto& s : u.structs) { if (s.anon) continue; Type t; t.kind = s.isUnion ? "union" : "struct"; t.name = s.orig.empty() ? s.name : s.orig; t.byValue = true; if (s.defined) t.size = s.size; t.base = s.base; walk.go(s, "", 0, t, 0); at[s.name] = r.types.size(); r.types.push_back(std::move(t)); }
    for (auto& e : u.enums) { Type t; t.kind = "enum"; t.name = e.first; auto d = u.typedefs.find(e.first); if (d != u.typedefs.end()) t.base = u.spell(d->second.ty); for (auto& v : e.second) t.values.push_back({ v.second, v.first }); r.types.push_back(std::move(t)); }
    for (auto& d : u.typedefs) { if (u.enums.count(d.first)) continue; Type t; t.kind = "typedef"; t.name = d.first; t.base = u.spell(d.second.ty); for (uint32_t k : d.second.dims) t.base += "[" + std::to_string(k) + "]"; r.types.push_back(std::move(t)); }
    for (auto& c : u.vmethods) { auto i = at.find(c.first); if (i == at.end()) { i = at.emplace(c.first, r.types.size()).first; Type t; t.kind = "class"; t.name = c.first; r.types.push_back(std::move(t)); } for (auto& m : c.second) r.types[i->second].methods.push_back({ m.second.name, m.second.proto, (int)(m.first / 8) }); }
    if (u.enums.empty()) r.notes.push_back("no enum values are stored (a C header is kept without them, a PDB or JSON import has them): enums are not compared");
    return r; }

} // namespace td
