// delphi/Read.cpp -- finding the class records, and what hangs off each.
#include "Layout.h"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <functional>
#include <set>

namespace delphi {

static const char* const kStd2[] = { "DefaultHandler", "NewInstance", "FreeInstance", "Destroy" };
static const char* const kStd3[] = { "SafeCallException", "DefaultHandler", "NewInstance", "FreeInstance", "Destroy" };
static const char* const kStd4[] = { "SafeCallException", "AfterConstruction", "BeforeDestruction", "Dispatch", "DefaultHandler", "NewInstance", "FreeInstance", "Destroy" };
static const char* const kStd9[] = { "Equals", "GetHashCode", "ToString", "SafeCallException", "AfterConstruction", "BeforeDestruction", "Dispatch", "DefaultHandler", "NewInstance", "FreeInstance", "Destroy",
                                     "QueryInterface", "_AddRef", "_Release" };
static const char* const kStdF[] = { "Destroy", "NewInstance", "FreeInstance", "SafeCallException", "DefaultHandler", "AfterConstruction", "BeforeDestruction", "DefaultHandlerStr", "Dispatch", "DispatchStr", "Equals", "GetHashCode", "ToString" };

const Layout kLayouts[] = {   //                             head self intf init  ti fld mth dyn name size par first
    { "Delphi 2009 or later",                                 22, 0, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, kStd9, 11, false, false, 0 },
    { "Delphi XE2 or later, 64-bit",                          25, 0, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, kStd9, 14, false, false, 8 },
    { "Delphi 4 to 2007",                                     19, 0, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, kStd4, 8, false, false, 4 },
    { "Delphi 3",                                             16, 0, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, kStd3, 5, false, false, 4 },
    { "Delphi 2",                                             12, -1, -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, kStd2, 4, true, false, 4 },
    { "Free Pascal 3.2 or later",                             0, -1, 10, 8, 7, 6, 5, 4, 3, 0, 2, 12, kStdF, 13, false, true, 0 },
    { "Free Pascal 3.0",                                      0, -1, 10, 8, 7, 6, 5, 4, 3, 0, 2, 12, kStdF, 13, true, true, 0 },
};
const int kNLayouts = sizeof kLayouts / sizeof *kLayouts;

std::string Lower(std::string s) { for (char& c : s) if (c >= 'A' && c <= 'Z') c += 32; return s; }
std::string Hex(uint64_t v) { char h[24]; snprintf(h, sizeof h, "0x%llX", (unsigned long long)v); return h; }
std::string Guid(const uint8_t* g) { char s[48]; snprintf(s, sizeof s, "{%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X}", g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6], g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]); return s; }
static uint64_t Head(const Layout& l, uint64_t va, int P) { return va - (uint64_t)l.header * P; }

// "@Forms@TForm@" and the like: how a package exports a class
static std::string ImportedClass(const std::string& s) { if (s.size() < 4 || s[0] != '@') return s; std::string o; size_t e = s.find("@$", 1); std::string b = s.substr(1, (e == std::string::npos ? s.size() : e) - 1); while (!b.empty() && b.back() == '@') b.pop_back(); size_t at = b.rfind('@'); return at == std::string::npos ? b : b.substr(at + 1); }

bool Program::findLayout(std::string& err) {
    const int P = img.P; size_t best = 0, bestBad = 0, second = 0; std::vector<uint64_t> take; const Layout* secondL = nullptr; struct Half { const char* family; size_t fit, all; }; std::vector<Half> half;
    for (int n = 0; n < kNLayouts; ++n) {
        const Layout& l = kLayouts[n]; if (l.P && l.P != P) continue; const uint64_t H = (uint64_t)l.header * P;
        std::unordered_map<uint64_t, uint64_t> parent; size_t tried = 0;                                    // class -> parent (0: none, 1: imported)
        auto consider = [&](uint64_t h) {                                                                  // h: where the record would start
            auto f = [&](int i) { return i < 0 ? 0 : img.word(h + (uint64_t)i * P); }; const uint64_t va = h + H; std::string nm; uint64_t size = f(l.size); if (!l.fpc) size &= 0xffffffff;
            if (!img.at(h, (uint64_t)(l.first + l.nstd) * P) || size < (uint64_t)P || size > 1u << 26 || !img.name(f(l.name), nm)) return; const bool sure = l.fpc || l.self >= 0; tried += sure;
            for (int i = 0; i < l.nstd; ++i) { uint64_t v = f(l.first + i); if (!img.code(v) && !(l.fpc && !v)) return; } tried += !sure;   // without a mark of its own (Delphi 2) a record counts as one from here
            for (int i : { l.intf, l.init, l.field, l.meth, l.dyn }) if (uint64_t v = f(i); v && !img.at(v, 2)) return;
            if (uint64_t t = f(l.ti)) { std::string tn; uint64_t d = 0; if (img.num(t, 1) != (l.fpc ? 15u : 7u) || !img.name(t + 1, tn, &d) || img.word(d) != va || (Lower(tn) != Lower(nm) && !(l.fpc && (tn.find('$') != std::string::npos || nm.find('.') != std::string::npos)))) return; }      // Free Pascal writes the types of a generic class as a checksum there
            uint64_t up = f(l.parent); if (up && !l.direct) { if (img.imports.count(up)) up = 1; else if (!(up = img.word(up))) return; }
            if (!up && Lower(nm) != "tobject") return; parent[va] = up; };
        for (auto& s : img.secs) for (uint64_t o = (P - s.va % P) % P; o + 2 * P <= s.rawSize; o += P) {
            const uint64_t here = s.va + o, v = Image::rd(&img.b[s.raw + o], P); if (!v) continue;
            if (l.fpc) { if (v >= (uint64_t)P && v <= 1u << 26 && Image::rd(&img.b[s.raw + o + P], P) == (P == 8 ? 0 - v : (uint32_t)(0 - v))) consider(here); }
            else if (l.self >= 0) { if (v == here + H) consider(here); }
            else if (o >= (uint64_t)l.name * P && v >= here && v - here < 0x10000) consider(here - (uint64_t)l.name * P); }   // Delphi 2 has no self pointer; its class names follow the record
        // only classes whose line of parents ends in TObject (or in a package's class)
        std::unordered_map<uint64_t, std::vector<uint64_t>> kids; std::vector<uint64_t> ok; for (auto& [c, up] : parent) if (up < 2) ok.push_back(c); else kids[up].push_back(c);
        std::sort(ok.begin(), ok.end()); std::unordered_map<uint64_t, int> deep; for (size_t i = 0; i < ok.size(); ++i) { auto k = kids.find(ok[i]); int d = deep[ok[i]] + 1; if (k == kids.end() || d > 200) continue; for (uint64_t x : k->second) deep[x] = d; std::sort(k->second.begin(), k->second.end()); ok.insert(ok.end(), k->second.begin(), k->second.end()); }
        const size_t bad = tried - ok.size(); if (tried) half.push_back({ l.family, ok.size(), tried });
        if (ok.size() > best) { if (best) { second = best; secondL = layout; } best = ok.size(); bestBad = bad; take = ok; layout = &l; } else if (ok.size() > second) { second = ok.size(); secondL = &l; }
    }
    if (!best) {
        layout = nullptr; err = "no Delphi or Free Pascal class records found: not such a program, packed (unpack it first), or a compiler version whose layout is not known";
        size_t most = 0; for (auto& h : half) if (h.all > most && h.all > 5) { most = h.all; err = "records that look like classes do not fit any known layout (closest: " + std::string(h.family) + ", 0 of " + std::to_string(h.all) + " consistent); nothing is shown rather than wrong classes"; } return false; }
    if (bestBad * 10 > best + bestBad || second * 5 > best) {
        err = "the class records fit the " + std::string(layout->family) + " layout only in part (" + std::to_string(best) + " of " + std::to_string(best + bestBad) + (second * 5 > best && secondL ? "; " + std::to_string(second) + " fit " + secondL->family : "") + "); nothing is shown rather than wrong classes"; layout = nullptr; return false; }
    rejected = bestBad; fpc = layout->fpc; family = layout->family;
    if (take.size() > 100000) { notes.push_back("more than 100000 classes: only the first 100000 are read"); take.resize(100000); }
    for (uint64_t va : take) { Class c; c.va = va; byVa[va] = (int)classes.size(); classes.push_back(std::move(c)); }
    return true;
}

bool Program::readFields(Class& c, uint64_t at, uint64_t end, bool ext) {
    const int P = img.P; const unsigned n = (unsigned)img.num(at, 2); const uint64_t tab = img.word(at + 2); uint64_t p = at + 2 + P; if (!img.at(at, 2 + P) || !spend(n)) return false; std::vector<Field> got; const unsigned nt = tab ? (unsigned)img.num(tab, 2) : 0; const int W = fpc ? P : 4;
    for (unsigned i = 0; i < n; ++i) {
        Field f; if (!img.at(p, W + 2)) return false; f.off = (uint32_t)img.num(p, W); unsigned ix = (unsigned)img.num(p + W, 2); p += W + 2; if (fpc) --ix; if (!img.name(p, f.name, &p) || f.off >= c.size || ix >= nt) return false;
        uint64_t cell = img.word(tab + 2 + (uint64_t)ix * P); auto im = img.imports.find(cell); f.cls = im != img.imports.end() ? 0 : byVa.count(cell) ? cell : img.word(cell); int k = classAt(f.cls); f.type = im != img.imports.end() ? ImportedClass(im->second) : ""; if (k >= 0) { uint64_t nm = img.word(Head(*layout, f.cls, P) + (uint64_t)layout->name * P); img.name(nm, f.type); } else if (f.type.empty()) return false; got.push_back(std::move(f)); }
    if (ext) {
        const unsigned m = (unsigned)img.num(p, 2); if (!img.at(p, 2) || !spend(m)) return false; p += 2;
        for (unsigned i = 0; i < m; ++i) { Field f; if (!img.at(p, 5 + P)) return false; f.vis = (Visibility)(img.num(p, 1) & 3); f.ty = typeRef(img.word(p + 1)); f.off = (uint32_t)img.num(p + 1 + P, 4); p += 5 + P; f.from = FromExtended; if (!img.name(p, f.name, &p) || f.off >= c.size) return false; unsigned a = (unsigned)img.num(p, 2); if (a < 2) return false; p += a;
            f.type = typeName(f.ty); if (f.ty >= 0) f.cls = types[f.ty].cls; bool have = false; for (auto& g : got) if (g.off == f.off && g.name == f.name) { have = true; if (g.ty < 0) g.ty = f.ty; } if (!have) got.push_back(std::move(f)); } }
    if (end && (p > end || (!fpc && end - p >= (uint64_t)P))) return false;
    c.fields.insert(c.fields.end(), got.begin(), got.end()); return true;
}

// The parameters behind a method's name, where the compiler kept them.
bool Program::readTail(Method& m, uint64_t p, uint64_t end) {
    const int P = img.P; if (end < p + 4 + P || !img.at(p, 4 + P)) return false; const unsigned version = (unsigned)img.num(p, 1); if (version != 3 || img.num(p + 1, 1) > 4) return false;
    const uint64_t rc = img.word(p + 2); int ret = typeRef(rc); if (rc && ret < 0) return false; unsigned n = (unsigned)img.num(p + 4 + P, 1); p += 5 + P; std::vector<Param> ps; bool all = true;
    for (unsigned i = 0; i < n; ++i) { Param x; if (!img.at(p, 4 + P)) return false; x.flags = (uint8_t)img.num(p, 1); uint64_t c = img.word(p + 1); x.ty = typeRef(c); if (c && x.ty < 0) all = false; x.type = typeName(x.ty); p += 3 + P; unsigned k = (unsigned)img.num(p, 1); auto s = img.at(p + 1, k + 2); if (!s) return false; x.name.assign((const char*)s, k); p += 1 + k; unsigned a = (unsigned)img.num(p, 2); if (a < 2) return false; p += a; if (p > end) return false; ps.push_back(std::move(x)); }
    unsigned a = (unsigned)img.num(p, 2); if (a < 2 || p + a != end) return false; m.params = std::move(ps); m.ret = ret; m.typed = all; return true;
}

bool Program::readMethods(Class& c, uint64_t at, uint64_t end, bool ext) {
    const int P = img.P; std::vector<Method> got;
    if (fpc) { const uint64_t n = img.num(at, 4); if (!img.at(at, 4) || n > 65535 || !img.at(at + 4, n * 2 * P) || !spend(n)) return false;
        for (uint64_t i = 0; i < n; ++i) { Method m; m.va = img.word(at + 4 + i * 2 * P + P); if (!img.name(img.word(at + 4 + i * 2 * P), m.name) || !img.code(m.va)) return false; got.push_back(std::move(m)); } c.methods = std::move(got); return true; }
    uint64_t p = at + 2; const unsigned n = (unsigned)img.num(at, 2); if (!img.at(at, 2) || !spend(n)) return false;
    auto entry = [&](uint64_t q, Method& m, uint64_t& next) { const unsigned len = (unsigned)img.num(q, 2); if (len < 4u + P || !img.at(q, len)) return false; m.va = img.word(q + 2); uint64_t e = 0; if (!img.name(q + 2 + P, m.name, &e) || e > q + len) return false; next = q + len; if (e < next) readTail(m, e, next);
        if (!img.code(m.va)) { if (!img.sec(m.va) || (unlinked && unlinked != m.va)) return false; unlinked = m.va; m.va = 0; m.linked = false; } return true; };   // Delphi 11 points what the linker dropped at one place in the data
    for (unsigned i = 0; i < n; ++i) { Method m; if (!entry(p, m, p)) return false; got.push_back(std::move(m)); }
    if (ext) {
        const unsigned x = (unsigned)img.num(p, 2); if (!img.at(p, 2) || !img.at(p + 2, (uint64_t)x * (P + 4) + 2) || !spend(x)) return false; p += 2;
        for (unsigned i = 0; i < x; ++i, p += P + 4) { Method m; uint64_t e = 0; if (!entry(img.word(p), m, e)) return false; const unsigned f = (unsigned)img.num(p + P, 2); m.slot = (int16_t)img.num(p + P + 2, 2);
            m.is = (f & 7) <= 5 ? (MethodIs)(f & 7) : IsUnknown; m.how = (Dispatch)(f >> 3 & 3); m.vis = (Visibility)(f >> 5 & 3); m.abstract = f & 0x80;
            bool have = false; for (auto& g : got) if (g.va == m.va && g.name == m.name) { have = true; g.is = m.is; g.how = m.how; g.slot = m.slot; g.vis = m.vis; g.abstract = m.abstract; if (!g.typed && m.typed) { g.typed = true; g.params = m.params; g.ret = m.ret; } } if (!have) got.push_back(std::move(m)); }
        p += 2; }
    if (end && (p > end || end - p >= (uint64_t)P)) return false;
    c.methods = std::move(got); return true;
}

bool Program::readProp(uint64_t& p, Property& x) {
    const int P = img.P; const int fix = 4 * P + 10 + (fpc ? 1 : 0); if (!img.at(p, fix + 1)) return false; x.ty = typeRef(img.word(p)); uint64_t c = img.word(p); x.type = typeName(x.ty); if (x.ty < 0 && c && !img.imports.count(c)) return false;      // 0: a type without type information
    const unsigned how = fpc ? (unsigned)img.num(p + fix - 1, 1) : 0; if (how & 0x80) return false;
    auto acc = [&](int i, Accessor& a) { uint64_t v = img.word(p + (uint64_t)(1 + i) * P); a.v = v;
        if (fpc) { static const Access k[] = { ByField, ByStatic, ByVirtual, ByConst }; a.how = k[how >> (2 * i) & 3]; if (!v && (a.how == ByStatic)) a.how = NoAccess; if (i != 2 && a.how == ByConst) a.how = NoAccess; }
        else { const unsigned top = (unsigned)(v >> (8 * P - 8)); if (!v) a.how = NoAccess; else if (top == 0xff) { a.how = ByField; a.v = v & 0xffffff; } else if (top == 0xfe) { a.how = ByVirtual; a.v = (uint64_t)(int64_t)(int16_t)v; } else a.how = i == 2 && v <= 1 ? ByConst : ByStatic; }
        return a.how != ByStatic || img.code(a.v); };
    if (!acc(0, x.get) || !acc(1, x.set) || !acc(2, x.stored)) return false;
    x.index = (int32_t)img.num(p + 4 * P, 4); x.def = (int32_t)img.num(p + 4 * P + 4, 4); p += fix; return img.name(p, x.name, &p);
}
void Program::readProps(Class& c, const Type& t) {
    const int P = img.P; uint64_t p = t.props; const unsigned n = (unsigned)img.num(p, 2); if (!p || !img.at(p, 2)) return; p += 2; ++tables; if (!spend(n)) { ++badTables; return; }
    std::vector<Property> got; bool ok = true; for (unsigned i = 0; ok && i < n; ++i) { Property x; ok = readProp(p, x); if (ok) got.push_back(std::move(x)); }
    if (ok && extended) {
        const unsigned m = (unsigned)img.num(p, 2); ok = img.at(p, 2) && spend(m); p += 2;
        for (unsigned i = 0; ok && i < m; ++i) { if (!img.at(p, 3 + P)) { ok = false; break; } Property x; x.vis = (Visibility)(img.num(p, 1) & 3); uint64_t q = img.word(p + 1); unsigned a = (unsigned)img.num(p + 1 + P, 2); ok = a >= 2 && readProp(q, x); p += 1 + P + a; if (!ok) break; bool have = false; for (auto& g : got) have |= g.name == x.name; if (!have) got.push_back(std::move(x)); } }
    if (!ok) ++badTables; else c.props = std::move(got);
}

void Program::readInterfaces(Class& c, uint64_t at) {
    const int P = img.P; ++tables; std::vector<Implements> got; const uint64_t n = img.num(at, 4), rec = fpc ? 5 * P : P == 8 ? 40 : 28; uint64_t p = at + P; bool ok = img.at(at, P) && n <= 4096 && img.at(p, n * rec) && spend(n); const uint64_t names = p + n * rec;
    for (uint64_t i = 0; ok && i < n; ++i, p += rec) { Implements x;
        if (fpc) { uint64_t g = img.word(p); if (g && !layout->direct) g = img.word(g); if (g) { auto q = img.at(g, 16); if (!q) { ok = false; break; } memcpy(x.guid, q, 16); x.hasGuid = true; } x.vtable = img.word(p + P); const unsigned how = (unsigned)img.num(p + 4 * P, 4); if (how > 6) { ok = false; break; } x.off = how == 0 || how == 3 ? (uint32_t)img.word(p + 2 * P) : 0; if (how) x.vtable = 0;
            if (!x.hasGuid) { uint64_t s = img.word(p + 3 * P); if (s && !layout->direct) s = img.word(s); img.name(s, x.name); } }
        else { memcpy(x.guid, img.at(p, 16), 16); x.hasGuid = false; for (uint8_t b : x.guid) x.hasGuid |= b != 0; x.vtable = img.word(p + 16); x.off = (uint32_t)img.num(p + 16 + P, 4); if (extended) { int t = typeRef(img.word(names + i * P)); if (t >= 0 && types[t].kind == KInterface) x.name = types[t].name; } }
        if (x.vtable && (!img.at(x.vtable, P) || x.off >= c.size)) { ok = false; break; } got.push_back(std::move(x)); }
    if (!ok) { ++badTables; return; } c.ifaces = std::move(got);
    for (auto& x : c.ifaces) if (x.vtable && x.off) { Field f; f.from = FromInterface; f.off = x.off; f.vis = VisUnknown; c.fields.push_back(f); }
}

// Which fields hold something to release: type and offset, no name. All an older program tells about its private fields.
void Program::readManaged(Class& c, uint64_t at) {
    const int P = img.P; if (fpc) return; std::set<uint32_t> have; for (auto& f : c.fields) have.insert(f.off); if (img.num(at, 1) != 14) return; const uint64_t d = at + 2 + img.num(at + 1, 1), n = img.num(d + 4, 4); if (n > 4096 || !img.at(d, 8 + n * 2 * P) || !spend(n)) return;
    std::vector<Field> got; for (uint64_t i = 0; i < n; ++i) { Field f; uint64_t r = img.word(d + 8 + i * 2 * P); f.off = (uint32_t)img.num(d + 8 + i * 2 * P + P, 4); if (!r) break; f.ty = typeRef(r); if (f.ty < 0 || f.off >= c.size) return; f.type = typeName(f.ty); f.from = FromManaged; f.vis = VisUnknown; if (have.insert(f.off).second) got.push_back(std::move(f)); }
    c.fields.insert(c.fields.end(), got.begin(), got.end());
}

void Program::readMessages(Class& c, uint64_t at, uint64_t end) {
    const int P = img.P; ++tables; std::vector<Message> got; bool ok = true;
    if (fpc) { const uint64_t n = img.num(at, 4), a = P == 8 ? 8 : 4, rec = P == 8 ? 16 : 8; ok = img.at(at, 4) && n <= 65535 && img.at(at + a, n * rec); for (uint64_t i = 0; ok && i < n; ++i) { Message m; m.index = (int)img.num(at + a + i * rec, 4); m.va = img.word(at + a + i * rec + rec / 2); ok = img.code(m.va); got.push_back(m); } }
    else { const uint64_t n = img.num(at, 2); ok = img.at(at + 2, n * (2 + P)) && !(end && at + 2 + n * (2 + P) > end); for (uint64_t i = 0; ok && i < n; ++i) { Message m; m.index = (int16_t)img.num(at + 2 + 2 * i, 2); m.va = img.word(at + 2 + 2 * n + i * P); ok = img.code(m.va); if (m.index < 0 && (uint16_t)m.index < 0xC000) m.index = (uint16_t)m.index; got.push_back(m); } }
    if (ok && spend(got.size())) c.messages = std::move(got); else ++badTables;
}

void Program::readClass(Class& c) {
    const Layout& l = *layout; const int P = img.P; const uint64_t h = Head(l, c.va, P); auto f = [&](int i) { return i < 0 ? 0 : img.word(h + (uint64_t)i * P); };
    const uint64_t at[] = { f(l.intf), f(l.init), f(l.ti), f(l.field), f(l.meth), f(l.dyn), f(l.name) }; auto end = [&](uint64_t a) { uint64_t e = 0; if (!fpc) for (uint64_t x : at) if (x > a && (!e || x < e)) e = x; return e; };   // Delphi writes a class's tables one after another
    if (f(l.field)) { ++tables; if (!readFields(c, f(l.field), end(f(l.field)), extended)) ++badTables; } if (f(l.meth)) { ++tables; if (!readMethods(c, f(l.meth), end(f(l.meth)), extended)) ++badTables; }
    if (f(l.intf)) readInterfaces(c, f(l.intf)); if (f(l.dyn)) readMessages(c, f(l.dyn), end(f(l.dyn))); if (c.type >= 0) { Type t = types[c.type]; readProps(c, t); } if (f(l.init)) readManaged(c, f(l.init));
    std::stable_sort(c.fields.begin(), c.fields.end(), [](auto& a, auto& b) { return a.off < b.off; });
    // virtual methods: up to whatever follows the record
    uint64_t stop = end(c.va - 1); if (stop == 0 || fpc) stop = c.va + (uint64_t)P * 8192; const Class* up = cls(c.parent);
    for (int i = 0; i < l.nstd; ++i) { Slot s; s.index = l.first + i - l.header; s.va = f(l.first + i); s.name = l.std[i]; s.real = true; if (s.va) c.slots.push_back(s); }
    for (int i = fpc ? l.first + l.nstd : 0; c.va + (uint64_t)(i + 1) * P <= stop; ++i) { uint64_t v = img.word(c.va + (uint64_t)i * P); if (!v || !img.code(v)) break; Slot s; s.index = i; s.va = v; c.slots.push_back(s); } if (!spend(c.slots.size())) c.slots.clear();
    for (size_t i = 0; i < c.slots.size(); ++i) { c.slots[i].own = true; if (up && i < up->slots.size() && up->slots[i].index == c.slots[i].index && up->slots[i].va == c.slots[i].va) c.slots[i].own = false; if (!up && !c.parentName.empty()) c.slots[i].own = false; }
}

bool Program::read(std::string& err) {
    if (!findLayout(err)) return false; const Layout& l = *layout; const int P = img.P;
    for (auto& c : classes) {                                          // parents come before their children
        const uint64_t h = Head(l, c.va, P); img.name(img.word(h + (uint64_t)l.name * P), c.name); c.size = (uint32_t)img.num(h + (uint64_t)l.size * P, 4); uint64_t up = img.word(h + (uint64_t)l.parent * P); auto im = img.imports.find(up);
        if (im != img.imports.end()) c.parentName = ImportedClass(im->second); else if (up) { c.parent = classAt(l.direct ? up : img.word(up)); if (c.parent >= 0) c.parentName = classes[c.parent].name; }
        c.type = type(img.word(h + (uint64_t)l.ti * P)); if (c.type >= 0) c.unit = types[c.type].unit; }
    for (size_t i = 0; i < classes.size(); ++i) byName[Lower(classes[i].name)].push_back((int)i);
    if (!fpc && l.header >= 22) {                                      // Delphi 2010 put more behind the field and method tables: do they end where the next table starts with it, or without?
        size_t with = 0, without = 0; for (auto& c : classes) { const uint64_t h = Head(l, c.va, P); uint64_t at[7]; int k = 0; for (int i : { l.intf, l.init, l.ti, l.field, l.meth, l.dyn, l.name }) at[k++] = img.word(h + (uint64_t)i * P);
            for (int t : { 3, 4 }) if (at[t]) { uint64_t e = 0; for (uint64_t x : at) if (x > at[t] && (!e || x < e)) e = x; Class a, b; a.size = b.size = c.size; bool w = t == 3 ? readFields(a, at[t], e, true) : readMethods(a, at[t], e, true), o = t == 3 ? readFields(b, at[t], e, false) : readMethods(b, at[t], e, false); with += w; without += o && !w; } }
        extended = with > without; if (extended && !strncmp(l.family, "Delphi 2009", 11)) family = "Delphi 2010 or later"; else if (!extended && with + without == 0) notes.push_back("no class has a field or method table: whether this is Delphi 2009 or later cannot be told"); else if (!extended) family = "Delphi 2009"; }
    for (auto& c : classes) readClass(c);
    if (!budget) { err = "the tables hold more than 5 million entries: the file is damaged"; classes.clear(); return false; }
    if (badTables * 10 > tables) { err = "the classes fit the " + family + " layout, but " + std::to_string(badTables) + " of " + std::to_string(tables) + " of their tables do not; nothing is shown rather than wrong names"; classes.clear(); return false; }
    if (badTables) notes.push_back(std::to_string(badTables) + " of " + std::to_string(tables) + " tables did not fit and were left out");
    if (rejected) notes.push_back(std::to_string(rejected) + " record(s) that look like a class but are not consistent were left out");
    readTypes(); for (auto& c : classes) for (auto& x : c.ifaces) if (x.name.empty() && x.hasGuid) for (int t : interfaces) if (types[t].hasGuid && !memcmp(types[t].guid, x.guid, 16)) { x.name = types[t].name; break; }
    for (auto& c : classes) for (auto& x : c.ifaces) { static const uint8_t z[] = { 0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46 }; if (x.name.empty() && x.hasGuid && !memcmp(x.guid, z, 16)) x.name = "IInterface"; for (auto& f : c.fields) if (f.from == FromInterface && f.off == x.off && f.type.empty()) f.type = x.name.empty() ? Guid(x.guid) : x.name; }
    nameSlots(); readUnits(); readForms();
    // the compiler's own line, when it left one
    auto find = [&](const char* s) { auto i = std::search(img.b.begin(), img.b.end(), s, s + strlen(s)); std::string o; for (; i != img.b.end() && *i >= 0x20 && *i < 0x7f && o.size() < 90; ++i) o += (char)*i; return o; };
    compiler = fpc ? find("FPC ") : find("Embarcadero Delphi for "); if (fpc && compiler.find(" for ") == std::string::npos) compiler.clear();
    return true;
}

// Names for virtual methods: from the program's own records, handed down to the classes that override them.
void Program::nameSlots() {
    std::unordered_map<uint64_t, std::vector<std::pair<int, int>>> at;                                       // function -> where it is introduced
    for (size_t i = 0; i < classes.size(); ++i) { Class& c = classes[i]; const Class* up = cls(c.parent);
        for (size_t k = 0; k < c.slots.size(); ++k) { Slot& s = c.slots[k]; if (up && k < up->slots.size() && up->slots[k].index == s.index && !up->slots[k].name.empty()) { s.name = up->slots[k].name; s.real = up->slots[k].real; }
            const bool fresh = !up || k >= up->slots.size();
            for (auto& m : c.methods) if (m.how == Virtual ? m.slot == s.index && !m.name.empty() : fpc && m.va == s.va && s.own) { s.name = m.name; s.real = true; break; }
            if (s.name.empty() && fresh) for (auto& p : c.props) { const uint64_t o = (uint64_t)((int64_t)s.index * img.P); if (p.get.how == ByVirtual && p.get.v == o) { s.name = "get_" + p.name; break; } if (p.set.how == ByVirtual && p.set.v == o) { s.name = "set_" + p.name; break; } }
            if (s.own) at[s.va].push_back({ (int)i, s.index }); }
        for (auto& m : c.messages) { for (auto& x : c.methods) if (x.va == m.va) m.name = x.name; for (int u = c.parent, d = 0; m.name.empty() && u >= 0 && d < 1000; u = classes[u].parent, ++d) for (auto& y : classes[u].messages) if (y.index == m.index) { m.name = y.name; break; } } }
    for (auto& c : classes) for (auto& s : c.slots) { auto f = at.find(s.va); if (f != at.end() && f->second.size() > 1) s.shared = true; }
    // Free Pascal puts one common `ret` in place of every empty method, but only in the unit that declares the class: a child's record in
    // another unit has the method's own address, which looks like an override and is none
    if (fpc) for (auto& c : classes) if (const Class* up = cls(c.parent)) for (size_t k = 0; k < c.slots.size() && k < up->slots.size(); ++k) if (c.slots[k].own) { const uint64_t v = up->slots[k].va; auto f = at.find(v); const int b = (int)img.num(v, 1); if (f != at.end() && f->second.size() > 1 && (b == 0xc3 || b == 0xc2)) c.slots[k].unsure = true; }
}


} // namespace delphi
