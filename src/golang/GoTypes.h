#pragma once
// golang/GoTypes.h -- Go binaries: the types, methods and interface tables the runtime keeps for reflection and garbage
// collection, and the source file and line of each function. Go 1.16 and later, stripped or not. Header-only.
//
// Everything hangs off runtime.moduledata, found by its first two pointers (the pclntab and its name table). Its later words
// moved between versions, so each known arrangement is tried and the one whose lists hold up is used:
//   up to 1.26  typelinks (offsets of the unnamed types from `types`) and itablinks (pointers to the interface tables)
//   1.27        no lists: the descriptors lie one after another, and so do the interface tables
// Type descriptors: src/internal/abi/type.go (before 1.21 src/runtime/type.go).
#include "golang/GoPcln.h"
#include <algorithm>
#include <deque>
#include <map>
#include <set>

namespace gotypes {

enum Kind { Invalid, Bool, Int, Int8, Int16, Int32, Int64, Uint, Uint8, Uint16, Uint32, Uint64, Uintptr, Float32, Float64, Complex64, Complex128,
            Array, Chan, Func, Interface, Map, Pointer, Slice, String, Struct, UnsafePointer };

struct Field { std::string name, tag; uint64_t type = 0, offset = 0; bool embedded = false; };
struct Method { std::string name; uint64_t type = 0, fn = 0, ifn = 0; };       // fn: the method; ifn: what an interface calls
struct Type {
    uint64_t va = 0, size = 0; uint32_t hash = 0; int kind = 0; bool named = false, variadic = false; std::string name, pkg;   // name as Go prints it: pkg.T
    uint64_t elem = 0, key = 0, len = 0, dir = 0; std::vector<uint64_t> in, out; std::vector<Field> fields; std::vector<Method> methods;
};
struct Itab { uint64_t va = 0, iface = 0, type = 0; std::vector<uint64_t> fns; };
struct Source { std::string file; int first = 0, last = 0; };

struct Reader {
    const std::vector<uint8_t>& b; const gopcln::Info& in; std::vector<gopcln::Seg> segs; std::unordered_map<uint64_t, uint64_t> rela; int P; bool ok = false; std::string why;
    uint64_t types = 0, etypes = 0, text = 0, typeEnd = 0, itabs = 0, itabsEnd = 0; std::vector<uint64_t> roots, itabAt; bool oldNames = false, shifted = false, padded = false;
    std::map<uint64_t, Type> all; std::vector<Itab> tables;

    Reader(const std::vector<uint8_t>& bytes, const gopcln::Info& info) : b(bytes), in(info), P(info.ptrSize) {
        uint64_t ib; bool pe; if (!gopcln::detail::Segments(b, segs, ib, pe)) { why = "unknown file format"; return; }
        rela = gopcln::detail::Relative(b);
        if (in.magic == 0xFFFFFFFBu) { why = "types are read from Go 1.16 on; this is older"; return; }
        if (!Module()) { why = "no module record with a type list (packed or damaged?)"; return; }
        ok = true; Walk(); Tables(); Shift();
    }

    // ---- memory by virtual address
    const uint8_t* at(uint64_t va, uint64_t n) const { for (auto& s : segs) if (va >= s.va && va - s.va < s.size) return n <= s.size - (va - s.va) ? &b[s.off + (va - s.va)] : nullptr; return nullptr; }
    uint64_t num(uint64_t va, int n) const { const uint8_t* p = at(va, (uint64_t)n); return p ? gopcln::detail::Rd(p, n) : 0; }
    uint64_t word(uint64_t va) const { uint64_t v = num(va, P); if (v) return v; auto it = rela.find(va); return it == rela.end() ? 0 : it->second; }
    uint64_t vaOf(uint64_t off) const { for (auto& s : segs) if (off >= s.off && off - s.off < s.size) return s.va + (off - s.off); return 0; }
    bool isType(uint64_t va) const { return va >= types && va < etypes && va % (uint64_t)P == 0 && at(va, Head()); }
    uint64_t Head() const { return 4 * (uint64_t)P + 16; }

    std::string name(uint64_t va, std::string* tag = nullptr, bool* embedded = nullptr) const {
        const uint8_t* f = at(va, 2); if (!f) return "";
        if (embedded) *embedded = *f & 8;
        uint64_t p = va + 1;
        auto part = [&]() -> std::string {
            uint64_t n = 0;
            if (oldNames) { n = num(p, 1) << 8 | num(p + 1, 1); p += 2; }                       // 1.16: two bytes, high one first
            else for (int s = 0; s < 28; s += 7) { uint64_t c = num(p++, 1); n |= (c & 0x7F) << s; if (!(c & 0x80)) break; }
            const uint8_t* t = n && n < 65536 ? at(p, n) : nullptr; p += n; return t ? std::string((const char*)t, (size_t)n) : "";
        };
        std::string s = part(); if (tag && (*f & 2)) *tag = part();
        return s;
    }
    static bool readable(const std::string& s) { if (s.empty()) return false; for (unsigned char c : s) if (c < 0x20 || c == 0x7F) return false; return true; }

    // ---- the module record
    bool Module() {
        uint64_t t = in.tableOff, pc = vaOf(t); if (!pc) return false;
        uint64_t names = pc + gopcln::detail::Rd(b, t + 8 + (in.magic == 0xFFFFFFFAu ? 2 : 3) * P, P);
        for (auto& s : segs) for (uint64_t va = (s.va + P - 1) / P * P; va + 60 * P <= s.va + s.size; va += P) {
            uint64_t v = gopcln::detail::Rd(b, s.off + (va - s.va), P);
            if (v != pc && (v || rela.empty() || word(va) != pc)) continue;
            if (word(va + P) != names) continue;
            auto w = [&](int i) { return word(va + (uint64_t)i * P); };
            text = w(22); if (!text) continue;
            for (int ty : { 37, 35 }) {                                                       // 1.20 put the two coverage words in front
                types = w(ty);
                for (int e : { 1, 2 }) {
                    etypes = w(ty + e); if (!at(types, 8) || etypes <= types || !at(etypes - 1, 1)) continue;
                    if (e == 2) {                                                             // 1.27: types, typedesclen, etypes, itaboffset, itabsize
                        uint64_t len = w(ty + 1), io = w(ty + 3), is = w(ty + 4); if (!len || len > etypes - types || io > etypes - types || is > etypes - types - io) continue;
                        typeEnd = types + len; itabs = types + io; itabsEnd = itabs + is; if (Ordered()) return true;
                        typeEnd = 0; continue;
                    }
                    for (int l = ty + 5; l <= ty + 9; ++l) if (Lists(w(l), w(l + 1), w(l + 2), w(l + 3), w(l + 4), w(l + 5))) return true;
                }
            }
        }
        return false;
    }
    bool Names(const std::vector<uint64_t>& tys) {                                            // do these descriptors have readable names, with either encoding?
        for (bool old : { false, true }) {
            oldNames = old; size_t good = 0, n = 0; for (size_t i = 0; i < tys.size(); i += std::max<size_t>(1, tys.size() / 64)) { ++n; int k = Kind_(tys[i]); if (k > 0 && k <= UnsafePointer && readable(Str(tys[i]))) ++good; }
            if (n && good == n) return true;
        }
        return false;
    }
    bool Lists(uint64_t tl, uint64_t n, uint64_t cap, uint64_t il, uint64_t in_, uint64_t icap) {
        if (!n || n != cap || n > 1000000 || in_ != icap || in_ > 1000000 || !at(tl, n * 4) || (in_ && !at(il, in_ * P))) return false;
        std::vector<uint64_t> r; for (uint64_t i = 0; i < n; ++i) { uint64_t t = types + num(tl + i * 4, 4); if (!isType(t)) return false; r.push_back(t); }
        if (!Names(r)) return false;
        roots = r; for (uint64_t i = 0; i < in_; ++i) itabAt.push_back(word(il + i * P));
        return true;
    }
    bool Ordered() {
        std::vector<uint64_t> r;
        for (uint64_t t = types + P; t < typeEnd;) { t = (t + P - 1) / P * P; if (t >= typeEnd) break; uint64_t n = isType(t) ? Size(t) : 0; if (!n) return false; r.push_back(t); t += n; }
        if (r.empty() || !Names(r)) return false;
        roots = r; return true;
    }

    // ---- one descriptor
    int Kind_(uint64_t t) const { return (int)num(t + 2 * P + 7, 1) & 31; }
    int Flags(uint64_t t) const { return (int)num(t + 2 * P + 4, 1); }
    std::string Str(uint64_t t) const { std::string s = name(types + num(t + 4 * P + 8, 4)); if ((Flags(t) & 2) && !s.empty() && s[0] == '*') s.erase(0, 1); return s; }
    uint64_t Body(uint64_t t, int k) const {                                                  // descriptor size without methods, parameters, fields
        uint64_t h = Head();
        switch (k) { case Array: return h + 3 * P; case Chan: return h + 2 * P; case Func: return h + (P == 8 ? 8 : 4); case Interface: case Struct: return h + 4 * P; case Pointer: case Slice: return h + P;
                     case Map: return h + MapBody(t); default: return h; }
    }
    uint64_t MapBody(uint64_t t) const {
        if (typeEnd) return 10 * P + (P == 8 ? 8 : 4);
        for (uint64_t n : { (uint64_t)4 * P + 8, (uint64_t)7 * P + (P == 8 ? 8 : 4) }) {      // buckets; since 1.24 groups. Told apart by what follows a named map
            uint64_t u = t + Head() + n; uint64_t pkg = num(u, 4), m = num(u + 4, 2), x = num(u + 6, 2), off = num(u + 8, 4);
            if (x <= m && off >= 16 && off < 65536 && pkg < etypes - types && (!pkg || readable(name(types + pkg)))) return n;
        }
        return 4 * P + 8;
    }
    uint64_t Size(uint64_t t) const {                                                         // everything belonging to it (1.27: up to the next)
        int k = Kind_(t); if (k <= 0 || k > UnsafePointer) return 0;
        uint64_t n = Body(t, k), add = 0; const uint64_t h = t + Head();
        if (k == Func) add = (num(h, 2) + (num(h + 2, 2) & 0x7FFF)) * P;
        if (k == Interface) add = num(h + 2 * P, P) * 8;
        if (k == Struct) add = num(h + 2 * P, P) * 3 * P;
        if (Flags(t) & 1) add += 16 + num(t + n + 4, 2) * 16;
        return add < 1u << 24 ? n + add : 0;
    }

    void Read(uint64_t va, std::deque<uint64_t>& more) {
        if (!isType(va) || all.count(va)) return;
        Type t; t.va = va; t.kind = Kind_(va); if (t.kind <= 0 || t.kind > UnsafePointer) return;
        t.name = Str(va); if (!readable(t.name)) return;
        t.size = num(va, P); t.hash = (uint32_t)num(va + 2 * P, 4); t.named = Flags(va) & 4; const uint64_t h = va + Head(), body = va + Body(va, t.kind); const bool un = Flags(va) & 1;
        auto ref = [&](uint64_t x) { if (x) more.push_back(x); return x; };
        auto offset = [&](uint64_t a) -> uint64_t { uint64_t o = num(a, 4); return o && o != 0xFFFFFFFF ? ref(types + o) : 0; };
        ref(types + num(va + 4 * P + 12, 4));
        switch (t.kind) {
            case Array: t.elem = ref(word(h)); ref(word(h + P)); t.len = num(h + 2 * P, P); break;
            case Chan: t.elem = ref(word(h)); t.dir = num(h + P, P); break;
            case Pointer: case Slice: t.elem = ref(word(h)); break;
            case Map: t.key = ref(word(h)); t.elem = ref(word(h + P)); break;
            case Func: {
                uint64_t ni = num(h, 2), no = num(h + 2, 2), p = body + (un ? 16 : 0); t.variadic = no & 0x8000; no &= 0x7FFF;
                for (uint64_t i = 0; i < ni + no; ++i) (i < ni ? t.in : t.out).push_back(ref(word(p + i * P)));
                break; }
            case Interface: {
                uint64_t l = word(h + P), n = num(h + 2 * P, P); if (n > 10000 || (n && !at(l, n * 8))) break;
                for (uint64_t i = 0; i < n; ++i) { Method m; m.name = name(types + num(l + i * 8, 4)); m.type = offset(l + i * 8 + 4); t.methods.push_back(m); }
                break; }
            case Struct: {
                uint64_t l = word(h + P), n = num(h + 2 * P, P); if (n > 100000 || (n && !at(l, n * 3 * P))) break;
                for (uint64_t i = 0; i < n; ++i) { Field f; f.name = name(word(l), &f.tag, &f.embedded); f.type = ref(word(l + P)); f.offset = num(l + 2 * P, P); t.fields.push_back(f); l += 3 * P; }
                break; }
        }
        if (un) {
            t.pkg = num(body, 4) ? name(types + num(body, 4)) : ""; uint64_t n = num(body + 4, 2), l = body + num(body + 8, 4);
            if (t.kind != Interface && n && at(l, n * 16)) for (uint64_t i = 0; i < n; ++i, l += 16) {
                Method m; m.name = name(types + num(l, 4)); m.type = offset(l + 4); auto fn = [&](uint64_t a) { uint64_t o = num(a, 4); return o && o != 0xFFFFFFFF ? text + o : 0; };
                m.ifn = fn(l + 8); m.fn = fn(l + 12); t.methods.push_back(m); }
        }
        all.emplace(va, std::move(t));
    }
    void Walk() {
        std::deque<uint64_t> q(roots.begin(), roots.end());
        for (uint64_t p : itabAt) { q.push_back(word(p)); q.push_back(word(p + P)); }
        auto run = [&] { while (!q.empty()) { uint64_t t = q.front(); q.pop_front(); Read(t, q); } };
        run();
        for (uint64_t p = itabs; p && p < itabsEnd;) {                                        // 1.27: one after another, each as long as its interface needs
            q.push_back(word(p)); q.push_back(word(p + P)); run(); itabAt.push_back(p); auto i = all.find(word(p)); if (i == all.end()) break;
            uint64_t f = p + TableHead(); p = f + P * (word(f) && !i->second.methods.empty() ? i->second.methods.size() : 1);
        }
    }
    uint64_t TableHead() const { return 2 * P + (P == 8 || padded ? 8 : 4); }                 // interface, type, hash; then the functions
    void Tables() {
        if (P == 4 && !typeEnd) for (uint64_t p : itabAt) padded |= !word(p + 12);            // older 32-bit builds pad the hash to 8 bytes
        for (uint64_t p : itabAt) {
            auto i = all.find(word(p)); if (i == all.end() || !all.count(word(p + P))) continue;
            Itab t; t.va = p; t.iface = word(p); t.type = word(p + P); uint64_t f = p + TableHead();
            for (size_t k = 0; k < i->second.methods.size(); ++k) t.fns.push_back(word(f + k * P));
            tables.push_back(t);
        }
    }
    // Up to 1.18 a field's offset was stored doubled, with "embedded" in the low bit: then some field ends outside its struct.
    void Shift() {
        for (auto& [va, t] : all) if (t.kind == Struct) for (auto& f : t.fields) { auto e = all.find(f.type); if (e != all.end() && f.offset + e->second.size > t.size) shifted = true; }
        if (shifted) for (auto& [va, t] : all) for (auto& f : t.fields) { f.embedded = f.offset & 1; f.offset >>= 1; }
    }

    // ---- as text
    const Type* find(uint64_t va) const { auto i = all.find(va); return i == all.end() ? nullptr : &i->second; }
    std::string ref(uint64_t va) const { auto t = find(va); return t ? t->name : "?"; }
    std::string full(const Type& t) const {                                                   // with the whole import path: example.com/shapes.Square
        if (!t.named || t.pkg.empty()) return t.name;
        size_t br = t.name.find('['), dot = t.name.rfind('.', br); return dot == std::string::npos ? t.name : t.pkg + t.name.substr(dot);
    }
    std::string signature(uint64_t va) const {                                                // of a func type: (int, ...string) error
        auto t = find(va); if (!t) return "(?)";
        std::string s = "("; for (size_t i = 0; i < t->in.size(); ++i) { std::string p = ref(t->in[i]); if (t->variadic && i + 1 == t->in.size() && p.compare(0, 2, "[]") == 0) p = "..." + p.substr(2); s += (i ? ", " : "") + p; }
        s += ")"; if (t->out.empty()) return s;
        if (t->out.size() == 1) return s + " " + ref(t->out[0]);
        s += " ("; for (size_t i = 0; i < t->out.size(); ++i) s += (i ? ", " : "") + ref(t->out[i]); return s + ")";
    }
    std::string under(const Type& t) const {                                                  // what a named type is made of
        static const char* const basic[] = { "?", "bool", "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64", "uintptr", "float32", "float64", "complex64", "complex128" };
        switch (t.kind) {
            case Array: return "[" + std::to_string(t.len) + "]" + ref(t.elem); case Slice: return "[]" + ref(t.elem); case Pointer: return "*" + ref(t.elem); case Map: return "map[" + ref(t.key) + "]" + ref(t.elem);
            case Chan: return (t.dir == 1 ? "<-chan " : t.dir == 2 ? "chan<- " : "chan ") + ref(t.elem); case Func: return "func" + signature(t.va); case String: return "string"; case UnsafePointer: return "unsafe.Pointer";
            case Interface: return "interface"; case Struct: return "struct"; default: return basic[t.kind];
        }
    }
};

// ---- types as a C header `types import` reads: packed, every gap written out, Go's built-in shapes as small structs
struct CHeader {
    const Reader& r; std::map<uint64_t, std::string> names; std::set<std::string> used; std::set<uint64_t> done; std::string out;
    explicit CHeader(const Reader& rd) : r(rd) {}
    static std::string ident(const std::string& s) { std::string o; for (unsigned char c : s) o += isalnum(c) || c == '_' ? (char)c : '_'; return o.empty() || isdigit((unsigned char)o[0]) ? "_" + o : o; }
    std::string name(const Type& t) {
        auto& n = names[t.va]; if (!n.empty()) return n;
        std::string b = t.named ? ident(r.full(t)) : "anon_" + [&] { char h[20]; snprintf(h, sizeof h, "%llX", (unsigned long long)t.va); return std::string(h); }();
        n = b; for (int i = 2; !used.insert(n).second; ++i) n = b + "_" + std::to_string(i);
        return n;
    }
    // "type name" for a field; emits first the structs it holds by value
    std::string field(uint64_t va, const std::string& n, const std::string& dims = "") {
        const Type* t = r.find(va); const char* w = r.P == 8 ? "int64_t " : "int32_t "; if (!t) return "";
        static const char* const basic[] = { "", "uint8_t ", "", "int8_t ", "int16_t ", "int32_t ", "int64_t ", "", "uint8_t ", "uint16_t ", "uint32_t ", "uint64_t ", "", "float ", "double " };
        switch (t->kind) {
            case Int: return w + n + dims; case Uint: case Uintptr: return std::string("u") + w + n + dims;
            case String: return "struct go_string " + n + dims; case Slice: return "struct go_slice " + n + dims; case Interface: return "struct go_iface " + n + dims;
            case Complex64: return "float " + n + dims + "[2]"; case Complex128: return "double " + n + dims + "[2]";
            case Pointer: { const Type* e = r.find(t->elem); return e && e->kind == Struct && !e->fields.empty() ? "struct " + name(*e) + " *" + n + dims : "void *" + n + dims; }
            case Map: case Chan: case Func: case UnsafePointer: return "void *" + n + dims;
            case Array: if (!t->len || !t->size) return ""; if (std::count(dims.begin(), dims.end(), '[') >= 2) return "uint8_t " + n + "[" + std::to_string(t->size) + "]"; return field(t->elem, n, dims + "[" + std::to_string(t->len) + "]");
            case Struct: if (!t->size) return ""; add(*t); return "struct " + name(*t) + " " + n + dims;
            default: return basic[t->kind] + n + dims;
        }
    }
    void add(const Type& t) {
        if (t.kind != Struct || !t.size || !done.insert(t.va).second) return;
        std::string s = "struct " + name(t) + " { // " + r.full(t) + ", 0x"; char h[64]; snprintf(h, sizeof h, "%llX bytes\n", (unsigned long long)t.size); s += h; uint64_t pos = 0; std::set<std::string> seen;
        auto pad = [&](uint64_t to) { if (to > pos) { snprintf(h, sizeof h, "    uint8_t _pad_%llX[%llu];\n", (unsigned long long)pos, (unsigned long long)(to - pos)); s += h; pos = to; } };
        for (auto& f : t.fields) {
            const Type* e = r.find(f.type); if (!e || !e->size || f.offset < pos || f.offset + e->size > t.size) continue;
            std::string n = ident(f.name) + (f.name == "_" ? "blank" : ""); static const std::set<std::string> kw = { "auto", "break", "case", "char", "class", "const", "continue", "default", "delete", "do", "double", "else", "enum", "extern", "float", "for", "goto", "if", "int", "long", "new", "operator", "private", "protected", "public", "register", "return", "short", "signed", "sizeof", "static", "struct", "switch", "template", "this", "throw", "try", "typedef", "union", "unsigned", "using", "virtual", "void", "volatile", "while", "bool", "true", "false", "base" };
            if (kw.count(n)) n += "_";
            for (std::string k = n; !seen.insert(n).second;) n = k + "_" + std::to_string(seen.size());
            pad(f.offset); std::string d = field(f.type, n); if (d.empty()) continue;
            snprintf(h, sizeof h, "// +0x%llX ", (unsigned long long)f.offset); s += "    " + d + "; " + h + e->name + "\n"; pos = f.offset + e->size;
        }
        pad(t.size); out += s + "};\n";
    }
    std::string text(const std::vector<const Type*>& want) {
        const char* w = r.P == 8 ? "int64_t" : "int32_t"; used = { "go_string", "go_slice", "go_iface" };
        for (auto t : want) add(*t);
        return std::string("#pragma pack(push, 1)\nstruct go_string { void *ptr; ") + w + " len; };\nstruct go_slice { void *ptr; " + w + " len; " + w + " cap; };\nstruct go_iface { void *tab; void *data; };\n" + out + "#pragma pack(pop)\n";
    }
};

// ---- the source file and lines of every function (address -> Source), from the pclntab
inline std::unordered_map<uint64_t, Source> Sources(const std::vector<uint8_t>& b, const gopcln::Info& in) {
    std::unordered_map<uint64_t, Source> out; if (in.magic == 0xFFFFFFFBu) return out;
    const int P = in.ptrSize; const bool old = in.magic == 0xFFFFFFFAu; const uint64_t t = in.tableOff; auto W = [&](int i) { uint64_t o = t + 8 + (uint64_t)i * P; return gopcln::detail::Fits(b, o, P) ? gopcln::detail::Rd(b, o, P) : ~0ull; };
    const int first = old ? 3 : 4; const uint64_t cu = t + W(first), files = t + W(first + 1), pctab = t + W(first + 2), pcln = t + W(first + 3); auto u32 = [&](uint64_t o) { return o < b.size() && b.size() - o >= 4 ? (uint32_t)gopcln::detail::Rd(b, o, 4) : ~0u; };
    // a pc table: (value delta, pc delta) pairs from -1; here (end pc, value)
    using Steps = std::vector<std::pair<uint64_t, int32_t>>;
    auto table = [&](uint32_t off, Steps& s) {
        s.clear(); if (!off || off == ~0u) return;
        uint64_t p = pctab + off, pc = 0; int32_t v = -1;
        for (int i = 0; i < 1000000 && p < b.size(); ++i) { uint32_t d = (uint32_t)gopcln::detail::Uvarint(b, p); if (!d && i) return; v += (int32_t)(-(d & 1) ^ (d >> 1)); pc += gopcln::detail::Uvarint(b, p); s.push_back({ pc, v }); }
    };
    Steps where, line;
    for (size_t i = 0; i < in.funcs.size(); ++i) {
        uint64_t f = old ? pcln + gopcln::detail::Rd(b, pcln + i * 2 * P + P, P) : pcln + u32(pcln + i * 8 + 4), r = f + (old ? P : 4) + 4 + 8; int32_t file = -1; Source s;   // name, args, deferreturn
        table(u32(r + 4), where); table(u32(r + 8), line); if (where.empty()) continue;
        file = where[0].second; size_t w = 0; uint64_t from = 0;                              // code inlined from another file has that file's lines: not counted
        for (auto& [end, v] : line) { while (w + 1 < where.size() && where[w].first <= from) ++w; if (v > 0 && where[w].second == file) { if (!s.first || v < s.first) s.first = v; s.last = std::max(s.last, v); } from = end; }
        if (file < 0) continue;
        uint32_t o = u32(cu + ((uint64_t)u32(r + 16) + (uint32_t)file) * 4); if (o != ~0u && gopcln::detail::CStr(b, files + o, s.file)) out[in.funcs[i].va] = s;
    }
    return out;
}

} // namespace gotypes
