// delphi/Types.cpp -- type information records: names, sizes, classes' property tables, event signatures, interfaces.
#include "Layout.h"
#include <cstring>

namespace delphi {

const char* KindName(TypeKind k) {
    static const char* const n[] = { "?", "integer", "char", "enum", "float", "short string", "set", "class", "event", "wide char", "ansi string", "wide string", "variant", "array", "record",
                                     "interface", "int64", "dynamic array", "unicode string", "class reference", "pointer", "procedure", "boolean", "object", "helper", "file" };
    return k < sizeof n / sizeof *n ? n[k] : "?";
}
// The kind byte: Delphi's numbering, and Free Pascal's own.
static TypeKind Kind(uint8_t v, bool fpc) {
    static const TypeKind f[] = { KUnknown, KInteger, KChar, KEnum, KFloat, KSet, KMethod, KShortString, KAnsiString, KAnsiString, KWideString, KVariant, KArray, KRecord, KInterface, KClass, KObject, KWChar, KBool, KInt64, KInt64,
                                  KDynArray, KInterface, KProcedure, KUnicodeString, KWChar, KHelper, KFile, KClassRef, KPointer };
    if (fpc) return v < sizeof f / sizeof *f ? f[v] : KUnknown;
    return v <= 21 ? (TypeKind)v : v == 22 ? KRecord : KUnknown;       // 22: a record with its own initialisation
}

int Program::typeRef(uint64_t cell) { return !cell ? -1 : type(layout->direct ? cell : img.word(cell)); }

int Program::type(uint64_t va) {
    if (!va) return -1; auto known = typeAt.find(va); if (known != typeAt.end()) return known->second;
    typeAt[va] = -1; const int P = img.P; Type t; t.va = va; auto k = img.at(va, 1); if (!k) return -1;
    t.kind = Kind(*k, fpc); uint64_t d = va + 2; const bool noName = t.kind == KMethod && img.at(va, 2) && !img.num(va + 1, 1); if (t.kind == KUnknown || (!noName && !img.name(va + 1, t.name, &d))) return -1;      // C++Builder leaves event types without a name
    auto shorts = [&](uint64_t& p, std::string& s) { auto n = img.at(p, 1); auto q = n ? img.at(p + 1, *n) : nullptr; if (!n || (*n && !q)) return false; s.assign((const char*)q, *n); p += 1 + *n; return true; };
    auto ordinal = [&] { uint8_t o = (uint8_t)img.num(d, 1); t.ord = o; return o > 7 ? 0u : 1u << (o >> 1); };
    const bool fpc32 = fpc && !layout->direct;                          // Free Pascal 3.2 added fields to some records
    const int idx = (int)types.size(); int later = 0; uint64_t refs[4] = {};
    switch (t.kind) {
        case KInteger: case KChar: case KWChar: case KEnum: case KBool: if (!(t.size = ordinal())) return -1; break;
        case KInt64: t.size = 8; break;
        case KFloat: { uint8_t f = (uint8_t)img.num(d, 1); if (f > 4) return -1; t.ord = f; t.size = f == 0 ? 4 : f == 2 ? (P == 8 && img.pe ? 8 : fpc && P == 8 ? 16 : fpc ? 12 : 10) : 8; if (fpc && !img.pe && f == 2) t.size = 0; break; }
        case KShortString: t.size = (uint32_t)img.num(d, 1) + 1; break;
        case KSet: if (fpc32) { uint64_t n = img.num(d + 1, P); t.size = n && n <= 32 ? (uint32_t)n : 0; } else refs[later++] = img.word(d + 1); break;
        case KVariant: t.size = P == 8 ? 24 : 16; break;
        case KMethod: t.size = 2 * P; break;
        case KRecord: t.size = (uint32_t)img.num(d + (fpc32 ? P : 0), 4); if (t.size > 1u << 28) t.size = 0; break;
        case KArray: { uint64_t n = img.num(d, fpc32 ? P : 4); t.size = n < 1u << 28 ? (uint32_t)n : 0; break; }
        case KInterface: { t.size = P; uint64_t up = img.word(d), u = d + P + 1 + 16; auto g = img.at(d + P, 17); if (!g || !shorts(u, t.unit)) return -1; if (*g & 1) { memcpy(t.guid, g + 1, 16); t.hasGuid = true; } if (*g > 127) return -1; refs[later++] = up; break; }
        case KClass: { t.size = P; uint64_t u = d + 2 * P + 2; if (!img.at(d, 2 * P + 2) || !shorts(u, t.unit)) return -1; t.cls = img.word(d); t.props = u; break; }
        case KObject: case KHelper: case KFile: case KUnknown: t.size = 0; break;
        default: t.size = P;
    }
    types.push_back(t); typeAt[va] = idx;
    if (t.kind == KInterface) { int up = typeRef(refs[0]); types[idx].parent = up >= 0 && types[up].kind == KInterface && up != idx ? up : -1; }
    if (t.kind == KSet && later) {                                         // as large as its highest member needs; its lowest member's byte comes first
        int e = typeRef(refs[0]); if (e >= 0 && e != idx) { uint64_t q = types[e].va + 2 + types[e].name.size(); int64_t lo = (int32_t)img.num(q + 1, 4), hi = (int32_t)img.num(q + 5, 4); if (types[e].kind == KEnum || types[e].kind == KInteger || types[e].kind == KChar || types[e].kind == KWChar)
            if (lo >= 0 && hi >= lo && hi < 256) { uint32_t n = (uint32_t)(hi / 8 - lo / 8 + 1); types[idx].size = n == 3 ? 4 : n; } } }
    if (t.kind == KMethod) {                                               // what an event handler takes
        const uint8_t kind = (uint8_t)img.num(d, 1); const unsigned n = (unsigned)img.num(d + 1, 1); const bool fn = kind == 1 || kind == 5; const bool tail = fpc || layout->header >= 22; bool whole = false;
        for (int wide = fpc32 ? 2 : 1; wide; --wide) {                     // Free Pascal 3.2: 12 flags in two bytes
            uint64_t p = d + 2; std::vector<Param> ps; std::string ret; int rt = -1; bool ok = img.at(d, 2) && kind <= 8;
            for (unsigned i = 0; ok && i < n; ++i) { Param x; uint32_t f = (uint32_t)img.num(p, wide); ok = img.at(p, wide) && (wide == 1 || f < 0x1000); p += wide; ok = ok && shorts(p, x.name) && shorts(p, x.type) && !x.type.empty(); for (unsigned char ch : x.name + x.type) if (ch < 0x20) ok = false;
                x.flags = fpc ? (uint8_t)((f & 0x3f) | (f & 0x800 ? 64 : 0)) : (uint8_t)f; if (fpc && (f & 0x600)) x.name = f & 0x200 ? "Self" : x.name; if (fpc && f & 0x80 && !(f & 0xa00)) x.flags |= 128; ps.push_back(x); }
            if (ok && fn) { ok = shorts(p, ret); if (tail) { rt = typeRef(img.word(p)); p += P; } }
            if (!ok) continue;
            bool typed = false; if (tail) { ++p; typed = true; for (auto& x : ps) { uint64_t c = img.word(p); x.ty = typeRef(c); if (x.ty < 0 && c) typed = false; p += P; } if (fn && rt < 0) typed = false; }
            types[idx].function = fn; types[idx].ret = rt; types[idx].retName = ret; types[idx].params = std::move(ps); types[idx].typed = typed; whole = true; break; }
        if (noName && !whole) { typeAt[va] = -1; return -1; }
    }
    return idx;
}

// Interface types are not reached from the classes that use them, so they are looked for: a pointer to the record (Delphi puts that
// pointer right before it), and a record that is complete.
void Program::readTypes() {
    const int P = img.P; const uint8_t k1 = fpc ? 14 : 15, k2 = fpc ? 22 : 15; if (layout->direct && !fpc) return;
    for (auto& s : img.secs) for (uint64_t o = (P - s.va % P) % P; o + P <= s.rawSize; o += P) {
        uint64_t v = Image::rd(&img.b[s.raw + o], P); if (!fpc && v != s.va + o + P) continue; if (fpc && (v < s.va || v - s.va >= s.rawSize) && !img.sec(v)) continue;
        auto p = img.at(v, 1); if (!p || (*p != k1 && *p != k2)) continue; std::string nm; uint64_t d = 0; if (!img.name(v + 1, nm, &d)) continue;
        uint64_t up = img.word(d); auto g = img.at(d + P, 18); if (!g || *g > 15 || !g[17]) continue;      // (64: a method reference, which Delphi makes of an interface)
        std::string unit; if (!img.name(d + P + 17, unit)) continue;
        if (up && !img.sec(up)) continue; if (up && !layout->direct) { uint64_t u = img.word(up); auto q = img.at(u, 1); if (!img.imports.count(up) && (!q || (*q != k1 && *q != k2))) continue; }
        int t = type(v); if (t < 0) continue; bool have = false; if (fpc) for (int i : interfaces) have |= i == t; if (!have) interfaces.push_back(t); }
}

std::string Program::signature(const Type& t) const {
    std::string s; for (auto& p : t.params) { if (p.flags & (64 | 128) || p.name == "Self") continue; s += (s.empty() ? "" : "; ") + std::string(p.flags & 1 ? "var " : p.flags & 32 ? "out " : p.flags & 2 ? "const " : "") + p.name + ": " + (p.flags & 4 ? "array of " : "") + p.type; }
    return std::string(t.function ? "function" : "procedure") + (s.empty() ? "" : "(" + s + ")") + (t.function ? ": " + t.retName : "") + " of object";
}
std::string Program::declaration(const Method& m) const {
    static const char* const w[] = { "", "class ", "", "class ", "constructor ", "destructor " }; std::string s = w[m.is];
    if (!m.typed) return s + (m.is == IsConstructor || m.is == IsDestructor ? "" : "method ") + m.name + "(?)";
    if (m.is != IsConstructor && m.is != IsDestructor) s += m.ret >= 0 ? "function " : "procedure ";
    s += m.name; std::string a; for (auto& p : m.params) { if (p.name == "Self" || p.flags & 64) continue; a += (a.empty() ? "" : "; ") + std::string(p.flags & 1 ? "var " : p.flags & 32 ? "out " : p.flags & 2 ? "const " : "") + p.name + (p.type.empty() ? "" : ": " + std::string(p.flags & 4 ? "array of " : "") + p.type); }
    if (!a.empty()) s += "(" + a + ")"; if (m.ret >= 0) s += ": " + typeName(m.ret); return s;
}

} // namespace delphi
