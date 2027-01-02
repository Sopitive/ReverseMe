// winapp/MdSig.cpp -- type names and signature blobs.
#include "winapp/MdSchema.h"
#include <algorithm>

namespace wa {

static uint32_t CompUInt(const uint8_t*& p, const uint8_t* e) {
    if (p >= e) return 0; uint8_t b = *p;
    if (!(b & 0x80)) { ++p; return b; }
    if (!(b & 0x40)) { if (p + 2 > e) { p = e; return 0; } uint32_t v = ((b & 0x3F) << 8) | p[1]; p += 2; return v; }
    if (p + 4 > e) { p = e; return 0; } uint32_t v = ((b & 0x1F) << 24) | (p[1] << 16) | (p[2] << 8) | p[3]; p += 4; return v;
}

// In a damaged file types can name each other in circles, or fan out without end.
struct Nest {
    static thread_local int depth, work; bool ok;
    Nest() { if (!depth++) work = 0; ok = depth <= 64 && ++work <= 20000; }
    ~Nest() { --depth; }
};
thread_local int Nest::depth = 0, Nest::work = 0;

static std::string Strip(const std::string& n) { size_t b = n.find('`'); return b == std::string::npos ? n : n.substr(0, b); }

uint32_t Metadata::enclosingOf(uint32_t row) const {
    if (!nestBuilt_) { nestBuilt_ = true; enclosing_.assign(rows(T_TypeDef) + 1, 0); for (uint32_t i = 1; i <= rows(T_NestedClass); ++i) { uint32_t n = cell(T_NestedClass, i, 0); if (n < enclosing_.size()) enclosing_[n] = cell(T_NestedClass, i, 1); } }
    return row < enclosing_.size() ? enclosing_[row] : 0;
}

std::string Metadata::typeName(int tb, uint32_t row, bool withNs) const {
    if (!row) return "";
    Nest nest; if (!nest.ok) return "...";
    if (tb == T_TypeDef) {
        std::string n = str(cell(T_TypeDef, row, 1)), ns = str(cell(T_TypeDef, row, 2));
        uint32_t o = enclosingOf(row); if (o && o != row) return typeName(T_TypeDef, o, withNs) + "." + n;
        return withNs && !ns.empty() ? ns + "." + n : n;
    }
    if (tb == T_TypeRef) {
        std::string n = str(cell(T_TypeRef, row, 1)), ns = str(cell(T_TypeRef, row, 2)); int st; uint32_t sr; decode(11, cell(T_TypeRef, row, 0), st, sr);
        if (st == T_TypeRef && sr != row) return typeName(T_TypeRef, sr, withNs) + "." + n;
        return withNs && !ns.empty() ? ns + "." + n : n;
    }
    if (tb == T_TypeSpec) return typeDisplay(tb, row);
    if (tb == T_ExportedType) { std::string n = str(cell(T_ExportedType, row, 2)), ns = str(cell(T_ExportedType, row, 3)); return withNs && !ns.empty() ? ns + "." + n : n; }
    return "";
}

std::string Metadata::typeDisplay(int tb, uint32_t row) const {
    if (tb == T_TypeSpec) { auto b = blob(cell(T_TypeSpec, row, 0)); const uint8_t* p = b.data(); return typeSig(p, p + b.size()); }
    std::string n = typeName(tb, row);
    size_t bt = n.find('`'); if (bt == std::string::npos) return n;
    std::string base = n.substr(0, bt), ar = n.substr(bt + 1); size_t dot = ar.find('.'); int k = std::min(atoi(ar.c_str()), 64);
    std::string rest = dot == std::string::npos ? "" : ar.substr(dot);
    std::string g; for (int i = 0; i < k; ++i) g += (i ? "," : "") + std::string(k == 1 ? "T" : Fmt("T%d", i + 1));
    return base + "<" + g + ">" + rest;
}

std::string Metadata::typeSig(const uint8_t*& p, const uint8_t* e, const std::vector<std::string>* gen) const {
    if (p >= e) return "?";
    Nest nest; if (!nest.ok) { p = e; return "..."; }
    uint8_t et = *p++;
    static const char* prim[] = { "", "Void", "Boolean", "Char16", "Int8", "UInt8", "Int16", "UInt16", "Int32", "UInt32", "Int64", "UInt64", "Single", "Double", "String" };
    if (et >= 1 && et <= 14) return prim[et];
    switch (et) {
    case 0x0f: return typeSig(p, e, gen) + "*";
    case 0x10: return "&" + typeSig(p, e, gen);
    case 0x11: case 0x12: { uint32_t v = CompUInt(p, e); int tb; uint32_t r; decode(0, v, tb, r); return typeDisplay(tb, r); }
    case 0x13: { uint32_t n = CompUInt(p, e); return gen && n < gen->size() ? (*gen)[n] : Fmt("!%u", n); }
    case 0x1e: return Fmt("!!%u", CompUInt(p, e));
    case 0x14: { std::string el = typeSig(p, e, gen); uint32_t rank = CompUInt(p, e), ns = CompUInt(p, e); for (uint32_t i = 0; i < ns && p < e; ++i) CompUInt(p, e);
                 uint32_t nl = CompUInt(p, e); for (uint32_t i = 0; i < nl && p < e; ++i) CompUInt(p, e); return el + "[" + std::string(rank > 1 ? std::min(rank, 32u) - 1 : 0, ',') + "]"; }
    case 0x15: { if (p >= e) return "?"; ++p; uint32_t v = CompUInt(p, e); int tb; uint32_t r; decode(0, v, tb, r); std::string n = Strip(typeName(tb, r)); uint32_t cnt = CompUInt(p, e);
                 std::string a; for (uint32_t i = 0; i < cnt && p < e; ++i) a += (i ? ", " : "") + typeSig(p, e, gen); return n + "<" + a + ">"; }
    case 0x16: return "TypedReference"; case 0x18: return "IntPtr"; case 0x19: return "UIntPtr"; case 0x1c: return "Object";
    case 0x1d: return typeSig(p, e, gen) + "[]";
    case 0x1f: case 0x20: CompUInt(p, e); return typeSig(p, e, gen);
    case 0x45: case 0x41: return typeSig(p, e, gen);
    case 0x1b: { MethodSig m; (void)m; return "fnptr"; }
    default: return Fmt("?0x%02X", et);
    }
}

Metadata::MethodSig Metadata::methodSig(const std::vector<uint8_t>& b, const std::vector<std::string>* gen) const {
    MethodSig m; if (b.size() < 2) return m; const uint8_t* p = b.data(); const uint8_t* e = p + b.size();
    uint8_t cc = *p++; m.hasThis = (cc & 0x20) != 0; if (cc & 0x10) m.genericCount = CompUInt(p, e);
    uint32_t n = CompUInt(p, e); m.ret = typeSig(p, e, gen);
    for (uint32_t i = 0; i < n && p < e; ++i) { if (*p == 0x41) ++p; m.params.push_back(typeSig(p, e, gen)); }
    m.ok = true; return m;
}

std::string Metadata::fieldSig(const std::vector<uint8_t>& b, const std::vector<std::string>* gen) const {
    if (b.size() < 2 || (b[0] & 0x0F) != 6) return ""; const uint8_t* p = b.data() + 1; return typeSig(p, b.data() + b.size());
}

} // namespace wa
