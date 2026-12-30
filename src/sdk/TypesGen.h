#pragma once
// sdk/TypesGen.h -- the reflected classes as a packed C header the `types` subsystem imports (docs/TYPES.md):
// hkEnum<E,int32> becomes the typedef `E_t` of the right width, pointers to reflected classes are typed,
// hkArray<T> is {T *data; int32 size; int32 capacityAndFlags}, vector4 is {float x,y,z,w}, members sit at the
// reflected byte offsets with `_pad_<hex>` gaps, and each class is checked against its reflected size.
#include "Layout.h"
#include <sstream>

namespace sdk {

struct GenStats { std::set<std::string> emittedNames; size_t classes = 0, emitted = 0, members = 0, typed = 0, opaque = 0, dropped = 0; std::vector<std::string> droppedWhy; };

// C spelling and byte size of one member's storage; "" size 0 when the layout cannot be told
struct MTy { std::string c, under; unsigned size = 0; bool typed = true; };

inline std::string MemberIdent(const std::string& n) {
    static const char* kw[] = { "enum", "struct", "class", "union", "int", "float", "void", "default", "register", "signed", "long", "short", "switch", "case", "char", "const", "typedef", "static",
        "extern", "goto", "inline", "sizeof", "volatile", "while", "for", "if", "else", "do", "break", "continue", "return", "double", "unsigned", "auto", "bool", "this", "new", "delete", "operator" };
    std::string o = Ident(n); for (auto k : kw) if (o == k) return o + "_"; if (!o.empty() && isdigit((unsigned char)o[0])) o = "m" + o; return o;
}
inline std::string StructTag(const std::string& n) { return "struct " + Ident(n); }

inline MTy MemberCType(const HkMember& m, const std::map<uint32_t, std::string>& obj, const std::map<std::string, const HkClass*>& by, std::set<std::string>& arrays) {
    auto cn = [&](uint32_t o) { auto it = obj.find(o); return it == obj.end() ? std::string() : it->second; };
    std::string c = !m.clsName.empty() ? m.clsName : cn(m.cls); MTy r;
    auto elem = [&]() -> std::string { unsigned t = m.subtype;
        if (t == 20) return c.empty() ? "void *" : StructTag(c) + " *"; if (t == 25) return c.empty() ? "void" : StructTag(c);
        static const char* sc[] = { "void", "uint8_t", "char", "int8_t", "uint8_t", "int16_t", "uint16_t", "int32_t", "uint32_t", "int64_t", "uint64_t", "float" };
        return t < 12 ? sc[t] : "void"; };
    switch (m.type) {
        case 1: case 4: r.c = "uint8_t"; r.size = 1; break; case 2: case 3: r.c = "int8_t"; r.size = 1; break; case 5: r.c = "int16_t"; r.size = 2; break; case 6: case 32: r.c = "uint16_t"; r.size = 2; break;
        case 7: r.c = "int32_t"; r.size = 4; break; case 8: r.c = "uint32_t"; r.size = 4; break; case 9: r.c = "int64_t"; r.size = 8; break; case 10: case 30: r.c = "uint64_t"; r.size = 8; break;
        case 11: r.c = "float"; r.size = 4; break; case 12: case 13: r.c = "struct hkVector4"; r.size = 16; break;
        case 14: r.c = "struct hkMatrix3"; r.size = 48; break; case 15: r.c = "struct hkMatrix3"; r.size = 48; break; case 16: r.c = "struct hkQsTransform"; r.size = 48; break;
        case 17: r.c = "struct hkMatrix4"; r.size = 64; break; case 18: r.c = "struct hkTransform"; r.size = 64; break;
        case 20: r.c = c.empty() ? "void *" : StructTag(c) + " *"; r.size = 8; r.typed = !c.empty(); break; case 21: r.c = "void *"; r.size = 8; r.typed = false; break;
        case 29: case 33: r.c = "char *"; r.size = 8; break;
        case 24: case 31: { r.size = HkTypeSize(m.subtype); r.c = r.size == 1 ? "uint8_t" : r.size == 2 ? "uint16_t" : "uint32_t"; if (r.size == 8) r.c = "uint64_t";
            r.under = r.c; if (!m.enumName.empty()) r.c = Ident(m.enumName) + (r.size == 1 ? "_e8" : r.size == 2 ? "_e16" : r.size == 8 ? "_e64" : "_e32"); break; }
        case 22: { std::string e = elem(); std::string nm = "hkArray_"; for (char ch : e) nm += isalnum((unsigned char)ch) ? ch : '_'; arrays.insert(nm + "|" + e); r.c = "struct " + nm; r.size = 16; r.typed = e != "void"; break; }
        case 26: { std::string e = elem(); std::string nm = "hkSimpleArray_"; for (char ch : e) nm += isalnum((unsigned char)ch) ? ch : '_'; arrays.insert(nm + "|" + e); r.c = "struct " + nm; r.size = 16; r.typed = e != "void"; break; }
        case 25: { auto it = by.find(c); if (it != by.end() && it->second->size) { r.c = StructTag(c); r.size = it->second->size; } else { r.size = 0; r.typed = false; } break; }
        case 28: r.c = "struct hkVariant"; r.size = 16; break; case 27: r.c = "uint8_t"; r.size = 0; r.typed = false; break;
        default: r.size = 0; r.typed = false; break; }
    return r;
}

} // namespace sdk
#include "TypesGen2.h"
