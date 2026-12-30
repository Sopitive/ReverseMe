#pragma once
// sdk/Reflect.h -- recover Havok's reflection (profile.reflect == "hkclass") from the static
// initialisers the compiler emitted for every reflected class. Two initialisers per class:
//   class      hkClass::hkClass(&classObj, "hkpWorld", &parentObj, size, ifaces, enums*, nEnums, members*, nMembers, ...)
//   typeinfo   {name, finishLoaded, cleanupLoaded, vtable} stored to a global; vtable = the value of a
//              tiny accessor (`lea rax,[vtable]; ret`) the initialiser calls
// The member table is hkClassMember[] (stride 0x28: name, class*, enum*, type, subtype, cArraySize, flags,
// offset, attrs*) and the enums hkClassEnum[] ({name, items*, nItems, attrs*, flags}; item {value, name*}).
#include "Emu.h"
#include <set>

namespace sdk {

struct HkMember { std::string name, enumName, clsName; uint32_t cls = 0; uint8_t type = 0, subtype = 0; uint16_t cArray = 0, flags = 0, offset = 0; };
struct HkEnum { std::string name; std::vector<std::pair<int32_t, std::string>> items; };
struct HkClass {
    std::string name; uint32_t obj = 0, parent = 0, size = 0, members = 0, nMembers = 0, enums = 0, nEnums = 0;   // rvas / counts
    uint32_t classFn = 0, typeFn = 0, tinfo = 0, finishFn = 0, cleanupFn = 0, vtable = 0;                         // function rvas / globals
    std::vector<HkMember> mem; std::vector<HkEnum> en; std::string parentName;
    bool hasClass = false, hasType = false;
};

inline const char* HkTypeName(unsigned t) {
    static const char* k[] = { "void", "bool", "char", "int8", "uint8", "int16", "uint16", "int32", "uint32", "int64", "uint64", "real",
        "vector4", "quaternion", "matrix3", "rotation", "qstransform", "matrix4", "transform", "zero", "pointer", "funcptr", "array",
        "inplacearray", "enum", "struct", "simplearray", "homogeneousarray", "variant", "cstring", "ulong", "flags", "half", "stringptr" };
    return t < sizeof k / sizeof *k ? k[t] : "?";
}
// byte size of one member's storage when the type alone decides it (0 = unknown / needs the class)
inline unsigned HkTypeSize(unsigned t) {
    static const unsigned s[] = { 0, 1, 1, 1, 1, 2, 2, 4, 4, 8, 8, 4, 16, 16, 48, 48, 48, 64, 64, 0, 8, 8, 16, 0, 0, 0, 16, 16, 16, 8, 8, 0, 2, 8 };
    return t < sizeof s / sizeof *s ? s[t] : 0;
}

inline std::string Cs(const Input& I, uint64_t va) { return va > I.base && va - I.base < 0xFFFFFFFFull ? I.cstr((uint32_t)(va - I.base)) : std::string(); }

// a member's enum field points at the class's hkClassEnum record: {char* name, items*, nItems, ...}
inline std::string EnumNameAt(const Input& I, uint64_t va) {
    if (va <= I.base || va - I.base > 0xFFFFFFFFull) return ""; uint64_t np = 0; if (!I.rd((uint32_t)(va - I.base), &np, 8)) return "";
    std::string n = Cs(I, np); if (!n.empty()) return n; return "";
}

inline void ReadMembers(const Input& I, HkClass& c) {
    if (!c.members || c.nMembers == 0 || c.nMembers > 600) return;
    for (uint32_t k = 0; k < c.nMembers; ++k) {
        uint8_t b[0x28]; if (!I.rd(c.members + k * 0x28, b, sizeof b)) break;
        uint64_t nm, cl, en; memcpy(&nm, b, 8); memcpy(&cl, b + 8, 8); memcpy(&en, b + 16, 8);
        HkMember m; m.name = Cs(I, nm); m.cls = cl > I.base ? (uint32_t)(cl - I.base) : 0; m.enumName = en > I.base ? EnumNameAt(I, en) : "";
        m.type = b[0x18]; m.subtype = b[0x19]; memcpy(&m.cArray, b + 0x1A, 2); memcpy(&m.flags, b + 0x1C, 2); memcpy(&m.offset, b + 0x1E, 2);
        if (m.type > 40) break;
        c.mem.push_back(m);
    }
}
inline void ReadEnums(const Input& I, HkClass& c) {
    if (!c.enums || c.nEnums == 0 || c.nEnums > 64) return;
    for (uint32_t k = 0; k < c.nEnums; ++k) {
        uint8_t b[0x28]; if (!I.rd(c.enums + k * 0x28, b, sizeof b)) break;
        uint64_t nm, it; uint32_t cnt; memcpy(&nm, b, 8); memcpy(&it, b + 8, 8); memcpy(&cnt, b + 16, 4);
        HkEnum e; e.name = Cs(I, nm); if (cnt > 512 || it < I.base) { c.en.push_back(e); continue; }
        for (uint32_t j = 0; j < cnt; ++j) { uint8_t q[16]; if (!I.rd((uint32_t)(it - I.base) + j * 16, q, 16)) break;
            int32_t val; uint64_t np; memcpy(&val, q, 4); memcpy(&np, q + 8, 8); e.items.push_back({ val, Cs(I, np) }); }
        c.en.push_back(e);
    }
}

} // namespace sdk
