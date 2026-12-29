// types/UserHeader.cpp — the user type set as a packed C header (round-trips through import).
#include "types/User.h"
#include <cstdio>
#include <functional>
#include <set>
#include <sstream>

namespace types {

namespace {
// Scalar spellings the header defines itself (MSVC x64 sizes), so it needs no system header.
const char* BasicDef(const std::string& n) {
    static const std::pair<const char*, const char*> k[] = {
        { "int8_t", "signed char" }, { "uint8_t", "unsigned char" }, { "int16_t", "short" }, { "uint16_t", "unsigned short" },
        { "int32_t", "int" }, { "uint32_t", "unsigned int" }, { "int64_t", "long long" }, { "uint64_t", "unsigned long long" },
        { "intptr_t", "long long" }, { "uintptr_t", "unsigned long long" }, { "size_t", "unsigned long long" },
        { "ptrdiff_t", "long long" }, { "ssize_t", "long long" }, { "BOOL", "int" }, { "BYTE", "unsigned char" },
        { "WORD", "unsigned short" }, { "DWORD", "unsigned long" }, { "QWORD", "unsigned long long" },
        { "_BYTE", "unsigned char" }, { "_WORD", "unsigned short" }, { "_DWORD", "unsigned int" }, { "_QWORD", "unsigned long long" },
        { "wchar_t", "unsigned short" }, { "char16_t", "unsigned short" }, { "char32_t", "unsigned int" }, { "bool", "_Bool" } };
    for (auto& [a, b] : k) if (n == a) return b;
    return nullptr;
}
std::string Hex(uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }
std::string Dims(const std::vector<uint32_t>& d) { std::string s; for (auto x : d) s += "[" + std::to_string(x) + "]"; return s; }
} // namespace

static void Body(std::ostringstream& o, const UserTypes& u, int sid, int ind);

// A struct member name that is a C/C++ keyword (PDB field literally named `register`, `class`, `new`, ...)
// would not compile; append `_` so the emitted header is valid C and C++.
static std::string SafeField(const std::string& n) {
    static const std::set<std::string> kw = {
        "auto","break","case","char","const","continue","default","do","double","else","enum","extern",
        "float","for","goto","if","inline","int","long","register","restrict","return","short","signed",
        "sizeof","static","struct","switch","typedef","union","unsigned","void","volatile","while","_Bool",
        "bool","true","false","class","new","delete","this","operator","template","namespace","public",
        "private","protected","virtual","friend","explicit","mutable","typename","using","nullptr","try",
        "catch","throw","dynamic_cast","static_cast","reinterpret_cast","const_cast","typeid","decltype",
        "and","or","not","xor","wchar_t","char16_t","char32_t","export","constexpr","noexcept","alignas","alignof" };
    return n.empty() || !kw.count(n) ? n : n + "_";
}

static void Member(std::ostringstream& o, const UserTypes& u, const UMember& m, int ind) {
    std::string pad(ind * 2, ' ');
    bool inl = m.anon >= 0 || (m.ty.isStructVal() && u.structs[m.ty.sid].anon);
    if (inl) {
        int s = m.anon >= 0 ? m.anon : m.ty.sid;
        o << pad << (u.structs[s].isUnion ? "union {\n" : "struct {\n");
        Body(o, u, s, ind + 1);
        o << pad << "}" << (m.name.empty() ? "" : " " + SafeField(m.name)) << Dims(m.dims) << ";\n";
        return;
    }
    std::string t = u.spell(m.ty);
    // a struct / union by value with its keyword (`union real_argb_color color;`): valid C and C++ alike, and in C++ a member
    // named like a type (`real_argb_color real_argb_color;`) no longer hides that type from the later members (C2327)
    if (m.ty.isStructVal() && t.find(' ') == std::string::npos) t = std::string(u.structs[m.ty.sid].isUnion ? "union " : "struct ") + t;
    o << pad << t << (t.back() == '*' ? "" : " ") << SafeField(m.name) << Dims(m.dims) << ";";
    o << " // +" << Hex(m.off) << "\n";
}

static void Body(std::ostringstream& o, const UserTypes& u, int sid, int ind) {
    const UStruct& S = u.structs[sid];
    std::string pad(ind * 2, ' ');
    uint32_t at = 0;
    for (auto& m : S.m) {
        if (!S.isUnion && m.off > at) o << pad << "uint8_t _pad_" << std::hex << std::uppercase << at << std::dec << "[" << Hex(m.off - at) << "];\n";
        Member(o, u, m, ind);
        at = S.isUnion ? std::max(at, m.total()) : m.off + m.total();
    }
    if (S.size > at) {
        if (S.isUnion) o << pad << "uint8_t _pad_0[" << Hex(S.size) << "];\n";
        else o << pad << "uint8_t _pad_" << std::hex << std::uppercase << at << std::dec << "[" << Hex(S.size - at) << "];\n";
    }
}

std::string UserHeaderText(const UserTypes& u, bool standalone, bool layoutAsserts) {
    std::ostringstream o;
    o << "// ---- user types" << (u.source.empty() ? "" : " from " + u.source) << " (`types <module> import`; origin user)\n";
    if (standalone) o << "#pragma once\n";
    std::set<std::string> basics;
    auto use = [&](const UTy& t) { if (t.sid < 0 && !t.fnptr && BasicDef(t.base)) basics.insert(t.base); };
    for (auto& S : u.structs) for (auto& m : S.m) use(m.ty);
    for (auto& [n, td] : u.typedefs) use(td.ty);
    for (auto& b : basics) o << "typedef " << BasicDef(b) << " " << b << ";\n";
    // Names the struct forward-typedefs claim. A later typedef or tag-alias with the same name is a C
    // redefinition (an anonymous enum degraded to `typedef uint32_t unnamed_tag` vs a struct `unnamed_tag`,
    // when the type namers did not separate them); the struct wins, so skip the colliding typedef.
    std::set<std::string> structNames;
    for (auto& S : u.structs) if (!S.anon) { o << "typedef " << (S.isUnion ? "union " : "struct ") << S.name << " " << S.name << ";\n"; structNames.insert(S.name); }
    std::vector<std::string> late;
    {   // scalar typedefs, a typedef before the ones spelled with it
        std::set<std::string> done;
        for (size_t round = 0; round <= u.typedefs.size(); ++round)
            for (auto& [n, td] : u.typedefs) {
                if (done.count(n) || structNames.count(n) || (u.typedefs.count(td.ty.base) && !done.count(td.ty.base) && round < u.typedefs.size())) continue;
                done.insert(n);
                if (td.ty.isStructVal()) { late.push_back(n); continue; }   // a struct by value (jmp_buf = _JBTYPE[16]) needs its definition first
                o << "typedef " << u.spell(td.ty) << (td.ty.isPtr() ? "" : " ") << n << Dims(td.dims) << ";\n";
            }
    }
    // tag aliases (typedef struct s_x alias;)
    for (auto& [n, sid] : u.byName) if (u.structs[sid].name != n && !u.typedefs.count(n) && !structNames.count(n)) o << "typedef " << u.structs[sid].name << " " << n << ";\n";
    o << "#pragma pack(push, 1)\n";
    // by-value members first (a struct must be complete before it is embedded)
    std::vector<char> done(u.structs.size(), 0);
    std::function<void(int)> emit = [&](int s) {
        if (done[s]) return;
        done[s] = 1;
        std::function<void(int)> deps = [&](int x) {
            for (auto& m : u.structs[x].m) {
                if (m.anon >= 0) deps(m.anon);
                else if (m.ty.isStructVal()) { if (u.structs[m.ty.sid].anon) deps(m.ty.sid); else emit(m.ty.sid); }
            }
        };
        deps(s);
        const UStruct& S = u.structs[s];
        if (S.anon || !S.defined) return;
        o << "\n" << (S.isUnion ? "union " : "struct ") << S.name << " {  // size " << Hex(S.size);
        if (!S.base.empty()) o << ", derived from " << S.base;
        o << "\n";
        Body(o, u, s, 1);
        o << "};\n";
    };
    for (size_t s = 0; s < u.structs.size(); ++s) emit((int)s);
    o << "#pragma pack(pop)\n";
    for (auto& n : late) { auto& td = u.typedefs.at(n); o << "typedef " << u.spell(td.ty) << " " << n << Dims(td.dims) << ";\n"; }
    o << "\n";
    // Layout size asserts verify the host compiler lays each struct out to the size the original target
    // recorded. They are only meaningful when the host ABI matches that target (same pointer width, packing).
    // The `emit` path compiles the dump to *score it*, often for a different target (Xbox 360 PPC = 4-byte
    // pointers on a 64-bit host), where every pointer-containing struct's size differs and the assert fails
    // spuriously -- so emit passes layoutAsserts=false. The standalone `types header` keeps them (default).
    if (layoutAsserts)
        for (auto& S : u.structs) if (!S.anon && S.defined)
            o << "_Static_assert(sizeof(" << (S.isUnion ? "union " : "struct ") << S.name << ") == " << Hex(S.size) << ", \"" << S.name << "\");\n";
    return o.str();
}

} // namespace types
