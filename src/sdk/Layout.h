#pragma once
// sdk/Layout.h -- print a reflected class as a C-like struct with offsets (also the extract tree's classes.h).
#include "Reflect.h"
#include <sstream>

namespace sdk {

inline std::string MemberType(const HkMember& m, const std::map<uint32_t, std::string>& objName) {
    auto cn = [&](uint32_t o) { auto it = objName.find(o); return it == objName.end() ? std::string("") : it->second; };
    std::string c = !m.clsName.empty() ? m.clsName : cn(m.cls), t = HkTypeName(m.type);
    auto sub = [&]() -> std::string { return m.subtype == 25 && !c.empty() ? c : m.subtype == 20 ? (c.empty() ? "void*" : c + "*") : HkTypeName(m.subtype); };
    if (m.type == 20) return c.empty() ? "void*" : c + "*";
    if (m.type == 25) return c.empty() ? "struct?" : c;
    if (m.type == 22) return "hkArray<" + sub() + ">";
    if (m.type == 23) return "hkInplaceArray<" + sub() + ">";
    if (m.type == 24 || m.type == 31) return std::string(m.type == 24 ? "hkEnum<" : "hkFlags<") + (m.enumName.empty() ? "?" : m.enumName) + "," + HkTypeName(m.subtype) + ">";
    if (m.type == 26) return "hkSimpleArray<" + sub() + ">";
    return t;
}

inline std::string Layout(const HkClass& c, const std::map<uint32_t, std::string>& objName) {
    std::ostringstream o; char b[160];
    snprintf(b, sizeof b, "// %s%s%s  size 0x%X  %zu member(s), %zu enum(s)", c.name.c_str(), c.parentName.empty() ? "" : " : ", c.parentName.c_str(), c.size, c.mem.size(), c.en.size());
    o << b << "\n";
    for (auto& e : c.en) { o << "enum " << c.name << "::" << (e.name.empty() ? "?" : e.name) << " {"; for (auto& it : e.items) o << " " << it.second << " = " << it.first << ","; o << " };\n"; }
    o << "struct " << c.name << " {\n";
    if (!c.parentName.empty()) o << "    /* base */ " << c.parentName << " base;\n";
    for (auto& m : c.mem) {
        snprintf(b, sizeof b, "    /* +0x%03X */ ", m.offset); o << b << MemberType(m, objName) << " " << (m.name.empty() ? "?" : m.name);
        if (m.cArray > 1) o << "[" << m.cArray << "]"; o << ";\n"; }
    o << "};\n"; return o.str();
}

inline std::map<uint32_t, std::string> ObjNames(const std::vector<HkClass>& cls) { std::map<uint32_t, std::string> m; for (auto& c : cls) if (c.obj) m[c.obj] = c.name; return m; }

} // namespace sdk
