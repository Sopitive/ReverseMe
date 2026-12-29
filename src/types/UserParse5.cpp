// types/UserParse5.cpp — typedefs, the parser entry point and the size/offset asserts.
#include "types/UserParse.h"

namespace types {

using ulex::T;

static bool BuiltinScalar(const std::string& n) { uint8_t z; bool f, g; return ScalarInfo(n, z, f, g); }

// typedef <spec> <declarator> [, <declarator>]... ;
bool UParser::typedefDecl() {
    UTy base; int def = -1;
    if (!typeSpec(base, def)) return false;
    for (;;) {
        std::string name; UTy ty; std::vector<uint32_t> dims; bool bf = false;
        if (!declarator(base, name, ty, dims, bf)) return false;
        if (name.empty() || bf) return fail("a typedef without a name");
        if (def >= 0 && ty.sid == def && !ty.isPtr() && dims.empty() && u.structs[def].name != name) {
            // typedef struct [tag] { ... } name;  -> the struct is called `name` (the tag stays an alias)
            UStruct& S = u.structs[def];
            if (S.anon) u.byName.erase(S.name);
            S.anon = false; S.name = name; u.byName[name] = def;
        } else if (BuiltinScalar(name)) {
            // `typedef short int16_t;` (a header defining its own stdint names): only a check
            uint8_t sz = 0; bool fl = false, sg = false; ScalarInfo(name, sz, fl, sg);
            if (ty.isPtr() || ty.sid >= 0 || !dims.empty() || ty.bsize != sz || ty.bfloat != fl) return fail("typedef '" + name + "' disagrees with the built-in " + name);
        } else if (!(ty.sid >= 0 && !ty.isPtr() && dims.empty() && u.structs[ty.sid].name == name)) {
            if (ty.sid >= 0 && !ty.isPtr() && dims.empty() && u.find(name) < 0) u.byName[name] = ty.sid;   // struct alias
            else { UTypedef td; td.name = name; td.ty = ty; td.dims = dims; u.typedefs[name] = td; }
        }
        if (accept(",")) continue;
        return expect(";");
    }
}

bool ParseUserHeader(const std::string& text, UserTypes& out, std::vector<std::string>& diags, std::string& err) {
    UParser ps(text, out, diags);
    return ps.run(err);
}

// "a.b" through named and anonymous members -> byte offset
static bool MemberOffset(const UserTypes& u, int sid, const std::string& path, uint64_t& off) {
    size_t dot = path.find('.');
    std::string head = path.substr(0, dot), rest = dot == std::string::npos ? "" : path.substr(dot + 1);
    for (auto& m : u.structs[sid].m) {
        uint64_t sub = 0;
        if (m.anon >= 0 && MemberOffset(u, m.anon, path, sub)) { off = m.off + sub; return true; }
        if (m.name != head) continue;
        if (rest.empty()) { off = m.off; return true; }
        if (!m.ty.isStructVal() || !MemberOffset(u, m.ty.sid, rest, sub)) return false;
        off = m.off + sub; return true;
    }
    return false;
}

size_t CheckUserAsserts(const UserTypes& u, std::vector<std::string>& bad) {
    size_t n = 0; char b[256];
    for (auto& a : u.asserts) {
        int s = u.find(a.type);
        auto td = u.typedefs.find(a.type);
        uint64_t got = 0; bool known = false;
        if (s < 0 && td != u.typedefs.end() && !a.offsetOf) {
            got = u.sizeOf(td->second.ty); for (auto d : td->second.dims) got *= d; known = true;
        } else if (s >= 0 && u.structs[s].defined) {
            known = a.offsetOf ? MemberOffset(u, s, a.field, got) : (got = u.structs[s].size, true);
        }
        ++n;
        if (!known) { snprintf(b, sizeof b, "line %d: %s(%s%s%s) not checked: unknown %s", a.line, a.offsetOf ? "offsetof" : "sizeof",
                               a.type.c_str(), a.offsetOf ? ", " : "", a.field.c_str(), a.offsetOf ? "member" : "type"); bad.push_back(b); continue; }
        if (got == a.value) continue;
        snprintf(b, sizeof b, "line %d: %s(%s%s%s) is 0x%llX, the assert says 0x%llX", a.line, a.offsetOf ? "offsetof" : "sizeof",
                 a.type.c_str(), a.offsetOf ? ", " : "", a.field.c_str(), (unsigned long long)got, (unsigned long long)a.value);
        bad.push_back(b);
    }
    return n;
}

} // namespace types
