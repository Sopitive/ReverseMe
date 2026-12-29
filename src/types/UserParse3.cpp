// types/UserParse3.cpp — struct/union bodies and layout of the user header.
#include "types/UserParse.h"
#include <algorithm>

namespace types {

using ulex::T;

static bool PadName(const std::string& n) {
    return n.rfind("_pad", 0) == 0 || n.rfind("__pad", 0) == 0 || n.rfind("pad_", 0) == 0 ||
           n.rfind("padding", 0) == 0 || n.rfind("_padding", 0) == 0;
}

bool UParser::addMember(int sid, UMember m, uint32_t& at, uint32_t& maxAlign, int line) {
    bool un = u.structs[sid].isUnion;
    if (m.ty.isStructVal() && !u.structs[m.ty.sid].defined)
        return fail("struct " + u.structs[m.ty.sid].name + " is used by value before its definition");
    m.elemSize = u.sizeOf(m.ty);
    uint32_t a = pack == 1 ? 1 : std::min<uint32_t>(alignOf(m.ty), pack ? (uint32_t)pack : 16u);
    maxAlign = std::max(maxAlign, a);
    m.off = un ? 0 : (at + a - 1) / a * a;
    if (!un && m.off != at && pack != 1) diag(line, "implicit alignment padding before '" + m.name + "' (not #pragma pack(1))");
    uint32_t end = m.off + m.total();
    at = un ? std::max(at, end) : end;
    if (PadName(m.name)) return true;           // explicit padding: a gap, not a member
    if (!m.name.empty())
        for (auto& o : u.structs[sid].m) if (o.name == m.name) return fail("duplicate member '" + m.name + "'");
    u.structs[sid].m.push_back(m);
    return true;
}

bool UParser::aggregate(int sid, bool isUnion) {
    expect("{");
    uint32_t at = 0, maxAlign = 1; int bitUnit = 0, bitLeft = 0; bool bitWarned = false;
    while (!accept("}")) {
        if (cur().k == T::End) return fail("unterminated struct " + u.structs[sid].name);
        if (cur().k == T::Pack) { topLevel(); continue; }
        if (accept(";")) continue;
        if (cur().k == T::Ident && (cur().s == "_Static_assert" || cur().s == "static_assert")) { ++p; assertion(true); continue; }
        int line = cur().line; UTy base; int def = -1;
        if (!typeSpec(base, def)) return false;
        if (accept(";")) {   // `struct { ... };` / `union { ... };`: an anonymous member
            if (def < 0 || !u.structs[def].anon) { diag(line, "a declaration without a member name (ignored)"); continue; }
            UMember m; m.ty = base; m.anon = def;
            if (!addMember(sid, m, at, maxAlign, line)) return false;
            bitLeft = 0; continue;
        }
        for (;;) {
            UMember m; bool bf = false; uint64_t bits = 0;
            if (!declarator(base, m.name, m.ty, m.dims, bf)) return false;
            if (bf) {   // MSVC: a run of same-sized bitfields shares one storage unit
                if (!constExpr(bits)) return false;
                int unit = (int)u.sizeOf(m.ty);
                if (!bitWarned) { diag(line, "bitfields in " + u.structs[sid].name + " are kept as unnamed storage (not printed as members)"); bitWarned = true; }
                if (unit != bitUnit || (int)bits > bitLeft) {
                    UMember st; st.ty = m.ty; st.name = "_pad_bits";   // storage unit: a gap
                    if (!addMember(sid, st, at, maxAlign, line)) return false;
                    bitUnit = unit; bitLeft = unit * 8;
                }
                bitLeft -= (int)bits;
            } else {
                bitLeft = 0;
                if (m.name.empty()) return fail("a member without a name");
                if (!addMember(sid, m, at, maxAlign, line)) return false;
            }
            if (accept(",")) continue;
            if (!expect(";")) return false;
            break;
        }
    }
    UStruct& S = u.structs[sid];
    uint32_t a = pack == 1 ? 1 : std::min<uint32_t>(maxAlign, pack ? (uint32_t)pack : 16u);
    S.size = (at + a - 1) / a * a; S.defined = true; S.isUnion = isUnion; align[sid] = a;
    if (!S.m.empty() && S.m[0].name == "base" && S.m[0].off == 0 && S.m[0].ty.isStructVal() && S.m[0].dims.empty())
        S.base = u.structs[S.m[0].ty.sid].name;
    return true;
}

} // namespace types
