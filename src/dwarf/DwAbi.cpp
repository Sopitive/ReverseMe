// dwarf/DwAbi.cpp -- see DwAbi.h. From the System V x86-64 psABI, the Itanium C++ ABI and Microsoft's x64 convention.
#include "dwarf/DwAbi.h"
#include <algorithm>

namespace rmdwarf {
namespace {
enum Cls { C_None, C_Int, C_Sse, C_Mem, C_Unknown };

// The class of each 8 bytes of a value (System V); `v` has one entry per started eightbyte, at most two.
Cls Join(Cls a, Cls b) { return a == b || b == C_None ? a : a == C_None ? b : a == C_Unknown || b == C_Unknown ? C_Unknown : a == C_Mem || b == C_Mem ? C_Mem : C_Int; }

void Classify(Model& m, Ref r, uint64_t off, Cls v[2], int depth) {
    auto put = [&](uint64_t o, Cls c) { Cls& x = v[o >= 8]; x = Join(x, c); };
    Die e; Unit* u; r = m.strip(r); if (depth > 16 || !m.d.dieAt(r, e, u) || off >= 16) { v[0] = C_Unknown; return; }
    if (const Attr* s = e.get(A_signature)) { Classify(m, m.d.ref(*u, *s), off, v, depth + 1); return; }
    const uint64_t z = m.sizeOf(r);
    switch (e.tag) {
    case T_pointer: case T_reference: case T_rvalue: case T_enum: put(off, C_Int); return;
    case T_unspecified: put(off, C_Int); return;
    case T_ptrmember: put(off, C_Int); if (z == 16) put(off + 8, C_Int); return;
    case T_base: {
        const Attr* k = e.get(A_encoding); const uint64_t c = k ? k->u : 0;
        if (c == 4) { if (z == 4 || z == 8 || z == 2) put(off, C_Sse); else { const Attr* n = e.get(A_name); const std::string s = n ? m.d.str(*u, *n) : ""; put(off, s == "long double" ? C_Mem : C_Unknown); } return; }
        if (c == 3 || c > 0x10 || c == 0 || !z || z > 16) { put(off, C_Unknown); return; }
        if (off % std::min<uint64_t>(z, 8)) { v[0] = C_Mem; return; }
        put(off, C_Int); if (z == 16) put(off + 8, C_Int); return; }
    case T_array: {
        if (e.get(A_gnu_vector)) { put(off, C_Unknown); return; }
        const Attr* a = e.get(A_type); const Ref t = a ? m.d.ref(*u, *a) : kNone; const uint64_t n = m.sizeOf(t); if (!n || !z) { if (z) put(off, C_Unknown); return; }
        for (uint64_t i = 0; i < z && off + i < 16; i += n) Classify(m, t, off + i, v, depth + 1);
        return; }
    }
    TypeInfo t; if (!m.type(r, t) || t.declared) { put(off, C_Unknown); return; }
    for (auto& k : t.members) {
        if (k.dynamic) { v[0] = C_Mem; return; }
        if (k.flexible) continue;
        const uint64_t at = off + (uint64_t)k.off; if (at >= 16) { v[0] = C_Unknown; return; }
        if (k.bit) { put(at + (uint64_t)std::max(0, k.bitOff) / 8, C_Int); put(std::min<uint64_t>(15, at + (uint64_t)std::max(0, k.bitOff + k.bitSize - 1) / 8), C_Int); continue; }
        if (!k.size && k.base) continue;
        TypeInfo b; if (k.base && m.type(m.strip(k.type), b) && b.members.empty()) continue;      // an empty base takes no room
        Classify(m, k.type, at, v, depth + 1);
    }
}

enum class Pass { Value, Pointer, Unknown };
// C++: an object with its own copy or destroy code is handed over by address. Compilers say so since about 2018; before that the class has to be looked at.
Pass HowPassed(Model& m, Ref r, int depth) {
    r = m.strip(r); Die e; Unit* u; if (depth > 16 || !m.d.dieAt(r, e, u)) return Pass::Unknown;
    if (const Attr* s = e.get(A_signature)) return HowPassed(m, m.d.ref(*u, *s), depth + 1);
    if (e.tag == T_array) { const Attr* a = e.get(A_type); return a ? HowPassed(m, m.d.ref(*u, *a), depth + 1) : Pass::Unknown; }
    if (e.tag != T_struct && e.tag != T_class && e.tag != T_union) return Pass::Value;
    if (const Attr* a = e.get(A_callconv)) { if (a->u == 4) return Pass::Pointer; if (a->u == 5) return Pass::Value; }
    if (!u->cxx()) return Pass::Value;
    const Attr* n = e.get(A_name); std::string own = n ? m.d.str(*u, *n) : ""; own = own.substr(0, own.find('<')); Pass p = Pass::Value;
    m.d.children(*u, e, [&](Die& k) {
        if (k.tag == T_subprogram) { const Attr* x = k.get(A_name); const std::string s = x ? m.d.str(*u, *x) : ""; if ((!s.empty() && s[0] == '~') || (k.get(A_virtuality) && k.get(A_virtuality)->u) || (s == own && !own.empty())) p = Pass::Unknown; }
        else if (k.tag == T_inherit || (k.tag == T_member && !k.flag(A_external) && !k.flag(A_declaration))) { if (const Attr* t = k.get(A_type)) if (HowPassed(m, m.d.ref(*u, *t), depth + 1) != Pass::Value) p = Pass::Unknown; }
        return p == Pass::Value; });
    return p;
}

bool Aggregate(Model& m, Ref r) { Die e; Unit* u; return m.d.dieAt(m.strip(r), e, u) && (e.tag == T_struct || e.tag == T_class || e.tag == T_union || e.tag == T_array || e.tag == T_interface); }
}  // namespace

bool PlaceParams(Model& m, const FuncInfo& f, bool win, std::vector<rmimport::Param>& out, std::string& ret, std::string& why) {
    out.clear(); ret = m.spell(f.ret, Style::Import);
    if (f.changed) { why = "the compiler changed the parameters of this copy of the function"; return false; }
    for (const char* s : { ".isra.", ".constprop.", ".part." }) if (f.linkage.find(s) != std::string::npos) { why = "the compiler changed the parameters of this copy of the function"; return false; }
    for (const DwFile* x : { m.d.prog.get(), m.d.file.get() }) if (auto i = x->syms.find(f.lo); i != x->syms.end()) for (const char* s : { ".isra.", ".constprop.", ".part.", ".specialized." }) if (i->second.find(s) != std::string::npos) { why = "the compiler changed the parameters of this copy of the function"; return false; }
    struct Arg { std::string name, type; Cls c; int reg; };                  // reg: the register the debug data gives at the start, or -1
    std::vector<Arg> ints, flts, stack, slots;
    // a result that does not fit registers: the caller passes the address to write it to
    bool hidden = false;
    if (f.ret != kNone) {
        const uint64_t z = m.sizeOf(f.ret); const bool agg = Aggregate(m, f.ret);
        if (f.rust && (agg || z > 8 || !z)) { why = "Rust does not fix how it returns this type"; return false; }
        const Pass p = agg ? HowPassed(m, f.ret, 0) : Pass::Value; if (p == Pass::Unknown) { why = "it returns a C++ object, and the debug data does not say how"; return false; }
        if (win) { if (agg || z > 8) { if (f.method) { why = "a method that returns an object: compilers for Windows disagree on the order"; return false; } hidden = p == Pass::Pointer || (z != 1 && z != 2 && z != 4 && z != 8); } }
        else if (p == Pass::Pointer) hidden = true;
        else if (agg) { Cls v[2] = { C_None, C_None }; if (z > 16) hidden = true; else { Classify(m, f.ret, 0, v, 0); if (v[0] == C_Unknown || v[1] == C_Unknown) { why = "it returns a type whose registers are not certain"; return false; } hidden = v[0] == C_Mem || v[1] == C_Mem; } }
    }
    if (hidden) { const Arg a{ "result", ret + (ret.back() == '*' ? "*" : " *"), C_Int, -1 }; ints.push_back(a); slots.push_back(a); ret = a.type; }
    for (auto& p : f.params) {
        const uint64_t z = m.sizeOf(p.type); const bool agg = Aggregate(m, p.type); const std::string t = m.spell(p.type, Style::Import); const int reg = p.at.k == Place::Reg && !p.at.always ? p.at.reg : -1;
        if (f.rust && (agg || z > 8 || !z)) { why = "Rust does not fix how it passes one of the parameter types"; return false; }
        const Pass h = agg ? HowPassed(m, p.type, 0) : Pass::Value; if (h == Pass::Unknown) { why = "a C++ object is passed, and the debug data does not say how"; return false; }
        if (!z) { why = agg ? "an empty object is passed" : "the size of a parameter is unknown"; return false; }
        const std::string ptr = t + (t.back() == '*' ? "*" : " *");
        if (win) { const bool addr = h == Pass::Pointer || (z != 1 && z != 2 && z != 4 && z != 8); Cls v[2] = { C_None, C_None }; if (!addr && !agg) Classify(m, p.type, 0, v, 0); slots.push_back({ p.name, addr ? ptr : t, v[0] == C_Sse ? C_Sse : C_Int, addr ? -1 : reg }); continue; }
        if (h == Pass::Pointer) { ints.size() < 6 ? ints.push_back({ p.name, ptr, C_Int, -1 }) : stack.push_back({ p.name, ptr, C_Int, -1 }); continue; }
        Cls v[2] = { C_None, C_None }; if (z > 16) v[0] = C_Mem; else Classify(m, p.type, 0, v, 0);
        if (v[0] == C_Unknown || v[1] == C_Unknown || (v[0] == C_None && v[1] != C_None)) { why = "the registers of a parameter are not certain"; return false; }
        if (v[0] == C_None) { if (agg && f.cxx) continue; why = "an empty object is passed"; return false; }      // (an empty C++ object takes no register)
        const size_t ni = (v[0] == C_Int) + (v[1] == C_Int), nf = (v[0] == C_Sse) + (v[1] == C_Sse);
        if (v[0] == C_Mem || v[1] == C_Mem || ints.size() + ni > 6 || flts.size() + nf > 8) { stack.push_back({ p.name, t, C_Mem, -1 }); continue; }
        for (int k = 0; k < 2; ++k) if (v[k] != C_None) { const bool two = v[1] != C_None; (v[k] == C_Int ? ints : flts).push_back({ two ? p.name + (k ? "_8" : "_0") : p.name, two || agg ? (v[k] == C_Int ? "uint64_t" : "double") : t, v[k], two ? -1 : reg }); }
    }
    if (!win) {
        // The decompiler lists integers, then floats, then the stack, and leaves out trailing registers the code never reads. With more
        // than one kind the position of the later ones is therefore not known here.
        if ((!ints.empty()) + (!flts.empty()) + (!stack.empty()) > 1) { why = "integer, float or stack parameters are mixed, and the machine code does not show their order"; return false; }
        slots = ints; slots.insert(slots.end(), flts.begin(), flts.end()); slots.insert(slots.end(), stack.begin(), stack.end());
    }
    static const int kSysv[] = { 5, 4, 1, 2, 8, 9 }, kWin[] = { 2, 1, 8, 9 };
    for (size_t i = 0; i < slots.size(); ++i) {
        auto& a = slots[i]; const size_t n = win ? 4 : a.c == C_Sse ? 8 : 6;
        if (a.reg >= 0 && a.c != C_Mem && i < n) { const int want = a.c == C_Sse ? 17 + (int)i : (win ? kWin : kSysv)[i]; if (a.reg != want) { why = "the debug data shows a parameter in another register than its place in the list gives"; out.clear(); return false; } }
        rmimport::Param q; q.name = a.name; q.type = a.type; out.push_back(q);
    }
    return true;
}

}  // namespace rmdwarf
