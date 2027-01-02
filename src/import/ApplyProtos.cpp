// import/ApplyProtos.cpp -- prototypes -> applied argument / return types; typed globals -> applied globals.
// The same store `types <m> set-arg|set-ret|set-global` writes (types/User.h UApplied).
#include "import/ApplyInt.h"

namespace rmimport {

namespace {
struct Tally { size_t nw = 0, over = 0, same = 0, kept = 0; };

template <class Map, class Key>
void Put(Ctx& c, Map& m, const Key& k, const std::string& v, Tally& t, const std::string& what) {
    auto it = m.find(k);
    if (it == m.end()) { m[k] = v; ++t.nw; c.appliedDirty = true; return; }
    if (it->second == v) { ++t.same; return; }
    if (c.o.force) { it->second = v; ++t.over; c.appliedDirty = true; return; }
    ++t.kept; c.r.why("protos", "kept: a type is already applied there (--force overwrites)", what + " has " + it->second + ", database says " + v);
}

// a mapped type -> a spelling UserTypes accepts, or a reason
bool Spell(Ctx& c, const std::string& type, std::string& out, std::string& why, bool structVal, types::UTy* ty) {
    Mapped m = c.mp.map(type);
    if (!m.ok) { why = "type not mappable (" + m.why + ")"; return false; }
    if (m.isVoid) { why = "void"; return false; }
    if (!m.dims.empty()) { why = "array type"; return false; }
    types::UTy t; std::string e;
    if (!c.store.t.parseType(m.spelling, t, e)) { why = "type is not in the user types (" + m.spelling + ")"; return false; }
    if (t.isStructVal() && !structVal) { why = "struct passed by value"; return false; }
    out = c.store.t.spell(t); if (ty) *ty = t;
    return true;
}
// the compilable spelling of a database type: the mapped spelling, `const` kept on a pointer to const
std::string Qual(const std::string& orig, const std::string& sp) {
    bool cst = orig.compare(0, 6, "const ") == 0 && sp.find('*') != std::string::npos;
    return cst ? "const " + sp : sp;
}
}  // namespace

void PhaseProtos(Ctx& c) {
    Report& r = c.r; Tally ar, rt, gl; size_t fnWith = 0, auto_ = 0, usercall = 0, noCode = 0, voids = 0;
    for (auto& f : c.d.funcs) {
        if (!f.hasProto) continue;
        if (!f.userProto && !c.o.allProtos) { ++auto_; continue; }
        const Sec* s = c.e.secOf(f.start);
        if (!s || !s->code) { ++noCode; r.why("protos", "function is not in code", Hex(f.start)); continue; }
        ++fnWith;
        if (!f.prototype.empty()) AddBlock(c, f.start, "protos", "proto", f.prototype);
        // a custom (__usercall) convention: arguments in the Windows x64 registers keep their positions
        // (rcx rdx r8 r9 / xmm0-3); the rest cannot be matched to an argument slot
        auto slotOf = [&](const Param& p) -> int {
            if (!f.usercall) return -1;
            static const char* k[] = { "rcx", "rdx", "r8", "r9", "xmm0", "xmm1", "xmm2", "xmm3" };
            for (int j = 0; j < 8; ++j) if (p.loc.kind == "reg" && p.loc.reg == k[j]) return j & 3;
            return -2;
        };
        if (f.usercall && !f.prototype.empty()) { ++usercall; r.why("protos", "custom calling convention (arguments outside rcx/rdx/r8/r9/xmm0-3 cannot be placed; prototype kept as a note)", Hex(f.start) + " " + f.prototype); }
        types::UProto up; up.name = f.name; up.cc = f.cc; up.variadic = f.variadic; up.noret = f.noreturn;
        bool anyText = false;
        for (size_t i = 0; i < f.params.size() && i < 64; ++i) {
            int slot = f.usercall ? slotOf(f.params[i]) : (int)i;
            std::string sp, why;
            bool ok = slot >= 0 && Spell(c, f.params[i].type, sp, why, false, nullptr);
            if (!ok) {
                if (slot >= 0) r.why("protos", "argument skipped: " + why, Hex(f.start) + " a" + std::to_string(i + 1) + " " + f.params[i].type);
                up.pname.push_back(f.params[i].name); up.ptext.push_back(f.params[i].type); up.pctext.push_back(std::string());
                continue;
            }
            Put(c, c.store.a.args, std::make_pair(f.start, slot), sp, ar, Hex(f.start) + " a" + std::to_string(slot + 1));
            up.pname.push_back(f.params[i].name); up.ptext.push_back(f.params[i].type);
            up.pctext.push_back(Qual(f.params[i].type, sp)); anyText = true;
        }
        if (!f.usercall && (anyText || !f.params.empty() || !f.ret.empty())) {
            std::string rsp, rwhy;
            up.ret = f.ret;
            if (!f.ret.empty() && Spell(c, f.ret, rsp, rwhy, false, nullptr)) up.retC = Qual(f.ret, rsp);
            else if (rwhy == "void") up.retC = "void";
            auto old = c.store.a.protos.find(f.start);
            bool same = old != c.store.a.protos.end() && old->second.name == up.name && old->second.cc == up.cc && old->second.noret == up.noret && old->second.variadic == up.variadic && old->second.ret == up.ret &&
                        old->second.retC == up.retC && old->second.pname == up.pname && old->second.ptext == up.ptext && old->second.pctext == up.pctext;
            if (!same) { c.store.a.protos[f.start] = up; c.appliedDirty = true; }
        }
        if (f.usercall) continue;
        if (f.ret.empty()) continue;
        std::string sp, why;
        if (!Spell(c, f.ret, sp, why, false, nullptr)) { if (why == "void") ++voids; else r.why("protos", "return skipped: " + why, Hex(f.start) + " " + f.ret); continue; }
        Put(c, c.store.a.rets, f.start, sp, rt, Hex(f.start) + " return");
    }
    for (auto& g : c.d.globals) {
        const Sec* s = c.e.secOf(g.rva);
        if (!s) { r.why("globals", "address outside the image", Hex(g.rva)); continue; }
        if (!g.dims.empty()) { r.why("globals", "array global (applied types are single values)", Hex(g.rva) + " " + g.type); continue; }
        Mapped m = c.mp.map(g.type);
        if (m.ok && m.fnptr) { r.why("globals", "function-pointer slot (nothing to print through it)", Hex(g.rva) + " " + g.name); continue; }
        std::string sp, why; types::UTy ty;
        if (!Spell(c, g.type, sp, why, true, &ty)) { r.why("globals", "skipped: " + why, Hex(g.rva) + " " + g.type); continue; }
        if (ty.sid >= 0 && !ty.isPtr() && !c.store.t.structs[ty.sid].defined) { r.why("globals", "struct is only forward-declared", Hex(g.rva) + " " + g.type); continue; }
        Put(c, c.store.a.globals, g.rva, sp, gl, Hex(g.rva) + " " + g.name);
    }
    r.c("protos", "functions with a user prototype") = fnWith;
    r.c("protos", "args new") = ar.nw; r.c("protos", "args overwritten") = ar.over; r.c("protos", "args unchanged") = ar.same; r.c("protos", "args kept") = ar.kept;
    r.c("protos", "returns new") = rt.nw; r.c("protos", "returns overwritten") = rt.over; r.c("protos", "returns unchanged") = rt.same; r.c("protos", "returns kept") = rt.kept;
    r.c("protos", "void returns (nothing to apply)") = voids;
    r.c("protos", "skipped: IDA/Ghidra-inferred prototypes (--all-protos)") = auto_;
    r.c("protos", "skipped: custom calling convention") = usercall;
    r.c("protos", "skipped: not in code") = noCode;
    r.c("globals", "typed globals in the database") = c.d.globals.size();
    r.c("globals", "new") = gl.nw; r.c("globals", "overwritten") = gl.over; r.c("globals", "unchanged") = gl.same; r.c("globals", "kept") = gl.kept;
}

} // namespace rmimport
