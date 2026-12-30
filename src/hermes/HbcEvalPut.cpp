// hermes/HbcEvalPut.cpp -- instruction semantics, part 3: stores and deletes, with absorption into pending literals.
#include "hermes/HbcEvalInt.h"
#include <cstring>
namespace hbc {

static bool Abs(FnCtx& c, uint32_t reg, int kind) {
    if (reg >= c.rs.size()) return false;
    RegSt& s = c.rs[reg];
    return s.has && !s.constInline && s.e.lit == kind && s.stmt >= 0 && c.st[s.stmt].alive && s.reads == 0 && c.Quiet(s.stmt);
}

static void Append(FnCtx& c, uint32_t reg, const std::string& part, const Expr& val, const std::string& extra = "") {
    RegSt& s = c.rs[reg]; s.e.parts.push_back(part); s.e.strs.insert(s.e.strs.end(), val.strs.begin(), val.strs.end());
    s.e.text = RenderLit(s.e); c.st[s.stmt].text = c.Name(reg) + " = " + s.e.text + ";"; c.st[s.stmt].strs = s.e.strs;
    for (auto& p : c.curSrc) s.src.push_back(p);
    (void)extra;
}

bool FnCtx::EvalPut(int i) {
    const Insn& in = B.ins[i]; std::string n = BaseName(in.Info().name);
    bool named = n == "PutById" || n == "TryPutById" || n == "PutNewOwnById" || n == "PutNewOwnNEById";
    if (named) {
        bool own = n[0] == 'P' && n.compare(0, 6, "PutNew") == 0; uint32_t sid = in.v[in.NumOps() - 1]; const std::string& nm = b.Str(sid);
        Expr val0 = Use(in.v[1]);
        if (own && Abs(*this, in.v[0], 1)) { Expr val = val0; Append(*this, in.v[0], (IsIdent(nm) ? nm : Quote(nm)) + ": " + val.text, val); rs[in.v[0]].e.strs.push_back(sid); st[rs[in.v[0]].stmt].strs = rs[in.v[0]].e.strs; return true; }
        Expr o = Use(in.v[0]), val = val0; std::vector<uint32_t> strs = o.strs; strs.insert(strs.end(), val.strs.begin(), val.strs.end()); strs.push_back(sid);
        std::string lhs = (o.text == "globalThis" && IsIdent(nm)) ? nm : Prop(o, nm, kNoStr).text;
        Emit(lhs + " = " + val.text + ";", strs, true); return true;
    }
    if (n == "PutOwnByIndex") {
        Expr val = Use(in.v[1]);
        if (Abs(*this, in.v[0], 2) && rs[in.v[0]].e.parts.size() == in.v[2]) { Append(*this, in.v[0], val.text, val); return true; }
        Expr o = Use(in.v[0]); Emit(Paren(o, 20) + "[" + std::to_string(in.v[2]) + "] = " + val.text + ";", val.strs, true); return true;
    }
    if (n == "PutOwnByVal") {
        Expr val = Use(in.v[1]), k = Use(in.v[2]);
        if (Abs(*this, in.v[0], 1)) { Append(*this, in.v[0], "[" + k.text + "]: " + val.text, val); return true; }
        Expr o = Use(in.v[0]); Emit(Paren(o, 20) + "[" + k.text + "] = " + val.text + ";", val.strs, true); return true;
    }
    if (n == "PutByVal") {
        Expr o = Use(in.v[0]), k = Use(in.v[1]), val = Use(in.v[2]); std::vector<uint32_t> strs = k.strs; strs.insert(strs.end(), val.strs.begin(), val.strs.end());
        Emit(Paren(o, 20) + "[" + k.text + "] = " + val.text + ";", strs, true); return true;
    }
    if (n == "DelById") { Expr o = Use(in.v[1]); Def(in.v[0], Txt("delete " + Prop(o, b.Str(in.v[2]), in.v[2]).text), false); return true; }
    if (n == "DelByVal") { Expr o = Use(in.v[1]), k = Use(in.v[2]); Def(in.v[0], Txt("delete " + Paren(o, 20) + "[" + k.text + "]"), false); return true; }
    if (n == "PutOwnGetterSetterByVal") {
        Expr o = Use(in.v[0], false), k = Use(in.v[1], false), g = Use(in.v[2], false), s = Use(in.v[3], false);
        Emit("defineAccessor(" + o.text + ", " + k.text + ", get: " + g.text + ", set: " + s.text + ");", {}, true); return true;
    }
    return false;
}

} // namespace hbc
