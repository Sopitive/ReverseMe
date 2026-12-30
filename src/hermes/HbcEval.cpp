// hermes/HbcEval.cpp -- instruction semantics, part 1: constants, environment, arithmetic, properties, literals, closures.
#include "hermes/HbcEvalInt.h"
#include <cmath>
#include <cstdio>
#include <cstring>
namespace hbc {

static std::string Num(double d) {
    char b[40]; if (d == std::floor(d) && std::fabs(d) < 1e15) snprintf(b, sizeof b, "%.0f", d); else snprintf(b, sizeof b, "%.17g", d); return b;
}

void FnCtx::Eval(int i) {
    const Insn& in = B.ins[i]; const OpInfo& oi = in.Info(); std::string n = BaseName(oi.name);
    { std::vector<uint32_t> rd, wr; Roles(f, in, rd, wr); for (uint32_t r : rd) ++curCount[r]; }
    if (PureDrop(in) && !B.Live(cur, in.v[0])) return;                          // dead pure definition (liveness already ignores its reads)
    auto U = [&](int k) { return Use(in.v[k]); };
    auto K = [&](const std::string& t, uint32_t sid = kNoStr) { return Def(in.v[0], Txt(t, sid), true, false, true); };   // inline-everywhere constant
    if (n == "LoadConstUndefined") return K("undefined");
    if (n == "LoadConstNull") return K("null");
    if (n == "LoadConstTrue") return K("true");
    if (n == "LoadConstFalse") return K("false");
    if (n == "LoadConstZero") return K("0");
    if (n == "LoadConstEmpty") return K("<empty>");
    if (n == "LoadConstUInt8" || n == "LoadConstInt" || n == "LoadConstDouble") {
        Expr e = Txt(n == "LoadConstUInt8" ? std::to_string(in.v[1]) : n == "LoadConstInt" ? std::to_string(in.Signed(1)) : Num(in.dbl)); e.hint = e.text;   // a number kept in a slot names the slot
        return Def(in.v[0], e, true, false, true);
    }
    if (n == "LoadConstBigInt") return K("big#" + std::to_string(in.v[1]));
    if (n == "LoadConstString") { Expr e = Txt(Quote(b.Str(in.v[1])), in.v[1]); e.isStr = true; e.raw = b.Str(in.v[1]); if (e.raw.size() <= 60) e.hint = e.text; return Def(in.v[0], e, true, false, true); }
    if (n == "LoadThisNS") return K("this");
    if (n == "GetGlobalObject") return K("globalThis");
    if (n == "GetNewTarget") return K("new.target");
    if (n == "ReifyArguments") return K("arguments");                             // writes the arguments object into its register
    if (n == "LoadParam") { Expr e = Txt(D.ParamName(fn, in.v[1])); e.hint = e.text; return Def(in.v[0], e, true, false, true); }
    if (n == "GetEnvironment") { Expr e = Txt("e" + std::to_string(in.v[1])); e.envLevel = (int)in.v[1]; return Def(in.v[0], e, true, false, true); }
    if (n == "CreateEnvironment" || n == "CreateInnerEnvironment") { Expr e = Txt("local"); e.envLevel = -2; return Def(in.v[0], e, true, false, true); }
    if (n == "CoerceThisNS" || n == "ThrowIfEmpty") { Expr e = U(1); return Def(in.v[0], e, true); }
    if (n == "SelectObject") { Expr e = U(2); return Def(in.v[0], e, true); }          // the constructed object (operand 1 is the pre-made `this`)
    if (n == "CreateThis") return K("<this>");
    if (n == "Mov" || n == "MovLong") {
        bool c = in.v[1] < rs.size() && rs[in.v[1]].has && rs[in.v[1]].constInline; Expr e = U(1); return Def(in.v[0], e, true, false, c);
    }
    if (n == "LoadFromEnvironment") {
        Expr env = U(1), e; uint32_t slot = in.v[2];
        const std::string* nm = nullptr;
        if (env.envLevel >= 0 && (size_t)env.envLevel < chain.size() && chain[env.envLevel]) { auto it = chain[env.envLevel]->find(slot); if (it != chain[env.envLevel]->end()) nm = &it->second; }
        if (nm) { e = Txt(*nm); e.hint = *nm; return Def(in.v[0], e, true, false, true); }     // a named slot (import / parameter alias) never changes
        e = Txt(Paren(env, 20) + ".v" + std::to_string(slot)); e.plain = true;
        return Def(in.v[0], e, true, true);
    }
    if (n == "StoreToEnvironment" || n == "StoreNPToEnvironment") {
        Expr env = U(0), val = U(2); std::string nm = "v" + std::to_string(in.v[1]);
        if (env.envLevel == -2) { if (!val.hint.empty()) slotsOut[in.v[1]] = val.hint; if (++slotStores[in.v[1]] > 1) slotsOut.erase(in.v[1]); }
        Emit(Paren(env, 20) + "." + nm + " = " + val.text + ";" + (env.envLevel == -2 && !val.hint.empty() ? "   // slot " + nm + " = " + val.hint : ""), val.strs, true); return;
    }
    const char* sym; int prec;
    if (BinOp(n, &sym, &prec)) {
        Expr a = U(1), c = U(2), e; e.strs = a.strs; e.strs.insert(e.strs.end(), c.strs.begin(), c.strs.end());
        e.text = Paren(a, prec) + " " + sym + " " + Paren(c, prec + 1); e.prec = prec; return Def(in.v[0], e, true);
    }
    if (n == "Negate" || n == "Not" || n == "BitNot" || n == "TypeOf" || n == "ToNumber" || n == "ToNumeric") {
        Expr a = U(1), e; e.strs = a.strs; const char* p = n == "Negate" ? "-" : n == "Not" ? "!" : n == "BitNot" ? "~" : n == "TypeOf" ? "typeof " : "+";
        e.text = p + Paren(a, 16); e.prec = 16; return Def(in.v[0], e, true);
    }
    if (n == "Inc" || n == "Dec") { Expr a = U(1), e; e.strs = a.strs; e.text = Paren(a, 13) + (n == "Inc" ? " + 1" : " - 1"); e.prec = 13; return Def(in.v[0], e, true); }
    if (n == "ToInt32") { Expr a = U(1), e; e.strs = a.strs; e.text = Paren(a, 7) + " | 0"; e.prec = 7; return Def(in.v[0], e, true); }
    if (n == "AddEmptyString") { Expr a = U(1), e; e.strs = a.strs; e.text = "\"\" + " + Paren(a, 14); e.prec = 13; return Def(in.v[0], e, true); }
    if (n == "GetById" || n == "TryGetById") {
        Expr o = U(1); uint32_t sid = in.v[in.NumOps() - 1]; const std::string& nm = b.Str(sid); Expr e;
        if (o.text == "globalThis" && IsIdent(nm)) { e = Txt(nm, sid); return Def(in.v[0], e, true, false, true); }   // a global name reads the same everywhere
        e = Prop(o, nm, sid); e.objReg = in.v[1]; e.plain = true;
        return Def(in.v[0], e, true, true);
    }
    if (n == "GetByVal") {
        Expr o = U(1), k = U(2), e; e.strs = o.strs; e.strs.insert(e.strs.end(), k.strs.begin(), k.strs.end());
        e.text = Paren(o, 20) + "[" + k.text + "]"; e.objText = Paren(o, 20); e.objReg = in.v[1]; e.plain = true;
        if (o.text == "dependencyMap" || o.hint == "dependencyMap") {
            int mi = ix.modOf.empty() ? -1 : ix.modOf[fn]; char* end = nullptr; long kk = strtol(k.text.c_str(), &end, 10);
            if (mi >= 0 && end && !*end && kk >= 0 && (size_t)kk < ix.mods[mi].deps.size()) e.depModule = ix.mods[mi].deps[kk];
        }
        return Def(in.v[0], e, true, true);
    }
    if (n == "GetArgumentsLength") return Def(in.v[0], Txt("arguments.length"), true, true);
    if (n == "GetArgumentsPropByVal") { Expr k = U(1); return Def(in.v[0], Txt("arguments[" + k.text + "]"), true, true); }
    if (n == "NewObject" || n == "NewObjectWithParent") { Expr e = Txt("{}"); e.lit = 1; if (n != "NewObject") U(1); return Def(in.v[0], e, true); }
    if (n == "NewArray") { Expr e = Txt("[]"); e.lit = 2; return Def(in.v[0], e, true); }
    if (n == "NewObjectWithBuffer") {
        Expr e; e.lit = 1;
        for (auto& kv : b.ObjLit(in.v[3], in.v[4], in.v[2])) {
            e.parts.push_back(LitKey(b, kv.first) + ": " + b.LitText(kv.second));
            if (kv.first.kind == Lit::Str) e.strs.push_back(kv.first.str);
            if (kv.second.kind == Lit::Str) e.strs.push_back(kv.second.str);
        }
        e.text = RenderLit(e); return Def(in.v[0], e, true);
    }
    if (n == "NewArrayWithBuffer") {
        Expr e; e.lit = 2;
        for (auto& l : b.ArrayLit(in.v[3], in.v[2])) { e.parts.push_back(b.LitText(l)); if (l.kind == Lit::Str) e.strs.push_back(l.str); }
        e.text = RenderLit(e); return Def(in.v[0], e, true);
    }
    if (n == "CreateClosure" || n == "CreateGeneratorClosure" || n == "CreateAsyncClosure" || n == "CreateGenerator") {
        uint32_t id = in.v[2]; std::string nm = b.Str(id < b.funcs.size() ? b.funcs[id].nameId : kNoStr);
        std::string t = (nm.empty() ? "fn" + std::to_string(id) : nm + "#" + std::to_string(id));
        if (n == "CreateAsyncClosure") t = "async " + t; else if (n != "CreateClosure") t = "function* " + t;
        Expr e = Txt(t); e.prec = 20; e.hint = t; return Def(in.v[0], e, true);
    }
    if (n == "CreateRegExp") { Expr e = Txt("/" + b.Str(in.v[1]) + "/" + b.Str(in.v[2])); e.strs = { in.v[1], in.v[2] }; return Def(in.v[0], e, true); }
    if (n == "ResumeGenerator") { Def(in.v[0], Txt("<resumed value>"), false); Def(in.v[1], Txt("<resume-is-return>"), false); return; }
    if (n == "Catch") return Def(in.v[0], Txt("<caught exception>"), false);
    if (n == "DeclareGlobalVar") { Emit("var " + b.Str(in.v[0]) + ";   // global", { in.v[0] }, false); return; }
    if (n == "Ret") { Expr a = U(0); Emit("return " + a.text + ";", a.strs, true); return; }
    if (n == "Throw") { Expr a = U(0); Emit("throw " + a.text + ";", a.strs, true); return; }
    if (n == "Debugger") { Emit("debugger;", {}, true); return; }
    if (n == "AsyncBreakCheck" || n == "ProfilePoint") return;
    if (n == "SaveGenerator") { Emit("/* await / yield: the function suspends here and resumes at L" + std::to_string(in.Target()) + " */", {}, true); return; }
    if (IsJump(oi)) return EvalJump(i);
    if (n == "SwitchImm") {
        Expr a = U(0); int32_t mn, def; auto t = SwitchTargets(b, f, in, &mn, &def); std::string s = "switch (" + a.text + ") {";
        for (size_t k = 0; k < t.size(); ++k) s += " case " + std::to_string(mn + (int)k) + ": goto L" + std::to_string(t[k]) + ";";
        Emit(s + " default: goto L" + std::to_string(def) + "; }", a.strs, true); return;
    }
    if (EvalPut(i)) return;
    if (!strncmp(oi.name, "Call", 4) || !strncmp(oi.name, "Construct", 9)) return EvalCall(i);
    // fallback: an opaque pseudo-call; every register operand is read by name, destination (if any) is written
    std::string args; std::vector<uint32_t> strs; bool w = WritesDst(oi);
    for (int k = w ? 1 : 0; k < in.NumOps(); ++k) {
        std::string a; char t = oi.types[k];
        if (t == 'R' || t == 'r') a = Use(in.v[k], false).text; else if (oi.kinds[k] == 'S') { a = Quote(b.Str(in.v[k])); strs.push_back(in.v[k]); }
        else if (t == 'a' || t == 'A') a = "L" + std::to_string(in.Target()); else if (t == 'd') a = Num(in.dbl); else a = std::to_string(t == 'i' ? in.Signed(k) : (int)in.v[k]);
        args += (args.empty() ? "" : ", ") + a;
    }
    Expr e = Txt(std::string(oi.name) + "(" + args + ")"); e.strs = strs;
    if (w) { std::vector<uint32_t> rd, wr; Roles(f, in, rd, wr); for (size_t k = 1; k < wr.size(); ++k) if (wr[k] < rs.size()) { rs[wr[k]] = RegSt(); ++ver[wr[k]]; } Def(in.v[0], e, false); }
    else Emit(e.text + ";", strs, true);
}

} // namespace hbc
