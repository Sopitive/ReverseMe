// hermes/HbcEvalCall.cpp -- instruction semantics, part 2: calls (callee / this / arguments, Metro require hints).
#include "hermes/HbcEvalInt.h"
#include <cstring>
namespace hbc {

void FnCtx::EvalCall(int i) {
    const Insn& in = B.ins[i]; const OpInfo& oi = in.Info(); std::string n = BaseName(oi.name);
    bool construct = !strncmp(oi.name, "Construct", 9);
    Expr callee, thisE; std::vector<Expr> args; std::vector<uint32_t> strs;
    auto frameArg = [&](uint32_t argc, uint32_t k) { return f.frameSize >= 7 + k ? Use(f.frameSize - 7 - k) : Txt("<?>"); };
    if (InlineArgs(oi) > 0) {
        callee = Use(in.v[1], true, true); thisE = Use(in.v[2]);
        for (int k = 3; k < in.NumOps(); ++k) args.push_back(Use(in.v[k]));
    } else {
        uint32_t argc;
        if (!strncmp(oi.name, "CallDirect", 10)) { argc = in.v[1]; uint32_t id = in.v[2]; std::string nm = id < b.funcs.size() ? b.Str(b.funcs[id].nameId) : ""; callee = Txt(nm.empty() ? "fn" + std::to_string(id) : nm + "#" + std::to_string(id)); }
        else if (!strncmp(oi.name, "CallBuiltin", 11)) { argc = in.v[2]; callee = Txt("builtin#" + std::to_string(in.v[1])); }
        else { argc = in.v[2]; callee = Use(in.v[1], true, true); }
        if (argc) thisE = frameArg(argc, 0);
        const uint32_t room = std::min(f.frameSize, 65536u);      // (a damaged operand claims up to 4 billion)
        for (uint32_t k = 1; k < argc; ++k) { if (k > room) { args.push_back(Txt("<" + std::to_string(argc - k) + " more, outside the frame>")); break; } args.push_back(frameArg(argc, k)); }
    }
    Expr e; e.strs = callee.strs; std::string at;
    bool req = callee.text == "require" || callee.text == "importDefault" || callee.text == "importAll" || callee.hint == "require" || callee.hint == "importDefault" || callee.hint == "importAll";
    for (size_t k = 0; k < args.size(); ++k) {
        std::string t = args[k].text; e.strs.insert(e.strs.end(), args[k].strs.begin(), args[k].strs.end());
        if (k == 0 && req && args[k].depModule >= 0) {
            char pre = callee.text == "require" || callee.hint == "require" ? 'm' : callee.hint == "importDefault" || callee.text == "importDefault" ? 'd' : 'a';
            t += " /*#" + std::to_string(args[k].depModule) + "*/"; e.hint = std::string(1, pre) + std::to_string(args[k].depModule);
        }
        at += (k ? ", " : "") + t;
    }
    if (!construct && callee.text == "HermesInternal.concat") {                       // string concatenation: show a template literal
        std::string t = "`"; std::vector<Expr> all; all.push_back(thisE); all.insert(all.end(), args.begin(), args.end());
        for (auto& x : all) {
            if (x.isStr) { for (char ch : x.raw) { if (ch == '`' || ch == '\\') t += '\\'; else if (ch == '$') t += '\\'; if (ch == '\n') t += "\\n"; else t += ch; } }
            else t += "${" + x.text + "}";
        }
        e.text = t + "`"; e.strs.insert(e.strs.end(), thisE.strs.begin(), thisE.strs.end()); Def(in.v[0], e, false); return;
    }
    if (construct) e.text = "new " + Paren(callee, 20) + "(" + at + ")";
    else if (thisE.text == "undefined" || thisE.text.empty()) e.text = Paren(callee, 20) + "(" + at + ")";
    else if (!callee.member.empty() && callee.objText == thisE.text) e.text = callee.text + "(" + at + ")";
    else e.text = Paren(callee, 20) + ".call(" + thisE.text + (at.empty() ? "" : ", " + at) + ")";
    if (!construct) e.strs.insert(e.strs.end(), thisE.strs.begin(), thisE.strs.end());
    Def(in.v[0], e, false);
}

void FnCtx::EvalJump(int i) {
    const Insn& in = B.ins[i]; std::string n = BaseName(in.Info().name); if (in.NumOps() == 1) return;
    std::vector<uint32_t> strs;
    auto mk = [&](const std::string& t, const std::string& nt) { condTaken[i] = t; condFall[i] = nt; };
    Expr a = Use(in.v[1]); strs = a.strs;
    if (n == "JmpTrue") { mk(a.text, "!" + Paren(a, 16)); condStrs[i] = strs; return; }
    if (n == "JmpFalse") { mk("!" + Paren(a, 16), a.text); condStrs[i] = strs; return; }
    if (n == "JmpUndefined") { mk(Paren(a, 11) + " === undefined", Paren(a, 11) + " !== undefined"); condStrs[i] = strs; return; }
    Expr c = Use(in.v[2]); strs.insert(strs.end(), c.strs.begin(), c.strs.end()); condStrs[i] = strs;
    bool neg = n.compare(0, 4, "JNot") == 0; std::string core = n.substr(neg ? 4 : 1);
    if (!core.empty() && core.back() == 'N') core.pop_back();
    const char* op = core == "Less" ? "<" : core == "LessEqual" ? "<=" : core == "Greater" ? ">" : core == "GreaterEqual" ? ">=" : nullptr;
    if (op) { std::string t = Paren(a, 11) + " " + op + " " + Paren(c, 12); mk(neg ? "!(" + t + ")" : t, neg ? t : "!(" + t + ")"); return; }
    bool strict = n.compare(0, 7, "JStrict") == 0, ne = n == "JNotEqual" || n == "JStrictNotEqual";
    std::string eq = Paren(a, 10) + (strict ? " === " : " == ") + Paren(c, 11), nq = Paren(a, 10) + (strict ? " !== " : " != ") + Paren(c, 11);
    mk(ne ? nq : eq, ne ? eq : nq);
}

} // namespace hbc
