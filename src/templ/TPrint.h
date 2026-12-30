#pragma once
// templ/TPrint.h -- the printer for the TName.h tree. Included at the end of TName.h.
//
// Full form = the tree printed back with undname spacing (no space after `,`, `>>` closes).
// PrintOpt::dropKw drops `class ` / `struct ` / `union ` / `enum ` / `typename ` words.
// Compaction (aliases, default-argument elision) is TCompact.h: it rewrites the tree, then
// this printer prints it.
#include "TName.h"

namespace rmtempl {

struct PrintOpt { bool dropKw = false; };

std::string PrintName(const Name& n, const PrintOpt& o);
std::string PrintTy(const Ty& t, const PrintOpt& o);

inline std::string PrintArg(const Arg& a, const PrintOpt& o) {
    if (a.k == Arg::Type && a.ty) return PrintTy(*a.ty, o);
    return a.text;
}
inline std::string PrintArgs(const std::vector<Arg>& v, const PrintOpt& o) {
    std::string r = "<";
    for (size_t k = 0; k < v.size(); ++k) { if (k) r += ","; r += PrintArg(v[k], o); }
    return r + ">";
}
inline std::string PrintComp(const Comp& c, const PrintOpt& o) {
    std::string r;
    switch (c.k) {
    case Comp::Special: case Comp::Number:
        if (c.inner) {
            if (c.text.empty() || c.text[0] == '(') r = "`" + PrintName(*c.inner, o) + c.text + "'";
            else r = "`" + c.text + "'" + PrintName(*c.inner, o) + "''";
        } else r = "`" + c.text + "'";
        return r;
    case Comp::Conv:
        return std::string("operator ") + (c.conv ? PrintTy(*c.conv, o) : std::string());
    default: break;
    }
    r = c.text;
    if (c.hasArgs) r += PrintArgs(c.args, o);
    if (c.hasArgs2) r += PrintArgs(c.args2, o);
    return r;
}
inline std::string PrintName(const Name& n, const PrintOpt& o) {
    std::string r = n.global ? "::" : "";
    for (size_t k = 0; k < n.comps.size(); ++k) { if (k) r += "::"; r += PrintComp(n.comps[k], o); }
    return r;
}
inline std::string PrintParams(const std::vector<Ty>& ps, bool variadic, const PrintOpt& o) {
    (void)variadic;
    std::string r = "(";
    for (size_t k = 0; k < ps.size(); ++k) { if (k) r += ","; r += PrintTy(ps[k], o); }
    return r + ")";
}
inline std::string PrintTy(const Ty& t, const PrintOpt& o) {
    std::string r;
    for (auto& w : t.pre) {
        if (o.dropKw && (w == "class" || w == "struct" || w == "union" || w == "enum" || w == "typename")) continue;
        r += w + " ";
    }
    switch (t.k) {
    case Ty::Builtin: case Ty::Raw: r += t.text; break;
    case Ty::Named: r += PrintName(t.name, o); break;
    case Ty::Func:
        r += t.ret ? PrintTy(*t.ret, o) : std::string("?");
        r += " ";
        if (!t.fdecl.empty()) r += "(" + (t.conv.empty() ? std::string() : t.conv + (IsIdChar(t.fdecl[0]) ? " " : "")) + t.fdecl + ")";
        else if (!t.conv.empty()) r += t.conv;
        else r.pop_back();
        r += PrintParams(t.params, t.variadic, o);
        if (!t.fpost.empty()) r += " " + t.fpost;
        break;
    }
    for (auto& d : t.decl) {
        if (d == "*" || d == "&" || d == "&&" || d[0] == '[') r += d;
        else if (d[0] == '(') r += " " + d;
        else if (d.size() > 2 && d.compare(d.size() - 2, 2, "::*") == 0) r += " " + d;
        else r += " " + d;
    }
    return r;
}
inline std::string PrintSym(const Sym& y, const PrintOpt& o) {
    std::string r = (o.dropKw && (y.prefix == "class" || y.prefix == "struct" || y.prefix == "union" || y.prefix == "enum")) ? std::string() : y.prefix;
    bool glue = (y.prefix == "FID_conflict:");
    auto add = [&](const std::string& s) { if (s.empty()) return; if (!r.empty() && !glue) r += " "; glue = false; r += s; };
    if (y.ret) add(PrintTy(*y.ret, o));
    add(y.conv);
    add(PrintName(y.name, o));
    if (y.hasParams) r += PrintParams(y.params, y.variadic, o);
    if (!y.post.empty()) r += " " + y.post;
    return r + y.suffix;
}

inline bool Parser::ArgsEqual(const Comp& a, const Comp& b) {
    if (a.hasArgs != b.hasArgs) return false;
    PrintOpt o; return PrintArgs(a.args, o) == PrintArgs(b.args, o);
}
inline std::string Parser::PrintNameRaw(const Name& n) { PrintOpt o; return PrintName(n, o); }

// Parse + print in one call. Returns false (and leaves `out` empty) when the name did not parse.
inline bool Canonical(const std::string& s, std::string& out, const PrintOpt& o = PrintOpt()) {
    Parser p(s); Sym y = p.ParseSymbol();
    if (!y.ok) return false;
    out = PrintSym(y, o); return true;
}

} // namespace rmtempl
