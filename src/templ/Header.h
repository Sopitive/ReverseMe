#pragma once
// ---------------------------------------------------------------------------
// templ/Header.h -- the comment lines `func` prints above a template function:
//
//   // template c_static_array<T0,T1>::get with T0 = s_item, T1 = 64
//   // constructor of c_foo<int>          (also: destructor / scalar deleting destructor = `delete p`)
//   // also: A<unsigned>::f, A<long>::f   (2 more name(s) fold onto this address: identical code folded by the linker)
//
// Nothing is printed for a function without a template name or aliases, so the output of every
// non-template function is unchanged.  The lines are C comments: they never affect compilation.
// ---------------------------------------------------------------------------
#include "../Names.h"
#include "Families.h"

namespace rmtempl {

inline std::string TemplateHeader(const rmnames::Provider& P, uint32_t rva) {
    std::string out;
    auto clip = [](const std::string& s, size_t n) { return s.size() > n ? s.substr(0, n - 1) + "…" : s; };
    auto al = P.aliases.find(rva);
    if (al != P.aliases.end() && !al->second.empty()) {
        std::string l; size_t k = 0;
        for (auto& n : al->second) { if (k++ >= 6) { l += ", ..."; break; } l += (l.empty() ? "" : ", ") + Display(n); }
        out += "// also: " + clip(l, 220) + "   (" + std::to_string(al->second.size()) + " more name(s) fold onto this address)\n";
    }
    { auto si = P.srcInfo.find(rva);   // a link map named this function: which object file / library it came from
      if (si != P.srcInfo.end() && !si->second.obj.empty()) out += "// from " + si->second.obj + "\n"; }
    const rmnames::Entry* e = P.find(rva);
    if (!e || !IsTemplateish(e->name)) return out;
    Sym y; if (e->name[0] == '?') y = Demangle(e->name); else { Parser p(e->name); y = p.ParseSymbol(); }
    if (!y.ok) return out;
    Fam f = FamilyOf(y.name);
    if (!f.ok) return out;
    std::string head = f.scope.empty() ? f.tmpl : f.scope + "::" + f.tmpl;
    std::string tvars, bind;
    for (size_t i = 0; i < f.args.size(); ++i) {
        tvars += (i ? "," : "") + std::string("T") + std::to_string(i);
        bind += (i ? ", " : "") + std::string("T") + std::to_string(i) + " = " + clip(f.args[i], 48);
    }
    std::string what, concrete = head + "<";
    for (size_t i = 0; i < f.args.size(); ++i) concrete += (i ? "," : "") + clip(f.args[i], 48);
    concrete += ">";
    if (f.member == "ctor") what = "constructor of " + concrete;
    else if (f.member == "dtor") what = "destructor of " + concrete;
    else if (f.member.find("deleting dtor") != std::string::npos || f.member.find("deleting destructor") != std::string::npos)
        what = std::string(f.member.compare(0, 6, "vector") == 0 ? "vector" : "scalar") + " deleting destructor of " + concrete + "  (delete" + (f.member.compare(0, 6, "vector") == 0 ? "[]" : "") + " p)";
    else what = "template " + head + "<" + tvars + ">" + (f.member.empty() ? "" : "::" + f.member) + " with " + bind;
    if (f.args.empty()) return out;
    out += "// " + what + "\n";
    return out;
}

} // namespace rmtempl
