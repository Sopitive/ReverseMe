#pragma once
// ---------------------------------------------------------------------------
// templ/Families.h -- template families: every instantiation of one template, grouped.
//
//   template  = scope + base name + arity          c_static_array/2        std::vector/1
//   family    = a template + one member            c_static_array<...>::get
//   instance  = one function (rva) with the template's concrete arguments
//
// Where an instance comes from (best source per function wins):
//   names  the name provider (project > store > export): the stored C++ name is parsed
//   sig    a library-signature hit (`sigs match`): the decorated MSVC name is demangled (TDecor.h)
//   rtti   a virtual function of an RTTI class whose type descriptor is a template
//          instance (`.?AV?$c_foo@...`): the function may have no name at all; the slot is the member
//
// This header is pure (no module loading): the verb and the SQL builder feed it `In` records.
// ---------------------------------------------------------------------------
#include "TDecor.h"
#include "TCompact.h"
#include <map>
#include <set>
#include <unordered_map>

namespace rmtempl {

struct In {                       // one function the caller knows something about
    uint32_t rva = 0, size = 0;
    std::string src;              // names | sig | rtti
    std::string name;             // demangled / stored spelling ("" when only decorated is known)
    std::string decorated;        // MSVC decorated name ("" when unknown)
    std::string hint;             // rtti: "vfunc[3]" (the member), class decorated name in `decorated`
    bool isData = false;          // a vtable (its size is slots*8, not code)
};

struct Fam {                      // what FamilyOf extracts from one name
    bool ok = false;
    std::string scope, tmpl, member;
    std::vector<std::string> args;
    bool member_is_tmpl = false;  // the name IS the template function (no trailing member)
    bool local = false;           // a local static / EH funclet (`foo<T>::bar'::`12'::x`, dtor$0): tied to its function, not a template member
};

namespace detail {
inline std::string J(const Name& n, size_t a, size_t b, const PrintOpt& o) {
    std::string r; for (size_t k = a; k < b; ++k) { if (k > a) r += "::"; r += PrintComp(n.comps[k], o); } return r;
}
}

inline Fam FamilyOf(const Name& n) {
    Fam f; PrintOpt o; o.dropKw = true;
    int t = -1;
    for (int k = (int)n.comps.size() - 1; k >= 0; --k) {
        const Comp& c = n.comps[k];
        if (!c.hasArgs || c.k == Comp::Special || c.k == Comp::Number) continue;
        if ((c.k == Comp::Ctor || c.k == Comp::Dtor) && !c.hasArgs2) continue;      // the class repeats its own name
        t = k; break;
    }
    if (t < 0) {                                                                       // `c_foo<T>::bar'::`12'::x : look inside a local-scope piece
        for (size_t k = 0; k < n.comps.size(); ++k) if (n.comps[k].k == Comp::Special && n.comps[k].inner) {
            Fam in = FamilyOf(*n.comps[k].inner); if (!in.ok) return f;
            std::string rest; for (size_t q = k + 1; q < n.comps.size(); ++q) if (n.comps[q].k != Comp::Number) rest += "::" + PrintComp(n.comps[q], o);
            in.local = true;
            in.member += rest; if (in.member.size() > 5 && in.member.compare(in.member.size() - 5, 5, "_PROP") == 0) in.member.resize(in.member.size() - 5);                                                        // get::x_info : a local static of member `get`
            return in;
        }
        return f;
    }
    const Comp& c = n.comps[t];
    f.ok = true; f.tmpl = c.text; f.scope = detail::J(n, 0, (size_t)t, o);
    for (auto& a : c.args) f.args.push_back(a.k == Arg::Type ? PrintArg(a, o) : a.text);
    f.member = detail::J(n, (size_t)t + 1, n.comps.size(), o);
    f.member_is_tmpl = (size_t)t + 1 == n.comps.size();
    // normalise ctor/dtor members across instantiations (they repeat the class name)
    for (size_t k = (size_t)t + 1; k < n.comps.size(); ++k) {
        if (n.comps[k].k == Comp::Ctor) f.member = "ctor";
        else if (n.comps[k].k == Comp::Dtor) f.member = "dtor";
    }
    if (f.member.size() > 5 && f.member.compare(f.member.size() - 5, 5, "_PROP") == 0) f.member.resize(f.member.size() - 5);   // GUI propagation marker
    return f;
}

struct Inst {
    uint32_t rva = 0, size = 0;
    std::string src, name, display, decorated;
    std::string scope, tmpl, member;
    std::vector<std::string> args;
    bool isData = false;
};

struct Template {
    int id = 0;
    std::string scope, name; int arity = 0;
    std::vector<size_t> inst;                       // indexes into Result::insts
    std::string qualified() const { return scope.empty() ? name : scope + "::" + name; }
};
struct Result {
    std::vector<Inst> insts;
    std::vector<Template> templates;                // sorted by n_instances desc, then name
    size_t fromNames = 0, fromSigs = 0, fromRtti = 0, unparsed = 0, noTemplate = 0;
};

// Build the instances + templates from the caller's records. One instance per (rva), best source first.
inline Result BuildFamilies(const std::vector<In>& in) {
    Result R; std::map<uint32_t, int> rank;   // names 0, sig 1, rtti 2
    std::map<std::pair<uint32_t, bool>, Inst> best;
    auto rk = [](const std::string& s) { return s == "names" ? 0 : s == "sig" ? 1 : 2; };
    for (const In& i : in) {
        Name nm; bool ok = false; std::string full = i.name;
        if (i.src == "rtti") {
            Sym y = Demangle(i.decorated);
            if (y.ok) { nm = y.name; ok = true; PrintOpt o; full = PrintName(y.name, o); }
            if (ok) { Comp m; m.k = Comp::Plain; m.text = i.hint.empty() ? (i.isData ? "`vftable'" : "vfunc") : i.hint; if (i.isData) { m.k = Comp::Special; m.text = "vftable"; } nm.comps.push_back(m); }
        } else {
            Sym y;
            if (!i.decorated.empty() && (i.decorated[0] == '?' || i.decorated.compare(0, 3, ".?A") == 0)) y = Demangle(i.decorated);
            if (!y.ok && !i.name.empty() && i.name[0] == '?') y = Demangle(i.name);        // a decorated name stored as the name
            if (!y.ok && !i.name.empty()) { Parser p(i.name); y = p.ParseSymbol(); }
            if (y.ok) { nm = y.name; ok = true; PrintOpt o; full = PrintSym(y, o); }
        }
        if (!ok) { ++R.unparsed; continue; }
        Fam f = FamilyOf(nm);
        if (!f.ok) { ++R.noTemplate; continue; }
        Inst x; x.rva = i.rva; x.size = i.size; x.src = i.src; x.name = full; x.decorated = i.decorated; x.isData = i.isData;
        x.scope = f.scope; x.tmpl = f.tmpl; x.member = f.member; x.args = f.args;
        x.display = DisplayRaw(full);
        auto key = std::make_pair(i.rva, i.isData);
        auto it = best.find(key);
        if (it == best.end() || rk(i.src) < rk(it->second.src)) best[key] = std::move(x);
    }
    for (auto& kv : best) {
        const Inst& x = kv.second;
        if (x.src == "names") ++R.fromNames; else if (x.src == "sig") ++R.fromSigs; else ++R.fromRtti;
        R.insts.push_back(x);
    }
    std::map<std::string, size_t> idx;
    for (size_t k = 0; k < R.insts.size(); ++k) {
        const Inst& x = R.insts[k];
        std::string key = x.scope + "\x1f" + x.tmpl + "\x1f" + std::to_string(x.args.size());
        auto it = idx.find(key);
        if (it == idx.end()) { Template t; t.scope = x.scope; t.name = x.tmpl; t.arity = (int)x.args.size(); idx[key] = R.templates.size(); R.templates.push_back(t); it = idx.find(key); }
        R.templates[it->second].inst.push_back(k);
    }
    std::sort(R.templates.begin(), R.templates.end(), [](const Template& a, const Template& b) {
        if (a.inst.size() != b.inst.size()) return a.inst.size() > b.inst.size();
        return a.qualified() < b.qualified() || (a.qualified() == b.qualified() && a.arity < b.arity); });
    for (size_t k = 0; k < R.templates.size(); ++k) R.templates[k].id = (int)k + 1;
    return R;
}

// "c_static_array<…2>" : the template with its arguments elided
inline std::string TemplateLabel(const Template& t) { return t.qualified() + "<" + std::string(t.arity > 0 ? "…" : "") + ">"; }

} // namespace rmtempl
