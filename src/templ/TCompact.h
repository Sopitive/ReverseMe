#pragma once
// ---------------------------------------------------------------------------
// templ/TCompact.h -- readable spellings of long template names.
//
//   std::basic_string<char,std::char_traits<char>,std::allocator<char>>::append
//        -> std::string::append
//   std::map<K,V,std::less<K>,std::allocator<std::pair<K const,V>>>
//        -> std::map<K,V>
//
// Display(name) is the one entry point: parse (TName.h), elide default template arguments of
// well-known STL templates, apply the well-known aliases, drop `class `/`struct `/`union `/`enum `,
// print.  A name that does not parse, or that has no template argument list, is returned
// unchanged (byte-identical), so non-template output never moves.
//
// Everything is a pure function of the name; results are memoised.  The mode switch lives in
// Mode(): Compact (default) or Full (`--full-names`, REVERSEME_FULL_NAMES=1).
// ---------------------------------------------------------------------------
#include "TName.h"
#include "TDecor.h"
#include <unordered_map>
#include <mutex>
#include <functional>
#include <cstdlib>

namespace rmtempl {

enum class NameMode { Compact, Full };
inline NameMode& ModeRef() {
    static NameMode m = [] { const char* e = getenv("REVERSEME_FULL_NAMES"); return (e && *e && *e != '0') ? NameMode::Full : NameMode::Compact; }();
    return m;
}
inline void SetNameMode(NameMode m) { ModeRef() = m; }
inline NameMode Mode() { return ModeRef(); }

namespace detail {

inline std::string Strip(const std::string& s) { std::string r; for (char c : s) if (c != ' ') r += c; return r; }

// canonical text of an argument for comparing against a default: no keywords, no spaces
inline std::string ArgCanon(const Arg& a) {
    PrintOpt o; o.dropKw = true; return Strip(PrintArg(a, o));
}
inline bool IsStd(const Name& n, size_t k) { return k >= 1 && n.comps[k - 1].text == "std" && !n.comps[k - 1].hasArgs && (k == 1 || n.comps[k - 2].text == "std"); }

struct CharInfo { const char* ch; const char* str; const char* wide; };

// how many TRAILING args of std::<name><args> are the defaults implied by the earlier ones
inline size_t DefaultTail(const std::string& nm, const std::vector<std::string>& a) {
    auto is = [&](size_t i, const std::string& v) { return i < a.size() && a[i] == v; };
    auto alloc = [&](const std::string& t) { return "std::allocator<" + t + ">"; };
    size_t n = a.size();
    if (nm == "vector" || nm == "deque" || nm == "list" || nm == "forward_list") {
        if (n == 2 && is(1, alloc(a[0]))) return 1;
    } else if (nm == "set" || nm == "multiset") {
        if (n == 3 && is(2, alloc(a[0]))) { return is(1, "std::less<" + a[0] + ">") ? 2 : 0; }
    } else if (nm == "map" || nm == "multimap") {
        if (n == 4 && (is(3, alloc("std::pair<" + a[0] + "const," + a[1] + ">")) || is(3, alloc("std::pair<const" + a[0] + "," + a[1] + ">")))) return is(2, "std::less<" + a[0] + ">") ? 2 : 0;
    } else if (nm == "unordered_set" || nm == "unordered_multiset") {
        if (n == 4 && is(3, alloc(a[0])) && is(2, "std::equal_to<" + a[0] + ">") && is(1, "std::hash<" + a[0] + ">")) return 3;
    } else if (nm == "unordered_map" || nm == "unordered_multimap") {
        if (n == 5 && (is(4, alloc("std::pair<" + a[0] + "const," + a[1] + ">")) || is(4, alloc("std::pair<const" + a[0] + "," + a[1] + ">")))
            && is(3, "std::equal_to<" + a[0] + ">") && is(2, "std::hash<" + a[0] + ">")) return 3;
    } else if (nm == "unique_ptr") {
        if (n == 2 && is(1, "std::default_delete<" + a[0] + ">")) return 1;
    } else if (nm == "basic_string") {
        if (n == 3 && is(2, alloc(a[0])) && is(1, "std::char_traits<" + a[0] + ">")) return 2;
        if (n == 3 && is(2, alloc(a[0]))) return 1;
    } else if (nm == "basic_string_view" || nm == "basic_ostream" || nm == "basic_istream" || nm == "basic_iostream" || nm == "basic_streambuf"
               || nm == "basic_ios" || nm == "basic_ifstream" || nm == "basic_ofstream" || nm == "basic_fstream" || nm == "basic_filebuf") {
        if (n == 2 && is(1, "std::char_traits<" + a[0] + ">")) return 1;
    } else if (nm == "basic_stringbuf" || nm == "basic_istringstream" || nm == "basic_ostringstream" || nm == "basic_stringstream") {
        if (n == 3 && is(2, alloc(a[0])) && is(1, "std::char_traits<" + a[0] + ">")) return 2;
    } else if (nm == "stack" || nm == "queue") {
        if (n == 2 && is(1, "std::deque<" + a[0] + ">")) return 1;
        if (n == 2 && is(1, "std::deque<" + a[0] + ",std::allocator<" + a[0] + ">>")) return 1;
    }
    return 0;
}

// `std::basic_string<char>` -> `std::string` (after default elision)
inline const char* Alias(const std::string& nm, const std::string& c0) {
    struct A { const char* nm; const char* c; const char* to; };
    static const A tab[] = {
        {"basic_string", "char", "string"}, {"basic_string", "wchar_t", "wstring"}, {"basic_string", "char16_t", "u16string"},
        {"basic_string", "char32_t", "u32string"}, {"basic_string", "char8_t", "u8string"},
        {"basic_string_view", "char", "string_view"}, {"basic_string_view", "wchar_t", "wstring_view"},
        {"basic_ostream", "char", "ostream"}, {"basic_ostream", "wchar_t", "wostream"}, {"basic_istream", "char", "istream"},
        {"basic_istream", "wchar_t", "wistream"}, {"basic_iostream", "char", "iostream"}, {"basic_iostream", "wchar_t", "wiostream"},
        {"basic_ostringstream", "char", "ostringstream"}, {"basic_ostringstream", "wchar_t", "wostringstream"},
        {"basic_istringstream", "char", "istringstream"}, {"basic_istringstream", "wchar_t", "wistringstream"},
        {"basic_stringstream", "char", "stringstream"}, {"basic_stringstream", "wchar_t", "wstringstream"},
        {"basic_stringbuf", "char", "stringbuf"}, {"basic_stringbuf", "wchar_t", "wstringbuf"},
        {"basic_streambuf", "char", "streambuf"}, {"basic_streambuf", "wchar_t", "wstreambuf"},
        {"basic_ios", "char", "ios"}, {"basic_ios", "wchar_t", "wios"},
        {"basic_fstream", "char", "fstream"}, {"basic_ifstream", "char", "ifstream"}, {"basic_ofstream", "char", "ofstream"},
        {"basic_filebuf", "char", "filebuf"},
    };
    for (auto& a : tab) if (nm == a.nm && c0 == a.c) return a.to;
    return nullptr;
}

struct Ctx { bool dropCtorArgs = true; };

inline void CompactTy(Ty& t);
inline void CompactName(Name& n);

inline void CompactArgs(Comp& c) {
    for (auto& a : c.args) if (a.k == Arg::Type && a.ty) CompactTy(*a.ty);
    for (auto& a : c.args2) if (a.k == Arg::Type && a.ty) CompactTy(*a.ty);
}

// std::_Vector_iterator<std::_Vector_val<std::_Simple_types<T>>>  ->  std::vector<T>::iterator
inline bool IterAlias(Ty& t) {
    struct R { const char* it; const char* val; const char* simple; const char* cont; const char* which; };
    static const R tab[] = {
        {"_Vector_iterator", "_Vector_val", "_Simple_types", "vector", "iterator"}, {"_Vector_const_iterator", "_Vector_val", "_Simple_types", "vector", "const_iterator"},
        {"_String_iterator", "_String_val", "_Simple_types", "basic_string", "iterator"}, {"_String_const_iterator", "_String_val", "_Simple_types", "basic_string", "const_iterator"},
        {"_List_iterator", "_List_val", "_List_simple_types", "list", "iterator"}, {"_List_const_iterator", "_List_val", "_List_simple_types", "list", "const_iterator"},
    };
    if (t.k != Ty::Named || t.name.comps.size() != 2 || !IsStd(t.name, 1)) return false;
    const Comp& a = t.name.comps[1];
    if (!a.hasArgs || a.args.size() != 1 || a.args[0].k != Arg::Type || !a.args[0].ty) return false;
    for (auto& r : tab) {
        if (a.text != r.it) continue;
        const Ty& v = *a.args[0].ty; if (v.k != Ty::Named || v.name.comps.size() != 2 || !IsStd(v.name, 1) || v.name.comps[1].text != r.val) return false;
        const Comp& vc = v.name.comps[1]; if (!vc.hasArgs || vc.args.size() != 1 || vc.args[0].k != Arg::Type || !vc.args[0].ty) return false;
        const Ty& s = *vc.args[0].ty; if (s.k != Ty::Named || s.name.comps.size() != 2 || !IsStd(s.name, 1) || s.name.comps[1].text != r.simple) return false;
        const Comp& sc = s.name.comps[1]; if (!sc.hasArgs || sc.args.size() != 1) return false;
        Comp cont; cont.text = r.cont; cont.hasArgs = true; cont.args.push_back(sc.args[0]);
        if (std::string(r.cont) == "basic_string") {}
        Comp w; w.text = r.which;
        Name n; n.comps.push_back(t.name.comps[0]); n.comps.push_back(cont); n.comps.push_back(w);
        t.name = n; return true;
    }
    return false;
}

inline void CompactTy(Ty& t) {
    IterAlias(t);
    if (t.k == Ty::Named) CompactName(t.name);
    if (t.k == Ty::Func) { if (t.ret) CompactTy(*t.ret); for (auto& p : t.params) CompactTy(p); }
    // keyword words go: `class std::vector` -> `std::vector` (cv words stay)
    std::vector<std::string> keep; for (auto& w : t.pre) if (w != "class" && w != "struct" && w != "union" && w != "enum" && w != "typename") keep.push_back(w);
    t.pre.swap(keep);
}

inline void CompactName(Name& n) {
    // 1. elide defaults / compact children, per component (children first needs the ORIGINAL arg text for default matching)
    for (size_t k = 0; k < n.comps.size(); ++k) {
        Comp& c = n.comps[k];
        if (c.k == Comp::Special && c.inner) { CompactName(*c.inner); continue; }
        if (c.k == Comp::Conv && c.conv) { CompactTy(*c.conv); continue; }
        if (!c.hasArgs) continue;
        if (IsStd(n, k) && !c.args.empty()) {
            std::vector<std::string> canon; bool allTypes = true;
            for (auto& a : c.args) { if (a.k == Arg::Raw) allTypes = false; canon.push_back(ArgCanon(a)); }
            if (allTypes) { size_t drop = DefaultTail(c.text, canon); if (drop && drop < c.args.size()) c.args.resize(c.args.size() - drop); else if (drop && drop == c.args.size()) {} }
        }
        CompactArgs(c);
    }
    // 2. aliases: [std, basic_string<char>] -> [std::string]
    for (size_t k = 1; k < n.comps.size(); ++k) {
        Comp& c = n.comps[k];
        if (!IsStd(n, k) || !c.hasArgs || c.args.size() != 1 || c.args[0].k != Arg::Type) continue;
        std::string c0 = ArgCanon(c.args[0]);
        if (const char* to = Alias(c.text, c0)) {
            Comp a; a.text = to; a.k = Comp::Plain;
            std::string old = c.text;
            n.comps[k] = a;
            // a constructor / destructor that repeats the class name follows: it takes the alias name too
            if (k + 1 < n.comps.size()) {
                Comp& nx = n.comps[k + 1];
                if (nx.k == Comp::Ctor && nx.text == old) { nx.text = to; nx.hasArgs = false; nx.args.clear(); nx.hasArgs2 = false; nx.args2.clear(); }
                else if (nx.k == Comp::Dtor && nx.text == "~" + old) { nx.text = std::string("~") + to; nx.hasArgs = false; nx.args.clear(); }
            }
        }
    }
    // 3. ctor/dtor repeat the class name: `Foo<T>::Foo<T>` -> `Foo<T>::Foo`
    for (size_t k = 1; k < n.comps.size(); ++k) {
        Comp& c = n.comps[k];
        if ((c.k == Comp::Ctor || c.k == Comp::Dtor) && c.hasArgs && !c.hasArgs2) { c.hasArgs = false; c.args.clear(); }
    }
}

// the special members that read better in prose: scalar/vector deleting destructors
inline bool DeletingKind(const Comp& c, bool& vec) {
    if (c.k != Comp::Special || c.inner) return false;
    if (c.text == "scalar deleting dtor" || c.text == "scalar deleting destructor") { vec = false; return true; }
    if (c.text == "vector deleting dtor" || c.text == "vector deleting destructor") { vec = true; return true; }
    return false;
}

inline bool HasTemplateArgs(const Name& n) {
    for (auto& c : n.comps) { if (c.hasArgs) return true; if (c.inner && HasTemplateArgs(*c.inner)) return true; }
    return false;
}

} // namespace detail

// The compact display of a function/class name. `name` unchanged if it has no template arguments or
// does not parse. `delPhrase`: render `X<T>::`scalar deleting dtor'` as `delete X<T>`.
// A name worth parsing for display: it has template arguments, or it is a raw decorated template name (?$...)
inline bool IsTemplateish(const std::string& n) {
    return n.find('<') != std::string::npos || (n.size() > 3 && n[0] == '?' && n.find("?$") != std::string::npos);
}

inline std::string DisplayRaw(const std::string& name, bool delPhrase = true) {
    if (!IsTemplateish(name)) return name;
    Sym y;
    if (name[0] == '?') { Decor d(name); y = d.Demangle(); }          // a decorated name stored undemangled (sig hits, imports)
    else { Parser p(name); y = p.ParseSymbol(); }
    if (!y.ok) return name;
    { bool any = detail::HasTemplateArgs(y.name);
      std::function<bool(const Ty&)> tyHas = [&](const Ty& t) -> bool {
          if (t.k == Ty::Named && detail::HasTemplateArgs(t.name)) return true;
          if (t.k == Ty::Func) { if (t.ret && tyHas(*t.ret)) return true; for (auto& q : t.params) if (tyHas(q)) return true; }
          return false; };
      if (!any && y.ret) any = tyHas(*y.ret);
      for (auto& q : y.params) if (!any && tyHas(q)) any = true;
      if (!any) return name; }
    if (y.ret && name.find(' ') == std::string::npos) return name;      // a one-word name read as `type name`: not a signature
    std::string sfx = y.suffix;
    detail::CompactName(y.name);
    if (y.ret) detail::CompactTy(*y.ret);
    for (auto& t : y.params) detail::CompactTy(t);
    PrintOpt o; o.dropKw = true;
    if (delPhrase && y.name.comps.size() >= 2 && !y.hasParams) {
        bool vec = false;
        if (detail::DeletingKind(y.name.comps.back(), vec)) {
            Name cls = y.name; cls.comps.pop_back();
            return std::string(vec ? "delete[] " : "delete ") + PrintName(cls, o) + sfx;
        }
    }
    return PrintSym(y, o);
}

inline std::string Display(const std::string& name) {
    if (Mode() == NameMode::Full || !IsTemplateish(name)) return name;
    static std::unordered_map<std::string, std::string> memo; static std::mutex mu;
    { std::lock_guard<std::mutex> g(mu); auto it = memo.find(name); if (it != memo.end()) return it->second; }
    std::string r = DisplayRaw(name);
    std::lock_guard<std::mutex> g(mu); if (memo.size() > 400000) memo.clear();
    memo[name] = r; return r;
}

} // namespace rmtempl
