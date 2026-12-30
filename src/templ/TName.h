#pragma once
// ---------------------------------------------------------------------------
// templ/TName.h -- a template-aware C++ name model: parser + printer.
//
// A symbol name becomes a tree instead of a string:
//   Name  = scope components joined by `::`, each a Comp (base name + optional template args)
//   Arg   = a type, a constant (`64`, `&g_foo`, `true`) or raw text we could not parse
//   Ty    = builtin / named / function type with cv + pointer/reference declarators
//   Sym   = [access prefix] [return type] [calling convention] Name [(params)] [quals]
//
// Three input dialects parse to the same tree:
//   * undname / llvm-undname text   `class std::vector<int,class std::allocator<int> >::push_back`
//   * the short form stored by `names import`   `std::codecvt<wchar_t,char,_Mbstatet>::`scalar deleting dtor'`
//   * IDA-sanitised names   `c_flags<enum_e_x,unsigned___int64,41,s_res>_>::`vftable'`
// (the MSVC *decorated* form is TDecor.h, which produces the same tree).
//
// The parser never throws and is bounded: depth <= kMaxDepth, work <= kMaxSteps per symbol.
// Anything it cannot read becomes a Raw argument / makes ok=false; the caller keeps the string.
// ---------------------------------------------------------------------------
#include <string>
#include <vector>
#include <memory>
#include <cstring>
#include <cctype>
#include <cstdint>
#include <algorithm>

namespace rmtempl {

struct Ty; struct Name;
struct Arg {
    enum K { Raw, Type, Value } k = Raw;
    std::shared_ptr<Ty> ty;      // Type
    std::string text;            // Value / Raw
};
struct Comp {
    enum K { Plain, Ctor, Dtor, Op, Conv, Special, Lambda, AnonNs, Number } k = Plain;
    std::string text;            // `push_back`, `operator==`, `~foo`, `vftable`, `<lambda_1>`
    bool hasArgs = false;
    std::vector<Arg> args;
    bool hasArgs2 = false;       // a template constructor: `pair<A,B><X,Y>` (the class args, then its own)
    std::vector<Arg> args2;
    std::shared_ptr<Name> inner; // Special with a payload: `dynamic initializer for 'X''
    std::shared_ptr<Ty> conv;    // Conv: `operator int`
};
struct Name { std::vector<Comp> comps; bool global = false; };
struct Ty {
    enum K { Raw, Builtin, Named, Func } k = Raw;
    std::vector<std::string> pre;    // leading words, in source order: const volatile class struct enum union typename
    std::string text;                // Builtin words / Raw text
    Name name;                       // Named
    std::shared_ptr<Ty> ret;         // Func
    std::string conv;                // Func: __cdecl ...
    std::string fdecl;               // Func: "*" "&" "Foo::*" or "" inside `(conv decl)`
    std::vector<Ty> params;
    bool variadic = false;
    std::string fpost;               // Func: trailing const / noexcept
    std::vector<std::string> decl;   // suffix declarators in order: "*" "&" "&&" "const" "volatile" "[4]" "__ptr64"
};
struct Sym {
    bool ok = false;
    std::string prefix;              // `public: static virtual`
    std::shared_ptr<Ty> ret;
    std::string conv;
    Name name;
    bool hasParams = false;
    std::vector<Ty> params;
    bool variadic = false;
    std::string post;                // `const`, `&&`, `__ptr64` ...
    std::string suffix;              // `_PROP` / `?` markers that followed the name
    int soft = 0;                    // Raw arguments the parser had to fall back to
    size_t consumed = 0;
};

inline bool IsIdStart(char c) { return isalpha((unsigned char)c) || c == '_' || c == '$' || (unsigned char)c >= 0x80; }
inline bool IsIdChar(char c) { return isalnum((unsigned char)c) || c == '_' || c == '$' || (unsigned char)c >= 0x80; }

inline bool IsCallConv(const std::string& w) {
    return w == "__cdecl" || w == "__stdcall" || w == "__fastcall" || w == "__thiscall" || w == "__vectorcall" || w == "__clrcall" || w == "__eabi";
}
inline bool IsBuiltinWord(const std::string& w) {
    static const char* k[] = { "unsigned", "signed", "char", "short", "int", "long", "float", "double", "void", "bool", "wchar_t",
        "char8_t", "char16_t", "char32_t", "__int8", "__int16", "__int32", "__int64", "__int128", "auto", "decltype(nullptr)", "__m128", "__m128i", "__m128d",
        "__m256", "__m256i", "__m256d", "nullptr_t" };
    for (const char* s : k) if (w == s) return true;
    return false;
}

class Parser {
public:
    static const int kMaxDepth = 48;
    static const int kMaxSteps = 200000;
    // A trailing `?` is the name provider's guess mark, not part of the name.
    explicit Parser(const std::string& s) : s_(Trim(s, suffix_)) {}
    // `..>_PROP` is the GUI's name-propagation marker: kept apart from the name, printed back after it
    static std::string Trim(std::string s, std::string& suf) {
        if (!s.empty() && s.back() == '?') { suf = "?"; s.pop_back(); }
        for (size_t q; (q = s.find("%2C")) != std::string::npos; ) s.replace(q, 3, ",");        // sig names URL-encode the comma: _Deallocate<16%2C0>
        if (s.find_first_of("<(: `") == std::string::npos && !s.empty() && s[0] != '?') {          // C linker decoration: name@8 (stdcall), name@@32 (vectorcall)
            size_t k = s.size(); while (k && isdigit((unsigned char)s[k - 1])) --k;
            if (k < s.size() && k > 1 && s[k - 1] == '@') { size_t j = k - 1; while (j > 0 && s[j - 1] == '@') --j; if (j > 0 && IsIdChar(s[j - 1])) { suf = s.substr(j) + suf; s.resize(j); } }
        }
        if (s.size() > 6 && s.compare(s.size() - 5, 5, "_PROP") == 0 && (s[s.size() - 6] == '>' || s[s.size() - 6] == ')')) { suf = "_PROP" + suf; s.resize(s.size() - 5); }
        return s;
    }

    // Parse a whole symbol. ok only when the entire string was consumed.
    Sym ParseSymbol() { Sym y = ParseImpl(); y.suffix = suffix_; return y; }

private:
    Sym ParseImpl() {
        Sym y;
        skip();
        if (i_ >= s_.size()) return y;
        std::string fid;
        if (s_.compare(i_, 13, "FID_conflict:") == 0) { fid = "FID_conflict:"; i_ += 13; }
        size_t start = i_;
        std::string kw;
        { std::string w0 = peekWord(); if (w0 == "class" || w0 == "struct" || w0 == "union" || w0 == "enum") { size_t k = i_ + w0.size(); if (k < s_.size() && s_[k] == ' ') { kw = w0; i_ = k; skip(); } } }
        // 1. a bare (possibly specialised) name, optional params: the stored short form / IDA names
        Name n = parseName();
        if (!bad_ && n.comps.size()) {
            skip();
            if (i_ >= s_.size() || s_[i_] == '(') {
                y.name = n; y.prefix = kw.empty() ? fid : kw;
                if (i_ < s_.size()) parseParams(y.params, y.variadic, y.hasParams);
                parsePost(y.post); skip();
                if (!bad_ && i_ >= s_.size()) { y.ok = true; y.consumed = i_; y.soft = soft_; return y; }
            }
        }
        if (!kw.empty()) { i_ = start; kw.clear(); }
        // 2. the full undname form: [access] [static|virtual] [ret] [conv] name(params) quals
        i_ = start; bad_ = false; steps_ = 0; depth_ = 0; soft_ = 0;
        y = Sym(); y.prefix = fid;
        for (;;) {
            size_t save = i_; std::string w = peekWord();
            if (w == "public:" || w == "private:" || w == "protected:" || w == "static" || w == "virtual" || w == "extern" || w == "thunk:") {
                if (w == "extern") { y.prefix += (y.prefix.empty() ? "" : " ") + std::string("extern"); i_ += 6; skip(); if (i_ < s_.size() && s_[i_] == '"') { size_t e = s_.find('"', i_ + 1); if (e == std::string::npos) { bad_ = true; break; } y.prefix += " " + s_.substr(i_, e + 1 - i_); i_ = e + 1; skip(); } continue; }
                y.prefix += (y.prefix.empty() ? "" : " ") + w; i_ += w.size(); skip(); continue;
            }
            i_ = save; break;
        }
        std::string w = peekWord();
        if (!IsCallConv(w)) {
            // return type (absent for ctors/dtors, which print `__cdecl` right away)
            auto t = std::make_shared<Ty>(*parseType(false));
            y.ret = t; skip(); w = peekWord();
        }
        if (IsCallConv(w)) { y.conv = w; i_ += w.size(); skip(); }
        y.name = parseName(); skip();
        if (i_ < s_.size() && s_[i_] == '(') parseParams(y.params, y.variadic, y.hasParams);
        parsePost(y.post); skip();
        y.ok = !bad_ && i_ >= s_.size() && !y.name.comps.empty();
        y.consumed = i_; y.soft = soft_;
        return y;
    }

private:
    std::string suffix_;
    std::string s_;
    size_t i_ = 0;
    int depth_ = 0, steps_ = 0, soft_ = 0, argDepth_ = 0;
    bool bad_ = false;

    char ch0() const { return i_ < s_.size() ? s_[i_] : '\0'; }
    bool tick() { if (++steps_ > kMaxSteps) bad_ = true; return !bad_; }
    void skip() { while (i_ < s_.size() && (s_[i_] == ' ' || s_[i_] == '\t')) ++i_; }
    bool at(const char* t) const { size_t n = strlen(t); return s_.compare(i_, n, t) == 0; }
    std::string peekWord() const {
        size_t j = i_;
        if (j < s_.size() && IsIdStart(s_[j])) { while (j < s_.size() && IsIdChar(s_[j])) ++j; if (j < s_.size() && s_[j] == ':' && (j + 1 >= s_.size() || s_[j + 1] != ':')) ++j; }
        return s_.substr(i_, j - i_);
    }

    void parsePost(std::string& post) {
        for (;;) {
            skip(); std::string w = peekWord();
            if (w == "const" || w == "volatile" || w == "noexcept" || w == "__ptr64" || w == "__ptr32" || w == "__restrict" || w == "throw") {
                i_ += w.size(); post += (post.empty() ? "" : " ") + w;
                if (w == "throw" && i_ < s_.size() && s_[i_] == '(') { size_t e = s_.find(')', i_); if (e == std::string::npos) { bad_ = true; return; } post += s_.substr(i_, e + 1 - i_); i_ = e + 1; }
                continue;
            }
            if (at("&&")) { post += (post.empty() ? "" : " ") + std::string("&&"); i_ += 2; continue; }
            if (at("&")) { post += (post.empty() ? "" : " ") + std::string("&"); i_ += 1; continue; }
            break;
        }
    }

    // ---- names ---------------------------------------------------------------
    Name parseName() {
        Name n; if (!tick() || ++depth_ > kMaxDepth) { bad_ = true; --depth_; return n; }
        skip(); if (at("::")) { n.global = true; i_ += 2; }
        for (;;) {
            if (!tick()) break;
            Comp c = parseComp(); if (bad_) break;
            n.comps.push_back(std::move(c));
            if (at("::")) { i_ += 2; continue; }
            break;
        }
        --depth_;
        classify(n);
        return n;
    }

    static bool ArgsEqual(const Comp& a, const Comp& b);
    static void classify(Name& n) {
        for (size_t k = 0; k < n.comps.size(); ++k) {
            Comp& c = n.comps[k];
            if (c.k != Comp::Plain) continue;
            if (c.text.size() > 1 && c.text[0] == '~') c.k = Comp::Dtor;
            else if (k > 0 && n.comps[k - 1].text == c.text && n.comps[k - 1].k != Comp::Special && ArgsEqual(n.comps[k - 1], c)) c.k = Comp::Ctor;
        }
    }

    Comp parseComp() {
        Comp c; skip();
        if (i_ >= s_.size()) { bad_ = true; return c; }
        char ch = s_[i_];
        if (ch == '`') return parseQuoted();
        if (ch == '<') {                                  // <lambda_1>, <unnamed-tag>, <unnamed-type-x>
            size_t j = i_, d = 0;
            for (; j < s_.size(); ++j) { if (s_[j] == '<') ++d; else if (s_[j] == '>') { if (--d == 0) { ++j; break; } } }
            if (d != 0) { bad_ = true; return c; }
            c.text = s_.substr(i_, j - i_); c.k = Comp::Lambda; i_ = j; return c;
        }
        bool tilde = false;
        if (ch == '~') { tilde = true; ++i_; }
        size_t j = i_;
        if (j < s_.size() && s_[j] == '?') ++j;           // ?A0x1234 (anonymous namespace display form)
        if (j >= s_.size() || !(IsIdStart(s_[j]) || (j > i_ && isalnum((unsigned char)s_[j])))) { bad_ = true; return c; }
        while (j < s_.size() && IsIdChar(s_[j])) ++j;
        std::string id = s_.substr(i_, j - i_);
        if (id.size() >= 3 && id[0] == '?' && id[1] == 'A') c.k = Comp::AnonNs;
        i_ = j;
        if (id == "operator") return parseOperator(c);
        c.text = (tilde ? "~" : "") + id;
        if (i_ < s_.size() && s_[i_] == '<') {
            parseArgs(c);
            if (!bad_ && i_ < s_.size() && s_[i_] == '<') {            // template constructor: a second list
                Comp t2; parseArgs(t2); c.hasArgs2 = true; c.args2 = std::move(t2.args);
            }
        }
        return c;
    }

    Comp parseOperator(Comp c) {
        static const char* ops[] = { "new[]", "delete[]", "new", "delete", "<=>", "->*", "<<=", ">>=", "()", "[]", "->", "++", "--", "<<", ">>", "<=", ">=",
            "==", "!=", "&&", "||", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "+", "-", "*", "/", "%", "^", "&", "|", "~", "!", "=", "<", ">", "," };
        size_t save = i_; skip();
        if (s_.compare(i_, 2, "\"\"") == 0) {                          // user-defined literal: operator "" _x
            i_ += 2; skip(); size_t j = i_; while (j < s_.size() && IsIdChar(s_[j])) ++j;
            c.k = Comp::Op; c.text = "operator \"\" " + s_.substr(i_, j - i_); i_ = j; return c;
        }
        // `operator new` / `operator delete` need the space; the symbol forms have none
        for (const char* o : ops) {
            size_t n = strlen(o);
            if (s_.compare(i_, n, o) == 0) {
                if (isalpha((unsigned char)o[0]) && i_ + n < s_.size() && IsIdChar(s_[i_ + n])) continue;
                c.k = Comp::Op; c.text = std::string("operator") + (isalpha((unsigned char)o[0]) ? " " : "") + o; i_ += n;
                size_t s2 = i_; skip();
                if (i_ < s_.size() && s_[i_] == '<' && (strcmp(o, "<") == 0 || strcmp(o, "<<") == 0 || strcmp(o, "<=") == 0 || strcmp(o, "<=>") == 0 || strcmp(o, "()") == 0 || strcmp(o, "new") == 0 || strcmp(o, ">") == 0 || true)) {
                    // `operator< <int>` / `operator()<int>` carry arguments; `operator<` alone does not
                    if (i_ != s2 || (strcmp(o, "<") != 0 && strcmp(o, "<<") != 0 && strcmp(o, "<=") != 0)) parseArgs(c);
                    else i_ = s2;
                } else i_ = s2;
                return c;
            }
        }
        // conversion operator: `operator <type>`
        i_ = save; skip();
        if (i_ < s_.size() && (IsIdStart(s_[i_]) || s_[i_] == '`')) {
            auto t = parseType(false); if (bad_) return c;
            c.k = Comp::Conv; c.conv = t; c.text = "operator";
            return c;
        }
        bad_ = true; return c;
    }

    // `keyword'  `dynamic initializer for 'X''  `Name'  `12'
    Comp parseQuoted() {
        Comp c; c.k = Comp::Special; ++i_;                // `
        size_t j = i_;
        while (j < s_.size() && (isalnum((unsigned char)s_[j]) || s_[j] == ' ' || s_[j] == '_' || s_[j] == '-')) ++j;
        if (j < s_.size() && s_[j] == '\'') {
            std::string w = s_.substr(i_, j - i_);
            bool forIt = w.size() > 5 && w.compare(w.size() - 5, 5, " for ") == 0;
            if (forIt) {                                   // payload: `dynamic initializer for 'NAME''
                c.text = w; i_ = j + 1;
                auto in = std::make_shared<Name>(parseName());
                if (bad_) return c;
                skip(); if (i_ < s_.size() && s_[i_] == '\'') ++i_; else { bad_ = true; return c; }
                if (i_ < s_.size() && s_[i_] == '\'') ++i_; else { bad_ = true; return c; }
                c.inner = in; return c;
            }
            c.text = w; i_ = j + 1;
            bool num = !w.empty(); for (char ch : w) if (!isdigit((unsigned char)ch)) num = false;
            if (num) c.k = Comp::Number;
            return c;
        }
        // `scope::name' : a nested name
        auto in = std::make_shared<Name>(parseName()); if (bad_) return c;
        skip();
        // `anonymous namespace'-like keywords with spaces are caught above; here: Name then '
        if (i_ < s_.size() && s_[i_] == '(') {             // `lambda_x'(args) / local with params: keep raw to the quote
            int d = 0; size_t k = i_;
            for (; k < s_.size(); ++k) { if (s_[k] == '(') ++d; else if (s_[k] == ')') { if (--d == 0) { ++k; break; } } }
            if (d != 0) { bad_ = true; return c; }
            c.text = s_.substr(i_, k - i_); i_ = k;
        }
        if (i_ < s_.size() && s_[i_] == '\'') ++i_; else { bad_ = true; return c; }
        c.inner = in; return c;
    }

    void parseArgs(Comp& c) {
        // at '<'
        if (!tick() || ++depth_ > kMaxDepth) { bad_ = true; --depth_; return; }
        ++i_; c.hasArgs = true; ++argDepth_;
        for (;;) {
            skip();
            if (i_ >= s_.size()) { bad_ = true; break; }
            if (s_[i_] == '>') { ++i_; break; }
            Arg a = parseArg(); if (bad_) break;
            c.args.push_back(std::move(a));
            skip();
            if (i_ < s_.size() && s_[i_] == '_' && i_ + 1 < s_.size() && (s_[i_ + 1] == '>' || s_[i_ + 1] == ',') && argEndedWithClose_) ++i_;   // IDA `>_>`
            skip();
            if (i_ < s_.size() && s_[i_] == ',') { ++i_; continue; }
            if (i_ < s_.size() && s_[i_] == '>') { ++i_; break; }
            bad_ = true; break;
        }
        --depth_; --argDepth_;
    }
    bool argEndedWithClose_ = false;

    Arg parseArg() {
        Arg a; skip(); size_t start = i_;
        if (!tick()) { bad_ = true; return a; }
        char ch = i_ < s_.size() ? s_[i_] : 0;
        bool numeric = isdigit((unsigned char)ch) || (ch == '-' && i_ + 1 < s_.size() && isdigit((unsigned char)s_[i_ + 1]));
        std::string w = peekWord();
        if (numeric || w == "true" || w == "false") { a.k = Arg::Value; a.text = scanValue(); argEndedWithClose_ = false; return a; }
        if (ch == '{') { a.k = Arg::Value; a.text = scanBalanced('{', '}'); argEndedWithClose_ = false; return a; }
        if (ch == '&' && !(i_ + 1 < s_.size() && s_[i_ + 1] == '&')) {
            ++i_; skip(); Name n = parseName();
            if (bad_) return a;
            a.k = Arg::Value; a.text = "&" + PrintNameRaw(n);
            if (i_ < s_.size() && s_[i_] == '(') { a.text += scanBalanced('(', ')'); }
            argEndedWithClose_ = false; return a;
        }
        size_t save = i_; int ssoft = soft_;
        auto t = parseType(true);
        skip();
        if (!bad_ && i_ < s_.size() && (s_[i_] == ',' || s_[i_] == '>' || (s_[i_] == '_' && i_ + 1 < s_.size() && (s_[i_ + 1] == '>' || s_[i_ + 1] == ',')))) {
            a.k = Arg::Type; a.ty = t;
            argEndedWithClose_ = i_ > 0 && (s_[i_ - 1] == '>' || (s_[i_ - 1] == ' ' && i_ > 1 && s_[i_ - 2] == '>'));
            return a;
        }
        // fall back: raw text to the next top-level , or >
        bad_ = false; i_ = save; soft_ = ssoft + 1;
        int d = 0; size_t j = i_;
        for (; j < s_.size(); ++j) {
            char c = s_[j];
            if (c == '<' || c == '(' || c == '[' || c == '{') ++d;
            else if (c == ')' || c == ']' || c == '}') --d;
            else if (c == '>') { if (d == 0) break; --d; }
            else if (c == ',' && d == 0) break;
        }
        if (j == start) { bad_ = true; return a; }
        a.k = Arg::Raw; a.text = s_.substr(start, j - start); i_ = j; argEndedWithClose_ = false;
        return a;
    }

    std::string scanValue() {
        size_t j = i_;
        while (j < s_.size() && (isalnum((unsigned char)s_[j]) || s_[j] == '.' || s_[j] == '-' || s_[j] == '+' || s_[j] == '\'' || s_[j] == '_')) ++j;
        std::string v = s_.substr(i_, j - i_); i_ = j; return v;
    }
    std::string scanBalanced(char o, char c) {
        size_t j = i_; int d = 0;
        for (; j < s_.size(); ++j) { if (s_[j] == o) ++d; else if (s_[j] == c) { if (--d == 0) { ++j; break; } } }
        if (d != 0) { bad_ = true; return std::string(); }
        std::string v = s_.substr(i_, j - i_); i_ = j; return v;
    }
    static std::string PrintNameRaw(const Name& n);

    // ---- types ---------------------------------------------------------------
    std::shared_ptr<Ty> parseType(bool inArg) {
        auto t = std::make_shared<Ty>();
        if (!tick() || ++depth_ > kMaxDepth) { bad_ = true; --depth_; return t; }
        // leading words
        std::string builtin;
        for (;;) {
            skip();
            if (i_ >= s_.size()) break;
            std::string w = peekWord();
            if (argDepth_ > 0) {                      // IDA-sanitised: `struct_Foo`, `unsigned_char`, `unsigned___int64`
                size_t cut = IdaJoin(w);
                if (cut) {
                    std::string kwd = w.substr(0, cut - 1);
                    if (kwd == "const" || kwd == "volatile" || kwd == "class" || kwd == "struct" || kwd == "enum" || kwd == "union" || kwd == "typename") {
                        if (builtin.empty()) { t->pre.push_back(kwd); i_ += cut; continue; }
                    } else { builtin += (builtin.empty() ? "" : " ") + kwd; i_ += cut; continue; }
                }
            }
            if (argDepth_ > 0 && w.size() > 1 && w.back() == '_' && IsBuiltinWord(w.substr(0, w.size() - 1))) { builtin += (builtin.empty() ? "" : " ") + w.substr(0, w.size() - 1); i_ += w.size(); continue; }
            if (w == "const" || w == "volatile" || w == "class" || w == "struct" || w == "enum" || w == "union" || w == "typename") {
                if (!builtin.empty()) break;
                t->pre.push_back(w); i_ += w.size(); continue;
            }
            if (IsBuiltinWord(w) && !(w == "decltype(nullptr)")) { builtin += (builtin.empty() ? "" : " ") + w; i_ += w.size(); continue; }
            break;
        }
        if (!builtin.empty()) { t->k = Ty::Builtin; t->text = builtin; }
        else {
            skip();
            if (at("decltype(nullptr)")) { t->k = Ty::Builtin; t->text = "decltype(nullptr)"; i_ += 17; }
            else if (at("...")) { t->k = Ty::Builtin; t->text = "..."; i_ += 3; }
            else {
                size_t st = i_;
                t->name = parseName();
                if (bad_ || t->name.comps.empty()) { bad_ = true; --depth_; return t; }
                t->k = Ty::Named;
                if (i_ == st) bad_ = true;
            }
        }
        parseDecl(*t, inArg);
        --depth_;
        return t;
    }

    // `w` is an identifier like `struct_Foo` / `unsigned_char` / `unsigned___int64` / `long_long`. Returns the
    // number of characters to consume (keyword + its `_`), or 0 when `w` is just an identifier.
    static size_t IdaJoin(const std::string& w) {
        static const char* kw[] = { "class", "struct", "union", "enum", "const", "volatile", "typename", "unsigned", "signed" };
        static const char* bw[] = { "long", "short", "int", "char", "double", "float" };
        for (const char* k : kw) { size_t n = strlen(k); if (w.size() > n + 1 && w.compare(0, n, k) == 0 && w[n] == '_' && (IsIdStart(w[n + 1]))) return n + 1; }
        for (const char* k : bw) {
            size_t n = strlen(k);
            if (w.size() > n + 1 && w.compare(0, n, k) == 0 && w[n] == '_') {
                std::string rest = w.substr(n + 1);
                if (rest.compare(0, 2, "__") == 0 || rest == "long" || rest == "int" || rest == "char" || rest == "double" || rest.compare(0, 5, "long_") == 0) return n + 1;
            }
        }
        return 0;
    }

    void parseDecl(Ty& t, bool inArg) {
        for (;;) {
            if (!tick()) return;
            size_t save = i_; skip();
            if (i_ >= s_.size()) { i_ = save; return; }
            std::string w = peekWord();
            if (w == "const" || w == "volatile" || w == "__ptr64" || w == "__ptr32" || w == "__restrict" || w == "__unaligned") { t.decl.push_back(w); i_ += w.size(); continue; }
            if (argDepth_ > 0 && !w.empty() && w[0] == '_') {            // IDA: `_const_*`, `___ptr64`, `___restrict`
                std::string core = w; size_t lead = 0;
                while (lead < 3 && lead < core.size() && core[lead] == '_') ++lead;
                std::string body = w.substr(lead); while (!body.empty() && body.back() == '_') body.pop_back();
                std::string word = (lead == 3 && (body == "ptr64" || body == "ptr32" || body == "restrict")) ? "__" + body
                                 : (lead == 1 && (body == "const" || body == "volatile")) ? body : std::string();
                if (!word.empty()) { t.decl.push_back(word); i_ += w.size(); continue; }
            }
            if (argDepth_ > 0 && ch0() == '_' && i_ + 1 < s_.size() && s_[i_ + 1] == '[') { ++i_; continue; }   // IDA `char_[28]`
            if (IsCallConv(w)) {
                size_t k = i_ + w.size(); while (k < s_.size() && s_[k] == ' ') ++k;
                if (k < s_.size() && s_[k] == '(') { i_ = k; parseFuncTail(t, w, "", inArg); continue; }
                i_ = save; return;
            }
            char ch = s_[i_];
            if (ch == '*') { t.decl.push_back("*"); ++i_; continue; }
            if (ch == '&') { if (i_ + 1 < s_.size() && s_[i_ + 1] == '&') { t.decl.push_back("&&"); i_ += 2; } else { t.decl.push_back("&"); ++i_; } continue; }
            if (ch == '[') { std::string d = scanBalanced('[', ']'); if (bad_) return; t.decl.push_back(d); continue; }
            if (ch == '(') {
                // `(conv decl)(params)` function pointer / member pointer, or a bare `(params)` function type
                size_t j = i_ + 1; while (j < s_.size() && s_[j] == ' ') ++j;
                size_t j0 = j; std::string cw; if (j < s_.size() && IsIdStart(s_[j])) { size_t e = j; while (e < s_.size() && IsIdChar(s_[e])) ++e; cw = s_.substr(j, e - j); }
                if (IsCallConv(cw)) { j += cw.size(); while (j < s_.size() && s_[j] == ' ') ++j; }
                else { cw.clear(); j = j0; }
                // pointer-ish declarator inside the parens: [Class::]*  &  *const ...
                size_t k = j; std::string decl;
                while (k < s_.size() && s_[k] != ')' && s_[k] != '(') { if (s_[k] != ' ') decl += s_[k]; ++k; }
                bool ptrish = !decl.empty() && (decl.back() == '*' || decl.back() == '&' || decl.find("*") != std::string::npos || decl.find("&") != std::string::npos);
                if (k < s_.size() && s_[k] == ')' && ptrish && cw.empty() && k + 1 < s_.size() && s_[k + 1] == '[' && decl.find("::") == std::string::npos) {
                    t.decl.push_back("(" + decl + ")"); i_ = k + 1; continue;     // pointer/reference to array: `char (&)[5]`
                }
                if (k < s_.size() && s_[k] == ')' && (ptrish || (decl.empty() && !cw.empty()))) {
                    size_t after = k + 1; while (after < s_.size() && s_[after] == ' ') ++after;
                    if (after < s_.size() && s_[after] == '(') { i_ = after; parseFuncTail(t, cw, decl, inArg); continue; }
                }
                if (inArg || argDepth_ > 0) { parseFuncTail(t, "", "", inArg); continue; }
                i_ = save; return;
            }
            i_ = save; return;
        }
    }

    // the current Ty (with its declarators so far) becomes the return type of a function type
    void parseFuncTail(Ty& t, const std::string& conv, const std::string& fdecl, bool inArg) {
        (void)inArg;
        auto ret = std::make_shared<Ty>(t);
        Ty f; f.k = Ty::Func; f.ret = ret; f.conv = conv; f.fdecl = fdecl;
        bool hp = false; parseParams(f.params, f.variadic, hp);
        parsePost(f.fpost);
        t = std::move(f);
    }

    void parseParams(std::vector<Ty>& out, bool& variadic, bool& has) {
        // at '('
        has = true;
        if (!tick() || ++depth_ > kMaxDepth) { bad_ = true; --depth_; return; }
        ++i_;
        for (;;) {
            skip();
            if (i_ >= s_.size()) { bad_ = true; break; }
            if (s_[i_] == ')') { ++i_; break; }
            auto t = parseType(true); if (bad_) break;
            if (t->k == Ty::Builtin && t->text == "...") variadic = true;
            out.push_back(*t);
            skip();
            if (i_ < s_.size() && s_[i_] == ',') { ++i_; continue; }
            if (i_ < s_.size() && s_[i_] == ')') { ++i_; break; }
            bad_ = true; break;
        }
        --depth_;
    }
};

} // namespace rmtempl
#include "TPrint.h"
