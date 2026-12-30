#pragma once
// ---------------------------------------------------------------------------
// templ/TDecor.h -- the MSVC *decorated* (mangled) name -> the TName.h tree.
//
// rm_undecorate() is a passthrough on Linux and `names import` shells out to llvm-undname;
// sig sets, RTTI type descriptors (`.?AV?$foo@H@@`) and exports carry decorated names, and
// the template model needs their structure, not their text. This is a standalone x64 MSVC
// demangler (backreference tables, template instances `?$`, special names `??0`..`??__F`,
// locals `?1??f@@YAXXZ@`, function/member pointers, arrays, rvalue refs, `$0` constants, `$1`
// symbol addresses). It is checked against llvm-undname on every decorated name of the
// sig sets and the RTTI of the three binaries (tests/templates.sh); on anything it cannot
// read it fails (ok=false) and the caller keeps the decorated string.
//
// Output conventions (so both back ends print one spelling):
//   * the tree prints with undname spacing: no space after `,`, `class `/`struct ` kept
//   * a method's `__ptr64` is dropped; `(void)` params are kept as a `void` parameter
//   * a local scope prints `foo'::`2'  (the enclosing function's name, no signature)
// ---------------------------------------------------------------------------
#include "TName.h"

namespace rmtempl {

class Decor {
public:
    explicit Decor(const std::string& s) : s_(s) {}   // copies: the demangler outlives no caller's buffer

    // `?name@scope@@<encoding>` -> Sym.  Also `.?AVname@@` (RTTI type descriptor name) -> a Sym with
    // only a name and prefix "class"/"struct"/"union"/"enum".
    Sym Demangle() {
        Sym y; size_t st = 0;
        if (s_.compare(0, 4, ".?AV") == 0 || s_.compare(0, 4, ".?AU") == 0 || s_.compare(0, 4, ".?AT") == 0 || s_.compare(0, 4, ".?AW") == 0) {
            char k = s_[3]; i_ = 4; if (k == 'W') { if (i_ < s_.size()) ++i_; }
            y.prefix = k == 'V' ? "class" : k == 'U' ? "struct" : k == 'T' ? "union" : "enum";
            y.name = qualifiedName();
            y.ok = !bad_ && i_ >= s_.size();
            return y;
        }
        if (s_.size() < 2 || s_[0] != '?') return y;
        i_ = 1; (void)st;
        symbol(y);
        y.ok = !bad_ && i_ >= s_.size() && !y.name.comps.empty();
        y.consumed = i_;
        return y;
    }

private:
    std::string s_;
    size_t i_ = 0;
    bool bad_ = false;
    int depth_ = 0, steps_ = 0;
    struct Ctx { std::vector<Comp> names; std::vector<std::shared_ptr<Ty>> params; };
    Ctx c_;

    bool tick() { if (++steps_ > 400000) bad_ = true; return !bad_; }
    char peek(size_t k = 0) const { return i_ + k < s_.size() ? s_[i_ + k] : '\0'; }
    bool eat(char c) { if (peek() == c) { ++i_; return true; } return false; }
    bool eatS(const char* t) { size_t n = strlen(t); if (s_.compare(i_, n, t) == 0) { i_ += n; return true; } return false; }

    // ---- numbers ---------------------------------------------------------------
    // 0-9 => 1-10;  A-P hex digits terminated by '@';  '?' prefix = negative;  "A@" = 0
    bool number(int64_t& v) {
        bool neg = eat('?');
        if (isdigit((unsigned char)peek())) { v = peek() - '0' + 1; ++i_; if (neg) v = -v; return true; }
        uint64_t r = 0; int n = 0;
        while (peek() >= 'A' && peek() <= 'P') { r = r * 16 + (uint64_t)(peek() - 'A'); ++i_; if (++n > 16) { bad_ = true; return false; } }
        if (!eat('@')) { bad_ = true; return false; }
        v = neg ? -(int64_t)r : (int64_t)r; return true;
    }

    // ---- name fragments ----------------------------------------------------------
    static std::string Num(int64_t v) { return std::to_string((long long)v); }

    Comp fragment(bool rememberTpl = true) {
        Comp c; if (!tick()) return c;
        char ch = peek();
        if (isdigit((unsigned char)ch)) {                  // backref
            size_t k = (size_t)(ch - '0'); ++i_;
            if (k >= c_.names.size()) { bad_ = true; return c; }
            return c_.names[k];
        }
        if (ch == '?' && peek(1) == '$') { c = templateId(); if (rememberTpl) remember(c); return c; }
        if (ch == '?' && s_.compare(i_, 4, "?A0x") == 0) {   // ?A0x1234@ -> `anonymous namespace'
            size_t e = s_.find('@', i_); if (e == std::string::npos) { bad_ = true; return c; }
            i_ = e + 1; c.k = Comp::Special; c.text = "anonymous namespace"; remember(c); return c;
        }
        if (ch == '?' && (isdigit((unsigned char)peek(1)) || peek(1) == '?' || (peek(1) >= 'A' && peek(1) <= 'P'))) { c = localScope(); remember(c); return c; }
        if (ch == '?') {                                   // ?<number>?... handled above; other '?' = a special name in a scope (e.g. ??_R0)
            bad_ = true; return c;
        }
        size_t e = s_.find('@', i_);
        if (e == std::string::npos || e == i_) { bad_ = true; return c; }
        c.text = s_.substr(i_, e - i_); i_ = e + 1;
        if (!c.text.empty() && c.text[0] == '<') c.k = Comp::Lambda;
        remember(c); return c;
    }
    void remember(const Comp& c) { if (c_.names.size() < 10) c_.names.push_back(c); }

    // ?$name@args@   (the caller registers the rendered id in ITS table)
    Comp templateId() {
        Comp c; i_ += 2;
        if (!tick() || ++depth_ > 40) { bad_ = true; --depth_; return c; }
        Ctx outer; std::swap(outer, c_);
        // the template's own name: a plain fragment, or a special operator name (`?$$`)
        if (peek() == '?') { Comp o = specialName(peek(1) == '?'); c = o; }
        else {
            size_t e = s_.find('@', i_); if (e == std::string::npos || e == i_) { bad_ = true; std::swap(outer, c_); --depth_; return c; }
            c.text = s_.substr(i_, e - i_); i_ = e + 1;
            Comp tmp = c; remember(tmp);
        }
        c.hasArgs = true;
        templateArgs(c.args);
        std::swap(outer, c_);
        --depth_;
        return c;
    }

    void templateArgs(std::vector<Arg>& out) {
        for (;;) {
            if (!tick()) return;
            if (i_ >= s_.size()) { bad_ = true; return; }
            if (peek() == '@') { ++i_; return; }
            out.push_back(templateArg());
            if (bad_) return;
        }
    }

    Arg templateArg() {
        Arg a;
        if (peek() == '$') {
            char k = peek(1);
            if (k == '0') {                                 // integer constant
                i_ += 2; int64_t v; if (!number(v)) return a;
                a.k = Arg::Value; a.text = Num(v - (v > 0 && isdigit((unsigned char)s_[i_ - 1]) ? 0 : 0)); return a;
            }
            if (k == '1' || k == 'E') {                     // address of / reference to a symbol
                i_ += 2; Sym y; 
                if (peek() == '?') { ++i_; symbol(y); }
                else bad_ = true;
                a.k = Arg::Value; PrintOptLite(y, a.text); a.text = "&" + a.text; return a;
            }
            if (k == '2') {                                 // floating point: mantissa, exponent
                i_ += 2; int64_t m, e; if (!number(m) || !number(e)) return a;
                a.k = Arg::Value; a.text = Num(m) + "e" + Num(e); return a;
            }
            if (k == 'D') { i_ += 2; int64_t v; if (!number(v)) return a; a.k = Arg::Value; a.text = "`template-parameter-" + Num(v) + "'"; return a; }
            if (k == 'S') { i_ += 2; a.k = Arg::Value; a.text = ""; return a; }
            if (k == 'F' || k == 'G' || k == 'H' || k == 'I' || k == 'J') {   // member pointer constants
                i_ += 2; int n = (k == 'F' || k == 'H') ? 2 : k == 'I' ? 3 : k == 'J' ? 4 : 2; if (k == 'G') n = 3;
                std::string t; for (int q = 0; q < n; ++q) { int64_t v; if (!number(v)) return a; t += (q ? "," : "") + Num(v); }
                a.k = Arg::Value; a.text = "{" + t + "}"; return a;
            }
            if (k == 'M') {                                 // $M<type><number> : a typed constant
                i_ += 2; auto t = type(); int64_t v; if (!number(v)) return a; (void)t;
                a.k = Arg::Value; a.text = Num(v); return a;
            }
            if (k == '$' && peek(2) == 'V') { i_ += 3; a.k = Arg::Value; a.text = ""; return a; }
            if (k == '$' && peek(2) == 'Z') { i_ += 3; a.k = Arg::Value; a.text = ""; return a; }
        }
        // a type; function-parameter backrefs apply to template args as well
        if (isdigit((unsigned char)peek())) {
            size_t k = (size_t)(peek() - '0'); ++i_;
            if (k >= c_.params.size()) { bad_ = true; return a; }
            a.k = Arg::Type; a.ty = c_.params[k]; return a;
        }
        size_t st = i_;
        auto t = type();
        if (i_ - st > 1 && c_.params.size() < 10) c_.params.push_back(t);
        a.k = Arg::Type; a.ty = t; return a;
    }

    // Value text of a symbol without its signature: qualified name only.
    static void PrintOptLite(const Sym& y, std::string& out) { PrintOpt o; out = PrintName(y.name, o); }

    // `?1??f@@YAXXZ@` : a local scope.  The enclosing symbol, then (usually) a number.
    Comp localScope() {
        Comp c; c.k = Comp::Special;
        // ?<n>?<full symbol>   or  ??<full symbol> (nested) -- the inner symbol is a complete encoding
        ++i_;                                              // the '?'
        int64_t idx = -1;
        if (peek() != '?') { if (!number(idx)) return c; }
        if (peek() != '?') { bad_ = true; return c; }
        ++i_;
        if (peek() == '?') ++i_;                           // the inner symbol's own leading '?' (`?1??f@@...`)
        Sym y; symbol(y);                                  // shares the backref tables with the enclosing symbol
        if (bad_) return c;
        auto in = std::make_shared<Name>(y.name);
        c.inner = in;
        (void)idx;
        if (idx >= 0) { c.text = ""; }
        // a following `@` closes the local-scope piece
        pendingLocal_ = idx;
        c.text = "";
        return c;
    }
    int64_t pendingLocal_ = -1;

    // ??0 ??1 ... ??_7 ??__E
    // at the '?' that introduces a special code (`??0`: the first '?' opened the symbol); `dq` = a second '?' precedes the code
    Comp specialName(bool dq = true) {
        Comp c; ++i_;                                      // '?'
        if (dq) ++i_;
        char k = peek();
        static const char* ops1[] = { "", "", "operator new", "operator delete", "operator=", "operator>>", "operator<<", "operator!", "operator==", "operator!=",
            "operator[]", "", "operator->", "operator*", "operator++", "operator--", "operator-", "operator+", "operator&", "operator->*", "operator/",
            "operator%", "operator<", "operator<=", "operator>", "operator>=", "operator,", "operator()", "operator~", "operator^", "operator|", "operator&&",
            "operator||", "operator*=", "operator+=", "operator-=" };
        if (k == '0') { ++i_; c.k = Comp::Ctor; c.text = "?ctor"; return c; }
        if (k == '1') { ++i_; c.k = Comp::Dtor; c.text = "?dtor"; return c; }
        if (k == 'B') { ++i_; c.k = Comp::Conv; c.text = "operator"; return c; }
        if (k >= '2' && k <= '9') { ++i_; c.k = Comp::Op; c.text = ops1[k - '0']; return c; }
        if (k >= 'A' && k <= 'Z') { ++i_; size_t ix = (size_t)(k - 'A') + 10; if (ix < sizeof ops1 / sizeof *ops1 && *ops1[ix]) { c.k = Comp::Op; c.text = ops1[ix]; return c; } bad_ = true; return c; }
        if (k == '_') {
            ++i_; char m = peek(); ++i_;
            static const struct { char c; const char* t; Comp::K k; } two[] = {
                {'0', "operator/=", Comp::Op}, {'1', "operator%=", Comp::Op}, {'2', "operator>>=", Comp::Op}, {'3', "operator<<=", Comp::Op},
                {'4', "operator&=", Comp::Op}, {'5', "operator|=", Comp::Op}, {'6', "operator^=", Comp::Op}, {'7', "vftable", Comp::Special},
                {'8', "vbtable", Comp::Special}, {'9', "vcall", Comp::Special}, {'A', "typeof", Comp::Special}, {'B', "local static guard", Comp::Special},
                {'C', "string", Comp::Special}, {'D', "vbase dtor", Comp::Special}, {'E', "vector deleting dtor", Comp::Special},
                {'F', "default ctor closure", Comp::Special}, {'G', "scalar deleting dtor", Comp::Special},
                {'H', "vector ctor iterator", Comp::Special}, {'I', "vector dtor iterator", Comp::Special},
                {'J', "vector vbase ctor iterator", Comp::Special}, {'K', "virtual displacement map", Comp::Special},
                {'L', "eh vector ctor iterator", Comp::Special}, {'M', "eh vector dtor iterator", Comp::Special},
                {'N', "eh vector vbase ctor iterator", Comp::Special}, {'O', "copy ctor closure", Comp::Special},
                {'S', "local vftable", Comp::Special}, {'T', "local vftable ctor closure", Comp::Special},
                {'U', "operator new[]", Comp::Op}, {'V', "operator delete[]", Comp::Op}, {'X', "placement delete closure", Comp::Special},
                {'Y', "placement delete[] closure", Comp::Special},
                {'C', "EH vector copy ctor iterator", Comp::Special}, {'D', "EH vector vbase copy ctor iterator", Comp::Special} };
            if (m == '_') {                                // ??__E / ??__F dynamic initializer / atexit destructor
                char n = peek(); ++i_;
                if (n == 'E' || n == 'F' || n == 'J') {
                    c.k = Comp::Special; c.text = n == 'E' ? "dynamic initializer for " : n == 'F' ? "dynamic atexit destructor for " : "local static thread guard for ";
                    if (peek() == '?') { Sym y; ++i_; symbol(y, true); c.inner = std::make_shared<Name>(y.name); eat('@'); }
                    else { Comp f = fragment(); Name nm; nm.comps.push_back(f); c.inner = std::make_shared<Name>(nm); }
                    return c;
                }
                if (n == 'C' || n == 'D') { c.k = Comp::Special; c.text = n == 'C' ? "EH vector copy ctor iterator" : "EH vector vbase copy ctor iterator"; return c; }
                if (n == 'K') { Comp f = fragment(); c.k = Comp::Op; c.text = "operator \"\" " + f.text; return c; }
                bad_ = true; return c;
            }
            if (m == 'R') {                                // RTTI: ??_R0 type descriptor, ??_R1.., 2, 3, 4
                char r = peek(); ++i_;
                c.k = Comp::Special;
                if (r == '0') { c.text = "RTTI Type Descriptor"; rtti0_ = true; return c; }
                if (r == '1') { c.text = "RTTI Base Class Descriptor at ("; for (int q = 0; q < 4; ++q) { int64_t v; if (!number(v)) return c; c.text += (q ? "," : "") + Num(v); } c.text += ")"; return c; }
                if (r == '2') { c.text = "RTTI Base Class Array"; return c; }
                if (r == '3') { c.text = "RTTI Class Hierarchy Descriptor"; return c; }
                if (r == '4') { c.text = "RTTI Complete Object Locator"; return c; }
                bad_ = true; return c;
            }
            for (auto& t : two) if (t.c == m) { c.k = t.k; c.text = t.t; return c; }
            bad_ = true; return c;
        }
        bad_ = true; return c;
    }
    bool rtti0_ = false;

    // fragments up to the closing '@' of the scope list
    Name qualifiedName() {
        Name n;
        for (;;) {
            if (!tick()) break;
            if (i_ >= s_.size()) { bad_ = true; break; }
            if (peek() == '@') { ++i_; break; }
            n.comps.push_back(fragment()); if (bad_) break;
            if (pendingLocal_ >= 0) { Comp nc; nc.k = Comp::Number; nc.text = Num(pendingLocal_); n.comps.push_back(nc); pendingLocal_ = -1; }
        }
        std::reverse(n.comps.begin(), n.comps.end());     // innermost first on the wire
        for (size_t k = 0; k + 1 < n.comps.size(); ++k)   // a local scope's number prints AFTER the scope: `f'::`2'
            if (n.comps[k].k == Comp::Number && n.comps[k + 1].inner && n.comps[k + 1].k == Comp::Special) std::swap(n.comps[k], n.comps[k + 1]);
        return n;
    }

    // ---- symbol: ?<name-or-special><scope>@ <encoding> ------------------------------
    void symbol(Sym& y, bool nested = false) {
        if (!tick() || ++depth_ > 40) { bad_ = true; --depth_; return; }
        Comp first; bool special = false;
        if (peek() == '?' && peek(1) != '$') { first = specialName(false); special = true; }
        else { first = fragment(false); special = first.k == Comp::Ctor || first.k == Comp::Dtor || first.k == Comp::Op || first.k == Comp::Conv; }
        if (bad_) { --depth_; return; }
        Name scope = qualifiedName();                      // may be empty for globals: "name@@"
        --depth_;
        if (bad_) return;
        Name full;
        full.comps = scope.comps; full.comps.push_back(first);
        if (special) {
            Comp& c = full.comps.back();
            Comp* cls = full.comps.size() >= 2 ? &full.comps[full.comps.size() - 2] : nullptr;
            if (c.k == Comp::Ctor || c.k == Comp::Dtor) {
                bool d = c.k == Comp::Dtor;
                if (!cls) c.text = d ? "~?" : "?";
                else if (c.hasArgs) { c.args2 = c.args; c.hasArgs2 = true; c.text = (d ? "~" : "") + cls->text; c.args = cls->args; c.hasArgs = cls->hasArgs; }   // template ctor: `pair<A,B><X,Y>`
                else { c.text = (d ? "~" : "") + cls->text; c.hasArgs = cls->hasArgs; c.args = cls->args; }
            }
            if (c.k == Comp::Special && c.text == "RTTI Type Descriptor") { /* "?? _R0 type @8" : type follows */ }
        }
        if (special && first.k == Comp::Special && first.inner && !scope.comps.empty() && first.text.find(" for ") != std::string::npos) {
            // `dynamic initializer for 'ns::name'': the scope belongs inside the quotes
            Name in = scope; for (auto& k : first.inner->comps) in.comps.push_back(k);
            *full.comps.back().inner = in; full.comps.erase(full.comps.begin(), full.comps.end() - 1);
        }
        y.name = full;
        if (nested && peek() == '@') {                      // ??__E?x@@3HA@ : the inner symbol ended; the caller eats '@'
            return;
        }
        if (special && first.k == Comp::Special && (first.text == "vftable" || first.text == "vbtable" || first.text == "local vftable")) {
            // 6B@ / 6B?$base@@@ : const data storage, optional "for" bases
            if (peek() == '6' || peek() == '7') { ++i_; if (peek() == 'B' || peek() == 'A') ++i_; while (i_ < s_.size() && peek() != '\0') { if (peek() == '@') { ++i_; break; } qualifiedName(); } }
            return;
        }
        if (special && first.k == Comp::Special && first.text.compare(0, 4, "RTTI") == 0) { if (rtti0_) { rtti0_ = false; /* ?? _R0?AV..@8 */ } i_ = s_.size(); return; }
        if (special && first.k == Comp::Special && (first.text == "string" || first.text == "local static guard" || first.text == "typeof" || first.text == "vcall")) { i_ = s_.size(); return; }
        encoding(y, special ? first.k : Comp::Plain);
    }

    void encoding(Sym& y, Comp::K lastKind) {
        if (i_ >= s_.size()) { return; }                    // a bare name (e.g. a nested inner symbol)
        char c = peek();
        if (c >= '0' && c <= '5') {                         // data
            static const char* acc[] = { "private: static", "protected: static", "public: static", "", "", "" };
            y.prefix = acc[c - '0']; ++i_;
            if (c == '5') { i_ = s_.size(); return; }
            auto t = type(); y.ret = nullptr; (void)t;
            if (peek() >= 'A' && peek() <= 'D') ++i_;       // storage class
            if (peek() == 'E') ++i_;
            return;
        }
        if (c >= 'A' && c <= 'Z') {
            ++i_;
            bool isStatic = false, isVirtual = false, isMethod = true, thunk = false; const char* access = "";
            switch (c) {
                case 'A': case 'B': access = "private:"; break;
                case 'C': case 'D': access = "private:"; isStatic = true; break;
                case 'E': case 'F': access = "private:"; isVirtual = true; break;
                case 'G': case 'H': access = "private:"; thunk = true; break;
                case 'I': case 'J': access = "protected:"; break;
                case 'K': case 'L': access = "protected:"; isStatic = true; break;
                case 'M': case 'N': access = "protected:"; isVirtual = true; break;
                case 'O': case 'P': access = "protected:"; thunk = true; break;
                case 'Q': case 'R': access = "public:"; break;
                case 'S': case 'T': access = "public:"; isStatic = true; break;
                case 'U': case 'V': access = "public:"; isVirtual = true; break;
                case 'W': case 'X': access = "public:"; thunk = true; break;
                case 'Y': case 'Z': isMethod = false; break;
                default: bad_ = true; return;
            }
            if (thunk) { bad_ = true; return; }
            std::string pre = access;
            if (isStatic) pre += " static";
            if (isVirtual) pre += " virtual";
            y.prefix = pre;
            std::string post;
            if (isMethod && !isStatic) {                    // this-pointer qualifiers
                if (peek() == 'E') ++i_;                    // __ptr64
                if (peek() == 'F') ++i_;                    // __unaligned
                char q = peek();
                if (q >= 'A' && q <= 'D') { ++i_; if (q == 'B' || q == 'D') post = "const"; if (q == 'C' || q == 'D') post += (post.empty() ? "" : " ") + std::string("volatile"); }
                else { bad_ = true; return; }
                if (peek() == 'G') { ++i_; post += (post.empty() ? "" : " ") + std::string("&"); }
                else if (peek() == 'H') { ++i_; post += (post.empty() ? "" : " ") + std::string("&&"); }
            }
            y.post = post;
            callingConv(y.conv);
            bool noRet = lastKind == Comp::Ctor || lastKind == Comp::Dtor;
            // return type: '@' = none (ctor/dtor); '?' storage-class prefix for by-value classes
            if (peek() == '@') { ++i_; }
            else if (noRet) { /* ctor/dtor with an explicit type: unusual */ y.ret = type(); }
            else {
                bool cRet = false;
                if (peek() == '?') { ++i_; if (peek() == 'B' || peek() == 'D') cRet = true; if (peek() >= 'A' && peek() <= 'D') ++i_; }
                y.ret = type();
                if (cRet && y.ret) y.ret->decl.push_back("const");
                if (lastKind == Comp::Conv && !y.name.comps.empty()) { y.name.comps.back().conv = y.ret; }
            }
            params(y.params, y.variadic); y.hasParams = true;
            if (peek() == 'Z') ++i_;                        // throw specification
            return;
        }
        bad_ = true;
    }

    void callingConv(std::string& out) {
        char c = peek(); ++i_;
        switch (c) { case 'A': case 'B': out = "__cdecl"; break; case 'E': case 'F': out = "__thiscall"; break; case 'G': case 'H': out = "__stdcall"; break;
                     case 'I': case 'J': out = "__fastcall"; break; case 'M': case 'N': out = "__clrcall"; break; case 'Q': out = "__vectorcall"; break;
                     case 'C': case 'D': out = "__pascal"; break; default: bad_ = true; }
    }

    void params(std::vector<Ty>& out, bool& variadic) {
        // the parameter backref table is shared by nested function types of one symbol (reset at a template/local boundary)
        if (peek() == 'X') { ++i_; Ty v; v.k = Ty::Builtin; v.text = "void"; out.push_back(v); return; }
        for (;;) {
            if (!tick()) break;
            if (i_ >= s_.size()) { bad_ = true; break; }
            if (peek() == '@') { ++i_; break; }
            if (peek() == 'Z') { ++i_; variadic = true; Ty v; v.k = Ty::Builtin; v.text = "..."; out.push_back(v); break; }
            if (isdigit((unsigned char)peek())) {
                size_t k = (size_t)(peek() - '0'); ++i_;
                if (k >= c_.params.size()) { bad_ = true; break; }
                out.push_back(*c_.params[k]); continue;
            }
            size_t st = i_;
            auto t = type(); if (bad_) break;
            if (i_ - st > 1 && c_.params.size() < 10) c_.params.push_back(t);
            out.push_back(*t);
        }
    }

    // ---- types -------------------------------------------------------------------
    void cvOf(char c, std::vector<std::string>& decl) {
        if (c == 'B' || c == 'D') decl.push_back("const");
        if (c == 'C' || c == 'D') decl.push_back("volatile");
    }

    std::shared_ptr<Ty> type() {
        auto t = std::make_shared<Ty>();
        if (!tick() || ++depth_ > 60) { bad_ = true; --depth_; return t; }
        struct Dec { Dec(int& d) : d_(d) {} ~Dec() { --d_; } int& d_; } dec(depth_);
        char c = peek();
        static const struct { char c; const char* t; } simple[] = { {'X', "void"}, {'D', "char"}, {'C', "signed char"}, {'E', "unsigned char"}, {'F', "short"},
            {'G', "unsigned short"}, {'H', "int"}, {'I', "unsigned int"}, {'J', "long"}, {'K', "unsigned long"}, {'M', "float"}, {'N', "double"}, {'O', "long double"} };
        for (auto& s : simple) if (s.c == c) { ++i_; t->k = Ty::Builtin; t->text = s.t; return t; }
        if (c == '_') {
            static const struct { char c; const char* t; } ext[] = { {'N', "bool"}, {'J', "__int64"}, {'K', "unsigned __int64"}, {'L', "__int128"}, {'M', "unsigned __int128"},
                {'W', "wchar_t"}, {'S', "char16_t"}, {'U', "char32_t"}, {'Q', "char8_t"}, {'D', "__int8"}, {'E', "unsigned __int8"}, {'F', "__int16"}, {'G', "unsigned __int16"},
                {'H', "__int32"}, {'I', "unsigned __int32"} };
            for (auto& s : ext) if (s.c == peek(1)) { i_ += 2; t->k = Ty::Builtin; t->text = s.t; return t; }
            bad_ = true; return t;
        }
        if (c == 'T' || c == 'U' || c == 'V') {
            ++i_; t->k = Ty::Named; t->pre.push_back(c == 'T' ? "union" : c == 'U' ? "struct" : "class");
            t->name = qualifiedName(); return t;
        }
        if (c == 'W') { ++i_; if (peek() >= '0' && peek() <= '7') ++i_; t->k = Ty::Named; t->pre.push_back("enum"); t->name = qualifiedName(); return t; }
        if (c == 'P' || c == 'Q' || c == 'R' || c == 'S' || c == 'A' || c == 'B') {
            ++i_; return pointer(c);
        }
        if (c == '$') {
            if (peek(1) == '$') {
                char d = peek(2);
                if (d == 'Q' || d == 'R') { i_ += 3; return pointer(d == 'Q' ? '&' : '&'); }   // rvalue reference
                if (d == 'T') { i_ += 3; t->k = Ty::Builtin; t->text = "std::nullptr_t"; return t; }
                if (d == 'C') {                              // $$C<cv><type>
                    i_ += 3; std::vector<std::string> dc; cvOf(peek(), dc); ++i_;
                    auto in = type(); for (auto& w : dc) in->decl.push_back(w); return in;
                }
                if (d == 'A' || d == 'B') {
                    i_ += 3;
                    if (peek() == '6') { ++i_; return funcType(nullptr); }
                    if (peek() == '8') { ++i_; Name cls = qualifiedName(); std::string q; if (peek() == 'E') ++i_; if (peek() >= 'A' && peek() <= 'D') { char cq = peek(); ++i_; if (cq == 'B' || cq == 'D') q = "const"; }
                                         auto f = funcType(nullptr); PrintOpt o; f->fdecl = PrintName(cls, o) + "::"; if (!q.empty()) f->fpost = q; return f; }
                    return type();
                }
                if (d == 'Y') { i_ += 3; bad_ = true; return t; }
            }
            if (peek(1) == '0' || peek(1) == 'D' || peek(1) == '1') { bad_ = true; return t; }
        }
        if (c == 'Y') {                                      // array: Y<ndims><dims...><elem>
            ++i_; int64_t nd; if (!number(nd) || nd < 1 || nd > 8) { bad_ = true; return t; }
            std::string dims; for (int64_t q = 0; q < nd; ++q) { int64_t v; if (!number(v)) return t; dims += "[" + Num(v) + "]"; }
            auto el = type(); el->decl.push_back(dims); return el;
        }
        if (c == '6') { ++i_; return funcType(nullptr); }
        bad_ = true; return t;
    }

    // pointer / reference prefix has been consumed; `kind` is its letter ('&' = rvalue)
    std::shared_ptr<Ty> pointer(char kind) {
        std::string op, qual;
        bool ptr64 = false;
        if (peek() == 'E') { ++i_; ptr64 = true; }
        (void)ptr64;
        if (peek() == 'F' || peek() == 'I') ++i_;           // __unaligned / __restrict
        bool isRef = kind == 'A' || kind == 'B' || kind == '&';
        std::string suffix = kind == '&' ? "&&" : isRef ? "&" : "*";
        std::vector<std::string> selfCv;
        if (kind == 'Q' || kind == 'S') selfCv.push_back("const");
        if (kind == 'R' || kind == 'S') selfCv.push_back("volatile");
        if (kind == 'B') selfCv.push_back("volatile");
        // function pointer: P6...  member function pointer: P8Class@@...
        if (peek() == '6') { ++i_; auto f = funcType(nullptr); f->fdecl = suffix; for (auto& w : selfCv) f->fdecl += w; return f; }
        if (peek() == '8') {
            ++i_; Name cls = qualifiedName();
            std::string q; if (peek() == 'E') ++i_; if (peek() >= 'A' && peek() <= 'D') { char cq = peek(); ++i_; if (cq == 'B' || cq == 'D') q = "const"; }
            auto f = funcType(nullptr); PrintOpt o; f->fdecl = PrintName(cls, o) + "::" + suffix; if (!q.empty()) f->fpost = q;
            for (auto& w : selfCv) f->fdecl += w; return f;
        }
        char cv = peek();
        std::string clsPrefix;
        if (cv >= 'Q' && cv <= 'T' && kind == 'P') {          // data member pointer: P<E><Q..T>Class@@Type
            ++i_; Name cls = qualifiedName(); auto in = type();
            PrintOpt o; in->decl.push_back(PrintName(cls, o) + "::*"); return in;
        }
        if (!(cv >= 'A' && cv <= 'D')) { bad_ = true; return std::make_shared<Ty>(); }
        ++i_;
        auto in = type();
        if (in->k == Ty::Func && in->fdecl.empty()) { in->fdecl = suffix; return in; }
        if (in->k == Ty::Func) {                            // pointer to function pointer: `void (__cdecl**)(void)`
            in->fdecl += suffix; for (auto& w : selfCv) in->fdecl += w; return in;
        }
        bool pointee_ptr = false; for (auto& d : in->decl) if (d == "*" || d == "&" || d == "&&" || d.find("::*") != std::string::npos) pointee_ptr = true;
        if (!pointee_ptr) cvOf(cv, in->decl);               // a pointer pointee carries its own cv in its prefix letter
        size_t dimAt = in->decl.size(); while (dimAt > 0 && !in->decl[dimAt - 1].empty() && in->decl[dimAt - 1][0] == '[') --dimAt;
        if (dimAt < in->decl.size()) in->decl.insert(in->decl.begin() + (long)dimAt, "(" + suffix + ")");   // pointer to array: `char (*)[4]`
        else in->decl.push_back(suffix);
        for (auto& w : selfCv) in->decl.push_back(w);
        return in;
    }

    // after '6' : <callconv><return type><params>Z
    std::shared_ptr<Ty> funcType(std::shared_ptr<Ty>) {
        auto f = std::make_shared<Ty>(); f->k = Ty::Func;
        callingConv(f->conv);
        if (peek() == '?') { ++i_; if (peek() >= 'A' && peek() <= 'D') ++i_; }
        f->ret = type();
        params(f->params, f->variadic);
        if (peek() == 'Z') ++i_;
        return f;
    }
};

inline Sym Demangle(const std::string& s) { Decor d(s); return d.Demangle(); }

} // namespace rmtempl
