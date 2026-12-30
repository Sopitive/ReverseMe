/* rust_demangle.h -- Rust symbol demangling (legacy `_ZN...17h<hash>E` and v0 `_R...`).
 *
 * Rust uses its OWN name mangling, not MSVC's `?...@@`, so the MSVC path in
 * rm_demangle.h / NamesVerb.h never touched Rust symbols. This header adds a
 * dependency-free demangler (no LLVM, no vendored C) wired into the demangle /
 * names path. Cosmetic like all demangling: a raw `_ZN...` is ugly, never wrong.
 *
 *  - LEGACY (stable rustc to date): `_ZN` + length-prefixed path components + `E`,
 *    with a trailing `17h<16-hex>` hash component and `$XX$` / `..` escapes.
 *  - v0 (RFC 2603; nightly default as of 2025-11): `_R` + a recursive grammar.
 *    Decoded best-effort into a readable path; degrades (never fails hard) on a
 *    production it doesn't model, so a `_R` symbol always yields *something*.
 *
 * rustDemangle(sym, out) returns true and fills `out` when `sym` is a Rust
 * mangled name it decoded; false otherwise (caller keeps the raw name).
 */
#ifndef RUST_DEMANGLE_H
#define RUST_DEMANGLE_H

#include <string>
#include <vector>
#include <cstdint>
#include <cctype>
#include <cstdlib>

namespace rustdemangle {

inline void utf8(uint32_t cp, std::string& o) {
    if (cp < 0x80) o += (char)cp;
    else if (cp < 0x800) { o += (char)(0xC0 | (cp >> 6)); o += (char)(0x80 | (cp & 0x3F)); }
    else if (cp < 0x10000) { o += (char)(0xE0 | (cp >> 12)); o += (char)(0x80 | ((cp >> 6) & 0x3F)); o += (char)(0x80 | (cp & 0x3F)); }
    else { o += (char)(0xF0 | (cp >> 18)); o += (char)(0x80 | ((cp >> 12) & 0x3F)); o += (char)(0x80 | ((cp >> 6) & 0x3F)); o += (char)(0x80 | (cp & 0x3F)); }
}

// legacy per-component unescape: $SP$ $BP$ $RF$ $LT$ $GT$ $LP$ $RP$ $C$ $u<hex>$, and `..` -> `::`.
inline std::string legacyUnescape(const std::string& c) {
    std::string o; size_t i = 0;
    while (i < c.size()) {
        if (c[i] == '$') {
            size_t e = c.find('$', i + 1);
            if (e == std::string::npos) { o += c[i++]; continue; }
            std::string code = c.substr(i + 1, e - i - 1);
            if (code == "SP") o += '@'; else if (code == "BP") o += '*'; else if (code == "RF") o += '&';
            else if (code == "LT") o += '<'; else if (code == "GT") o += '>'; else if (code == "LP") o += '(';
            else if (code == "RP") o += ')'; else if (code == "C") o += ',';
            else if (!code.empty() && code[0] == 'u') { uint32_t cp = (uint32_t)strtol(code.c_str() + 1, nullptr, 16); if (cp) utf8(cp, o); else { o += c[i++]; continue; } }
            else { o += c[i++]; continue; }   // unknown $..$: keep the literal '$'
            i = e + 1;
        } else if (c[i] == '.' && i + 1 < c.size() && c[i + 1] == '.') { o += "::"; i += 2; }
        else o += c[i++];
    }
    return o;
}

inline bool legacy(const std::string& s, std::string& out) {
    size_t i = 0;
    if (s.compare(0, 4, "__ZN") == 0) i = 4;
    else if (s.compare(0, 3, "_ZN") == 0) i = 3;
    else if (s.compare(0, 2, "ZN") == 0) i = 2;
    else return false;
    std::vector<std::string> parts;
    while (i < s.size() && s[i] != 'E') {
        if (!isdigit((unsigned char)s[i])) return false;
        size_t len = 0; while (i < s.size() && isdigit((unsigned char)s[i])) { len = len * 10 + (size_t)(s[i] - '0'); i++; }
        if (len == 0 || i + len > s.size()) return false;
        parts.push_back(s.substr(i, len)); i += len;
    }
    if (i >= s.size() || s[i] != 'E') return false;
    // drop the trailing hash component: `h` + 16 hex digits (length 17)
    if (!parts.empty()) { const std::string& l = parts.back();
        if (l.size() == 17 && l[0] == 'h') { bool hx = true; for (size_t k = 1; k < l.size(); k++) if (!isxdigit((unsigned char)l[k])) { hx = false; break; } if (hx) parts.pop_back(); } }
    std::string r; for (size_t p = 0; p < parts.size(); p++) { if (p) r += "::"; r += legacyUnescape(parts[p]); }
    out = r; return !r.empty();
}

// ---- v0 (RFC 2603) best-effort decoder -------------------------------------------------
struct V0 {
    const std::string& s; size_t i; size_t base0; bool bad = false;
    size_t depth = 0;             // number of lifetimes bound by the enclosing `for<>` binders
    std::vector<size_t> active;   // backref recursion guard
    explicit V0(const std::string& str, size_t start) : s(str), i(start), base0(start) {}
    char peek() { return i < s.size() ? s[i] : '\0'; }
    char next() { return i < s.size() ? s[i++] : (bad = true, '\0'); }
    bool eat(char c) { if (peek() == c) { i++; return true; } return false; }

    // <base-62-number> = { 0-9 a-z A-Z } "_"  (empty => 0, else value+1)
    uint64_t base62() {
        uint64_t v = 0; bool any = false;
        while (i < s.size() && s[i] != '_') {
            char c = s[i++]; uint64_t d;
            if (c >= '0' && c <= '9') d = c - '0'; else if (c >= 'a' && c <= 'z') d = 10 + c - 'a';
            else if (c >= 'A' && c <= 'Z') d = 36 + c - 'A'; else { bad = true; return 0; }
            v = v * 62 + d; any = true;
        }
        if (!eat('_')) { bad = true; return 0; }
        return any ? v + 1 : 0;
    }
    // v0 decimal numbers forbid leading zeros: a lone '0' is zero, so "000" is three empty idents, not one.
    uint64_t decimal() {
        if (i < s.size() && s[i] == '0') { i++; return 0; }
        uint64_t v = 0; while (i < s.size() && isdigit((unsigned char)s[i])) v = v * 10 + (s[i++] - '0'); return v;
    }

    // "s" <base62>; absent => 0. rustc-demangle numbers a present disambiguator from 1 (`s_`=>1, `s0_`=>2).
    uint64_t disambiguator() { return (peek() == 's') ? (i++, base62() + 1) : 0; }
    std::string nameAt(size_t idx) { std::string r = "'"; r += (char)('a' + idx % 26); if (idx >= 26) r += std::to_string(idx / 26); return r; }
    // "L"<base62>: 0 => '_ (erased), else a 1-based De Bruijn index into the binder stack
    std::string lifetimeName() {
        if (peek() != 'L') return "";
        i++; uint64_t v = base62();
        if (v == 0) return "'_";
        return nameAt(depth >= v ? depth - (size_t)v : 0);
    }
    // "G"<base62> binds base62()+1 lifetimes; emits `for<'a, ...> ` and grows depth by *added*
    std::string openBinder(size_t& added) {
        added = 0;
        if (peek() != 'G') return "";
        i++; uint64_t n = base62() + 1;
        std::string r = "for<";
        for (uint64_t k = 0; k < n; k++) { depth++; added++; if (k) r += ", "; r += nameAt(depth - 1); }
        return r + "> ";
    }
    void optLifetimes() { while (peek() == 'L') { i++; base62(); } }

    std::string ident() {                                               // ["u"] <dec> "_"? bytes   (u = punycode: left raw)
        bool puny = eat('u');
        uint64_t n = decimal();
        eat('_');
        if (i + n > s.size()) { bad = true; return ""; }
        std::string r = s.substr(i, (size_t)n); i += (size_t)n;
        if (puny) r = "{punycode " + r + "}";
        return r;
    }

    // a backref jumps to an earlier position; decode there with the same parser
    std::string backref(std::string (V0::*fn)()) {
        uint64_t rel = base62(); if (bad) return "?";
        size_t pos = base0 + (size_t)rel;   // v0 backref offsets are relative to the first byte after `_R`
        if (pos >= s.size()) { bad = true; return "?"; }
        for (size_t a : active) if (a == pos) { bad = true; return "?"; }   // cycle guard
        size_t save = i; i = pos; active.push_back(pos);
        std::string r = (this->*fn)();
        active.pop_back(); i = save;
        return r;
    }
    // path backref that threads the value/type context, so turbofish `::<>` stays correct through a backref
    std::string backrefPath(bool inValue) {
        uint64_t rel = base62(); if (bad) return "?";
        size_t pos = base0 + (size_t)rel;
        if (pos >= s.size()) { bad = true; return "?"; }
        for (size_t a : active) if (a == pos) { bad = true; return "?"; }
        size_t save = i; i = pos; active.push_back(pos);
        std::string r = path(inValue);
        active.pop_back(); i = save;
        return r;
    }

    std::string path(bool inValue = true) {
        char t = next();
        switch (t) {
        case 'C': { disambiguator(); return ident(); }                  // crate root
        case 'N': {                                                     // nested: N <ns> <path> <ident>
            char ns = next(); std::string p = path(inValue); uint64_t dis = disambiguator(); std::string id = ident();
            if (bad) return p;
            // an uppercase namespace is a "special" one (C=closure, S=shim, ...) printed in braces with its index
            if (ns >= 'A' && ns <= 'Z') {
                std::string name = ns == 'C' ? "closure" : ns == 'S' ? "shim" : std::string(1, ns);
                return p + "::{" + name + (id.empty() ? "" : ":" + id) + "#" + std::to_string(dis) + "}";
            }
            return p + (id.empty() ? std::string() : "::" + id);   // empty ident in a normal namespace adds nothing
        }
        case 'I': {                                                     // generic: I <path> {<genericarg>} E
            std::string p = path(inValue); if (bad) return p;           // base keeps the caller's context
            std::string args; int n = 0;
            while (peek() != 'E' && !bad && i < s.size()) { if (n++) args += ", "; args += genericArg(); }
            eat('E');
            return p + (inValue ? "::<" : "<") + args + ">";            // turbofish `::<>` only in value position
        }
        case 'B': return backrefPath(inValue);
        case 'Y': {             // trait-definition: Y <type> <path(trait)>  ->  <T as Trait>
            std::string ty = type(); if (bad) return ty;
            std::string tr = path(false);
            return "<" + ty + " as " + tr + ">";
        }
        case 'X': case 'M': {   // impl / inherent: (disamb) <impl-path> <type> [<trait>] -- show the type
            disambiguator();
            // M: <impl-path> <type>; X: <impl-path> <type> <path(trait)>
            // impl-path = <disambiguator?> <path>
            path(false); std::string ty = type();
            if (t == 'X') { std::string tr = path(false); return "<" + ty + " as " + tr + ">"; }
            return "<" + ty + ">";
        }
        default: bad = true; return "?";
        }
    }

    std::string basicType(char c) {
        switch (c) {
        case 'a': return "i8"; case 'b': return "bool"; case 'c': return "char"; case 'd': return "f64";
        case 'e': return "str"; case 'f': return "f32"; case 'h': return "u8"; case 'i': return "isize";
        case 'j': return "usize"; case 'l': return "i32"; case 'm': return "u32"; case 'n': return "i128";
        case 'o': return "u128"; case 's': return "i16"; case 't': return "u16"; case 'u': return "()";
        case 'v': return "..."; case 'x': return "i64"; case 'y': return "u64"; case 'z': return "!";
        case 'p': return "_"; default: return "";
        }
    }

    std::string type() {
        char c = peek();
        std::string b = basicType(c);
        if (!b.empty()) { i++; return b; }
        switch (c) {
        case 'A': { i++; std::string e = type(); std::string n = constType(); return "[" + e + "; " + n + "]"; }   // array
        case 'S': { i++; return "[" + type() + "]"; }                                       // slice
        case 'T': { i++; std::string r; int n = 0; while (peek() != 'E' && !bad && i < s.size()) { if (n++) r += ", "; r += type(); } eat('E'); return "(" + r + (n == 1 ? "," : "") + ")"; }  // tuple; 1-tuple keeps trailing comma
        case 'R': { i++; std::string lt = lifetimeName(); return "&" + (!lt.empty() && lt != "'_" ? lt + " " : "") + type(); }         // &T / &'a T
        case 'Q': { i++; std::string lt = lifetimeName(); return "&" + (!lt.empty() && lt != "'_" ? lt + " " : "") + "mut " + type(); } // &mut T / &'a mut T
        case 'P': { i++; return "*const " + type(); }
        case 'O': { i++; return "*mut " + type(); }
        case 'F': { i++; return fnType(); }                                                 // fn pointer
        case 'D': { i++; return dynType(); }                                                // dyn Trait
        case 'B': { i++; return backref(&V0::type); }
        default: return path(false);                                                        // a named type is a path (type position)
        }
    }

    std::string fnType() {   // F <binder?> <unsafe?> <abi?> {<type>} E <ret>
        size_t added = 0; std::string binder = openBinder(added);
        bool uns = eat('U');
        std::string abi; if (peek() == 'K') { i++; if (peek() == 'C') { i++; abi = "extern \"C\" "; } else { std::string a = ident(); abi = "extern \"" + a + "\" "; } }
        std::string args; int n = 0; while (peek() != 'E' && !bad && i < s.size()) { if (n++) args += ", "; args += type(); } eat('E');
        std::string ret = type();
        depth -= added;
        std::string r = binder + std::string(uns ? "unsafe " : "") + abi + "fn(" + args + ")";
        if (ret != "()") r += " -> " + ret;   // a unit return is left implicit, like rustc-demangle
        return r;
    }
    // <dyn-trait> = <path> {<assoc-binding "p" <ident> <type>>}; bindings fold into the trait's <...>
    std::string dynTrait() {
        std::string p = path(false);
        std::string binds; int bn = 0;
        while (peek() == 'p' && !bad) { i++; std::string nm = ident(); std::string ty = type(); if (bn++) binds += ", "; binds += nm + " = " + ty; }
        if (binds.empty()) return p;
        if (!p.empty() && p.back() == '>') { p.pop_back(); return p + ", " + binds + ">"; }  // splice into existing generics
        return p + "<" + binds + ">";
    }
    std::string dynType() {   // D <binder?> {<dyn-trait>} E <lifetime>
        size_t added = 0; std::string binder = openBinder(added);
        std::string r = "dyn " + binder; int n = 0;
        while (peek() != 'E' && !bad && i < s.size()) { if (n++) r += " + "; r += dynTrait(); }
        eat('E');
        depth -= added;                         // the object lifetime below is outside the binder
        std::string lt = lifetimeName();
        if (!lt.empty() && lt != "'_") r += " + " + lt;
        return r;
    }
    std::string constType() {   // <const> = <type> <const-data> | "p" | B<backref>
        if (peek() == 'B') { i++; return backref(&V0::constType); }
        if (peek() == 'p') { i++; return "_"; }
        std::string cty = type();   // the const's type drives how the value prints
        // value: hex digits terminated by '_', 'n' prefix = negative
        bool neg = eat('n'); std::string hex; while (i < s.size() && s[i] != '_') hex += s[i++]; eat('_');
        if (hex.empty()) hex = "0";
        if (cty == "bool") return hex == "0" ? "false" : "true";
        if (cty == "char") { std::string c; utf8((uint32_t)strtoull(hex.c_str(), nullptr, 16), c); return "'" + c + "'"; }
        // integers print in decimal (rustc-demangle); keep hex only if it overflows u64
        char* end = nullptr; unsigned long long val = strtoull(hex.c_str(), &end, 16);
        if (end && *end == '\0') return (neg ? "-" : "") + std::to_string(val);
        return (neg ? "-0x" : "0x") + hex;
    }
    std::string genericArg() {
        if (peek() == 'L') return lifetimeName();
        if (peek() == 'K') { i++; return constType(); }
        return type();
    }
};

inline bool v0(const std::string& s, std::string& out) {
    size_t start;
    if (s.compare(0, 3, "__R") == 0) start = 3;
    else if (s.compare(0, 2, "_R") == 0) start = 2;
    else if (s.compare(0, 1, "R") == 0 && s.size() > 1 && (s[1] == 'C' || s[1] == 'N' || s[1] == 'I' || s[1] == 'M' || s[1] == 'X')) start = 1;
    else return false;
    if (start < s.size() && s[start] == 'v') start++;   // optional leading vendor byte is not path; (rare) -- skip cautiously
    V0 p(s, start);
    std::string r = p.path();
    if (p.bad || r.empty() || r == "?") return false;
    // vendor-specific suffix (".0", ".cold", ".rel", ...) prints verbatim; '.' occurs nowhere else, so
    // anything from the first '.' past the consumed path is that suffix. A trailing ".llvm.<hash>" is
    // LLVM-internal and rustc-demangle drops it.
    size_t dot = s.find('.', p.i);
    if (dot != std::string::npos) {
        std::string suf = s.substr(dot);
        size_t llvm = suf.find(".llvm.");
        if (llvm != std::string::npos) suf.resize(llvm);
        r += suf;
    }
    out = r; return true;
}

// Dispatch. Returns true + fills `out` when `sym` is a demanglable Rust symbol.
inline bool rustDemangle(const std::string& sym, std::string& out) {
    if (sym.size() < 3) return false;
    if (sym.find("_R") == 0 || sym.find("__R") == 0 || (sym[0] == 'R' && (sym[1] == 'N' || sym[1] == 'C' || sym[1] == 'I')))
        if (v0(sym, out)) return true;
    if (sym.find("_ZN") == 0 || sym.find("__ZN") == 0 || sym.find("ZN") == 0)
        if (legacy(sym, out)) return true;
    return false;
}

}  // namespace rustdemangle

#endif /* RUST_DEMANGLE_H */
