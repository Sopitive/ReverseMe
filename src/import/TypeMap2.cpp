// import/TypeMap2.cpp -- Mapper::map: tokenise a C-like type string and resolve it.
#include "import/TypeMap.h"
#include <cctype>

namespace rmimport {

namespace {
bool IdChar(unsigned char c) { return isalnum(c) || c == '_' || c == '$' || c == '@' || c == '?'; }

// identifiers (with ::, and balanced <...> kept inside), and single-character punctuation
std::vector<std::string> Lex(const std::string& s) {
    std::vector<std::string> t;
    for (size_t i = 0; i < s.size();) {
        unsigned char c = (unsigned char)s[i];
        if (isspace(c)) { ++i; continue; }
        if (IdChar(c) || (c == ':' && i + 1 < s.size() && s[i + 1] == ':')) {
            size_t b = i; int ang = 0;
            while (i < s.size()) {
                unsigned char d = (unsigned char)s[i];
                if (d == '<') ++ang; else if (d == '>' && ang > 0) --ang;
                if (ang > 0 || IdChar(d) || d == '<' || d == '>' || (d == ':' && i + 1 < s.size() && s[i + 1] == ':') ||
                    (d == ':' && i > b && s[i - 1] == ':') || (ang > 0 && (isspace(d) || d == ',' || d == '*' || d == ':'))) ++i;
                else break;
            }
            t.push_back(s.substr(b, i - b)); continue;
        }
        t.push_back(std::string(1, (char)c)); ++i;
    }
    return t;
}
bool Noise(const std::string& w) {
    static const char* k[] = { "const", "volatile", "__unaligned", "__restrict", "restrict", "__cdecl", "__stdcall", "__fastcall",
        "__thiscall", "__vectorcall", "__hidden", "__return_ptr", "__noreturn", "__ptr64", "__w64", "__cppobj", "__declspec", "register" };
    for (auto x : k) if (w == x) return true;
    return false;
}
}  // namespace

Mapped Mapper::map(const std::string& cType) {
    Mapped m;
    if (cType.find('(') != std::string::npos && cType.find("__shifted") == std::string::npos) {   // function / function pointer
        m.ok = true; m.fnptr = true; m.spelling = "void *"; m.ptr = 1; return m;
    }
    std::vector<std::string> t = Lex(cType);
    // " : 16" bitfield tail
    for (size_t i = 0; i < t.size(); ++i) if (t[i] == ":") { t.resize(i); break; }
    while (t.size() >= 3 && t.back() == "]") {            // [N] groups, innermost last
        size_t o = t.size() - 1; while (o > 0 && t[o] != "[") --o;
        if (t[o] != "[") break;
        uint32_t n = o + 2 == t.size() ? 0 : (uint32_t)strtoul(t[o + 1].c_str(), nullptr, 0);
        m.dims.insert(m.dims.begin(), n); t.resize(o);
    }
    std::vector<std::string> words; std::string kw; bool p32 = false; int ptr = 0;
    for (auto& w : t) {
        if (w == "*" || w == "&") { ++ptr; continue; }
        if (w == "__ptr32") { p32 = true; continue; }
        if (Noise(w)) continue;
        if (ptr > 0) continue;                              // qualifiers after a `*`
        if (w == "struct" || w == "union" || w == "enum" || w == "class") { kw = w; continue; }
        words.push_back(w);
    }
    std::string base; for (auto& w : words) base += (base.empty() ? "" : " ") + w;
    if (base.empty()) { m.why = "empty type '" + cType + "'"; return m; }
    m.ptr = ptr;
    auto done = [&](const std::string& sp, int extra) { m.ok = true; m.spelling = sp; m.ptr += extra; return m; };
    if (p32 && ptr >= 1) { m.ok = true; m.spelling = "uint32_t"; m.ptr = 0; return m; }
    std::string sp;
    if (fnDefs.count(base)) {                    // Ghidra FunctionDefinition: `EXCEPTION_ROUTINE *` is a function pointer
        m.ok = true; m.fnptr = true; m.spelling = "void *"; m.ptr = 1; return m;
    }
    if (kw.empty() || kw == "enum") {
        auto td = typedefC.find(base);
        if (td != typedefC.end()) {
            sp = td->second; m.ok = true; m.spelling = sp + (ptr ? " " + std::string(ptr, '*') : "");
            if (sp == "void" && ptr == 0) { m.isVoid = true; m.spelling = "void"; }
            if (ptr == 0 && fnptrC.count(sp)) m.fnptr = true;
            return m;
        }
        if (Scalar(base, sp)) {
            int stars = 0; while (!sp.empty() && sp.back() == '*') { ++stars; sp.pop_back(); while (!sp.empty() && sp.back() == ' ') sp.pop_back(); }
            if (sp.empty() || sp == "void") {
                if (ptr + stars == 0) { m.ok = true; m.isVoid = true; m.spelling = "void"; return m; }
                m.ok = true; m.spelling = "void *"; m.ptr = ptr + stars; if (ptr + stars > 1) m.spelling = "void " + std::string(ptr + stars, '*'); return m;
            }
            m.ok = true; m.spelling = sp + (ptr + stars ? " " + std::string(ptr + stars, '*') : ""); m.ptr = ptr + stars; return m;
        }
        if (base == "void") {
            if (ptr == 0) { m.ok = true; m.isVoid = true; m.spelling = "void"; return m; }
            m.ok = true; m.spelling = "void " + std::string(ptr, '*'); return m;
        }
        if (kw == "enum") { m.ok = true; m.spelling = "int32_t" + (ptr ? " " + std::string(ptr, '*') : ""); return m; }
    }
    if (IsCompilerBuiltin(base) && (kw == "struct" || kw == "union" || kw.empty())) {
        if (ptr >= 1) { m.ok = true; m.spelling = "void " + std::string(ptr, '*'); m.ptr = ptr; return m; }
        m.why = "compiler built-in type '" + base + "'"; return m;
    }
    auto st = structC.find(base);
    std::string cn;
    if (st != structC.end()) cn = st->second;
    else if (ptr >= 1 && allowForward) { cn = CName(base); forwardWanted.insert(base); }
    else { m.why = "unknown type '" + base + "'"; return m; }
    m.structRef = true; m.structName = cn;
    return done(cn + (ptr ? " " + std::string(ptr, '*') : ""), 0);
}

} // namespace rmimport
