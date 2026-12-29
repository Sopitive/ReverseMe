// types/UserLex.cpp — tokenizer for the user-header C subset.
#include "types/UserLex.h"
#include <cctype>
#include <cstdlib>

namespace types {
namespace ulex {

static std::string PackOf(const std::string& line) {
    // "#pragma pack(push, 1)" / "#pragma pack(1)" / "#pragma pack(pop)" / "#pragma pack()"
    size_t p = line.find("pack");
    size_t o = line.find('(', p), c = line.find(')', o == std::string::npos ? 0 : o);
    if (o == std::string::npos || c == std::string::npos) return "";
    std::string in;
    for (char ch : line.substr(o + 1, c - o - 1)) if (!isspace((unsigned char)ch)) in += ch;
    if (in.empty()) return "default";
    if (in.rfind("pop", 0) == 0) return "pop";
    size_t comma = in.rfind(',');
    std::string n = comma == std::string::npos ? in : in.substr(comma + 1);
    if (n == "push") return "push";
    return n;
}

// "NAME 0x20" / "NAME (16)" / "NAME 4u" -> defs[NAME]
static void DefineOf(const std::string& rest, std::map<std::string, uint64_t>& defs) {
    size_t a = rest.find_first_not_of(" \t"); if (a == std::string::npos) return;
    size_t b = a; while (b < rest.size() && (isalnum((unsigned char)rest[b]) || rest[b] == '_')) ++b;
    if (b == a || (b < rest.size() && rest[b] == '(')) return;   // function-like macro
    std::string v; for (char ch : rest.substr(b)) if (!isspace((unsigned char)ch) && ch != '(' && ch != ')') v += ch;
    if (v.empty() || !isdigit((unsigned char)v[0])) return;
    char* e = nullptr; uint64_t x = strtoull(v.c_str(), &e, 0);
    while (e && (*e == 'u' || *e == 'U' || *e == 'l' || *e == 'L')) ++e;
    if (e && !*e) defs[rest.substr(a, b - a)] = x;
}

std::vector<Tok> Lex(const std::string& s, std::map<std::string, uint64_t>* defs) {
    std::vector<Tok> out;
    size_t i = 0, n = s.size(); int line = 1; bool bol = true;
    while (i < n) {
        char c = s[i];
        if (c == '\n') { ++line; ++i; bol = true; continue; }
        if (isspace((unsigned char)c)) { ++i; continue; }
        if (c == '/' && i + 1 < n && s[i + 1] == '/') { while (i < n && s[i] != '\n') ++i; continue; }
        if (c == '/' && i + 1 < n && s[i + 1] == '*') {
            i += 2;
            while (i + 1 < n && !(s[i] == '*' && s[i + 1] == '/')) { if (s[i] == '\n') ++line; ++i; }
            i += 2; continue;
        }
        if (c == '#' && bol) {   // a preprocessor line (with \ continuations)
            std::string text; int at = line;
            while (i < n && s[i] != '\n') {
                if (s[i] == '\\' && i + 1 < n && s[i + 1] == '\n') { i += 2; ++line; continue; }
                text += s[i++];
            }
            size_t p = text.find_first_not_of("# \t");
            if (p != std::string::npos && text.compare(p, 6, "pragma") == 0 && text.find("pack") != std::string::npos) {
                Tok t; t.k = T::Pack; t.s = PackOf(text); t.line = at; out.push_back(t);
            } else if (defs && p != std::string::npos && text.compare(p, 6, "define") == 0) DefineOf(text.substr(p + 6), *defs);
            continue;
        }
        bol = false;
        Tok t; t.line = line;
        if (isalpha((unsigned char)c) || c == '_') {
            size_t j = i; while (j < n && (isalnum((unsigned char)s[j]) || s[j] == '_')) ++j;
            t.k = T::Ident; t.s = s.substr(i, j - i); i = j; out.push_back(t); continue;
        }
        if (isdigit((unsigned char)c)) {
            size_t j = i; while (j < n && (isalnum((unsigned char)s[j]))) ++j;
            t.k = T::Num; t.s = s.substr(i, j - i); t.v = strtoull(t.s.c_str(), nullptr, 0); i = j;
            out.push_back(t); continue;
        }
        if (c == '"' || c == '\'') {   // a literal (assert messages): one opaque token
            size_t j = i + 1; while (j < n && s[j] != c) { if (s[j] == '\\') ++j; ++j; }
            t.k = T::Punct; t.s = "\"\""; i = j + 1; out.push_back(t); continue;
        }
        static const char* two[] = { "==", "!=", "<<", ">>", "->", "&&", "||", "::", "<=", ">=" };
        t.k = T::Punct; t.s = std::string(1, c);
        for (const char* d : two) if (i + 1 < n && s[i] == d[0] && s[i + 1] == d[1]) { t.s = d; break; }
        i += t.s.size(); out.push_back(t);
    }
    Tok e; e.k = T::End; e.line = line; out.push_back(e);
    return out;
}

} // namespace ulex
} // namespace types
