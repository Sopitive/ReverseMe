#pragma once
// EmitScan.h — a small C lexer over dc's output: finds identifier tokens outside
// string/char literals and comments, and rewrites text token by token.
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

namespace emitall {

struct Tok {
    size_t pos = 0, len = 0;      // identifier span in the source text
    char prev = 0;                // nearest non-space character before it (0 = none)
    char next = 0;                // nearest non-space character after it
    bool amp = false;             // immediately preceded by a unary '&' (no space): `&unk_X`
    bool member = false;          // a member name: preceded by '.' or '->'
};

// Calls f(tok) for every identifier; literals are reported through lit(pos, len, isComment).
inline void Lex(const std::string& s, const std::function<void(const Tok&)>& f,
                const std::function<void(size_t, size_t, bool)>& lit = nullptr) {
    size_t i = 0, n = s.size();
    auto prevNonSpace = [&](size_t p) -> char { while (p > 0) { char c = s[--p]; if (!isspace((unsigned char)c)) return c; } return 0; };
    auto nextNonSpace = [&](size_t p) -> char { while (p < n) { char c = s[p++]; if (!isspace((unsigned char)c)) return c; } return 0; };
    while (i < n) {
        char c = s[i];
        if (c == '/' && i + 1 < n && s[i + 1] == '/') { size_t e = s.find('\n', i); if (e == std::string::npos) e = n; if (lit) lit(i, e - i, true); i = e; continue; }
        if (c == '/' && i + 1 < n && s[i + 1] == '*') { size_t e = s.find("*/", i + 2); e = e == std::string::npos ? n : e + 2; if (lit) lit(i, e - i, true); i = e; continue; }
        if (c == '"' || c == '\'') {
            size_t j = i + 1;
            while (j < n && s[j] != c) { if (s[j] == '\\') ++j; ++j; }
            if (j < n) ++j;
            if (lit) lit(i, j - i, false);
            i = j; continue;
        }
        if (isalpha((unsigned char)c) || c == '_') {
            size_t j = i + 1;
            while (j < n && (isalnum((unsigned char)s[j]) || s[j] == '_')) ++j;
            // L"..." wide literal prefix
            if (j == i + 1 && c == 'L' && j < n && (s[j] == '"' || s[j] == '\'')) { i = j; continue; }
            // numbers like 0x1F are handled below; an identifier never starts with a digit
            Tok t; t.pos = i; t.len = j - i; t.prev = prevNonSpace(i); t.next = nextNonSpace(j);
            t.amp = i > 0 && s[i - 1] == '&' && !(i > 1 && s[i - 2] == '&');
            { size_t k = i; while (k > 0 && isspace((unsigned char)s[k - 1])) --k;
              t.member = k > 0 && (s[k - 1] == '.' || (s[k - 1] == '>' && k > 1 && s[k - 2] == '-')); }
            f(t);
            i = j; continue;
        }
        if (isdigit((unsigned char)c)) { size_t j = i + 1; while (j < n && (isalnum((unsigned char)s[j]) || s[j] == '.')) ++j; i = j; continue; }
        ++i;
    }
}

// Rewrite: for each identifier, repl(tok, word, out) may append a replacement to `out` and
// return true; `out` already holds everything before the token (so it can pop a '&').
inline std::string Rewrite(const std::string& s, const std::function<bool(const Tok&, const std::string&, std::string&)>& repl) {
    std::string out; out.reserve(s.size() + s.size() / 8);
    size_t last = 0;
    Lex(s, [&](const Tok& t) {
        out.append(s, last, t.pos - last);
        last = t.pos + t.len;
        std::string w = s.substr(t.pos, t.len);
        if (!repl(t, w, out)) out += w;
    });
    out.append(s, last, std::string::npos);
    return out;
}

// Auto-name forms dc prints for data / code.
enum class Form : uint8_t { None, Sub, Byte, Word, Dword, Qword, Xmm, Flt, Dbl, Unk, Off };
inline uint8_t FormSize(Form f) { return f == Form::Byte ? 1 : f == Form::Word ? 2 : f == Form::Dword || f == Form::Flt ? 4 : f == Form::Qword || f == Form::Dbl ? 8 : f == Form::Xmm ? 16 : 0; }
inline const char* FormType(Form f) { return f == Form::Byte ? "_BYTE" : f == Form::Word ? "_WORD" : f == Form::Dword ? "_DWORD" : f == Form::Qword ? "_QWORD" : f == Form::Xmm ? "_OWORD" : f == Form::Flt ? "float" : f == Form::Dbl ? "double" : "_BYTE"; }

// "qword_180A1234" -> (Form::Qword, 0x180A1234); Form::None when not an auto name.
inline Form ParseAuto(const std::string& w, uint64_t& va) {
    static const struct { const char* p; Form f; } P[] = {
        { "sub_", Form::Sub }, { "byte_", Form::Byte }, { "word_", Form::Word }, { "dword_", Form::Dword },
        { "qword_", Form::Qword }, { "xmmword_", Form::Xmm }, { "flt_", Form::Flt }, { "dbl_", Form::Dbl }, { "unk_", Form::Unk }, { "off_", Form::Off } };
    for (auto& p : P) {
        size_t l = strlen(p.p);
        if (w.size() > l && w.compare(0, l, p.p) == 0) {
            for (size_t i = l; i < w.size(); ++i) if (!isxdigit((unsigned char)w[i]) || islower((unsigned char)w[i])) return Form::None;
            va = strtoull(w.c_str() + l, nullptr, 16);
            return p.f;
        }
    }
    return Form::None;
}

// Start of the postfix expression that ends right before `end` (for `X.m128_f32[i]`).
inline size_t PostfixStart(const std::string& s, size_t end) {
    size_t i = end;
    for (;;) {
        if (i == 0) return 0;
        char c = s[i - 1];
        if (c == ')' || c == ']') {
            char open = c == ')' ? '(' : '[';
            int d = 0; size_t j = i;
            while (j > 0) { char x = s[--j]; if (x == c) ++d; else if (x == open && --d == 0) break; }
            i = j;
            // a call/subscript continues into its callee/base; a bare parenthesis ends the expression
            if (c == ')' && (i == 0 || !(isalnum((unsigned char)s[i - 1]) || s[i - 1] == '_' || s[i - 1] == ')' || s[i - 1] == ']'))) return i;
            continue;
        }
        if (isalnum((unsigned char)c) || c == '_') {
            while (i > 0 && (isalnum((unsigned char)s[i - 1]) || s[i - 1] == '_')) --i;
            if (i > 0 && s[i - 1] == '.') { --i; continue; }
            if (i > 1 && s[i - 1] == '>' && s[i - 2] == '-') { i -= 2; continue; }
            return i;
        }
        return i;
    }
}

} // namespace emitall
