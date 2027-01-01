#pragma once
// live/Expr.h -- the expression language of reverseme-live (x64dbg-style): breakpoint conditions, log text ({expr}),
// the command bar's "go to" and register edits.
//
//   numbers      hex by default (x64dbg): 10 = 0x10 = 16; a decimal needs a leading dot: .10 ; 0x prefix allowed
//   registers    rax..r15, eax..r15d, ax.., al.., rip, rflags; the flags zf cf sf of df pf af as 0/1
//   names        a module (game.exe = its base), or anything the resolver callback knows
//   memory       [x] = qword at x; byte:[x] word:[x] dword:[x] qword:[x]
//   operators    ( ) unary - ! ~ ; * / % ; + - ; << >> ; < <= > >= ; == != ; & ; ^ ; | ; && ; ||
//
// Everything is 64-bit unsigned except the comparisons < <= > >=, which are signed (x64dbg compares signed too).
#include <cctype>
#include <cstdint>
#include <cstring>
#include <functional>
#include <string>

namespace liveexpr {

struct Env {
    // register by lower-case name (rax, eax, al, rip, zf ...); false = not a register
    std::function<bool(const std::string&, uint64_t&)> reg;
    // n bytes at addr (1, 2, 4, 8); false = unreadable
    std::function<bool(uint64_t, int, uint64_t&)> mem;
    // a name that is not a register: a module, a label
    std::function<bool(const std::string&, uint64_t&)> name;
    // asked before registers and numbers (an auto-assembler script's labels: a label named "cafe" is the label)
    std::function<bool(const std::string&, uint64_t&)> first;
};

// The message for a name nothing knows. A module's file name gets its own: the usual reason is that the program has not
// loaded that module (yet), not that the name is wrong.
inline std::string UnknownName(const std::string& tok) {
    size_t d = tok.rfind('.');
    std::string x = d == std::string::npos ? "" : tok.substr(d + 1);
    for (char& c : x) c = (char)tolower((unsigned char)c);
    for (const char* m : { "dll", "exe", "sys", "drv", "ocx", "cpl", "ax", "asi", "node", "pyd" })
        if (x == m) return "module not loaded: " + tok + " (the process has no module of that name right now)";
    return "unknown name: " + tok + " (not a loaded module, a symbol or a hex number)";
}

class Parser {
public:
    Parser(const std::string& s, const Env& e) : s_(s), e_(e) {}
    bool eval(uint64_t& out, std::string& err) {
        i_ = 0; err_.clear();
        out = orx();
        ws();
        if (err_.empty() && i_ != s_.size()) err_ = "unexpected '" + s_.substr(i_) + "'";
        err = err_;
        return err_.empty();
    }

private:
    const std::string& s_; const Env& e_; size_t i_ = 0; std::string err_;

    void ws() { while (i_ < s_.size() && isspace((unsigned char)s_[i_])) ++i_; }
    bool eat(const char* op) {
        ws(); size_t n = strlen(op);
        if (s_.compare(i_, n, op) != 0) return false;
        // do not split a longer operator: "<" must not eat "<<" or "<=", "&" not "&&", "|" not "||"
        if (n == 1 && i_ + 1 < s_.size()) {
            char c = s_[i_], d = s_[i_ + 1];
            if ((c == '<' || c == '>') && (d == c || d == '=')) return false;
            if ((c == '&' || c == '|') && d == c) return false;
            if ((c == '=' || c == '!') && d == '=' && strcmp(op, "!") == 0) return false;
        }
        i_ += n; return true;
    }
    uint64_t orx() { uint64_t a = andx(); while (err_.empty() && eat("||")) { uint64_t b = andx(); a = (a || b) ? 1 : 0; } return a; }
    uint64_t andx() { uint64_t a = bor(); while (err_.empty() && eat("&&")) { uint64_t b = bor(); a = (a && b) ? 1 : 0; } return a; }
    uint64_t bor() { uint64_t a = bxor(); while (err_.empty() && eat("|")) a |= bxor(); return a; }
    uint64_t bxor() { uint64_t a = band(); while (err_.empty() && eat("^")) a ^= band(); return a; }
    uint64_t band() { uint64_t a = eq(); while (err_.empty() && eat("&")) a &= eq(); return a; }
    uint64_t eq() {
        uint64_t a = rel();
        for (;;) { if (eat("==")) a = a == rel(); else if (eat("!=")) a = a != rel(); else return a; }
    }
    uint64_t rel() {
        uint64_t a = shift();
        for (;;) {
            if (eat("<=")) a = (int64_t)a <= (int64_t)shift();
            else if (eat(">=")) a = (int64_t)a >= (int64_t)shift();
            else if (eat("<")) a = (int64_t)a < (int64_t)shift();
            else if (eat(">")) a = (int64_t)a > (int64_t)shift();
            else return a;
        }
    }
    uint64_t shift() { uint64_t a = add(); for (;;) { if (eat("<<")) a <<= (add() & 63); else if (eat(">>")) a >>= (add() & 63); else return a; } }
    uint64_t add() { uint64_t a = mul(); for (;;) { if (eat("+")) a += mul(); else if (eat("-")) a -= mul(); else return a; } }
    uint64_t mul() {
        uint64_t a = unary();
        for (;;) {
            if (eat("*")) a *= unary();
            else if (eat("/")) { uint64_t b = unary(); if (!b) { err_ = "division by zero"; return 0; } a /= b; }
            else if (eat("%")) { uint64_t b = unary(); if (!b) { err_ = "division by zero"; return 0; } a %= b; }
            else return a;
        }
    }
    uint64_t unary() {
        if (eat("-")) return (uint64_t)(-(int64_t)unary());
        if (eat("!")) return unary() == 0;
        if (eat("~")) return ~unary();
        return primary();
    }
    uint64_t deref(int size) {
        if (!eat("[")) { err_ = "expected ["; return 0; }
        uint64_t a = orx();
        if (!eat("]")) { err_ = "missing ]"; return 0; }
        uint64_t v = 0;
        if (err_.empty() && (!e_.mem || !e_.mem(a, size, v))) { char b[64]; snprintf(b, sizeof b, "cannot read %d byte(s) at 0x%llX", size, (unsigned long long)a); err_ = b; }
        return v;
    }
    uint64_t primary() {
        ws();
        if (i_ >= s_.size()) { err_ = "expected a value"; return 0; }
        if (eat("(")) { uint64_t v = orx(); if (!eat(")")) err_ = "missing )"; return v; }
        if (s_[i_] == '[') return deref(8);
        if (s_[i_] == '.' && i_ + 1 < s_.size() && isdigit((unsigned char)s_[i_ + 1])) {   // .123 = decimal
            ++i_; uint64_t v = 0; while (i_ < s_.size() && isdigit((unsigned char)s_[i_])) v = v * 10 + (uint64_t)(s_[i_++] - '0'); return v;
        }
        if (s_[i_] == '"') {   // "game.exe" (Cheat Engine quotes module names)
            size_t q = s_.find('"', i_ + 1);
            if (q == std::string::npos) { err_ = "missing closing quote"; return 0; }
            std::string tok = s_.substr(i_ + 1, q - i_ - 1); i_ = q + 1; uint64_t v = 0;
            if ((e_.first && e_.first(tok, v)) || (e_.name && e_.name(tok, v))) return v;
            err_ = UnknownName(tok); return 0;
        }
        size_t j = i_;
        while (j < s_.size() && (isalnum((unsigned char)s_[j]) || s_[j] == '_' || s_[j] == '.' || s_[j] == '$' || s_[j] == '@')) ++j;
        std::string tok = s_.substr(i_, j - i_);
        if (tok.empty()) { err_ = std::string("unexpected '") + s_[i_] + "'"; return 0; }
        std::string low = tok; for (char& c : low) c = (char)tolower((unsigned char)c);
        i_ = j;
        static const struct { const char* n; int sz; } sizes[] = { {"byte", 1}, {"word", 2}, {"dword", 4}, {"qword", 8} };
        for (auto& z : sizes) if (low == z.n) { if (!eat(":")) { err_ = "expected : after " + tok; return 0; } return deref(z.sz); }
        uint64_t v = 0;
        if (e_.first && e_.first(tok, v)) return v;
        if (e_.reg && e_.reg(low, v)) return v;
        // hex number (x64dbg default), with or without 0x; $1000 (Cheat Engine)
        std::string h = low.compare(0, 2, "0x") == 0 ? low.substr(2) : low[0] == '$' ? low.substr(1) : low;
        bool hex = !h.empty(); for (char c : h) if (!isxdigit((unsigned char)c)) { hex = false; break; }
        if (hex) return strtoull(h.c_str(), nullptr, 16);
        if (e_.name && e_.name(tok, v)) return v;
        err_ = UnknownName(tok);
        return 0;
    }
};

inline bool Eval(const std::string& s, const Env& e, uint64_t& out, std::string& err) { Parser p(s, e); return p.eval(out, err); }

// "rcx={rcx} name={[rdx+8]}" -> the text with each {expr} replaced by its value in hex (a failed one by {?err}).
inline std::string Format(const std::string& tpl, const Env& e) {
    std::string out; size_t i = 0;
    while (i < tpl.size()) {
        if (tpl[i] == '{') {
            size_t j = tpl.find('}', i);
            if (j != std::string::npos) {
                std::string ex = tpl.substr(i + 1, j - i - 1), err; uint64_t v = 0;
                if (Eval(ex, e, v, err)) { char b[24]; snprintf(b, sizeof b, "%llX", (unsigned long long)v); out += b; }
                else out += "{?" + err + "}";
                i = j + 1; continue;
            }
        }
        out += tpl[i++];
    }
    return out;
}

} // namespace liveexpr
