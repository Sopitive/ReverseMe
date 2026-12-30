// types/UserParse.cpp — top level of the user-header parser (declarations, asserts, pragmas).
#include "types/UserParse.h"

namespace types {

using ulex::T;

UParser::UParser(const std::string& text, UserTypes& uu, std::vector<std::string>& d) : u(uu), diags(d) {
    t = ulex::Lex(text, &defs);
}

bool UParser::fail(const std::string& m) {
    if (err.empty()) err = "line " + std::to_string(cur().line) + ": " + m;
    return false;
}
void UParser::diag(int line, const std::string& m) { diags.push_back("line " + std::to_string(line) + ": " + m); }
bool UParser::expect(const char* s) { if (accept(s)) return true; return fail(std::string("expected '") + s + "', found '" + cur().s + "'"); }

void UParser::skipBalanced() {
    std::string open = cur().s, close = open == "(" ? ")" : open == "{" ? "}" : "]";
    int d = 0;
    for (; cur().k != T::End; ++p) {
        if (cur().k != T::Punct) continue;
        if (cur().s == open) ++d;
        else if (cur().s == close && --d == 0) { ++p; return; }
    }
}

void UParser::skipStatement() {
    while (cur().k != T::End) {
        if (cur().k == T::Punct && (cur().s == "(" || cur().s == "{" || cur().s == "[")) { skipBalanced(); continue; }
        if (cur().k == T::Punct && cur().s == ";") { ++p; return; }
        ++p;
    }
}

bool UParser::run(std::string& e) {
    while (cur().k != T::End) {
        if (!topLevel()) { e = err.empty() ? "parse error" : err; return false; }
    }
    for (auto& s : u.structs)
        if (!s.defined && !s.anon) diag(s.line, "struct " + s.name + " is only forward-declared (usable through pointers)");
    return true;
}

bool UParser::topLevel() {
    const ulex::Tok& k = cur();
    if (k.k == T::Pack) {
        ++p;
        if (k.s == "pop") { pack = packStack.empty() ? 0 : packStack.back(); if (!packStack.empty()) packStack.pop_back(); }
        else if (k.s == "push") packStack.push_back(pack);
        else { packStack.push_back(pack); pack = k.s == "default" ? 0 : atoi(k.s.c_str()); }
        return true;
    }
    if (k.k == T::Punct && k.s == ";") { ++p; return true; }
    if (k.k != T::Ident) return fail("unexpected '" + k.s + "' at top level");
    if (k.s == "_Static_assert" || k.s == "static_assert") { ++p; return assertion(true); }
    if (k.s.find("ASSERT") != std::string::npos && t[p + 1].s == "(") { ++p; return assertion(false); }
    if (k.s == "typedef") { ++p; return typedefDecl(); }
    if (k.s == "struct" || k.s == "union" || k.s == "enum") {
        int line = k.line; UTy base; int def = -1;
        if (!typeSpec(base, def)) return false;
        if (accept(";")) return true;
        diag(line, "skipped a variable declaration of a struct type");
        skipStatement(); return true;
    }
    // `extern ...;`, prototypes, other macro uses: not types
    if (t[p + 1].s == "(" && t[p + 1].k == T::Punct) { ++p; skipBalanced(); accept(";"); return true; }
    diag(k.line, "skipped a declaration starting with '" + k.s + "'");
    skipStatement();
    return true;
}

// `(...)` of _Static_assert / *_ASSERT_SIZE(T, N) / *_ASSERT_OFFSET(T, f, N); anything else in
// an assert is skipped (it is the compiler's job, not ours).
bool UParser::assertion(bool isStatic) {
    if (!is("(")) return fail("expected '(' after an assert");
    int line = cur().line; size_t a = p; skipBalanced();
    std::vector<ulex::Tok> in(t.begin() + a + 1, t.begin() + p - 1);
    accept(";");
    auto num = [&](const ulex::Tok& x, uint64_t& v) {
        if (x.k == T::Num) { v = x.v; return true; }
        auto d = defs.find(x.s); if (x.k == T::Ident && d != defs.end()) { v = d->second; return true; }
        return false; };
    UAssert as; as.line = line;
    if (!isStatic) {   // macro: split the arguments at depth-0 commas
        std::vector<std::vector<ulex::Tok>> args(1); int d = 0;
        for (auto& x : in) {
            if (x.k == T::Punct && (x.s == "(" || x.s == "[")) ++d;
            if (x.k == T::Punct && (x.s == ")" || x.s == "]")) --d;
            if (d == 0 && x.k == T::Punct && x.s == ",") { args.emplace_back(); continue; }
            if (x.k == T::Ident && (x.s == "struct" || x.s == "union")) continue;
            args.back().push_back(x);
        }
        bool off = t[a - 1].s.find("OFFSET") != std::string::npos;
        if (args.size() != (off ? 3u : 2u) || args[0].size() != 1 || args.back().size() != 1 || !num(args.back()[0], as.value)) {
            diag(line, "assert not understood (skipped)"); return true; }
        as.type = args[0][0].s; as.offsetOf = off;
        if (off) for (auto& x : args[1]) as.field += x.s;
        u.asserts.push_back(as); return true;
    }
    // _Static_assert(sizeof(struct T) == N, "...") / offsetof(T, a.b) == N, either side of ==
    for (size_t i = 0; i < in.size(); ++i) {
        if (in[i].k != T::Ident || (in[i].s != "sizeof" && in[i].s != "offsetof") || i + 1 >= in.size() || in[i + 1].s != "(") continue;
        as.offsetOf = in[i].s == "offsetof";
        size_t j = i + 2;
        while (j < in.size() && (in[j].s == "struct" || in[j].s == "union")) ++j;
        if (j >= in.size() || in[j].k != T::Ident) break;
        as.type = in[j++].s;
        if (as.offsetOf) { if (j >= in.size() || in[j].s != ",") break; ++j; while (j < in.size() && in[j].s != ")") as.field += in[j++].s; }
        if (j >= in.size() || in[j].s != ")") break;
        ++j;
        if (j + 1 < in.size() && in[j].s == "==" && num(in[j + 1], as.value)) { u.asserts.push_back(as); return true; }
        if (i >= 2 && in[i - 1].s == "==" && num(in[i - 2], as.value)) { u.asserts.push_back(as); return true; }
        break;
    }
    diag(line, "static assert not understood (skipped)");
    return true;
}

} // namespace types
