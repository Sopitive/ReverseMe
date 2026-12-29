#pragma once
// DecompFinish.h -- last text pass over the legacy engine's pseudo-C, run by every CLI path that
// prints or scores it (after DecompPostProcess's postProcess + readability, and after the
// decompile cache, so the cache stores one form and both views come from it).
//
//  1. Call arguments: the emitter tags each call with `/*@A a, b */` (arity from the callee's
//     own code, values = the argument registers as the namer renamed them). Here `f(...)` on
//     that line becomes `f(a, b)` and the marker goes away.
//  2. Clutter: unless `annotate` (--annotate), the per-line evidence comments the emitter writes
//     for auditing (`/* args: ... */`, `/* -> 0x... */`, `ret@` notes, uninit-in-scope lists,
//     prologue-param notes ...) are dropped. They stay one flag away.
#include <string>
#include <vector>
#include <cctype>
#include <cstring>
#include <map>

namespace decfin {

inline void SplitLines(const std::string& t, std::vector<std::string>& v) {
    size_t s = 0;
    for (size_t i = 0; i <= t.size(); ++i)
        if (i == t.size() || t[i] == '\n') { v.push_back(t.substr(s, i - s)); s = i + 1; }
    if (!t.empty() && t.back() == '\n') v.pop_back();
}
inline std::string JoinLines(const std::vector<std::string>& v) {
    std::string o; for (auto& l : v) { o += l; o += '\n'; } return o;
}
inline void RTrim(std::string& s) { while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.pop_back(); }

// `f(...)` + `/*@A x, y */` on the same line -> `f(x, y)`. A marker with no `(...)` before it
// (the call was folded into something else) is just dropped.
inline void PlaceCallArgs(std::string& l) {
    for (;;) {
        size_t m = l.find("/*@A");
        if (m == std::string::npos) return;
        // later passes may have annotated a value inside the marker (`0x756E6974 /* 'unit' */`)
        size_t e = std::string::npos;
        for (size_t i = m + 4, depth = 0; i + 1 < l.size(); ++i) {
            if (l.compare(i, 2, "/*") == 0) { ++depth; ++i; }
            else if (l.compare(i, 2, "*/") == 0) { if (depth == 0) { e = i; break; } --depth; ++i; }
        }
        if (e == std::string::npos) return;
        std::string args = l.substr(m + 4, e - m - 4);
        while (!args.empty() && args.front() == ' ') args.erase(0, 1);
        RTrim(args);
        size_t ms = m; while (ms > 0 && (l[ms - 1] == ' ' || l[ms - 1] == '\t')) --ms;
        l.erase(ms, e + 2 - ms);
        size_t c = l.rfind("(...)", ms);
        if (c != std::string::npos) l.replace(c, 5, "(" + args + ")");
    }
}

// Remove every `/* ... */` on the line whose body starts with one of `pfx` (after spaces).
inline void DropBlockComments(std::string& l, const std::vector<const char*>& pfx) {
    size_t p = 0;
    while ((p = l.find("/*", p)) != std::string::npos) {
        size_t e = l.find("*/", p + 2); if (e == std::string::npos) return;
        size_t b = p + 2; while (b < e && l[b] == ' ') ++b;
        bool hit = false; for (const char* f : pfx) if (l.compare(b, strlen(f), f) == 0) { hit = true; break; }
        if (!hit) { p = e + 2; continue; }
        size_t s = p; while (s > 0 && (l[s - 1] == ' ' || l[s - 1] == '\t')) --s;
        l.erase(s, e + 2 - s); p = s;
    }
}
// Remove a trailing `// ...` whose text starts with one of `pfx`.
inline void DropLineComment(std::string& l, const std::vector<const char*>& pfx) {
    size_t p = l.find("//"); if (p == std::string::npos) return;
    size_t b = p + 2; while (b < l.size() && l[b] == ' ') ++b;
    for (const char* f : pfx) if (l.compare(b, strlen(f), f) == 0) { l.erase(p); RTrim(l); return; }
}
inline bool StartsWithTrim(const std::string& l, const char* pfx) {
    size_t a = l.find_first_not_of(" \t"); return a != std::string::npos && l.compare(a, strlen(pfx), pfx) == 0;
}

// `= 0x3F800000; /* 1.0f */` (a float stored as its bit pattern) -> `= 1.0f;`
inline void FoldFloatBits(std::string& l) {
    // inline form first: `0x3F800000 /* 1.0f */` anywhere on the line
    for (size_t c = 0; (c = l.find(" /* ", c)) != std::string::npos; ) {
        size_t e = l.find(" */", c + 4); if (e == std::string::npos) break;
        std::string f = l.substr(c + 4, e - c - 4);
        bool fl = f.size() >= 2 && f.back() == 'f';
        for (size_t i = 0; fl && i + 1 < f.size(); ++i) { char ch = f[i]; if (!(isdigit((unsigned char)ch) || ch == '.' || ch == '-' || ch == 'e' || ch == '+')) fl = false; }
        size_t h = c; while (h > 0 && isxdigit((unsigned char)l[h - 1])) --h;
        if (fl && h >= 2 && l[h - 1] == 'x' && l[h - 2] == '0' && h < c) { l.replace(h - 2, e + 3 - (h - 2), f); c = h - 2 + f.size(); }
        else c = e + 3;
    }
    size_t c = l.find("/* ");
    if (c == std::string::npos) return;
    size_t e = l.find(" */", c + 3); if (e == std::string::npos || e + 3 != l.size()) return;
    std::string f = l.substr(c + 3, e - c - 3);
    if (f.size() < 2 || f.back() != 'f') return;
    for (char ch : f.substr(0, f.size() - 1)) if (!(isdigit((unsigned char)ch) || ch == '.' || ch == '-' || ch == 'e' || ch == '+')) return;
    size_t k = c; while (k > 0 && l[k - 1] == ' ') --k;
    if (k == 0 || l[k - 1] != ';') return;
    size_t h = l.rfind("0x", k); if (h == std::string::npos) return;
    for (size_t i = h + 2; i + 1 < k; ++i) if (!isxdigit((unsigned char)l[i])) return;
    if (h == 0 || l[h - 1] != ' ') return;
    l = l.substr(0, h) + f + ";";
}

// The emitter's audit trail: evidence that lets a reader check a line against the listing.
// Useful when auditing, noise when reading, so it is opt-in.
inline void StripClutter(std::vector<std::string>& L) {
    static const std::vector<const char*> block = { "-> 0x", "args:", "args unknown", "return value */", "ret@", "fmt ", "vt[", "callee refs",
        "noreturn", "bit", "INFINITY", "CONSTANT movabs", "jump-table @", "rcx", "rdx", "r8", "r9", "stack +", "16-byte XMM move", "8-byte XMM move" };
    static const std::vector<const char*> lineC = { "signed", "truncate", "return ", "bit test:" };
    std::vector<std::string> out; out.reserve(L.size());
    bool haveSwitch = false;                     // a reconstructed switch makes the case-list note redundant
    for (auto& l : L) if (l.find("switch (") != std::string::npos) haveSwitch = true;
    for (auto& l0 : L) {
        std::string l = l0;
        if (StartsWithTrim(l, "// decompile-native ") || StartsWithTrim(l, "//   PE: ") || StartsWithTrim(l, "//   reachable: ") ||
            StartsWithTrim(l, "//   resolved ") || StartsWithTrim(l, "//   decoded extent") || StartsWithTrim(l, "//   estimated extent") ||
            l == "//") continue;
        if (haveSwitch && (StartsWithTrim(l, "// switch @ ") || StartsWithTrim(l, "//   case ") || StartsWithTrim(l, "//   NOTE: index is biased") || StartsWithTrim(l, "//   …"))) continue;
        if (StartsWithTrim(l, "// params (recovered from prologue)") || StartsWithTrim(l, "// (uninit-in-scope") ||
            StartsWithTrim(l, "// stack alloc") || StartsWithTrim(l, "//   NOTE: tail-call at") ||
            (StartsWithTrim(l, "// (") && l.find("uninit-in-scope") != std::string::npos)) continue;
        DropBlockComments(l, block);
        size_t v = l.find("   ; ["); if (v != std::string::npos) { l.erase(v); }      // listing tags ([vcall +0x10], [indirect_call])
        FoldFloatBits(l);
        DropLineComment(l, lineC);
        RTrim(l);
        out.push_back(l);
    }
    L.swap(out);
}

// Pull `/*@X<hex>[,<hex>...]*/` off a line; returns the ids (empty if no marker).
inline std::vector<std::string> TakeMarker(std::string& l, const char* tag) {
    std::vector<std::string> ids;
    size_t m = l.find(tag); if (m == std::string::npos) return ids;
    size_t e = l.find("*/", m); if (e == std::string::npos) return ids;
    std::string body = l.substr(m + strlen(tag), e - m - strlen(tag));
    for (size_t p = 0; p <= body.size();) { size_t c = body.find(',', p); if (c == std::string::npos) c = body.size(); if (c > p) ids.push_back(body.substr(p, c - p)); p = c + 1; }
    size_t s = m; while (s > 0 && (l[s - 1] == ' ' || l[s - 1] == '\t')) --s;
    l.erase(s, e + 2 - s);
    return ids;
}
inline bool IsIdent(const std::string& v) {
    if (v.empty() || !(isalpha((unsigned char)v[0]) || v[0] == '_')) return false;
    for (char c : v) if (!(isalnum((unsigned char)c) || c == '_')) return false;
    return true;
}
// Code part of a line: comments stripped, trimmed.
inline std::string CodeOf(const std::string& l) {
    std::string t = l;
    for (size_t c; (c = t.find("/*")) != std::string::npos; ) { size_t e = t.find("*/", c + 2); t.erase(c, e == std::string::npos ? std::string::npos : e + 2 - c); }
    size_t d = t.find("//"); if (d != std::string::npos) t.erase(d);
    size_t a = t.find_first_not_of(" \t"); if (a == std::string::npos) return ""; t = t.substr(a); RTrim(t); return t;
}
// What a def line leaves in rax: `V = ...;` / `V op= ...;` / `V++;` -> V; a bare call -> "()".
inline std::string DefValue(const std::string& code) {
    if (code.empty() || code.back() != ';') return "";
    std::string b = code.substr(0, code.size() - 1);
    size_t eq = b.find('=');
    if (eq != std::string::npos && eq > 0 && b[eq + 1] != '=') {
        size_t le = eq; if (strchr("+-*/%&|^", b[le - 1])) --le;
        if (le >= 2 && (b.compare(le - 2, 2, "<<") == 0 || b.compare(le - 2, 2, ">>") == 0)) le -= 2;
        std::string v = b.substr(0, le); RTrim(v);
        if (IsIdent(v) && v != "return") return v;
        return "";
    }
    if (b.size() > 2 && (b.compare(b.size() - 2, 2, "++") == 0 || b.compare(b.size() - 2, 2, "--") == 0)) {
        std::string v = b.substr(0, b.size() - 2); return IsIdent(v) ? v : ""; }
    size_t op = b.find('('); if (op == std::string::npos || b.back() != ')') return "";
    std::string head = b.substr(0, op); RTrim(head);
    if (head.empty() || head == "if" || head == "while" || head == "switch" || head == "return") return "";
    return "()";
}
// `return;  /*@R a,b*/` -> `return <value>;` where every reaching def of rax assigned the same thing.
inline void ResolveReturns(std::vector<std::string>& L) {
    std::map<std::string, size_t> defLine;
    for (size_t i = 0; i < L.size(); ++i) for (auto& id : TakeMarker(L[i], "/*@D")) defLine.emplace(id, i);
    for (size_t i = 0; i < L.size(); ++i) {
        auto ids = TakeMarker(L[i], "/*@R");
        if (ids.empty()) continue;
        std::string code = CodeOf(L[i]);
        if (code != "return;") continue;
        std::string val; bool ok = true; size_t callIdx = std::string::npos;
        for (auto& id : ids) {
            auto it = defLine.find(id); if (it == defLine.end()) { ok = false; break; }
            std::string v = DefValue(CodeOf(L[it->second]));
            if (v.empty()) { ok = false; break; }
            if (v == "()") { if (ids.size() != 1) { ok = false; break; } callIdx = it->second; }
            if (!val.empty() && v != val) { ok = false; break; }
            val = v;
        }
        if (!ok || val.empty()) continue;
        size_t r = L[i].find("return;");
        if (val != "()") { L[i].replace(r, 7, "return " + val + ";"); continue; }
        // a bare call: fold it into the return when nothing but labels/blank lines separate them
        bool adjacent = callIdx < i;
        for (size_t k = callIdx + 1; adjacent && k < i; ++k) {
            std::string c = CodeOf(L[k]);
            if (!(c.empty() || (c.back() == ':' && IsIdent(c.substr(0, c.size() - 1))))) adjacent = false;
        }
        std::string call = CodeOf(L[callIdx]); call.pop_back();
        if (adjacent) { L[i].replace(r, 7, "return " + call + ";"); L[callIdx].clear(); L[callIdx] = "\x01"; }
        else {
            size_t a = L[callIdx].find_first_not_of(" \t");
            L[callIdx] = L[callIdx].substr(0, a) + "result = " + call + ";";
            L[i].replace(r, 7, "return result;");
        }
    }
    std::vector<std::string> o; for (auto& l : L) if (l != "\x01") o.push_back(l); L.swap(o);
}

// ---------------------------------------------------------------- temporaries
inline bool FullyWrapped(const std::string& e) {
    if (e.size() < 2 || e.front() != '(' || e.back() != ')') return false;
    int d = 0; for (size_t i = 0; i < e.size(); ++i) { if (e[i] == '(') ++d; else if (e[i] == ')' && --d == 0 && i + 1 < e.size()) return false; }
    return true;
}
// Per-web pseudo variables (bVar3, iVar12, lVar1, sVar2, xVar7) and the `result` the return pass
// may introduce. Only these are ever substituted or dropped: they have no storage outside the
// listing, so removing a def cannot lose a store.
inline bool IsTemp(const std::string& v) {
    if (v == "result") return true;
    if (v.size() < 5 || !strchr("bsilx", v[0]) || v.compare(1, 3, "Var") != 0) return false;
    for (size_t k = 4; k < v.size(); ++k) if (!isdigit((unsigned char)v[k])) return false;
    return true;
}
inline bool IdAt(const std::string& s, size_t i) { return i < s.size() && (isalnum((unsigned char)s[i]) || s[i] == '_'); }
// Whole-word occurrences of `v` in `s` (string literals skipped).
inline int CountWord(const std::string& s, const std::string& v) {
    int n = 0; bool q = false;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '"' && (i == 0 || s[i - 1] != '\\')) q = !q;
        if (q) continue;
        if (s.compare(i, v.size(), v) == 0 && !(i > 0 && IdAt(s, i - 1)) && !IdAt(s, i + v.size())) { ++n; i += v.size() - 1; }
    }
    return n;
}
inline std::string ReplaceWord(const std::string& s, const std::string& v, const std::string& by) {
    std::string o; bool q = false;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '"' && (i == 0 || s[i - 1] != '\\')) q = !q;
        if (!q && s.compare(i, v.size(), v) == 0 && !(i > 0 && IdAt(s, i - 1)) && !IdAt(s, i + v.size())) { o += by; i += v.size() - 1; continue; }
        o += s[i];
    }
    return o;
}
// `V = expr;` with V a temp (no compound op): fills var/expr.
inline bool ParseTempDef(const std::string& code, std::string& var, std::string& expr) {
    if (code.size() < 4 || code.back() != ';') return false;
    size_t eq = code.find(" = "); if (eq == std::string::npos) return false;
    var = code.substr(0, eq); if (!IsTemp(var)) return false;
    expr = code.substr(eq + 3, code.size() - eq - 4);
    return !expr.empty();
}
// Does the text contain a call `name(` / `)(` (not a cast, not a keyword)?
inline bool HasCall(const std::string& e) {
    for (size_t i = 0; i < e.size(); ++i) {
        if (e[i] != '(' || i == 0) continue;
        size_t k = i; while (k > 0 && e[k - 1] == ' ') --k;
        if (k == 0) continue;
        if (e[k - 1] == ')') {                                    // `(*fp)(...)` / `(*x->f)(...)`, not a cast `(u16*)(...)`
            int d = 0; size_t o = k - 1;
            for (;; --o) { if (e[o] == ')') ++d; else if (e[o] == '(' && --d == 0) break; if (o == 0) break; }
            if (e[o] == '(' && o + 1 < e.size() && e[o + 1] == '*') return true;
            continue; }
        if (!IdAt(e, k - 1)) continue;
        size_t b = k; while (b > 0 && IdAt(e, b - 1)) --b;
        std::string w = e.substr(b, k - b);
        if (w == "if" || w == "while" || w == "switch" || w == "return" || w == "sizeof" || w == "for") continue;
        return true;
    }
    return false;
}
inline bool ReadsMemory(const std::string& e) {
    for (size_t i = 0; i < e.size(); ++i) {
        if (e.compare(i, 2, "->") == 0 || e[i] == '[') return true;
        if (e[i] == '*' && i + 1 < e.size() && (e[i + 1] == '(' || IdAt(e, i + 1))) return true;   // deref (multiply is ` * `)
        if (e.compare(i, 2, "g_") == 0 && !(i > 0 && IdAt(e, i - 1))) return true;               // globals live in memory
    }
    return false;
}
// Identifiers a statement assigns (`X = `, `X op= `, `X++`, `X--`); "*" when it stores through memory.
inline std::vector<std::string> Assigned(const std::string& code) {
    std::vector<std::string> v;
    size_t eq = std::string::npos;
    for (size_t i = 1; i + 1 < code.size(); ++i)
        if (code[i] == '=' && code[i + 1] != '=' && !strchr("=!<>", code[i - 1])) { eq = i; break; }
    if (eq != std::string::npos) {
        size_t le = eq; while (le > 0 && strchr("+-*/%&|^<> ", code[le - 1])) --le;
        std::string lhs = code.substr(0, le);
        if (IsIdent(lhs)) v.push_back(lhs); else v.push_back("*");
    }
    if (code.size() > 3 && (code.compare(code.size() - 3, 3, "++;") == 0 || code.compare(code.size() - 3, 3, "--;") == 0)) {
        std::string x = code.substr(0, code.size() - 3); v.push_back(IsIdent(x) ? x : "*"); }
    return v;
}
inline bool IsLabelLine(const std::string& c) { return c.size() > 1 && c.back() == ':' && IsIdent(c.substr(0, c.size() - 1)); }
inline std::string Indent(const std::string& l) { size_t a = l.find_first_not_of(" \t"); return a == std::string::npos ? l : l.substr(0, a); }
inline bool NeedsParens(const std::string& e) {
    int d = 0;
    for (size_t i = 0; i < e.size(); ++i) {
        char c = e[i];
        if (c == '(' || c == '[') ++d; else if (c == ')' || c == ']') --d;
        else if (d == 0 && (c == ' ' || c == '?' )) return true;
    }
    return false;
}

// Forward-substitute single-use temporaries and drop dead ones. A def `V = e;` whose only use
// is a few statements later, with nothing in between that could change what `e` reads, is
// folded into that use; a def never used again is removed (or kept as a bare call). `V = a;`
// followed directly by `V op= b;` merges first. Purely textual, so it is deliberately strict:
// no labels or block boundaries between def and use, at most 6 statements apart.
inline bool ParseNum(const std::string& t, long long& v) {
    if (t.empty()) return false; char* end = nullptr;
    if (t.size() > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) v = (long long) strtoull(t.c_str() + 2, &end, 16);
    else if (isdigit((unsigned char)t[0])) v = strtoll(t.c_str(), &end, 10); else return false;
    return end && *end == 0;
}
// `e op c` where e = `A + c1` / `A - c1` (possibly bracketed) and c, c1 constants -> `A + (c1 op c)`.
inline std::string FoldAddConst(const std::string& e, const std::string& op, const std::string& rhs) {
    long long c2; if ((op != "+" && op != "-") || !ParseNum(rhs, c2)) return "";
    std::string b = e; while (FullyWrapped(b)) b = b.substr(1, b.size() - 2);
    size_t sp = b.rfind(' '); if (sp == std::string::npos || sp < 2 || b[sp - 2] != ' ') return "";
    char o1 = b[sp - 1]; long long c1; if ((o1 != '+' && o1 != '-') || !ParseNum(b.substr(sp + 1), c1)) return "";
    std::string a = b.substr(0, sp - 2);
    { int d = 0; for (char ch : a) { if (ch == '(' || ch == '[') ++d; else if (ch == ')' || ch == ']') --d;
        else if (d == 0 && strchr("<>&|^?=!%:", ch)) return ""; } }          // only + - * / at the top: same parse after folding
    long long r = (o1 == '+' ? c1 : -c1) + (op == "+" ? c2 : -c2);
    char buf[40]; if (r >= 0) snprintf(buf, sizeof buf, " + 0x%llX", r); else snprintf(buf, sizeof buf, " - 0x%llX", -r);
    return r == 0 ? a : a + buf;
}
inline std::string SubstituteUse(const std::string& line, const std::string& v, const std::string& e);
inline std::string Paren(const std::string& e) { return (FullyWrapped(e) || !NeedsParens(e)) ? e : "(" + e + ")"; }
inline void PropagateTemps(std::vector<std::string>& L) {
    const std::string DEL = "\x01";
    auto idsOf = [](const std::string& e) { std::vector<std::string> ids; bool q = false;
        for (size_t k = 0; k < e.size();) {
            if (e[k] == '"') { q = !q; ++k; continue; }
            if (!q && (isalpha((unsigned char)e[k]) || e[k] == '_') && !(k > 0 && IdAt(e, k - 1))) { size_t b = k; while (IdAt(e, k)) ++k; ids.push_back(e.substr(b, k - b)); }
            else ++k; }
        return ids; };
    for (int round = 0; round < 20; ++round) {
        bool changed = false;
        std::map<std::string, int> cnt;
        std::map<std::string, int> constCnt;
        for (auto& l : L) if (l != DEL) {
            std::string c = CodeOf(l);
            for (auto& id : idsOf(c)) if (IsTemp(id)) cnt[id]++;
            for (size_t k = 0; k < c.size(); ++k) {
                if (!isdigit((unsigned char)c[k]) || (k > 0 && IdAt(c, k - 1))) continue;
                size_t b = k; while (IdAt(c, k)) ++k; constCnt[c.substr(b, k - b)]++;
            }
        }
        for (size_t i = 0; i < L.size(); ++i) {
            if (L[i] == DEL) continue;
            std::string c = CodeOf(L[i]), v, e;
            if (!ParseTempDef(c, v, e) || CountWord(e, v)) continue;
            // `V = a;` + `V op= b;` -> `V = (a) op b;`
            size_t n = i + 1; while (n < L.size() && (L[n] == DEL || CodeOf(L[n]).empty())) ++n;
            if (n < L.size()) {
                std::string cn = CodeOf(L[n]);
                if (cn.compare(0, v.size() + 1, v + " ") == 0 && cn.size() > v.size() + 4) {
                    size_t o = v.size() + 1; size_t q = cn.find("= ", o);
                    if (q != std::string::npos && q > o && q - o <= 2 && strchr("+-*/%&|^<>", cn[o]) && CountWord(cn.substr(q + 2), v) == 0) {
                        std::string op = cn.substr(o, q - o);
                        std::string rhs = cn.substr(q + 2, cn.size() - q - 3);
                        std::string f = FoldAddConst(e, op, rhs);
                        L[i] = Indent(L[i]) + v + " = " + (f.empty() ? Paren(e) + " " + op + " " + Paren(rhs) : f) + ";";
                        L[n] = DEL; cnt[v]--; changed = true; continue;
                    }
                }
            }
            int occ = cnt[v];
            if (occ == 1) {                                         // dead
                if (HasCall(e)) {
                    size_t op = e.find('(');
                    if (op != std::string::npos && e.back() == ')' && IsIdent(e.substr(0, op))) { L[i] = Indent(L[i]) + e + ";"; cnt[v] = 0; changed = true; }
                    continue;
                }
                // Keep a dead def that is the only place a string or a constant shows up: it is
                // usually argument setup for a call whose arity we under-counted.
                if (e.find('"') != std::string::npos) continue;
                bool lone = false;
                for (size_t k = 0; k < e.size(); ++k) {
                    if (!isdigit((unsigned char)e[k]) || (k > 0 && IdAt(e, k - 1))) continue;
                    size_t b = k; while (IdAt(e, k)) ++k;
                    std::string num = e.substr(b, k - b); long long nv = 0;
                    if (ParseNum(num, nv) && nv != 0 && nv != 1 && constCnt[num] <= 1) lone = true;
                }
                if (lone) continue;
                for (auto& id : idsOf(e)) if (cnt.count(id)) cnt[id]--;
                L[i] = DEL; cnt[v] = 0; changed = true; continue;
            }
            if (occ < 2) continue;
            bool mem = ReadsMemory(e), call = HasCall(e);
            std::vector<std::string> ids = idsOf(e);
            int stmts = 0;
            for (size_t j = i + 1; j < L.size() && stmts <= 6; ++j) {
                if (L[j] == DEL) continue;
                std::string cj = CodeOf(L[j]);
                if (cj.empty()) continue;
                if (CountWord(cj, v)) {
                    auto as = Assigned(cj);
                    if (!as.empty() && as[0] == v) {                             // `v op= rhs;` -> `v = (e) op rhs;`
                        size_t o = v.size() + 1, q = cj.find("= ", o);
                        if (cj.compare(0, o, v + " ") != 0 || q == std::string::npos || q <= o || q - o > 2 || !strchr("+-*/%&|^<>", cj[o])) break;
                        std::string rhs = cj.substr(q + 2, cj.size() - q - 3);
                        if (CountWord(rhs, v) || (call && HasCall(rhs))) break;
                        std::string f = FoldAddConst(e, cj.substr(o, q - o), rhs);
                        L[j] = Indent(L[j]) + v + " = " + (f.empty() ? Paren(e) + " " + cj.substr(o, q - o) + " " + Paren(rhs) : f) + ";";
                        L[i] = DEL; cnt[v]--; changed = true; break;
                    }
                    if (occ != 2) break;                                          // more uses: keep the variable
                    if (call && HasCall(ReplaceWord(cj, v, "0"))) break;        // would reorder two calls
                    if (cj.compare(0, 1, "}") == 0) break;                       // `} while (v ...)`: crosses the back edge
                    std::string ind = Indent(L[j]);
                    L[j] = ind + SubstituteUse(L[j].substr(ind.size()), v, e);
                    L[i] = DEL; cnt[v] = 0; changed = true; break;
                }
                if (IsLabelLine(cj) || cj.find('{') != std::string::npos || cj.find('}') != std::string::npos) break;
                if (cj.compare(0, 5, "goto ") == 0 || cj.compare(0, 6, "return") == 0 || cj.compare(0, 6, "break;") == 0 || cj.compare(0, 5, "case ") == 0) break;
                if (call) break;                                             // keep calls in place
                bool clobber = mem && HasCall(cj);
                for (auto& a : Assigned(cj)) {
                    bool isParam = a.size() > 1 && a[0] == 'p' && a.find_first_not_of("0123456789", 1) == std::string::npos;
                    if (a == "*" || (!IsTemp(a) && !isParam)) { if (mem) clobber = true; }   // a store (locals may alias a pointer e reads)
                    if (a == "*") continue;
                    for (auto& id : ids) if (id == a) clobber = true;
                }
                if (clobber) break;
                ++stmts;
            }
        }
        if (!changed) break;
    }
    std::vector<std::string> o; for (auto& l : L) if (l != DEL) o.push_back(l); L.swap(o);
}

// Replace the use of `v` in a statement by `e`, bracketing only where precedence needs it:
// a whole argument, a whole assignment RHS or a whole return value takes `e` bare.
inline std::string SubstituteUse(const std::string& line, const std::string& v, const std::string& e) {
    std::string bare = e;
    while (FullyWrapped(bare)) bare = bare.substr(1, bare.size() - 2);
    // Inside a larger expression only a postfix-primary (`x`, `0x10`, `f(a)`, `p->f[2]`) goes in
    // bare; `*(u64*)(p)` next to `->` must keep its own brackets.
    auto primary = [](const std::string& x) -> bool {
        if (x.empty()) return false;
        if (FullyWrapped(x) || x[0] == '"') return true;
        size_t i = 0;
        if (isdigit((unsigned char)x[0])) { while (i < x.size() && IdAt(x, i)) ++i; return i == x.size(); }
        if (x[0] == '(') { int d = 0; for (; i < x.size(); ++i) { if (x[i] == '(') ++d; else if (x[i] == ')' && --d == 0) break; }
            if (i >= x.size()) return false; ++i;
            if (i >= x.size() || x[i] != '(') return false; }          // `(*fp)(args)`: a call through a pointer
        else if (!(isalpha((unsigned char)x[0]) || x[0] == '_')) return false;
        while (i < x.size() && IdAt(x, i)) ++i;
        while (i < x.size()) {
            if (x.compare(i, 2, "->") == 0) { i += 2; size_t b = i; while (i < x.size() && IdAt(x, i)) ++i; if (i == b) return false; continue; }
            if (x[i] == '.') { ++i; while (i < x.size() && IdAt(x, i)) ++i; continue; }
            if (x[i] == '(' || x[i] == '[') { char o = x[i], c = o == '(' ? ')' : ']'; int d = 0; size_t k = i;
                for (; k < x.size(); ++k) { if (x[k] == o) ++d; else if (x[k] == c && --d == 0) break; }
                if (k >= x.size()) return false; i = k + 1; continue; }
            return false;
        }
        return true; };
    std::string wrapped = primary(bare) ? bare : FullyWrapped(e) ? e : "(" + bare + ")";
    std::string o; bool q = false;
    for (size_t i = 0; i < line.size(); ++i) {
        if (line[i] == '"' && (i == 0 || line[i - 1] != '\\')) q = !q;
        if (!q && line.compare(i, v.size(), v) == 0 && !(i > 0 && IdAt(line, i - 1)) && !IdAt(line, i + v.size())) {
            size_t a = o.find_last_not_of(" \t"); char pc = a == std::string::npos ? 0 : o[a];
            size_t b = line.find_first_not_of(" \t", i + v.size()); char nc = b == std::string::npos ? 0 : line[b];
            bool assignRhs = pc == '=' && a > 0 && !strchr("=!<>+-*/%&|^", o[a - 1]);
            bool ret = a != std::string::npos && a >= 5 && o.compare(a - 5, 6, "return") == 0;
            bool whole = (pc == '(' || pc == ',' || assignRhs || ret) && (nc == ')' || nc == ',' || nc == ';');
            o += whole ? bare : wrapped; i += v.size() - 1; continue;
        }
        o += line[i];
    }
    return o;
}

// ---------------------------------------------------------------- gotos
inline std::string GotoTarget(const std::string& code) {     // `goto L;` or `if (...) goto L;` -> L
    size_t g = code.rfind("goto ");
    if (g == std::string::npos || code.back() != ';') return "";
    std::string l = code.substr(g + 5, code.size() - g - 6);
    return IsIdent(l) ? l : "";
}
// `goto L;` where L's code is a bare `return ...;` (or the function's closing brace) becomes that
// return; a goto to the very next label is dropped; labels nothing jumps to any more go away.
inline void GotoToReturn(std::vector<std::string>& L) {
    std::map<std::string, size_t> lab;
    for (size_t i = 0; i < L.size(); ++i) { std::string c = CodeOf(L[i]); if (IsLabelLine(c)) lab[c.substr(0, c.size() - 1)] = i; }
    size_t lastBrace = L.size(); while (lastBrace > 0 && CodeOf(L[lastBrace - 1]).empty()) --lastBrace;
    if (lastBrace > 0) --lastBrace;                                   // index of the function's closing `}`
    for (size_t i = 0; i < L.size(); ++i) {
        std::string c = CodeOf(L[i]); std::string t = GotoTarget(c);
        if (t.empty() || !lab.count(t)) continue;
        size_t j = lab[t] + 1;
        while (j < L.size() && (CodeOf(L[j]).empty() || IsLabelLine(CodeOf(L[j])))) ++j;
        if (j >= L.size()) continue;
        std::string r = CodeOf(L[j]), with;
        if (r.compare(0, 6, "return") == 0 && (r.size() == 7 || r[6] == ' ' || r[6] == ';')) with = r;
        else if (r == "}" && j == lastBrace) with = "return;";
        else {
            size_t k = i + 1; while (k < L.size() && CodeOf(L[k]).empty()) ++k;
            if (k == lab[t] && c.compare(0, 5, "goto ") == 0) { L[i] = "\x01"; }   // falls through to it anyway
            continue;
        }
        size_t g = L[i].rfind("goto "); size_t e = L[i].find(';', g);
        L[i] = L[i].substr(0, g) + with + L[i].substr(e + 1);
    }
    // drop labels with no remaining goto (and the deleted lines)
    std::map<std::string, int> refs;
    for (auto& l : L) { if (l == "\x01") continue; std::string t = GotoTarget(CodeOf(l)); if (!t.empty()) refs[t]++;
        for (size_t p = l.find("loc_"); p != std::string::npos; p = l.find("loc_", p + 4)) {   // `case N: goto`, tables, other mentions
            size_t e = p; while (IdAt(l, e)) ++e; std::string w = l.substr(p, e - p);
            if (!(e < l.size() && l[e] == ':' && CodeOf(l) == w + ":")) refs[w] += 0; } }
    // A computed jump (`goto iVar3;` / a switch) reaches labels nothing names: keep every label then.
    bool computed = false;
    for (auto& l : L) { std::string c = CodeOf(l); size_t g = c.find("goto ");
        if (c.find("switch (") != std::string::npos || (g != std::string::npos && c.compare(g + 5, 4, "loc_") != 0)) computed = true; }
    std::vector<std::string> o;
    bool dead = false;                       // after an unconditional return/goto, until a label or block edge
    for (auto& l : L) {
        if (l == "\x01") continue;
        std::string c = CodeOf(l);
        if (!computed && IsLabelLine(c) && c.compare(0, 4, "loc_") == 0 && !refs[c.substr(0, c.size() - 1)]) {
            if (!o.empty() && CodeOf(o.back()).empty()) o.pop_back();      // and the blank line before it
            continue; }
        if (dead) {
            if (c.empty()) continue;
            bool edge = IsLabelLine(c) || c.find('{') != std::string::npos || c.find('}') != std::string::npos
                        || c.compare(0, 5, "case ") == 0 || c.compare(0, 8, "default:") == 0;
            if (!edge) continue;
            dead = false;
        }
        o.push_back(l);
        if (!computed && (c.compare(0, 7, "return ") == 0 || c == "return;") || (!computed && c.compare(0, 9, "goto loc_") == 0 && c.find(' ', 5) == std::string::npos)) dead = true;
    }
    L.swap(o);
}

// Logical negation of a condition, inverting a single top-level comparison when there is one.
inline std::string Negate(const std::string& c0) {
    std::string c = c0; while (FullyWrapped(c)) c = c.substr(1, c.size() - 2);
    static const char* ops[][2] = { { " == ", " != " }, { " != ", " == " }, { " <= ", " > " }, { " >= ", " < " }, { " < ", " >= " }, { " > ", " <= " } };
    int d = 0; size_t at = std::string::npos; int which = -1, nops = 0;
    for (size_t i = 0; i < c.size(); ++i) {
        if (c[i] == '(' || c[i] == '[') ++d; else if (c[i] == ')' || c[i] == ']') --d;
        if (d != 0) continue;
        if (c.compare(i, 4, " && ") == 0 || c.compare(i, 4, " || ") == 0 || c[i] == '?') return "!(" + c + ")";
        for (int k = 0; k < 6; ++k) { size_t n = strlen(ops[k][0]); if (c.compare(i, n, ops[k][0]) == 0) { ++nops; at = i; which = k; i += n - 1; break; } }
    }
    if (nops != 1 || c.find("(signed)") != std::string::npos) return "!(" + c + ")";
    return c.substr(0, at) + ops[which][1] + c.substr(at + strlen(ops[which][0]));
}
// `if (c) goto L;  S  L:` with L used only there and S a well-nested run -> `if (!c) { S }`.
inline void GotoOverToIf(std::vector<std::string>& L) {
    for (auto& l : L) { std::string c = CodeOf(l); size_t g = c.find("goto ");
        if (c.find("switch (") != std::string::npos || (g != std::string::npos && c.compare(g + 5, 4, "loc_") != 0)) return; }
    for (int pass = 0; pass < 64; ++pass) {
        std::map<std::string, std::vector<size_t>> gotos; std::map<std::string, size_t> lab;
        for (size_t i = 0; i < L.size(); ++i) { std::string c = CodeOf(L[i]);
            if (IsLabelLine(c)) lab[c.substr(0, c.size() - 1)] = i;
            std::string t = GotoTarget(c); if (!t.empty()) gotos[t].push_back(i); }
        bool did = false;
        for (auto& [t, uses] : gotos) {
            if (uses.size() != 1 || !lab.count(t)) continue;
            size_t i = uses[0], li = lab[t];
            if (li <= i + 1) continue;
            std::string c = CodeOf(L[i]);
            if (c.compare(0, 4, "if (") != 0) continue;
            size_t g = c.rfind(") goto "); if (g == std::string::npos) continue;
            std::string cond = c.substr(4, g - 4);
            int d = 0; bool ok = true, any = false;
            for (size_t k = i + 1; k < li && ok; ++k) {
                std::string ck = CodeOf(L[k]); if (ck.empty()) continue;
                if (IsLabelLine(ck)) { std::string n = ck.substr(0, ck.size() - 1);       // inner labels only from inside
                    for (size_t u : gotos[n]) if (u <= i || u >= li) ok = false; continue; }
                if (ck.compare(0, 5, "case ") == 0 || ck.compare(0, 8, "default:") == 0) ok = false;
                for (char ch : ck) { if (ch == '{') ++d; else if (ch == '}' && --d < 0) ok = false; }
                any = true;
            }
            if (!ok || d != 0 || !any) continue;
            std::string ind = Indent(L[i]);
            // Diamond: S ends in `goto B;` and B follows a well-nested S2 after L -> if / else.
            size_t lj = li; while (lj > i + 1 && CodeOf(L[lj - 1]).empty()) --lj;
            std::string tj = lj > i + 1 ? CodeOf(L[lj - 1]) : "";
            if (tj.compare(0, 9, "goto loc_") == 0 && lab.count(GotoTarget(tj)) && lab[GotoTarget(tj)] > li) {
                std::string B = GotoTarget(tj); size_t lb = lab[B];
                int d2 = 0; bool ok2 = true, any2 = false;
                for (size_t k = li + 1; k < lb && ok2; ++k) {
                    std::string ck = CodeOf(L[k]); if (ck.empty()) continue;
                    if (IsLabelLine(ck)) { std::string n = ck.substr(0, ck.size() - 1);
                        for (size_t u : gotos[n]) if (u <= li || u >= lb) ok2 = false; continue; }
                    if (ck.compare(0, 5, "case ") == 0 || ck.compare(0, 8, "default:") == 0) ok2 = false;
                    for (char ch : ck) { if (ch == '{') ++d2; else if (ch == '}' && --d2 < 0) ok2 = false; }
                    any2 = true;
                }
                if (ok2 && d2 == 0 && any2) {
                    bool keepB = gotos[B].size() > 1;
                    L[i] = ind + "if (" + Negate(cond) + ") {";
                    L[lj - 1] = "\x02";
                    for (size_t k = i + 1; k < lb; ++k) if (k != li && L[k] != "\x02" && !L[k].empty()) L[k] = "    " + L[k];
                    L[li] = ind + "} else {";
                    if (keepB) L.insert(L.begin() + lb, ind + "}"); else L[lb] = ind + "}";
                    std::vector<std::string> o; for (size_t k = 0; k < L.size(); ++k) {
                        if (L[k] == "\x02") continue;
                        if (!o.empty() && L[k].find_first_not_of(" \t") == std::string::npos) {   // no blank line right after `{` or before `}`
                            std::string pc = CodeOf(o.back()); size_t n = k + 1; while (n < L.size() && L[n].find_first_not_of(" \t") == std::string::npos) ++n;
                            if ((!pc.empty() && pc.back() == '{') || (n < L.size() && CodeOf(L[n]).compare(0, 1, "}") == 0)) continue; }
                        o.push_back(L[k]); }
                    L.swap(o);
                    did = true; break;
                }
            }
            L[i] = ind + "if (" + Negate(cond) + ") {";
            for (size_t k = i + 1; k < li; ++k) if (!CodeOf(L[k]).empty() || !L[k].empty()) L[k] = "    " + L[k];
            while (li > i + 1 && CodeOf(L[li - 1]).empty() && L[li - 1].find_first_not_of(" \t") == std::string::npos) { L.erase(L.begin() + li - 1); --li; }
            L[li] = ind + "}";                                                          // the label line becomes the close
            while (i + 1 < li && L[i + 1].find_first_not_of(" \t") == std::string::npos) { L.erase(L.begin() + i + 1); --li; }
            did = true; break;
        }
        if (!did) break;
    }
}

inline void Finish(std::string& text, bool annotate) {
    std::vector<std::string> L; SplitLines(text, L);
    ResolveReturns(L);
    for (auto& l : L) PlaceCallArgs(l);
    if (!annotate) StripClutter(L);
    PropagateTemps(L);
    GotoToReturn(L);
    GotoOverToIf(L);
    text = JoinLines(L);
}

}  // namespace decfin
