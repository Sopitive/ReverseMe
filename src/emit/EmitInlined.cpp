// EmitInlined.cpp -- pasted-in helpers: the comments over them, and calls in their place (EmitInlined.h, docs/EMIT.md "Inlined helpers").
#include "EmitInlined.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace emitall {

static const char kMark[] = " /*@inl ", kNote[] = "/* RM:inlined";

std::vector<InlineMark> TakeInlineMarks(std::string& text) {
    std::vector<InlineMark> v;
    size_t line = 0, seen = 0;
    for (size_t p = 0; (p = text.find(kMark, p)) != std::string::npos;) {
        const size_t e = text.find("*/", p);
        InlineMark m; char where = 0;
        if (e == std::string::npos || sscanf(text.c_str() + p, " /*@inl %X %d %d %d %c", &m.helper, &m.conf, &m.matched, &m.len, &where) != 5) { ++p; continue; }
        for (; seen < p; ++seen) line += text[seen] == '\n';
        m.line = line; m.loose = where == '?';
        v.push_back(m);
        text.erase(p, e + 2 - p);
    }
    return v;
}

bool IsInlineNote(const std::string& l) {
    const size_t a = l.find_first_not_of(" \t");
    return a != std::string::npos && l.compare(a, sizeof kNote - 1, kNote) == 0;
}

std::string WithoutInlineNotes(const std::string& text) {
    if (text.find(kNote) == std::string::npos) return text;
    std::string out;
    for (size_t p = 0; p < text.size();) {
        size_t e = text.find('\n', p); e = e == std::string::npos ? text.size() : e + 1;
        const std::string l = text.substr(p, e - p);
        if (!IsInlineNote(l)) out += l;
        p = e;
    }
    return out;
}

// What the passes between the two texts leave alone in a line: its numbers and punctuation outside casts, not its names.
static std::string Shape(const std::string& l) {
    std::string s;
    for (size_t i = 0; i < l.size();) {
        const unsigned char c = l[i];
        if (isalpha(c) || c == '_') { while (i < l.size() && (isalnum((unsigned char)l[i]) || l[i] == '_')) ++i; }
        else if (isdigit(c)) { while (i < l.size() && isalnum((unsigned char)l[i])) s += l[i++]; s += ' '; }
        else { if (strchr("{}=;<>!&|^~+-?:", c)) s += (char)c; ++i; }
    }
    return s;
}

std::string WithInlineNotes(const std::string& raw, const std::string& gen, const std::vector<InlineMark>& marks, const std::map<uint32_t, std::string>& names, uint64_t base) {
    if (marks.empty()) return gen;
    std::vector<std::string> a = LinesOf(raw), b = LinesOf(gen), sa, sb;
    for (auto& l : a) sa.push_back(Shape(l));
    for (auto& l : b) sb.push_back(Shape(l));
    const std::vector<int> kept = KeptLines(sa, sb);
    size_t body = 0; while (body < b.size() && b[body] != "{") ++body;
    if (body == b.size()) return gen;
    std::map<size_t, std::vector<const InlineMark*>> at;
    for (auto& m : marks) {
        if (auto n = names.find(m.helper); n != names.end() && gen.find(n->second + "__inl(") != std::string::npos) continue;   // a call says it
        if (m.loose) { at[body + 1].push_back(&m); continue; }
        size_t up = m.line; while (up > 0 && (up >= kept.size() || kept[up] < 0)) --up;      // the nearest line both texts have
        const size_t line = up < kept.size() && kept[up] >= 0 ? (size_t)kept[up] + (m.line - up) : 0;
        at[line > body && line < b.size() ? line : body + 1].push_back(&m);
    }
    std::string out;
    for (size_t i = 0; i < b.size(); ++i) {
        auto it = at.find(i);
        if (it != at.end()) for (const InlineMark* m : it->second) {
            auto n = names.find(m->helper);
            char hx[32]; snprintf(hx, sizeof hx, "sub_%llX", (unsigned long long)(base + m->helper));
            const size_t ind = m->loose ? 2 : std::min(b[i].find_first_not_of(' '), b[i].size());
            out += std::string(ind, ' ') + kNote + (m->conf >= 2 ? " " : "? ") + (n != names.end() ? n->second : std::string(hx)) + " (" + std::to_string(m->matched) + " of " +
                   std::to_string(m->len) + " instructions" + (m->loose ? ", mixed into this function's own code" : "") + ") */\n";
        }
        out += b[i] + "\n";
    }
    return out;
}

// ---- one definition for the copies ---------------------------------------------------------------------------------------
using Toks = std::vector<std::string>;
static bool Ident(const std::string& t) { return !t.empty() && (isalpha((unsigned char)t[0]) || t[0] == '_'); }
static bool Tokens(const std::string& l, Toks& out) {   // false: text this file does not read (strings, comments, labels, directives)
    out.clear();
    for (size_t i = 0; i < l.size();) {
        const unsigned char c = l[i];
        if (c == ' ' || c == '\t') { ++i; continue; }
        if (c == '"' || c == '\'' || c == '#' || c == '\\' || (c == '/' && i + 1 < l.size() && (l[i + 1] == '/' || l[i + 1] == '*'))) return false;
        size_t j = i;
        if (isalnum(c) || c == '_') while (j < l.size() && (isalnum((unsigned char)l[j]) || l[j] == '_' || (l[j] == '.' && isdigit(c)))) ++j;
        else ++j;
        out.push_back(l.substr(i, j - i)); i = j;
    }
    return true;
}
static std::string TypeText(const Toks& t, size_t a, size_t b) { std::string s; for (; a < b; ++a) s += (s.empty() ? "" : " ") + t[a]; return s; }

struct FnText {
    bool ok = false;
    size_t open = 0, close = 0, first = 0;                      // lines: `{`, `}`, the first statement
    std::string head;                                           // the signature
    std::vector<std::pair<std::string, std::string>> params;
    std::map<std::string, std::string> locals;
    std::vector<std::string> lines; std::vector<Toks> toks; std::vector<bool> readable;
};
static FnText ParseFn(const std::string& def) {
    FnText f; f.lines = LinesOf(def);
    while (f.open < f.lines.size() && f.lines[f.open] != "{") { f.head += (f.head.empty() ? "" : " ") + f.lines[f.open]; ++f.open; }
    f.close = f.open; while (f.close < f.lines.size() && f.lines[f.close] != "}") ++f.close;
    if (f.close >= f.lines.size()) return f;
    f.toks.resize(f.lines.size()); f.readable.assign(f.lines.size(), false);
    for (size_t i = f.open + 1; i < f.close; ++i) f.readable[i] = Tokens(f.lines[i], f.toks[i]);
    // parameters: `T name, T name`; a function pointer or array parameter is not read
    const size_t rp = f.head.rfind(')'); size_t lp = rp;
    for (int d = 0; lp != std::string::npos; --lp) { if (f.head[lp] == ')') ++d; if (f.head[lp] == '(' && --d == 0) break; if (!lp) return f; }
    if (rp == std::string::npos || lp == std::string::npos) return f;
    const std::string ps = f.head.substr(lp + 1, rp - lp - 1);
    if (ps.find_first_of("([.") != std::string::npos) return f;
    if (!ps.empty() && ps != "void") for (size_t p = 0; p <= ps.size();) {
        size_t e = ps.find(',', p); if (e == std::string::npos) e = ps.size();
        Toks t; if (!Tokens(ps.substr(p, e - p), t) || t.size() < 2 || !Ident(t.back())) return f;
        f.params.push_back({ t.back(), TypeText(t, 0, t.size() - 1) }); p = e + 1;
    }
    // declarations: the lines up to the first blank one, `T name;` (an array, an initialiser: its type says so, and nothing matches it)
    f.first = f.open + 1;
    size_t blank = f.first; while (blank < f.close && !f.lines[blank].empty()) ++blank;
    if (blank < f.close) {
        for (size_t i = f.first; i < blank; ++i) {
            const Toks& t = f.toks[i]; if (!f.readable[i] || t.size() < 3 || t.back() != ";") return f;
            size_t n = t.size() - 2; std::string more;
            if (std::find(t.begin(), t.end(), "=") != t.end() || t[n] == "]" || t[n] == ")") { n = 1; while (n < t.size() && !(Ident(t[n]) && n + 1 < t.size() && !Ident(t[n + 1]) && t[n + 1] != "*")) ++n; more = "?"; }
            if (n >= t.size() || !Ident(t[n])) return f;
            f.locals[t[n]] = TypeText(t, 0, n) + more;
        }
        f.first = blank + 1;
    }
    f.ok = true;
    return f;
}

SharedHelper ParseHelper(const std::string& def) {
    SharedHelper h; const FnText f = ParseFn(def);
    if (!f.ok) return h;
    static const std::set<std::string> kNo = { "goto", "__try", "__except", "try", "catch", "throw", "va_start", "_alloca", "_AddressOfReturnAddress", "_ReturnAddress", "memset", "memcpy", "__asm", "static", "asm", "case", "default" };
    size_t end = f.close; while (end > f.first && f.lines[end - 1].empty()) --end;
    for (size_t i = f.first; i < end; ++i) {
        if (!f.readable[i] || f.toks[i].empty()) return h;
        const Toks& t = f.toks[i];
        for (size_t k = 0; k < t.size(); ++k) {
            if (kNo.count(t[k]) || !t[k].compare(0, 6, "LABEL_") || !t[k].compare(0, 5, "__RM_") || (t[k] == "return" && (i + 1 != end || k))) return h;
            if (Ident(t[k]) && k + 1 < t.size() && t[k + 1] == "(") h.calls.insert(t[k]);
        }
        if (t[0] == "return") { if (t.back() != ";") return h; h.result.assign(t.begin() + 1, t.end() - 1); }
        else h.body.push_back(t);
    }
    const size_t lp = f.head.find('('), cc = f.head.find(" __fastcall ");
    if (cc == std::string::npos || lp == std::string::npos || lp < cc || f.head.find("__declspec") != std::string::npos || f.head.find("static") != std::string::npos) return h;
    h.ret = f.head.substr(0, cc); h.name = f.head.substr(cc + 12, lp - cc - 12) + "__inl";
    if ((h.body.empty() && h.result.empty()) || (h.ret == "void") != h.result.empty()) return h;
    for (auto& [n, t] : f.locals) if (t.find('?') != std::string::npos) return h;
    h.params = f.params; h.locals = f.locals;
    if (h.body.empty() && !h.locals.empty()) return h;
    {
        std::vector<Toks> all = h.body; all.push_back(h.result);
        static const std::set<std::string> before = { "(", ")", ",", "=", "+", "return" }, after = { "+", "-", ")", ",", ";", "" };
        for (auto& [n, t] : h.params) { bool ok = true;
            for (auto& l : all) for (size_t k = 0; k < l.size(); ++k) if (l[k] == n && (!before.count(k ? l[k - 1] : "return") || !after.count(k + 1 < l.size() ? l[k + 1] : ""))) ok = false;
            if (ok) h.plain.insert(n); }
    }
    h.def = "RM_INL " + h.ret + " " + h.name + f.head.substr(lp) + "\n";
    for (size_t i = f.open; i <= f.close; ++i) h.def += f.lines[i] + "\n";
    h.ok = true;
    return h;
}

// One helper's variables as the caller's: name -> token, the arguments as they are passed
struct Unifier {
    const SharedHelper& h; const std::map<std::string, std::string>& types;
    std::map<std::string, std::string> want, to, arg;
    Unifier(const SharedHelper& hh, const std::map<std::string, std::string>& t) : h(hh), types(t), want(hh.locals) { for (auto& [n, ty] : h.params) want[n] = ty; }
    bool one(const Toks& a, size_t k, const std::string& b) {
        auto w = want.find(a[k]);
        const bool member = (k && a[k - 1] == ".") || (k > 1 && a[k - 1] == ">" && a[k - 2] == "-");
        if (w == want.end() || member) return a[k] == b && !(Ident(b) && !member && types.count(b));
        auto t = types.find(b);
        std::string as = b;
        const bool local = h.locals.count(a[k]) > 0;
        if (t == types.end()) { if (local || w->second != "int" || !isdigit((unsigned char)b[0]) || b.find_first_of(".uUlL") != std::string::npos) return false; }   // a literal for an `int` parameter
        else if (t->second != w->second) {
            static const std::set<std::string> kByte = { "_UNKNOWN *", "__int64" };   // dc's two spellings of an address: `+ n` counts bytes in both
            if (local || !h.plain.count(a[k]) || !kByte.count(t->second) || !kByte.count(w->second)) return false;
            as = "(" + w->second + ")" + b;
        }
        arg[a[k]] = as;
        return to.emplace(a[k], b).first->second == b;
    }
    bool line(const Toks& a, const Toks& b, size_t from = 0) {
        if (a.size() > b.size() - from) return false;
        for (size_t k = 0; k < a.size(); ++k) if (!one(a, k, b[from + k])) return false;
        return true;
    }
    bool complete() const { for (auto& [n, t] : h.params) if (!to.count(n)) return false; return true; }
    std::string call() const { std::string c = h.name + "("; for (size_t k = 0; k < h.params.size(); ++k) c += (k ? ", " : "") + arg.at(h.params[k].first); return c + ")"; }
};

static int IntSize(const std::string& t) {   // 0: not an integer type
    static const std::map<std::string, int> k = { { "char", 1 }, { "_BYTE", 1 }, { "unsigned __int8", 1 }, { "__int8", 1 }, { "signed char", 1 }, { "unsigned char", 1 }, { "__int16", 2 }, { "_WORD", 2 }, { "unsigned __int16", 2 },
        { "int", 4 }, { "_DWORD", 4 }, { "unsigned int", 4 }, { "__int64", 8 }, { "_QWORD", 8 }, { "unsigned __int64", 8 } };
    auto it = k.find(t); return it == k.end() ? 0 : it->second;
}
// `* ( T * ) <operand>` over all of t: T, and where the operand starts
static std::string ReadType(const Toks& t, size_t& operand) {
    if (t.size() < 6 || t[0] != "*" || t[1] != "(") return "";
    size_t c = 2; while (c < t.size() && t[c] != "*" && Ident(t[c])) ++c;
    if (c == 2 || c + 2 >= t.size() || t[c] != "*" || t[c + 1] != ")") return "";
    operand = c + 2;
    if (operand + 1 == t.size()) return TypeText(t, 2, c);
    if (t[operand] != "(") return "";
    int d = 0; for (size_t i = operand; i < t.size(); ++i) { d += t[i] == "("; d -= t[i] == ")"; if (!d) return i + 1 == t.size() ? TypeText(t, 2, c) : ""; }
    return "";
}
// A helper that is one read, or one yes/no expression, inside the caller's expressions.
static int ShareExpression(std::string& gen, const SharedHelper& h) {
    int done = 0; size_t op = 0;
    const std::string rd = ReadType(h.result, op);
    bool truth = false;
    if (rd.empty()) { int d = 0; for (size_t i = 0; i + 1 < h.result.size(); ++i) { const std::string &a = h.result[i], &b = h.result[i + 1]; d += a == "(" || a == "["; d -= a == ")" || a == "]";
        if (d == 0 && a == "?") return 0; if (d == 0 && ((a == "=" && b == "=") || (a == "!" && b == "="))) truth = true; } if (!truth || !IntSize(h.ret)) return 0; }
    else if (rd != h.ret && (!IntSize(rd) || IntSize(h.ret) < IntSize(rd))) return 0;
    if (h.result.size() < 6) return 0;
    FnText f = ParseFn(gen); if (!f.ok) return 0;
    std::map<std::string, std::string> types = f.locals; for (auto& [n, t] : f.params) types[n] = t;
    for (size_t i = f.first; i < f.close; ++i) {
        if (!f.readable[i] || f.toks[i].size() < h.result.size()) continue;
        Toks& l = f.toks[i];
        std::vector<size_t> pos; for (size_t p = 0, k = 0; k < l.size(); ++k) { p = f.lines[i].find(l[k], p); pos.push_back(p); p += l[k].size(); }
        for (size_t at = 0; at < l.size(); ++at) {
            Unifier u(h, types); size_t end = at + h.result.size(); std::string as = rd;
            if (rd.empty()) { if (end > l.size() || !u.line(h.result, l, at)) continue; }
            else {   // the caller may read the same bytes as the other signedness
                if (l[at] != "*") continue;
                size_t c = at + 2; while (c < l.size() && l[c] != "*" && Ident(l[c])) ++c;
                if (at + 1 >= l.size() || l[at + 1] != "(" || c >= l.size() || c == at + 2) continue;
                as = TypeText(l, at + 2, c);
                if (as != rd && (!IntSize(as) || IntSize(as) != IntSize(rd))) continue;
                const Toks tail(h.result.begin() + (op - 2), h.result.end()); end = c + tail.size();
                if (end > l.size() || !u.line(tail, l, c)) continue;
            }
            if (!u.complete()) continue;
            const std::string pv = at ? l[at - 1] : ";", pp = at > 1 ? l[at - 2] : "", nx = end < l.size() ? l[end] : ";", nn = end + 1 < l.size() ? l[end + 1] : "";
            static const std::set<std::string> kPrev = { "(", ",", "=", "return", "!", "+", "-", "|", "<", ">", "?", ":" };
            if (truth ? !((pv == "(" || pv == "return" || pv == "=" || pv == ",") && (nx == ")" || nx == ";" || nx == ",")) : !(kPrev.count(pv) || (pv == "&" && pp == "&"))) continue;
            if ((pv == "+" && pp == "+") || (pv == "-" && pp == "-")) continue;
            if (nx == "[" || nx == "." || nx == "(" || (nx == "-" && (nn == ">" || nn == "-")) || (nx == "+" && nn == "+") || (nx == "=" && nn != "=") || (nn == "=" && strchr("+-*/%&|^", nx[0]))) continue;   // written to, or part of a longer operand
            const size_t a = pos[at], b = pos[end - 1] + l[end - 1].size();
            f.lines[i] = f.lines[i].substr(0, a) + (truth || as == h.ret ? "" : "(" + as + ")") + u.call() + f.lines[i].substr(b);
            f.readable[i] = Tokens(f.lines[i], l); ++done;
            pos.clear(); for (size_t p = 0, k = 0; k < l.size(); ++k) { p = f.lines[i].find(l[k], p); pos.push_back(p); p += l[k].size(); }
        }
    }
    if (done) { gen.clear(); for (auto& l : f.lines) gen += l + "\n"; }
    return done;
}

int ShareHelper(std::string& gen, const SharedHelper& h) {
    if (h.body.empty()) return ShareExpression(gen, h);
    int done = 0;
    for (;;) {
        FnText f = ParseFn(gen);
        if (!f.ok) return done;
        std::map<std::string, std::string> types = f.locals; for (auto& [n, t] : f.params) types[n] = t;
        std::map<std::string, std::string> want = h.locals; for (auto& [n, t] : h.params) want[n] = t;
        const size_t n = h.body.size();
        bool hit = false;
        for (size_t at = f.first; at + n <= f.close && !hit; ++at) {
            Unifier u(h, types); std::map<std::string, std::string>& to = u.to;
            bool ok = true;
            for (size_t i = 0; i < n && ok; ++i) ok = f.readable[at + i] && h.body[i].size() == f.toks[at + i].size() && u.line(h.body[i], f.toks[at + i]);
            if (!ok) continue;
            // whole statements: the block is not the body of an unbraced `if`, and no `else` belongs to it
            size_t up = at - 1; while (up > f.open && f.lines[up].empty()) --up;
            if (up > f.open && (!f.readable[up] || f.toks[up].empty() || (f.toks[up].back() != ";" && f.toks[up].back() != "{" && f.toks[up].back() != "}"))) continue;
            if (up > f.open && f.toks[up].back() == ";" && up > f.open + 1 && n > 1) { const Toks& q = f.toks[up - 1]; if (!q.empty() && q[0] == "do") continue; }
            const size_t next = at + n;
            if (next < f.close && !f.toks[next].empty() && f.toks[next][0] == "else") continue;
            // a parameter stays what it was, and no two variables of the helper are one of the caller's (parameters alone may be)
            std::set<std::string> written;
            for (auto& l : h.body) for (size_t k = 0; k < l.size(); ++k) {
                if (!want.count(l[k])) continue;
                const std::string nx = k + 1 < l.size() ? l[k + 1] : "", nn = k + 2 < l.size() ? l[k + 2] : "", pv = k ? l[k - 1] : "", pp = k > 1 ? l[k - 2] : "";
                const bool op = nx.size() == 1 && strchr("+-*/%&|^<>", nx[0]);
                if ((nx == "=" && nn != "=" && pv != ")") || (op && nn == "=" && nx != "<" && nx != ">") || (op && nn == nx && k + 3 < l.size() && l[k + 3] == "=") || (nx == "+" && nn == "+") || (nx == "-" && nn == "-") ||
                    (pv == "+" && pp == "+") || (pv == "-" && pp == "-") || (pv == "&" && (k == 1 || !(Ident(pp) || pp == ")" || pp == "]" || isdigit((unsigned char)pp[0]))))) written.insert(l[k]);
            }
            std::map<std::string, int> uses; for (auto& [a, b] : to) ++uses[b];
            for (auto& [p, t] : h.params) if (written.count(p) || !to.count(p)) ok = false;
            for (auto& [v, t] : h.locals) if (!to.count(v) || uses[to[v]] != 1) ok = false;
            if (!ok) continue;
            // the helper's variables are gone after the block: nothing else of the function names them, but for the result
            auto usedOutside = [&](const std::string& v, size_t also) {
                for (size_t i = f.first; i < f.close; ++i) { if ((i >= at && i < next) || i == also) continue;
                    if (!f.readable[i]) { if (f.lines[i].find(v) != std::string::npos) return true; continue; }
                    if (std::find(f.toks[i].begin(), f.toks[i].end(), v) != f.toks[i].end()) return true; }
                return false;
            };
            const std::string call = u.call();
            std::string line; size_t last = next, also = (size_t)-1; std::string resultVar;
            if (h.result.empty()) line = call + ";";
            else {
                Toks r = h.result; for (auto& x : r) { auto w = to.find(x); if (w != to.end()) x = w->second; else if (want.count(x)) ok = false; }
                if (!ok) continue;
                const Toks* q = next < f.close && f.readable[next] ? &f.toks[next] : nullptr;
                auto tail = [&](size_t from) { return q && q->size() == from + r.size() + 1 && std::equal(r.begin(), r.end(), q->begin() + from) && q->back() == ";"; };
                const size_t lp = f.head.find(" __fastcall ");
                if (tail(1) && (*q)[0] == "return" && lp != std::string::npos && f.head.substr(0, lp) == h.ret) { line = "return " + call + ";"; last = next + 1; also = next; }
                else if (tail(2) && (*q)[1] == "=" && types.count((*q)[0]) && types[(*q)[0]] == h.ret) { line = (*q)[0] + " = " + call + ";"; last = next + 1; also = next; }
                else if (r.size() == 1 && types.count(r[0]) && types[r[0]] == h.ret && h.locals.count(h.result[0])) { line = r[0] + " = " + call + ";"; resultVar = r[0]; }
                else continue;
            }
            for (auto& [v, t] : h.locals) if (to[v] != resultVar && usedOutside(to[v], also)) ok = false;
            if (!ok) continue;
            // rebuilt: the block's lines give way to the call, and so do the declarations of variables that are gone
            std::set<std::string> gone; for (auto& [v, t] : h.locals) if (to[v] != resultVar && !(also != (size_t)-1 && f.toks[also].size() > 1 && f.toks[also][0] == to[v] && f.toks[also][1] == "=")) gone.insert(to[v]);
            std::string out; size_t decls = 0;
            for (size_t i = 0; i < f.lines.size(); ++i) {
                if (i > f.open && i + 1 < f.first) { const Toks& t = f.toks[i]; if (t.size() >= 3 && gone.count(t[t.size() - 2])) continue; ++decls; }
                if (i > f.open && i + 1 == f.first && f.lines[i].empty() && !decls) continue;
                if (i == at) out += std::string(f.lines[i].find_first_not_of(' '), ' ') + line + "\n";
                if (i >= at && i < last) continue;
                out += f.lines[i] + "\n";
            }
            gen = out; ++done; hit = true;
        }
        if (!hit) return done;
    }
}

} // namespace emitall
