// autofix/Variants.cpp -- the edits auto-fix tries: for a piece of a function whose rebuilt instructions differ from the
// original's, every known way to write the C lines behind it that can make MSVC emit something else.
//
//   args     an argument the original passes and the C does not (sized delete), or the other way round
//   ret      the function's return type (every integer width / sign; byte returns also drop dc's `x & ~0xFF | c`)
//   local    a local's or parameter's integer type            narrow   a parameter narrower than the C says
//   callee   a called function's parameter type               icall    ... in an indirect call's cast
//   cast     a call argument wrapped in an integer cast
//   rule     unfolded range checks, swapped compare operands, `!= 0` forms
//   mask, hoist, reorder, ifelse, exit, load, callptr, loop   other spellings of the same statement
//   store    compiler barriers, half-width stores and speed optimization for groups of constant stores
//   simd     compiler barriers after vector loads and shared vector-store addresses
//   bool     a condition returned directly                    bitcast  floating-point values loaded directly
//   fp-varargs  Win64 floating-point variadic register pairs  varargs  the function takes `...`
//   scope, tail-scope   where an object's or a temporary's life ends
//   fence    a stack-based store fence                        compare  the load order of a comparison
// Each family came from real functions; an address in a comment is one it fixed.
#include "autofix/Edit.h"

namespace autofix {
namespace {

using Out = std::vector<Variant>;
const char* const kInts[] = { "char", "unsigned __int8", "__int16", "unsigned __int16", "int", "unsigned int", "__int64", "unsigned __int64" };

bool Intish(const Str& t) {
    static const Re r("^(?:(?:unsigned|signed)\\s+)?(?:char|short|int|long|long long|__int8|__int16|__int32|__int64)$|^_(?:BYTE|WORD|DWORD|QWORD|BOOL\\d)$");
    return r.match(t);
}
int Count(const Str& word, const Str& text) { return (int)Re("\\b" + word + "\\b").all(text).size(); }
bool Uses(const Str& word, const Str& text) { return Re("\\b" + word + "\\b").search(text); }
unsigned long long Num(const Str& s) { bool neg = Starts(s, "-"); Str d = neg ? s.substr(1) : s; auto v = strtoull(d.c_str(), nullptr, Starts(d, "0x") ? 16 : 10); return neg ? 0 - v : v; }
Str Dec(__int128 v) {   // (word by word: Windows links no 128-bit division)
    if (!v) return "0";
    const bool neg = v < 0; unsigned __int128 u = neg ? -(unsigned __int128)v : (unsigned __int128)v; uint32_t w[4]; for (int i = 0; i < 4; ++i) w[i] = (uint32_t)(u >> (32 * i));
    Str o; while (w[0] | w[1] | w[2] | w[3]) { uint64_t r = 0; for (int i = 3; i >= 0; --i) { r = r << 32 | w[i]; w[i] = (uint32_t)(r / 10); r %= 10; } o.insert(o.begin(), (char)('0' + (int)r)); }
    return neg ? "-" + o : o;
}

// A line edit, made only while the lines it was written for are still there.
std::function<Str(const Str&)> Put(int start, Lines was, Lines now) {
    return [=](const Str& x) {
        Lines l = Split(x);
        if (Slice(l, start, start + (int)was.size()) != was) return x;
        Splice(l, start, start + (int)was.size(), now);
        return Join(l);
    };
}
// ... and one that replaces lines a..b (from 1) whatever they are now.
std::function<Str(const Str&)> Over(int a, int b, Lines now) { return [=](const Str& x) { Lines l = Split(x); Splice(l, a - 1, b, now); return Join(l); }; }

// The arguments of the `(` at `start` on one line, and where its `)` is. false: not closed there.
bool SplitArgs(const Str& s, int start, Lines& args, int& end) {
    static const Re token("/\\*.*?\\*/|//.*|\"(?:(?:\\\\.)|[^\"\\\\])*\"|'(?:(?:\\\\.)|[^'\\\\])*'|[()[\\]{},]");
    args.clear(); if (start >= (int)s.size() || s[start] != '(') return false;
    Str closers = ")"; int pos = start + 1; Match m;
    for (int at = pos; token.search(s, m, at); at = m.end()) {
        const Str t = m[0];
        if (t == "(" || t == "[" || t == "{") closers += t == "(" ? ')' : t == "[" ? ']' : '}';
        else if (t == ")" || t == "]" || t == "}") {
            if (closers.back() != t[0]) return false;
            closers.pop_back();
            if (closers.empty()) { args.push_back(s.substr(pos, m.start() - pos)); end = m.start(); return true; }
        } else if (t == "," && closers.size() == 1) { args.push_back(s.substr(pos, m.start() - pos)); pos = m.end(); }
    }
    return false;
}
Lines Stripped(const Lines& a, bool nonEmpty = false) { Lines o; for (auto& x : a) if (Str s = Strip(x); !nonEmpty || !s.empty()) o.push_back(s); return o; }
Str Repeat(const Str& what, size_t n) { return Join(Lines(n, what), ", "); }
// `name(args)` through a cast that says how many it takes
Str CastCall(const Str& name, const Lines& args) {
    Lines c; for (auto& x : args) c.push_back("(__int64)(" + x + ")");
    return "((__int64 (__fastcall *)(" + (args.empty() ? Str("void") : Repeat("__int64", args.size())) + "))" + name + ")(" + Join(c, ", ") + ")";
}

struct Decl { Str name; int line; Str type; bool param; };
// The integer locals and parameters.
std::vector<Decl> Decls(const Str& text) {
    static const Re inParens("\\((.*)\\)"), param("\\s*(.*?)\\s*\\b([A-Za-z_]\\w*)\\s*$"), local("\\s+([A-Za-z_][\\w ]*?)\\s+([A-Za-z_]\\w*);\\s*$");
    Lines l = Split(text); int si = SigIndex(l); std::vector<Decl> out; if (si < 0) return out;
    auto put = [&](Decl d) { for (auto& o : out) if (o.name == d.name) { o = d; return; } out.push_back(d); };
    Match m, q;
    if (inParens.search(l[si], m)) for (auto& p : Split(m[1], ',')) if (param.match(p, q) && Intish(q[1])) put({ q[2], si, q[1], true });
    for (int i = si + 2; i < (int)l.size() && !Strip(l[i]).empty(); ++i)   // (the declarations end at the first blank line)
        if (local.match(l[i], q) && Intish(q[1])) put({ q[2], i, q[1], false });
    return out;
}
const Decl* Find(const std::vector<Decl>& d, const Str& n) { for (auto& x : d) if (x.name == n) return &x; return nullptr; }

Str RetypeParam(const Str& sig, const Str& name, const Str& from, const Str& to) {
    return Re("(?<=[(,])(\\s*)" + rx::Escape(from) + "(\\s+)" + name + "\\b").sub(sig, [&](const Match& m) { return m[1] + to + m[2] + name; });
}

void Ret(const Str& text, const Str& self, Out& out) {
    static const Re front("((?:RM_\\w+\\s+|extern \"C\"\\s+)*)(.*)$");
    static const Re low("return\\s+[^;]*?&\\s*0x[Ff]+00(?:u?i64|ULL|LL|u|U)?\\s*\\|\\s*([^;]+);"), low0("return\\s+[^;]*?&\\s*0x[Ff]+00(?:u?i64|ULL|LL|u|U)?\\s*;");
    Lines l = Split(text); int si = SigIndex(l); if (si < 0 || self.empty()) return;
    Match m; if (!Re("(.*?)(\\s+(?:__fastcall|__cdecl|__stdcall)?\\s*" + rx::Escape(self) + "\\s*\\()").match(l[si], m)) return;
    Str pre = m[1]; Match k; front.match(pre, k);           // RM_NOGS / RM_GS(...) markers stay in front
    Str keep = k[1], cur = Strip(k[2]);
    if (cur == "void" || Ends(cur, "*") || cur == "float" || cur == "double") return;
    for (Str t : kInts) if (t != cur) out.push_back({ "ret", "return " + t, [=](const Str& x) {
        Lines q = Split(x); q.at(si) = keep + t + q.at(si).substr(std::min(pre.size(), q.at(si).size())); Str y = Join(q);
        if (t == "char" || t == "unsigned __int8") {        // dc's "only the low byte is set" returns become plain values
            y = low.sub(y, [](const Match& a) { return "return " + a[1] + ";"; });
            y = low0.sub(y, Str("return 0;"));
        }
        return y;
    } });
}

void Local(const Str& text, const Str& win, Out& out) {
    static const Re word("\\b[A-Za-z_]\\w*\\b");
    std::set<Str> used; for (auto& m : word.all(win)) used.insert(m[0]);
    for (auto& d : Decls(text)) if (used.count(d.name)) for (Str t : kInts) if (t != d.type)
        out.push_back({ "local", Str(d.param ? "param " : "local ") + d.name + " as " + t, [=](const Str& x) {
            Lines l = Split(x); Str& s = l.at(d.line);
            if (d.param) s = RetypeParam(s, d.name, d.type, t);
            else s = Re("^(\\s+)" + rx::Escape(d.type) + "(\\s+)" + d.name + ";").sub(s, [&](const Match& m) { return m[1] + t + m[2] + d.name + ";"; });
            return Join(l);
        } });
}

Str NoComments(const Str& s) { static const Re c("/\\*.*?\\*/"); return c.sub(s, Str()); }
bool ProtoParts(const Str& p, Str& ret, Lines& params) {
    static const Re r("\\s*(.*?)\\s*(?:__fastcall|__cdecl|__stdcall)?\\s*\\b([A-Za-z_]\\w*)\\s*\\((.*)\\)\\s*;"), name("\\s*\\b[A-Za-z_]\\w*\\s*$");
    Str s = NoComments(p); Match m; if (!r.match(s, m)) return false;
    ret = Strip(Replace(m[1], "__fastcall", "")); if (ret.empty()) ret = "void";
    params.clear(); if (Str a = Strip(m[3]); a.empty() || a == "void") return true;
    for (auto& x : Split(m[3], ',')) { Str t = Strip(x), n = name.sub(t, Str()); params.push_back(n.empty() ? t : n); }
    return true;
}

// Every direct call `name(` in the body goes through a cast that says what it returns and takes.
Str TypeCallee(const Str& text, const Str& name, const Str& ret, const Str& params) {
    size_t p = text.find("\n{\n"); if (p == Str::npos) return "";
    Str head = text.substr(0, p + 3), body = text.substr(p + 3), cast = "((" + ret + " (__fastcall *)(" + (params.empty() ? "void" : params) + "))" + name + ")(";
    Str b = Re("(?<![\\w)])" + rx::Escape(name) + "\\s*\\(").sub(body, cast);
    b = Re("\\(\\([^()]*\\(__fastcall \\*\\)\\([^()]*\\)\\)" + rx::Escape(cast)).sub(b, cast);   // (a cast of a cast: keep the new one)
    return b == body ? "" : head + b;
}

void Callee(const Str& win, const Externs& ext, const Str& self, Out& out) {
    static const Re last("\\b([A-Za-z_]\\w*)\\s*\\(");
    for (auto& p : ext.called(win, self)) {
        Str ret, front = Split(NoComments(p), '(')[0] + "("; Lines ps; Match m;
        if (!ProtoParts(p, ret, ps) || !last.search(front, m) || std::count(ps.begin(), ps.end(), "...")) continue;
        Str n = m[1];
        for (size_t k = 0; k < ps.size(); ++k) if (Intish(ps[k])) for (Str t : kInts) if (t != ps[k]) {
            Lines q = ps; q[k] = t; Str params = Join(q, ", ");
            out.push_back({ "callee", F("%s param %zu as %s", n.c_str(), k + 1, t.c_str()), [=](const Str& x) { return TypeCallee(x, n, ret, params); } });
        }
    }
}

void LineRules(const Str& text, int lo, int hi, Out& out) {
    static const Re bits("\\bCOERCE_(FLOAT|DOUBLE)\\("), loadF("\\*\\(_DWORD \\*\\)(.+)"), loadD("\\*\\(_QWORD \\*\\)(.+)"), word("\\w+");
    static const Re icall("\\(__fastcall \\*\\*?\\)\\(([^()]*)\\)"), call("\\b([A-Za-z_]\\w*)\\s*(?=\\()"), pointer("\\(\\s*_?[A-Za-z_][\\w ]*\\*");
    static const Re range("\\(unsigned (?:int|__int64)\\)\\((\\w+) ([+-]) (0x[0-9A-Fa-f]+|\\d+)\\) (>|<=|>=|<) (0x[0-9A-Fa-f]+|\\d+)");
    static const Re compare("(?<![\\w.>)\\]])([A-Za-z_]\\w*|\\d+|0x[0-9A-Fa-f]+) (==|!=) ([A-Za-z_]\\w*|\\d+|0x[0-9A-Fa-f]+)(?![\\w(\\[])"), notZero("\\(\\s*([^()]+?)\\s*\\)\\s*!= 0\\b");
    Lines l = Split(text);
    for (int li = std::max(lo, 1); li <= hi && li <= (int)l.size(); ++li) {
        const Str line = l[li - 1]; Lines args; int end = 0;
        auto add = [&](const char* family, const Str& what, const Str& now) { out.push_back({ family, F("L%d ", li) + what, [=](const Str& x) { Lines q = Split(x); q.at(li - 1) = now; return Join(q); } }); };
        auto with = [&](int a, int b, const Str& s) { return line.substr(0, a) + s + line.substr(b); };
        // an integer load that a macro turns into a float: load the float
        for (auto& m : bits.all(line)) {
            if (!SplitArgs(line, m.end() - 1, args, end) || args.size() != 1) continue;
            Str arg = Strip(args[0]); Match a; if (!(m[1] == "FLOAT" ? loadF : loadD).full(arg, a)) continue;
            Str addr = Strip(a[1]);
            if (Starts(addr, "(")) { Lines in; int e2; if (!SplitArgs(addr, 0, in, e2) || e2 != (int)addr.size() - 1) continue; }
            else if (!word.full(addr)) continue;
            add("bitcast", "load float directly", with(m.start(), end + 1, Str("*(") + (m[1] == "FLOAT" ? "float" : "double") + " *)" + addr));
        }
        for (auto& m : icall.all(line)) {                   // the parameter types an indirect call goes by
            Lines ps = Stripped(Split(m[1], ','));
            for (size_t k = 0; k < ps.size(); ++k) if (Intish(ps[k])) for (Str t : kInts) if (t != ps[k]) {
                Lines q = ps; q[k] = t; add("icall", F("icall param %zu as %s", k + 1, t.c_str()), with(m.start(1), m.end(1), Join(q, ", ")));
            }
        }
        for (auto& m : call.all(line)) {                    // each call argument in an integer cast
            Str n = m[1]; if (n == "if" || n == "while" || n == "for" || n == "switch" || n == "return" || n == "sizeof") continue;
            if (!SplitArgs(line, m.end(), args, end)) continue;
            int pos = m.end() + 1;
            for (size_t k = 0; k < args.size(); pos += (int)args[k].size() + 1, ++k) {
                Str s = Strip(args[k]); if (s.empty() || pointer.match(s)) continue;
                int off = pos + (int)args[k].find(s);
                for (Str t : kInts) add("cast", F("%s arg %zu as (%s)", n.c_str(), k + 1, t.c_str()), with(off, off + (int)s.size(), "(" + t + ")(" + s + ")"));
            }
        }
        // (unsigned)(x + c1) > c2  ->  x > c2-c1 || x < -c1   (MSVC folds the two-sided check into one unsigned compare)
        for (auto& m : range.all(line)) {
            Str x = m[1], op = m[4]; __int128 c1 = Num(m[3]), c2 = Num(m[5]); if (m[2] == "-") c1 = -c1;
            if (op == ">=" || op == "<") --c2, op = op == ">=" ? ">" : "<=";
            Str a = Dec(-c1), b = Dec(c2 - c1);
            add("rule", "unfold range check", with(m.start(), m.end(), op == ">" ? "(" + x + " > " + b + " || " + x + " < " + a + ")" : "(" + x + " >= " + a + " && " + x + " <= " + b + ")"));
        }
        for (auto& m : compare.all(line)) add("rule", "swap " + m[0], with(m.start(), m.end(), m[3] + " " + m[2] + " " + m[1]));
        for (auto& m : notZero.all(line)) add("rule", "drop != 0", with(m.start(), m.end(), "(" + m[1] + ")"));
    }
}

// ---- stores ----
struct Store { bool ok = false; Str indent, width, base, offset, direct, value; int bytes() const { return width == "BYTE" ? 1 : width == "WORD" ? 2 : width == "DWORD" ? 4 : 8; } };
Store ConstantStore(const Str& line) {
    static const Re r("( *)\\*\\(_(BYTE|WORD|DWORD|QWORD) \\*\\)(?:\\((\\w+) \\+ (0x[0-9A-Fa-f]+|[0-9]+)\\)|(\\w+)) = (-?(?:0x[0-9A-Fa-f]+|[0-9]+)); *");
    Match m; if (!r.full(line, m)) return {};
    return { true, m[1], m[2], m[3], m[4], m[5], m[6] };
}

void StoreShapes(const Str& text, int lo, int hi, Out& out) {
    Lines l = Split(text);
    for (int i = std::max(0, lo - 1); i < std::min((int)l.size(), hi); ++i) {
        Store s = ConstantStore(l[i]); if (!s.ok) continue;
        Str at = s.offset.empty() ? s.direct : "(" + s.base + " + " + s.offset + ")"; unsigned long long v = Num(s.value);
        if (!v) out.push_back({ "store", F("L%d zero store as memset", i + 1), Put(i, { l[i] }, { s.indent + "memset((void *)(" + at + F("), 0, %d);", s.bytes()) }) });
        if (s.width == "BYTE") continue;
        const char* half = s.width == "WORD" ? "_BYTE" : s.width == "DWORD" ? "_WORD" : "_DWORD"; int n = s.bytes() / 2; unsigned long long mask = (1ull << (n * 8)) - 1;
        Str low = Str("*(") + half + " *)(" + at + F(") = 0x%llX;", v & mask), high = Str("*(") + half + " *)((char *)(" + at + F(") + %d) = 0x%llX;", n, (v >> (n * 8)) & mask);
        out.push_back({ "store", F("L%d split store lo,hi", i + 1), Put(i, { l[i] }, { s.indent + "{ " + low + " " + high + " }" }) });
        out.push_back({ "store", F("L%d split store hi,lo", i + 1), Put(i, { l[i] }, { s.indent + "{ " + high + " " + low + " }" }) });
    }
}

bool Disjoint(const Store* s, int n) {
    std::vector<std::pair<unsigned long long, unsigned long long>> at;
    for (int k = 0; k < n; ++k) {
        if (!s[k].ok || s[k].indent != s[0].indent || (s[k].base.empty() ? s[k].direct : s[k].base) != (s[0].base.empty() ? s[0].direct : s[0].base)) return false;
        unsigned long long a = s[k].offset.empty() ? 0 : Num(s[k].offset); at.push_back({ a, a + s[k].bytes() });
    }
    std::sort(at.begin(), at.end());
    for (int k = 1; k < n; ++k) if (at[k - 1].second > at[k].first) return false;
    return true;
}
// Disjoint stores kept in source order while MSVC schedules.
void StoreOrder(const Str& text, int lo, int hi, Out& out) {
    Lines l = Split(text); std::vector<Store> s; for (auto& x : l) s.push_back(ConstantStore(x));
    const int n = (int)l.size();
    for (int i = std::max(1, lo - 2); i < std::min(n - 1, hi + 1); ++i) {
        if (!Disjoint(&s[i - 1], 3) || s[i].width != "BYTE" || s[i - 1].width == "BYTE" || s[i + 1].width == "BYTE") continue;
        out.push_back({ "store", F("L%d bracket byte store with compiler barriers", i + 1), Put(i - 1, { l[i - 1], l[i], l[i + 1] },
            { l[i - 1], s[i].indent + "_ReadWriteBarrier(); " + Strip(l[i]) + " _ReadWriteBarrier();", l[i + 1] }) });
    }
    for (int i = std::max(0, lo - 2); i < std::min(n - 1, hi); ++i) if (Disjoint(&s[i], 2))
        out.push_back({ "store", F("L%d keep neighboring stores ordered", i + 1), Put(i, { l[i], l[i + 1] }, { RStrip(l[i]) + " _ReadWriteBarrier();", l[i + 1] }) });
}

void Simd(const Str& text, int lo, int hi, Out& out) {
    static const Re loadR("( +)(\\w+) = _mm_loadu_ps\\(\\(const float \\*\\)(\\w+)\\);"), scalar("\\*\\w+ = -?(?:0x[\\dA-Fa-f]+|\\d+);");
    static const Re storeR("( +)_mm_storeu_ps\\(\\(float \\*\\)(\\((\\w+) \\+ (0x[0-9A-Fa-f]+)\\)), _mm_loadu_ps\\(\\(const float \\*\\)(?:\\w+|\\(\\w+ \\+ 0x[0-9A-Fa-f]+\\))\\)\\);");
    Lines l = Split(text); int si = SigIndex(l); if (si < 0) return;
    for (int i = std::max(0, lo - 3); i < std::min((int)l.size() - 2, hi); ++i) {
        Match m, a, b;
        if (loadR.full(l[i], m)) {
            Str in = m[1], one = l[i + 1].substr(std::min(in.size(), l[i + 1].size())), two = l[i + 2].substr(std::min(in.size(), l[i + 2].size()));
            if (Re("^ +__RM_ALIGN_16 \\w+ " + rx::Escape(m[3]) + "\\[\\d+\\];$", rx::kM).search(text) && scalar.full(one) && Starts(l[i + 1], in) && Starts(l[i + 2], in) &&
                Re("_mm_storeu_si128\\(.*?, _mm_castps_si128\\(" + rx::Escape(m[2]) + "\\)\\);").full(two))
                out.push_back({ "simd", F("L%d separate aligned-buffer load from output stores", i + 1), Put(i, { l[i], l[i + 1], l[i + 2] }, { l[i] + " _ReadWriteBarrier();", l[i + 1], l[i + 2] }) });
        }
        if (!storeR.full(l[i], a) || !storeR.full(l[i + 1], b) || a[1] != b[1] || a[3] != b[3]) continue;
        Str in = a[1], at = a[2], base = a[3];
        if (Num(b[4]) - Num(a[4]) != 16 || !Re("\\b_UNKNOWN \\*\\s*" + rx::Escape(base) + "\\b").search(l[si])) continue;
        if (!Re(rx::Escape(in) + "\\w+\\(\\(_QWORD \\*\\)\\(" + rx::Escape(base) + "\\), \\(_UNKNOWN \\*\\)" + rx::Escape(at) + "\\);").full(l[i + 2])) continue;
        Str n = F("rm_store_dst_%d", i + 1); if (Uses(n, text)) continue;
        out.push_back({ "simd", F("L%d share vector-store destination with following call", i + 1), Put(i, { l[i], l[i + 1], l[i + 2] },
            { in + "_UNKNOWN *" + n + " = " + at + "; " + Replace(Strip(l[i]), at, n, 1), Replace(l[i + 1], b[2], "(" + n + " + 0x10)", 1), Replace(l[i + 2], at, n) }) });
    }
}

// ---- statements ----
// The statements in lines lo..hi (from 1): one line, or `if (..)` with its body without braces.
std::vector<std::pair<int, int>> Units(const Lines& l, int lo, int hi) {
    static const Re iff("if\\s*\\(");
    std::vector<std::pair<int, int>> out; const int n = (int)l.size();
    for (int i = lo; i <= hi && i <= n;) {
        Str s = Strip(l[i - 1]);
        if (s.empty() || s == "{" || s == "}" || StartsAny(s, { "//", "/*", "else", "do", "while", "for", "switch", "case", "default" })) { ++i; continue; }
        if (iff.match(s) && !Ends(s, ";")) {
            if (i + 1 <= n) { Str b = Strip(l[i]); if (Ends(b, ";") && !Starts(b, "if") && !(i + 2 <= n && Starts(Strip(l[i + 1]), "else"))) out.push_back({ i, i + 1 }); }
            i += 2; continue;
        }
        if (Ends(s, ";")) out.push_back({ i, i });
        ++i;
    }
    return out;
}

void Shape(const Str& text, int lo, int hi, Out& out) {
    static const Re call("\\s*([A-Za-z_]\\w*)\\s*\\("), cast1("\\(\\s*([A-Za-z_][\\w ]*\\*?)\\s*\\)\\s*\\((.*\\(.*\\))\\)$"), cast2("\\(\\s*([A-Za-z_][\\w ]*\\*?)\\s*\\)\\s*(\\w+\\(.*\\))$"), plain("\\w+\\(.*\\)$");
    static const Re mask("\\((\\*\\(_BYTE \\*\\)\\([^()]*\\)|\\w+) & (0x[0-9A-Fa-f]+|\\d+)\\) (!=|==) 0"), sign("\\(char\\)(\\*\\(_BYTE \\*\\)\\([^()]*\\)|\\w+) (<|>=) 0\\b");
    Lines l = Split(text); const int n = (int)l.size();
    for (int li = std::max(1, lo); li <= std::min(hi, n); ++li) {
        const Str line = l[li - 1], in = Indent(line); Match m;
        // a call's argument that is itself a call: compute it first into a temporary (0x1409DAB40)
        if (call.match(line, m) && Ends(RStrip(line), ");") && !StartsAny(LStrip(line), { "if", "while", "return" })) {
            Lines args; int end; SplitArgs(line, m.end() - 1, args, end);
            for (size_t k = 0; k < args.size(); ++k) {
                Str s = Strip(args[k]), ty, val; Match c;
                if (cast1.match(s, c) || cast2.match(s, c)) ty = Strip(c[1]), val = c[2]; else if (plain.match(s)) ty = "__int64", val = s; else continue;
                size_t off = line.find(args[k], m.end()); if (off == Str::npos) continue;
                Str now = line.substr(0, off) + (Starts(args[k], " ") ? " " : "") + "rm_t" + line.substr(off + args[k].size());
                out.push_back({ "hoist", F("L%d hoist arg %zu", li, k + 1), Over(li, li, { in + "{ " + ty + " rm_t = (" + ty + ")(" + val + "); " + Strip(now) + " }" }) });
            }
        }
        // `(x & 0x80) != 0` on a byte: the mask widened so MSVC keeps `test` instead of a sign compare (0x140F047C0), and the
        // sign-compare spellings of the same test
        for (auto& q : mask.all(line)) {
            unsigned long long c = Num(q[2]);
            for (unsigned long long w : { c | 0xFF00, c | 0xFFFFFF00 })
                out.push_back({ "mask", F("L%d mask 0x%llX", li, w), Over(li, li, { line.substr(0, q.start()) + "(" + q[1] + F(" & 0x%llX) ", w) + q[3] + " 0" + line.substr(q.end()) }) });
            if (c == 0x80) out.push_back({ "mask", F("L%d sign compare", li), Over(li, li, { line.substr(0, q.start()) + "(char)" + q[1] + (q[3] == "!=" ? " < 0" : " >= 0") + line.substr(q.end()) }) });
        }
        for (auto& q : sign.all(line)) out.push_back({ "mask", F("L%d bit test", li), Over(li, li, { line.substr(0, q.start()) + "(" + q[1] + " & 0x80) " + (q[2] == "<" ? "!=" : "==") + " 0" + line.substr(q.end()) }) });
    }
    // adjacent statements swapped (0x1414422E0: `v1 = 0;` after the early return, not before it)
    auto us = Units(l, std::max(1, lo - 1), std::min(n, hi + 1));
    for (size_t k = 0; k + 1 < us.size(); ++k) {
        auto [a1, b1] = us[k]; auto [a2, b2] = us[k + 1];
        if (a2 != b1 + 1 || Starts(Strip(l[a1 - 1]), "return") || Starts(Strip(l[a2 - 1]), "return")) continue;   // (a plain return moved up would cut code off)
        Lines now = Slice(l, a2 - 1, b2), first = Slice(l, a1 - 1, b1); now.insert(now.end(), first.begin(), first.end());
        out.push_back({ "reorder", F("swap L%d-%d with L%d-%d", a1, b1, a2, b2), Over(a1, b2, now) });
    }
}

// l[i] (from 0) opens a statement body: its last line -- a `{ ... }` block or one line. -1: neither.
int BlockEnd(const Lines& l, int i) {
    if (Strip(l[i]) == "{") {
        for (int j = i, d = 0; j < (int)l.size(); ++j) { for (char c : l[j]) d += c == '{' ? 1 : c == '}' ? -1 : 0; if (!d) return j; }
        return -1;
    }
    return Ends(Strip(l[i]), ";") ? i : -1;
}
Str Negate(const Str& c) {
    static const Re r("\\s*(.+?) (<=|>=|==|!=|<|>) (.+?)\\s*"), more("&&|\\|\\||\\?");
    Match m; if (!r.full(c, m) || more.search(c)) return "!(" + Strip(c) + ")";
    const Str o = m[2]; return m[1] + (o == "<" ? " >= " : o == ">=" ? " < " : o == ">" ? " <= " : o == "<=" ? " > " : o == "==" ? " != " : " == ") + m[3];
}

// ---- shapes read off the original's instructions (the piece's listing) ----
const Re& Call() { static const Re r("(?<![\\w.>])([A-Za-z_]\\w*)\\s*(?=\\()"); return r; }
bool NotACall(const Str& n) { static const std::set<Str> s = { "if", "while", "for", "switch", "return", "sizeof", "LODWORD", "HIDWORD", "LOBYTE", "HIBYTE" }; return s.count(n) || Starts(n, "_"); }
size_t ArgOf(const Str& reg) { return reg == "edx" ? 1 : reg == "r8d" ? 2 : 3; }

// The original loads an argument the C does not pass (`operator delete(p, size)`: `mov edx, 38h` before the call), or does not
// load one the C passes (a trailing 0): call with that many arguments, through a cast of the function.
void ArgCount(const Str& text, const Hunk& h, int lo, int hi, Out& out) {
    static const Re movR("-.*?\\bmov (edx|r8d|r9d), (0x[0-9a-f]+|\\d+)\\s*(?:;|$)"), xorR("-.*?\\bxor (edx|r8d|r9d), \\1\\b"), moreR("\\+.*?\\bxor (edx|r8d|r9d), \\1\\b"), zero("(?:\\([\\w *]+\\))?\\(?0(?:i64|LL|u|U)?\\)?");
    std::vector<std::pair<Str, Str>> miss, clear; bool extra = false; Match m;
    for (auto& x : Split(h.listing)) { Str s = Strip(x); if (movR.match(s, m)) miss.push_back({ m[1], m[2] }); if (xorR.match(s, m)) clear.push_back({ m[1], "0" }); extra |= moreR.match(s); }
    miss.insert(miss.end(), clear.begin(), clear.end());
    if (miss.empty() && !extra) return;
    Lines l = Split(text);
    for (int i = std::max(0, lo - 3); i < std::min((int)l.size(), hi + 2); ++i) for (auto& c : Call().all(l[i])) {
        Str n = c[1]; Lines args; int end; if (NotACall(n) || !Starts(l[i], " ") || !SplitArgs(l[i], c.end(), args, end)) continue;
        args = Stripped(args, true);
        auto with = [&](const Lines& a) { return Put(i, { l[i] }, { l[i].substr(0, c.start()) + CastCall(n, a) + l[i].substr(end + 1) }); };
        for (auto& [r, v] : miss) if (ArgOf(r) == args.size()) { Lines a = args; a.push_back(v); out.push_back({ "args", F("L%d pass %s to %s as argument %zu", i + 1, v.c_str(), n.c_str(), args.size() + 1), with(a) }); }
        if (extra) for (Lines a = args; !a.empty() && zero.full(a.back());) { a.pop_back(); out.push_back({ "args", F("L%d call %s with %zu arguments", i + 1, n.c_str(), a.size()), with(a) }); }
    }
}

// `if ( p ) { ...; return p; } return 0;`: the original returns p on both paths (it is 0 there anyway).
void ReturnSame(const Str& text, Out& out) {
    static const Re test("if \\( (\\w+) (?:!=|==) 0 \\)"), zero("(\\s*return )(\\([^;]*\\)\\()?0\\)?;$");
    Lines l = Split(text); std::set<Str> names; for (auto& m : test.all(text)) names.insert(m[1]);
    for (int i = 0; i < (int)l.size(); ++i) {
        if (!zero.match(l[i])) continue;
        for (auto& n : names) {
            Re r("\\s*return (?:\\([\\w *]+\\))?\\(?" + rx::Escape(n) + "\\)?;$");
            for (auto& x : l) if (r.match(x)) { out.push_back({ "ret", F("L%d return %s for 0", i + 1, n.c_str()), Put(i, { l[i] }, { Indent(l[i]) + Strip(x) }) }); break; }
        }
    }
}

// The same printed for a function with one exit: `if ( p ) { ... } return p;`, or with the 0 assigned (`else p = 0;`); and the
// other way, `if (c) v = A; else v = B; return v;` with two exits.
void OneExit(const Str& text, Out& out) {
    static const Re zero("\\s*return (?:\\([^;]*\\)\\()?0\\)?;$"), same("\\s*return (?:\\([\\w *]+\\))?\\(?(\\w+)\\)?;$"), number("\\d+"), set("\\s+(\\w+) = (.*);"), ret("\\s*return (?:\\([\\w *]+\\))?\\(?(\\w+)\\)?;");
    Lines l = Split(text); const int n = (int)l.size(); Match m, a, b, z;
    for (int i = 3; i < n - 1; ++i) {
        if (!zero.match(l[i]) || Strip(l[i - 1]) != "}" || !same.match(l[i - 2], m) || number.full(m[1])) continue;
        Str in = Indent(l[i]), r = in + Strip(l[i - 2]), v = m[1]; Lines old = Slice(l, i - 2, i + 1);
        out.push_back({ "exit", F("L%d one return of %s", i + 1, v.c_str()), Put(i - 2, old, { l[i - 1], r }) });
        out.push_back({ "exit", F("L%d one return, %s = 0 otherwise", i + 1, v.c_str()), Put(i - 2, old, { l[i - 1], in + "else " + v + " = 0;", r }) });
    }
    for (int i = 0; i < n - 4; ++i) {
        if (!Starts(Strip(l[i]), "if (") || Strip(l[i + 2]) != "else" || !set.full(l[i + 1], a) || !set.full(l[i + 3], b) || !ret.full(l[i + 4], z) || a[1] != b[1] || a[1] != z[1]) continue;
        Str in = Indent(l[i]); out.push_back({ "exit", F("L%d return from both branches", i + 1), Put(i, Slice(l, i, i + 5), { l[i], in + "  return " + a[2] + ";", in + "return " + b[2] + ";" }) });
    }
}

// A line before which a declaration or statement may go: not the body of an if / else / loop without braces.
bool StatementStart(const Lines& l, int i) {
    Str p = i ? Strip(l[i - 1]) : "";
    return Starts(l[i], " ") && (p == "{" || p == "}" || p.empty() || Ends(p, ";")) && !StartsAny(Strip(l[i]), { "else", "while", "}" });
}

// The original loads the function pointer before the arguments (`mov rax, [..]` ... `call rax`): fetch it first.
void CallPointer(const Str& text, const Hunk& h, int lo, int hi, Out& out) {
    static const Re seen("^[-~]\\s*L\\d+\\s+(?:call|jmp) r\\w+\\s*(?:$|\\|)", rx::kM), r("\\(\\*\\((\\w[\\w ]*\\**) \\((?:__fastcall|__cdecl) \\*\\*\\)\\(([^()]*)\\)\\)");
    if (!seen.search(h.listing)) return;
    Lines l = Split(text);
    for (int i = std::max(0, lo - 2); i < std::min((int)l.size(), hi + 1); ++i) for (auto& m : r.all(l[i])) {
        if (!StatementStart(l, i)) continue;
        int j = m.end(), depth = 1;                         // the address expression, to the `)` that closes `(*`
        for (; j < (int)l[i].size() && depth; ++j) depth += l[i][j] == '(' ? 1 : l[i][j] == ')' ? -1 : 0;
        if (depth || l[i].compare(j, 1, "(") != 0) continue;
        Str f = F("rm_fn_%d", i + 1); if (Has(text, f)) continue;
        Str load = Indent(l[i]) + m[1] + " (__fastcall *" + f + ")(" + m[2] + ") = " + l[i].substr(m.start() + 1, j - 1 - m.start() - 1) + ";", now = l[i].substr(0, m.start()) + f + l[i].substr(j);
        out.push_back({ "callptr", F("L%d load the function pointer first", i + 1), Put(i, { l[i] }, { load, now }) });
        out.push_back({ "callptr", F("L%d load the function pointer first, kept apart", i + 1), Put(i, { l[i] }, { load + " _ReadWriteBarrier();", now }) });
    }
}

// The original loads a value into a register and then compares it, where the C compares it in memory.
void LoadedFirst(const Str& text, const Hunk& h, int lo, int hi, Out& out) {
    static const Re seen("\\|\\s+(?:cmp|test) (?:byte|word|dword|qword) ptr \\["), r("(\\*\\([\\w ]+\\*+\\)\\([^()]*\\)|\\*\\([\\w ]+\\*+\\)\\w+|\\*\\w+|\\b\\w+(?:->\\w+)*\\[[^\\[\\]]+\\]|\\b\\w+->\\w+(?:\\.\\w+)*) (?:==|!=|<=|>=|<|>|&) ");
    if (!seen.search(h.listing)) return;
    Lines l = Split(text);
    for (int i = std::max(0, lo - 2); i < std::min((int)l.size(), hi + 1); ++i) for (auto& m : r.all(l[i])) {
        Str v = F("rm_load_%d_%d", i + 1, m.start()); if (Has(text, v) || !StatementStart(l, i)) continue;
        out.push_back({ "load", F("L%d load %s before comparing", i + 1, m[1].c_str()),
                        Put(i, { l[i] }, { Indent(l[i]) + "auto " + v + " = " + m[1] + "; _ReadWriteBarrier();", l[i].substr(0, m.start(1)) + v + l[i].substr(m.end(1)) }) });
    }
}

// A parameter narrower than the C says (`mov ebx, edx`, `movzx ebx, dl`). It is often only passed along by calls that do not take
// it (dc sees the untouched register as an argument), so those stop passing it.
void NarrowParam(const Str& text, Out& out) {
    static const Re inParens("\\((.*)\\)"), isParam("\\w+\\s+\\**\\w+\\s*$"), last("(\\w+)\\s*$");
    Lines l = Split(text); int si = SigIndex(l); Match m, q; if (si < 0) return;
    Lines names; if (inParens.search(l[si], m)) for (auto& x : Split(m[1], ',')) if (isParam.search(x) && last.search(x, q)) names.push_back(q[1]);
    for (auto& d : Decls(text)) {
        size_t k = std::find(names.begin(), names.end(), d.name) - names.begin();
        if (!d.param || k == names.size() || !k) continue;
        auto drop = [=](const Str& x) {
            Lines c = Split(x);
            for (int i = si + 1; i < (int)c.size(); ++i) {
                const Str was = c[i]; auto calls = Call().all(was);
                for (auto r = calls.rbegin(); r != calls.rend(); ++r) {
                    Str n = (*r)[1]; Lines args; int end; if (NotACall(n) || !Starts(c[i], " ") || !SplitArgs(c[i], r->end(), args, end) || args.size() <= k) continue;
                    args = Stripped(args); if (Slice(args, (int)k, (int)args.size()) != Slice(names, (int)k, (int)args.size())) continue;
                    args.resize(k); c[i] = c[i].substr(0, r->start()) + CastCall(n, args) + c[i].substr(end + 1);
                }
            }
            return Join(c);
        };
        const bool drops = drop(text) != text;
        for (Str t : { "int", "unsigned int", "char", "unsigned __int8", "bool", "__int64" }) {
            auto f = [=](const Str& x) { Str y = drop(x); if (t == d.type) return y; Lines c = Split(y); c.at(si) = RetypeParam(c.at(si), d.name, d.type, t); return Join(c); };
            Str what = "param " + d.name + " as " + t;
            if (t != d.type || drops) out.push_back({ "narrow", what + ", not passed along", f });
            if (t == d.type) continue;
            out.push_back({ "narrow", what + ", for speed", [f](const Str& x) { return PreferSpeed(f(x)); } });
            out.push_back({ "narrow", what + ", for size", [f](const Str& x) { return PreferSize(f(x)); } });
        }
    }
}

// C++ code whose unwinding state dc has no object for: `mov [rsp+20h], -2` at the top and a `nop` after a call mark a scope that
// ends there. An object with an empty destructor around those statements gives the same state.
void CleanupScope(const Str& text, const Hunk& h, Out& out) {
    static const Re seen("^-\\s*L\\d+\\s+(?:nop\\b|mov qword ptr \\[r[sb]p [+-] \\w+\\], (?:0xfffffffffffffffe|-2)\\b)", rx::kM), call("\\s+[^;]*[\\w)]\\(.*\\);$"), not1("\\s+(?:return|goto|case)\\b|\\s+__RM_"), ret("(\\s+)return (.*\\w\\)?\\(.*\\));$");
    if (!seen.search(h.listing)) return;
    Lines l = Split(text); int si = SigIndex(l); const int n = (int)l.size(); if (si < 0) return;
    std::vector<int> calls; for (int i = si + 2; i < n; ++i) if (call.match(l[i]) && !StartsAny(Strip(l[i]), { "else", "while", "if" }) && !not1.match(l[i])) calls.push_back(i);
    size_t made = 0; for (size_t p = 0; (p = text.find("struct rm_scope_", p)) != Str::npos; p += 16) ++made;
    Str s = F("rm_scope_%zu", made), guard = "struct " + s + " { ~" + s + "() { _ReadWriteBarrier(); } } " + s + "_;";
    for (size_t x = 0; x < calls.size() && x < 12; ++x) {
        int i = calls[x]; Str in = Indent(l[i]);
        if (!StatementStart(l, i)) { out.push_back({ "scope", F("L%d in a C++ scope", i + 1), Put(i, { l[i] }, { in + "{ " + guard, l[i], in + "}" }) }); continue; }   // the body of an `if` without braces
        for (size_t y = x; y < calls.size() && y < x + 4; ++y) {
            int j = calls[y]; Lines block = Slice(l, i, j + 1), now = { in + "{ " + guard };
            if (std::any_of(block.begin(), block.end(), [&](const Str& b) { return Indent(b) != in || !Ends(RStrip(b), ";"); })) break;
            now.insert(now.end(), block.begin(), block.end()); now.push_back(in + "}");
            out.push_back({ "scope", F("L%d-%d in a C++ scope", i + 1, j + 1), Put(i, block, now) });
        }
    }
    Match m;                                                // the whole tail returns through it
    for (int i = si + 2; i < n; ++i) if (ret.match(l[i], m) && StatementStart(l, i)) out.push_back({ "scope", F("L%d return in a C++ scope", i + 1), Put(i, { l[i] }, { m[1] + "{ " + guard + " return " + m[2] + "; }" }) });
}

// The same, for unwinding that needs a value: it is stored to the stack where it becomes known (`new T(..)`: the memory to free
// when the constructor throws). An object holding that value from there on.
void CleanupPointer(const Str& text, const Hunk& h, Out& out) {
    static const Re seen("^-\\s*L\\d+\\s+mov qword ptr \\[r[sb]p [+-] \\w+\\], r\\w+\\b", rx::kM), in("RM_EHA|rm_scope_"), inParens("\\((.*)\\)"), param("(\\w+)\\s*(?=[,)])"), decl("\\s+[\\w ]+[ *]+\\w+(?:\\[\\w+\\])*;$"), set("  (\\w+) = .*;$");
    if (!seen.search(h.listing) || !in.search(text)) return;
    Lines l = Split(text); int si = SigIndex(l); const int n = (int)l.size(); Match m; if (si < 0) return;
    size_t made = 0; for (size_t p = 0; (p = text.find("struct rm_hold_", p)) != Str::npos; p += 15) ++made;
    Str s = F("rm_hold_%zu", made);
    auto hold = [&](const Str& v) { return "  struct " + s + " { void *volatile p; ~" + s + "() { _ReadWriteBarrier(); } } " + s + "_ = { (void *)(" + v + ") };"; };
    if (inParens.search(l[si], m)) { const Str ps = m[0]; for (auto& q : param.all(ps)) if (q[1] != "void") {
        int b = si + 2; while (b < n && decl.match(l[b])) ++b;
        Lines was = Slice(l, b, b + 1), now = was; now.insert(now.begin(), hold(q[1])); out.push_back({ "scope", "a C++ object holding " + q[1], Put(b, was, now) });
    } }
    for (int i = si + 2; i < n - 1; ++i) if (set.match(l[i], m)) out.push_back({ "scope", F("L%d a C++ object holding %s", i + 1, m[1].c_str()), Put(i, { l[i] }, { l[i], hold(m[1]) }) });
}

// The original stores its register arguments at the top (`mov [rsp+18h], r8`): it takes `...`.
void Varargs(const Str& text, const Hunk& h, Out& out) {
    static const Re home("^-\\s*L\\d+\\s+mov qword ptr \\[rsp \\+ (0x10|0x18|0x20)\\], (?:rdx|r8|r9)\\b", rx::kM), sig("(.*?\\w\\()(.*)\\)$"), last("(\\w+)$");
    int low = 0x100; bool r9 = false; for (auto& m : home.all(h.listing)) { int v = (int)Num(m[1]); low = std::min(low, v); r9 |= v == 0x20; }
    Lines l = Split(text); int si = SigIndex(l); Match m, q; if (si < 0 || !r9 || Has(l[si], "...") || !sig.match(l[si], m)) return;
    Lines ps; for (auto& x : Split(m[2], ',')) if (Str s = Strip(x); !s.empty() && s != "void") ps.push_back(s);
    Str body = Join(Slice(l, si + 1, (int)l.size()));
    for (int k = std::max(1, low / 8 - 1); k < std::min(4, (int)ps.size() + 1); ++k) {
        bool used = false; for (size_t x = k; x < ps.size(); ++x) used |= !last.search(ps[x], q) || Uses(q[1], body);
        if (!used) out.push_back({ "varargs", F("takes ... after %d parameters", k), Put(si, { l[si] }, { m[1] + Join(Slice(ps, 0, k), ", ") + ", ...)" }) });
    }
}

// A double passed through the Win64 variadic register pair.
void FpVarargs(const Str& text, const Hunk& h, int lo, int hi, const Externs& ext, const Str& self, Out& out) {
    static const Re seen("^[-~]\\s+L(\\d+)\\s+movq\\s+(rcx|rdx|r8|r9),\\s*xmm([0-3])\\b", rx::kM), nameR("\\b([A-Za-z_]\\w*)\\s*\\("), coerce("COERCE_UNSIGNED_INT64\\(\\(double\\)");
    std::map<int, std::set<int>> lanes;
    for (auto& m : seen.all(h.listing)) { int x = m[3][0] - '0'; if ((m[2] == "rcx" ? 0 : m[2] == "rdx" ? 1 : m[2] == "r8" ? 2 : 3) == x) lanes[atoi(m[1].c_str())].insert(x); }
    Lines l = Split(text);
    for (int li = lo; li <= hi && li <= (int)l.size(); ++li) if (lanes.count(li)) {
        const Str& line = l[li - 1];
        for (auto& p : ext.called(line, self)) {
            Match nm; Str ret; Lines ps; if (!nameR.search(p, nm) || !ProtoParts(p, ret, ps) || ps.empty() || ps.back() != "...") continue;
            const int fixed = (int)ps.size() - 1;
            for (auto& c : Re("\\b" + rx::Escape(nm[1]) + "\\s*(?=\\()").all(line)) {
                Lines args, in; int end, e2, at = c.end() + 1; SplitArgs(line, c.end(), args, end);
                for (int k = 0; k < (int)args.size(); at += (int)args[k].size() + 1, ++k) {
                    Str v = Strip(args[k]); if (k < fixed || !lanes[li].count(k) || !coerce.match(v)) continue;
                    if (!SplitArgs(v, 21, in, e2) || in.size() != 1 || e2 != (int)v.size() - 1) continue;
                    int a = at + (int)(args[k].size() - LStrip(args[k]).size());
                    out.push_back({ "fp-varargs", F("L%d restore FP vararg %d", li, k + 1), Put(li - 1, { line }, { line.substr(0, a) + in[0] + line.substr(a + v.size()) }) });
                }
            }
        }
    }
}

// A float that came on the stack, loaded directly; the signature stays.
void StackFloat(const Str& text, const Hunk& h, Out& out) {
    static const Re seen("^[-~]\\s+L\\d+\\s+movss\\s+xmm\\d+,\\s*dword ptr \\[rsp[^\\]]*\\][^\\n|]*?=\\s+(\\w+)\\b", rx::kM);
    std::set<Str> names; for (auto& m : seen.all(h.listing)) names.insert(m[1]);
    Lines l = Split(text), args; int si = SigIndex(l), end; if (names.empty() || si < 0) return;
    size_t p = l[si].find('('); if (p == Str::npos || !SplitArgs(l[si], (int)p, args, end)) return;
    const Str body = Join(Slice(l, si + 1, (int)l.size()));
    for (auto& n : names) {
        Re decl("\\s*(?:int|unsigned int|__int32|unsigned __int32)\\s+" + rx::Escape(n) + "\\s*"), use("\\bCOERCE_FLOAT\\(\\s*" + rx::Escape(n) + "\\s*\\)");
        bool on = false; for (size_t k = 4; k < args.size(); ++k) on |= decl.full(args[k]);
        int count = 0; if (!on) continue;
        Str rest = use.sub(body, Str(), &count); if (!count || Uses(rx::Escape(n), rest)) continue;
        Lines now = Split(use.sub(body, "(*(const float *)&" + n + ")")); now.insert(now.begin(), l[si]);
        out.push_back({ "bitcast", "load floating stack parameter " + n, Put(si, Slice(l, si, (int)l.size()), now) });
    }
}

// An out-parameter buffer's life ends before the final tail call.
void TailScope(const Str& text, const Hunk& h, Out& out) {
    static const Re jmp("^-\\s+L\\d+\\s+jmp\\s+T\\b", rx::kM), call("^\\+\\s+L\\d+\\s+\\|\\s+call\\s+T\\b", rx::kM), ret("^\\+\\s+L\\d+\\s+\\|\\s+ret\\b", rx::kM);
    static const Re shape("^\\{\\n( +)int (v\\d+);\\n\\n\\1\\*\\(float \\*\\)&\\2 = 0\\.0f;\\n\\1[A-Za-z_]\\w*\\([^;\\n]*\\(_DWORD \\*\\)\\(&\\2\\)[^;\\n]*\\);\\n\\1return [^;\\n]*\\(double\\)\\*\\(float \\*\\)&\\2[^;\\n]*;\\n^\\}", rx::kM);
    Match m; if (!jmp.search(h.listing) || !call.search(h.listing) || !ret.search(h.listing) || !shape.search(text, m) || Uses("rm_tail_value", text)) return;
    const Str was = m[0], in = m[1], v = m[2], access = "*(float *)&" + v; Lines l = Split(was); if (Count(v, was) != 4) return;
    const Str now = Join({ "{", in + "float rm_tail_value;", in + "{", "  " + l[1], l[2], "  " + l[3], "  " + l[4], in + "  rm_tail_value = " + access + ";", in + "}", Replace(l[5], "(double)" + access, "(double)rm_tail_value"), "}" });
    out.push_back({ "tail-scope", "end out-parameter lifetime before tail return", [=](const Str& x) {
        size_t p = x.find(was); if (p == Str::npos || x.find(was, p + was.size()) != Str::npos || Uses("rm_tail_value", x)) return x;
        return Replace(x, was, now, 1);
    } });
}

// A locked operation on an otherwise unused stack local is the fence intrinsic.
void Fence(const Str& text, const Hunk& h, int lo, int hi, Out& out) {
    static const Re seen("^[-~]\\s+L\\d+\\s+lock or dword ptr \\[rsp\\],", rx::kM), r("( +)_InterlockedOr\\(\\(volatile long \\*\\)&(v\\d+), 0\\);");
    if (!seen.search(h.listing)) return;
    Lines l = Split(text); auto ds = Decls(text); Match m;
    for (int i = lo - 1; i < hi && i < (int)l.size(); ++i) {
        if (!r.full(l[i], m)) continue;
        Str n = m[2], now = m[1] + "__faststorefence();", call = l[i]; const Decl* d = Find(ds, n);
        if (!d || d->param || Count(n, text) != 2 || !Re("\\|\\s+lock or dword ptr \\[rsp \\+ [^\\]]+\\],[^\\n]*=\\s+" + n + "\\b").search(h.listing)) continue;
        int di = d->line; Str decl = l[di];
        out.push_back({ "fence", F("L%d restore stack store fence", i + 1), [=](const Str& x) {
            Lines c = Split(x); if (i >= (int)c.size() || c[i] != call || c[di] != decl || Count(n, x) != 2) return x;
            c[i] = now; c.erase(c.begin() + di); return Join(c);
        } });
    }
}

std::map<Str, Str> PointerParams(const Str& sig) {
    static const Re r("(?<=[(,])\\s*(_(?:BYTE|WORD|DWORD|QWORD))\\s*\\*\\s*(a\\d+)(?=\\s*[,)])");
    std::map<Str, Str> o; for (auto& m : r.all(sig)) o[m[2]] = m[1]; return o;
}

void MemoryCompare(const Str& text, const Hunk& h, int lo, int hi, Out& out) {
    static const Re seen("^[-~]\\s+L\\d+\\s+cmp\\s+\\w+,\\s+\\w+ ptr \\[", rx::kM), r("( +)if \\( \\*(a\\d+) (==|!=) \\*(a\\d+) \\)");
    if (!seen.search(h.listing)) return;
    Lines l = Split(text); int si = SigIndex(l); Match m; if (si < 0) return;
    auto ps = PointerParams(l[si]);
    for (int i = lo - 1; i < hi && i < (int)l.size(); ++i) {
        if (!r.full(l[i], m) || m[2] == m[4] || !ps.count(m[2]) || !ps.count(m[4]) || ps[m[2]] != ps[m[4]]) continue;
        Str in = m[1], a = m[2], op = m[3], b = m[4], t = F("rm_compare_%d", i + 1);
        out.push_back({ "compare", F("L%d swap memory compare operands", i + 1), Put(i, { l[i] }, { in + "if ( *" + b + " " + op + " *" + a + " )" }) });
        if (Uses(t, text)) continue;
        for (auto& [x, y] : { std::pair{ a, b }, std::pair{ b, a } }) {
            Lines was = Slice(l, si + 2, i + 1), now = was; if (now.empty()) continue;
            now.back() = in + "if ( (" + t + " = *" + x + ", _ReadWriteBarrier(), " + t + " " + op + " *" + y + ") )"; now.insert(now.begin(), "  " + ps[x] + " " + t + ";");
            out.push_back({ "compare", F("L%d read %s before comparison", i + 1, x.c_str()), Put(si + 2, was, now) });
        }
    }
}

// The original clears memory with mov, ours with `and`: that is speed against size.
void ClearStore(const Str& text, const Hunk& h, Out& out) {
    static const Re mov("^[-~]\\s+L\\d+\\s+mov\\s+((?:byte|word|dword|qword) ptr \\[[^\\]\\n]+\\]), (?:0|0x0)\\b", rx::kM), andR("\\|\\s+and\\s+((?:byte|word|dword|qword) ptr \\[[^\\]\\n]+\\]), (?:0|0x0)\\b");
    std::set<Str> a; bool both = false; for (auto& m : mov.all(h.listing)) a.insert(m[1]);
    for (auto& m : andR.all(h.listing)) both |= a.count(m[1]) != 0;
    if (both && PreferSpeed(text) != text) out.push_back({ "store", "favor speed for memory clear", PreferSpeed });
}

// Separate array stores MSVC joined, or a typed array clear as memset.
void IndexedStore(const Str& text, const Hunk& h, int lo, int hi, Out& out) {
    static const Re joined("\\|\\s+mov qword ptr \\["), seen("^[-~]\\s+L\\d+\\s+mov dword ptr \\[", rx::kM), r("( +)(?:\\*(a\\d+)|(a\\d+)\\[(\\d+|0x[\\dA-Fa-f]+)\\]) = 0;");
    if (!seen.search(h.listing)) return;
    const bool merged = joined.search(h.listing); Lines l = Split(text); int si = SigIndex(l); Match m, q; if (si < 0) return;
    auto ps = PointerParams(l[si]);
    for (int i = std::max(si + 2, lo - 3); i < hi && i < (int)l.size(); ++i) {
        if (!r.full(l[i], m)) continue;
        Str base = m.has(3) ? m[3] : m[2]; if (!ps.count(base) || ps[base] != "_DWORD") continue;
        if (i >= lo - 1) out.push_back({ "store", F("L%d indexed zero store as memset", i + 1), Put(i, { l[i] }, { m[1] + "memset(" + base + (m.has(4) ? " + " + m[4] : "") + ", 0, 4);" }) });
        if (!merged) continue;
        std::set<unsigned long long> at = { m.has(4) ? Num(m[4]) : 0 };
        for (int e = i + 1; e < std::min(i + 4, (int)l.size()); ++e) {
            if (!r.full(l[e], q) || q[1] != m[1] || (q.has(3) ? q[3] : q[2]) != base || !at.insert(q.has(4) ? Num(q[4]) : 0).second) break;
            if (e < lo - 1) continue;
            Lines was = Slice(l, i, e + 1), now = was; for (size_t k = 0; k + 1 < now.size(); ++k) now[k] += " _ReadWriteBarrier();";
            out.push_back({ "store", F("keep indexed stores L%d-%d separate", i + 1, e + 1), Put(i, was, now) });
        }
    }
}

// A tail condition returned directly when its temporary has no other uses.
void BooleanReturn(const Str& text, Out& out) {
    static const Re r("^([ \\t]+)(v\\d+) = ([01]);\\n\\1if \\( (.+) \\)\\n[ \\t]+\\2 = ([01]);\\n\\1return \\2;\\n^\\}", rx::kM), sig("(?:RM_NOGS )?([\\w ]+?)\\s+(?:__fastcall|__cdecl|__stdcall)\\s+\\w+\\(");
    Match m, s; if (!r.search(text, m) || m[3] == m[5]) return;
    const Str v = m[2], was = m[0]; auto ds = Decls(text); const Decl* d = Find(ds, v); Lines l = Split(text);
    if (Count(v, text) != 4 || !d || d->param || !sig.match(l[SigIndex(l)], s) || !Intish(s[1])) return;
    const Str decl = l[d->line] + "\n", now = m[1] + "return (" + m[4] + ") ? " + m[5] + " : " + m[3] + ";\n}";
    out.push_back({ "bool", "return boolean condition directly", [=](const Str& x) { return !Has(x, was) || !Has(x, decl) || Count(v, x) != 4 ? x : Replace(Replace(x, decl, "", 1), was, now, 1); } });
}

}   // namespace

int SigIndex(const Lines& l) { for (size_t i = 0; i < l.size(); ++i) if (l[i] == "{") return (int)i - 1; return -1; }

bool SetsOptimization(const Str& text) { static const Re r("^\\s*#\\s*pragma\\s+optimize\\b", rx::kM); return r.search(text); }
Str PreferSpeed(const Str& text) {
    Lines l = Split(text); int si = SigIndex(l); if (si < 0 || SetsOptimization(text)) return text;
    l.insert(l.begin() + si, "#pragma optimize(\"t\", on)"); return Chomp(Join(l)) + "\n#pragma optimize(\"\", on)\n";
}
Str PreferSize(const Str& text) { return Replace(PreferSpeed(text), "#pragma optimize(\"t\", on)", "#pragma optimize(\"s\", on)", 1); }

Lines Externs::called(const Str& text, const Str& self) const {
    static const Re call("\\b([A-Za-z_]\\w*)\\s*\\(");
    Lines out; std::set<Str> seen; for (auto& m : call.all(text)) if (Str n = m[1]; seen.insert(n).second && n != self) if (auto p = find(n)) out.push_back(*p);
    return out;
}

void Window(const Str& text, const Hunk& h, int& lo, int& hi) {
    static const Re decl("\\s+[^=;(]*\\w[^=;(]*;\\s*(//.*)?$");
    Lines l = Split(text); int brace = SigIndex(l) + 1, body = 1;
    if (brace || (!l.empty() && l[0] == "{")) { int d = brace + 1; while (d < (int)l.size() && !l[d].empty() && decl.match(l[d])) ++d; body = d + 1; }
    lo = std::max(body, (h.lo ? h.lo : body) - 2); hi = std::min((int)l.size(), std::max(h.hi ? h.hi : body, lo) + 2);
}

// `if (c) A else B` -> `if (!c) B else A` (0x141032450: the branch sense picks MSVC's cmov direction and block order).
void IfElse(const Str& text, int lo, int hi, Out& out) {
    static const Re r("(\\s*)if \\( (.*) \\)$");
    Lines l = Split(text); const int n = (int)l.size(); Match m;
    for (int i = std::max(0, lo - 1); i < std::min(n, hi); ++i) {
        if (!r.match(l[i], m) || i + 1 >= n) continue;
        int a1 = i + 1, a2 = BlockEnd(l, a1), b1 = a2 + 2; if (a2 < 0 || a2 + 1 >= n || Strip(l[a2 + 1]) != "else" || b1 >= n || Starts(Strip(l[b1]), "if")) continue;   // (else-if chains: leave)
        int b2 = BlockEnd(l, b1); if (b2 < 0) continue;
        Lines now = { m[1] + "if ( " + Negate(m[2]) + " )" }, a = Slice(l, a1, a2 + 1), b = Slice(l, b1, b2 + 1);
        now.insert(now.end(), b.begin(), b.end()); now.push_back(m[1] + "else"); now.insert(now.end(), a.begin(), a.end());
        out.push_back({ "ifelse", F("L%d invert if/else", i + 1), Over(i + 1, b2 + 1, now) });
    }
}

// A loop to an end address (`cmp rbx, rdi; jne`). cl counts the rounds first where it can (`(end - begin + 7) >> 3`), and no other
// type of the two changes that; written as an exclusive or it leaves the compare alone.
void LoopBound(const Str& text, const Str& win, Out& out) {
    static const Re r("^(\\s*(?:for \\( [^;]*; |(?:\\} )?while \\( ))(?:\\(__int64\\))?([A-Za-z_]\\w*) != (?:\\(__int64\\))?([A-Za-z_]\\w*)(?= &&|;| \\))");
    Lines l = Split(text); Match m;
    for (int i = 0; i < (int)l.size(); ++i) if (r.match(l[i], m) && Has(win, Strip(l[i])))
        out.push_back({ "loop", F("L%d end of the loop not counted", i + 1), Put(i, { l[i] }, { m[1] + "((__int64)" + m[2] + " ^ (__int64)" + m[3] + ") != 0" + l[i].substr(m.end()) }) });
}

// Accepted on the total difference and behaviour, not per piece: they move the whole function's code at once (0x141032450).
void WholeFunction(const Str& text, Out& out) {
    BooleanReturn(text, out);
    Lines l = Split(text); const int n = (int)l.size(), si = SigIndex(l); Match m;
    // abs(): dc prints MSVC's inline abs (cdq / xor / sub) as `(x ^ s) - s` with s = x >> 31 in a temporary or inline
    static const Re signOf("(\\w+) = (\\w+) >> 0x1F;"), absR("\\((\\w+) \\^ (\\w+)\\) - \\2\\b"), absIn("\\((\\w+) \\^ \\(\\1 >> 0x1F\\)\\) - \\(\\1 >> 0x1F\\)");
    std::map<Str, Str> sx; for (auto& q : signOf.all(text)) sx[q[1]] = q[2];
    auto isAbs = [sx](const Match& q) { auto i = sx.find(q[2]); return i != sx.end() && i->second == q[1]; };
    auto found = absR.all(text);
    if (std::any_of(found.begin(), found.end(), isAbs) || absIn.search(text)) out.push_back({ "global", "abs()", [=](const Str& x) {
        Str y = absR.sub(x, [&](const Match& q) { return isAbs(q) ? "abs(" + q[1] + ")" : q[0]; });
        y = absIn.sub(y, [](const Match& q) { return "abs(" + q[1] + ")"; });
        return y == x ? x : Replace(y, "\n", "\nint __cdecl abs(int);\n", 1);
    } });
    // MSVC's 4x unroll printed literally: `if ( N - i >= 4 ) { ... }` before the remainder loop -- drop it, the remainder loop alone
    // is the source loop (MSVC unrolls it again)
    static const Re unroll("\\s*if \\( (\\w+) - (\\w+) >= 4 \\)$");
    for (int i = 0; i + 1 < n; ++i) {
        if (!unroll.match(l[i], m) || Strip(l[i + 1]) != "{") continue;
        int e = BlockEnd(l, i + 1); Re step("\\b" + m[2] + " \\+= .*\\* 4;"); if (e < 0) continue;
        bool four = false; for (int k = i; k <= e; ++k) four |= step.search(l[k]);
        if (four) out.push_back({ "global", F("reroll L%d-%d", i + 1, e + 1), [=](const Str& x) { Lines c = Split(x); Splice(c, i, e + 1, {}); return Join(c); } });
    }
    // induction / index variables MSVC widened: dc's `__int64 vN` locals used as loop counters, as int
    for (auto& d : Decls(text)) if (!d.param && d.type == "__int64" && Re("(\\+\\+" + d.name + "\\b|\\b" + d.name + "\\+\\+|\\b" + d.name + " \\+= )").search(text))
        out.push_back({ "global", d.name + " as int (loop counter)", [=](const Str& x) {
            Lines c = Split(x); c.at(d.line) = Re("__int64(\\s+)" + d.name + ";").sub(c.at(d.line), [&](const Match& q) { return "int" + q[1] + d.name + ";"; }); return Join(c);
        } });
    if (si < 0 || SetsOptimization(text)) return;
    Lines body; for (int i = si + 2; i < n; ++i) if (!Strip(l[i]).empty()) body.push_back(l[i]);
    if (body.empty() || body.back() != "}") return;
    body.pop_back(); if (!body.empty() && Starts(LStrip(body.back()), "return ")) body.pop_back();
    if (body.size() >= 2 && std::all_of(body.begin(), body.end(), [](const Str& x) { return ConstantStore(x).ok; }))
        out.push_back({ "global", "favor speed for constant stores", [=](const Str& x) { return x == text ? PreferSpeed(x) : x; } });
}

void Variants(const Str& text, const Hunk& h, const Externs& ext, const Str& self, Out& out) {
    int lo, hi; Window(text, h, lo, hi); const Str win = Join(Slice(Split(text), lo - 1, hi));
    Ret(text, self, out); Local(text, win, out); Callee(win, ext, self, out); FpVarargs(text, h, lo, hi, ext, self, out); StackFloat(text, h, out); TailScope(text, h, out);
    ArgCount(text, h, lo, hi, out); ReturnSame(text, out); LineRules(text, lo, hi, out); StoreOrder(text, lo, hi, out); StoreShapes(text, lo, hi, out); Simd(text, lo, hi, out);
    Shape(text, lo, hi, out); IfElse(text, lo, hi, out); MemoryCompare(text, h, lo, hi, out); Fence(text, h, lo, hi, out); ClearStore(text, h, out); IndexedStore(text, h, lo, hi, out);
    OneExit(text, out); CallPointer(text, h, lo, hi, out); LoadedFirst(text, h, lo, hi, out); NarrowParam(text, out); LoopBound(text, win, out);
    CleanupScope(text, h, out); CleanupPointer(text, h, out); Varargs(text, h, out);
}

}   // namespace autofix
