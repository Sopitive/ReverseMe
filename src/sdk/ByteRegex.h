#pragma once
// sdk/ByteRegex.h -- the regular expressions of the library recipes (tools/sdk/recipes/*.json), searched in a whole image.
// A subset of Python's `re` on bytes: literals, \xNN and escapes, ., [sets], (groups), (?:groups), (?=lookahead), |, and the
// greedy ? * + {m} {m,n}. std::regex is not usable here: it recurses per character and is far too slow on 100 MB of code.
// Bytes that cannot start a match are skipped with a table, so a search costs about one lookup per byte.
#include <bitset>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace byterx {

using Set = std::bitset<256>;
struct Match { size_t at = 0, end = 0; std::vector<std::pair<size_t, size_t>> group; };   // group[0]: the first (...)

class Regex {
    struct Node; using P = std::unique_ptr<Node>;
    struct Node { enum K { Bytes, Seq, Alt, Rep, Group, Ahead } k; Set set; std::vector<P> sub; int lo = 1, hi = 1, id = -1; };
    P root; int groups = 0; Set first; bool canBeEmpty = false;

    std::string t; size_t i = 0;
    [[noreturn]] void bad(const char* m) const { throw std::runtime_error("pattern '" + t + "': " + m); }
    static P mk(typename Node::K k) { P n(new Node); n->k = k; return n; }
    static int hex(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }

    Set escape() {                                        // after the backslash
        if (i >= t.size()) bad("ends in a backslash");
        char c = t[i++]; Set s;
        switch (c) {
            case 'x': { int a = i < t.size() ? hex(t[i]) : -1, b = i + 1 < t.size() ? hex(t[i + 1]) : -1; if (a < 0 || b < 0) bad("\\x needs two digits"); i += 2; s.set((size_t)(a * 16 + b)); return s; }
            case 'n': s.set('\n'); return s; case 'r': s.set('\r'); return s; case 't': s.set('\t'); return s;
            case 'd': case 'D': for (int k = '0'; k <= '9'; ++k) s.set((size_t)k); return c == 'D' ? ~s : s;
            case 'w': case 'W': for (int k = 0; k < 128; ++k) if (isalnum(k) || k == '_') s.set((size_t)k); return c == 'W' ? ~s : s;
            case 's': case 'S': for (int k : { 9, 10, 11, 12, 13, 32 }) s.set((size_t)k); return c == 'S' ? ~s : s;
            default: if (isalnum((unsigned char)c)) bad("unknown escape"); s.set((unsigned char)c); return s;
        }
    }
    Set bracket() {                                       // after '['
        Set s; bool neg = i < t.size() && t[i] == '^'; if (neg) ++i;
        for (bool start = true;; start = false) {
            if (i >= t.size()) bad("no closing ]");
            char c = t[i++]; if (c == ']' && !start) break;
            Set one; if (c == '\\') one = escape(); else one.set((unsigned char)c);
            if (one.count() == 1 && i + 1 < t.size() && t[i] == '-' && t[i + 1] != ']') {
                ++i; Set to; if (t[i] == '\\') { ++i; to = escape(); } else to.set((unsigned char)t[i++]);
                size_t a = 0, b = 0; while (!one[a]) ++a; while (b < 256 && !to[b]) ++b;
                if (to.count() != 1 || b < a) bad("bad range");
                for (; a <= b; ++a) s.set(a);
            } else s |= one;
        }
        return neg ? ~s : s;
    }
    P alt() {
        P a = mk(Node::Alt); a->sub.push_back(seq());
        while (i < t.size() && t[i] == '|') { ++i; a->sub.push_back(seq()); }
        return a->sub.size() == 1 ? std::move(a->sub[0]) : std::move(a);
    }
    P seq() {
        P s = mk(Node::Seq);
        while (i < t.size() && t[i] != '|' && t[i] != ')') {
            char c = t[i++]; P n;
            if (c == '(') {
                n = mk(Node::Group);
                if (t.compare(i, 2, "?:") == 0) i += 2;
                else if (t.compare(i, 2, "?=") == 0) { i += 2; n->k = Node::Ahead; }
                else if (i < t.size() && t[i] == '?') bad("unsupported group");
                else n->id = groups++;
                n->sub.push_back(alt());
                if (i >= t.size() || t[i++] != ')') bad("no closing )");
            } else {
                n = mk(Node::Bytes);
                if (c == '[') n->set = bracket(); else if (c == '\\') n->set = escape();
                else if (c == '.') { n->set.set(); n->set.reset('\n'); }
                else if (c == '*' || c == '+' || c == '?' || c == '^' || c == '$') bad("unsupported operator here");
                else n->set.set((unsigned char)c);
            }
            if (i < t.size() && (t[i] == '?' || t[i] == '*' || t[i] == '+' || (t[i] == '{' && i + 1 < t.size() && isdigit((unsigned char)t[i + 1])))) {
                P r = mk(Node::Rep); char q = t[i++];
                if (q == '?') r->lo = 0; else if (q == '*') { r->lo = 0; r->hi = 1 << 30; } else if (q == '+') r->hi = 1 << 30;
                else {
                    auto num = [&] { int v = 0; while (i < t.size() && isdigit((unsigned char)t[i])) v = v * 10 + (t[i++] - '0'); return v; };
                    r->lo = r->hi = num(); if (i < t.size() && t[i] == ',') { ++i; r->hi = i < t.size() && t[i] == '}' ? 1 << 30 : num(); }
                    if (i >= t.size() || t[i++] != '}') bad("bad {m,n}");
                }
                if (i < t.size() && (t[i] == '?' || t[i] == '+')) bad("lazy and possessive repeats are not supported");
                r->sub.push_back(std::move(n)); n = std::move(r);
            }
            s->sub.push_back(std::move(n));
        }
        return s;
    }

    // Can n match nothing? Adds the bytes it can start with.
    bool starts(const Node& n, Set& f) const {
        switch (n.k) {
            case Node::Bytes: f |= n.set; return false;
            case Node::Seq: for (auto& s : n.sub) if (!starts(*s, f)) return false; return true;
            case Node::Alt: { bool e = false; for (auto& s : n.sub) e |= starts(*s, f); return e; }
            case Node::Rep: return starts(*n.sub[0], f) || n.lo == 0;
            case Node::Group: return starts(*n.sub[0], f);
            case Node::Ahead: return true;
        }
        return true;
    }

    // Backtracking with explicit continuations: `next` is what must match after n.
    struct Cont { const Node* n; size_t idx; int count; size_t from; const Cont* up; };   // Seq: resume at idx; Rep: count done, from; Group: close
    const uint8_t* d = nullptr; size_t size = 0;
    using Groups = std::vector<std::pair<size_t, size_t>>;

    bool resume(const Cont* c, size_t p, Groups& g, size_t& end) const {
        if (!c) { end = p; return true; }
        switch (c->n->k) {
            case Node::Seq:
                if (c->idx == c->n->sub.size()) return resume(c->up, p, g, end);
                { Cont k{ c->n, c->idx + 1, 0, 0, c->up }; return run(*c->n->sub[c->idx], p, &k, g, end); }
            case Node::Rep: return c->count > c->n->lo && p == c->from ? false : repeat(*c->n, c->count, p, c->up, g, end);
            case Node::Group: {
                if (c->n->id < 0) return resume(c->up, p, g, end);
                auto old = g[(size_t)c->n->id]; g[(size_t)c->n->id] = { c->from, p };
                if (resume(c->up, p, g, end)) return true;
                g[(size_t)c->n->id] = old; return false; }
            default: return false;
        }
    }
    bool repeat(const Node& n, int done, size_t p, const Cont* up, Groups& g, size_t& end) const {
        const Node& s = *n.sub[0];
        if (s.k == Node::Bytes) {                         // the usual case, without recursion
            size_t q = p; int c = done; while (c < n.hi && q < size && s.set[d[q]]) { ++q; ++c; }
            for (; c >= n.lo; --c, --q) { if (resume(up, q, g, end)) return true; if (q == p) break; }
            return false;
        }
        if (done < n.hi) { Cont k{ &n, 0, done + 1, p, up }; if (run(s, p, &k, g, end)) return true; }
        return done >= n.lo && resume(up, p, g, end);
    }
    bool run(const Node& n, size_t p, const Cont* next, Groups& g, size_t& end) const {
        switch (n.k) {
            case Node::Bytes: return p < size && n.set[d[p]] && resume(next, p + 1, g, end);
            case Node::Seq: { Cont k{ &n, 0, 0, 0, next }; return resume(&k, p, g, end); }
            case Node::Alt: for (auto& s : n.sub) if (run(*s, p, next, g, end)) return true; return false;
            case Node::Rep: return repeat(n, 0, p, next, g, end);
            case Node::Group: { Cont k{ &n, 0, 0, p, next }; return run(*n.sub[0], p, &k, g, end); }
            case Node::Ahead: { size_t e; return run(*n.sub[0], p, nullptr, g, e) && resume(next, p, g, end); }
        }
        return false;
    }

public:
    explicit Regex(const std::string& pattern) : t(pattern) {
        root = alt(); if (i != t.size()) bad("unbalanced )");
        canBeEmpty = starts(*root, first);
    }
    // The first match at or after `from`. An empty match is not one: no recipe wants it.
    bool search(const uint8_t* data, size_t n, size_t from, Match& m) {
        d = data; size = n; if (canBeEmpty) bad("matches nothing at all");
        for (size_t p = from; p < n; ++p) {
            if (!first[data[p]]) continue;
            Groups g((size_t)groups, { std::string::npos, std::string::npos }); size_t end;
            if (run(*root, p, nullptr, g, end)) { m.at = p; m.end = end; m.group = std::move(g); return true; }
        }
        return false;
    }
};

} // namespace byterx
