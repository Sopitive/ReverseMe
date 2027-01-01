#pragma once
// text/Rx.h -- regular expressions as Python's `re` has them, as far as auto-fix and the crash reports need, on bytes that stand
// for Latin-1 text. Groups (numbered and (?P<named>)), back references, lazy and greedy ? * +, {m,n} on one character, look-ahead,
// look-behind of a fixed width, ^ $ per line with kM, letters of either case with kI. std::regex has no look-behind and recurses per character.
#include <algorithm>
#include <bitset>
#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace rx {

inline bool IsSpace(unsigned char c) { return (c >= 9 && c <= 13) || (c >= 28 && c <= 32) || c == 0x85 || c == 0xA0; }
inline bool IsWord(unsigned char c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' || c == 0xAA || c == 0xB2 || c == 0xB3 || c == 0xB5 || c == 0xB9 ||
           c == 0xBA || (c >= 0xBC && c <= 0xBE) || (c >= 0xC0 && c != 0xD7 && c != 0xF7);
}

struct Match {
    const std::string* s = nullptr;
    std::vector<int> g;                                   // start, end of each group; -1 = not taken
    int start(int k = 0) const { return g[2 * k]; }
    int end(int k = 0) const { return g[2 * k + 1]; }
    bool has(int k) const { return g[2 * k] >= 0; }
    std::string operator[](int k) const { return has(k) ? s->substr(g[2 * k], g[2 * k + 1] - g[2 * k]) : std::string(); }
};

enum { kM = 1, kS = 2, kI = 4 };   // re.M, re.S, re.I

inline std::string Escape(const std::string& s) { std::string o; for (char c : s) { if (!IsWord((unsigned char)c)) o += '\\'; o += c; } return o; }

class Re {
    using Set = std::bitset<256>;
    enum Op : uint8_t { CHAR, SET, RUN, LAZYRUN, SPLIT, JMP, SAVE, BOL, EOL, WB, NWB, BACK, LOOK, MARK, MOVED, MATCH };
    struct Ins { Op op; int x = 0, y = 0; Set set; bool neg = false, behind = false; };
    struct Node { enum K { SetK, Cat, Alt, Rep, Grp, Bol, Eol, Wb, Nwb, Ref, Look } k; Set set; std::vector<std::unique_ptr<Node>> sub; int lo = 0, hi = 0, id = 0; bool lazy = false, neg = false, behind = false; };
    using P = std::unique_ptr<Node>;

    std::string t; size_t i = 0; int flags = 0, groups = 0, slots = 0;
    std::vector<Ins> code; Set first; bool any = false; std::map<std::string, int> names;

    [[noreturn]] void bad(const char* m) const { throw std::logic_error("pattern '" + t + "': " + m); }
    static P mk(Node::K k) { P n(new Node); n->k = k; return n; }
    P one(Set s) const {
        if (flags & kI) for (int c = 'a'; c <= 'z'; ++c) { bool on = s[c] || s[c - 32]; s[c] = on; s[c - 32] = on; }
        P n = mk(Node::SetK); n->set = s; return n;
    }
    static Set cls(char c) {
        Set s;
        for (int k = 0; k < 256; ++k) if (c == 'w' || c == 'W' ? IsWord((unsigned char)k) : c == 's' || c == 'S' ? IsSpace((unsigned char)k) : k >= '0' && k <= '9') s.set(k);
        return c == 'W' || c == 'S' || c == 'D' ? ~s : s;
    }
    bool more() const { return i < t.size(); }
    // one escaped character or class, after the backslash
    Set escape() {
        char c = t[i++]; Set s;
        if (strchr("wWsSdD", c)) return cls(c);
        s.set((unsigned char)(c == 'n' ? '\n' : c == 't' ? '\t' : c == 'r' ? '\r' : c)); if (isalnum((unsigned char)c) && !strchr("ntr", c)) bad("unknown escape");
        return s;
    }
    P setAtom() {                                         // after `[`
        Set s; bool neg = more() && t[i] == '^'; if (neg) ++i;
        for (bool start = true; ; start = false) {
            if (!more()) bad("unclosed [");
            if (t[i] == ']' && !start) { ++i; break; }
            Set a; int lo = -1;
            if (t[i] == '\\') { ++i; a = escape(); if (a.count() == 1) for (lo = 0; !a[lo]; ++lo) {} } else { lo = (unsigned char)t[i++]; a.set(lo); }
            if (lo >= 0 && i + 1 < t.size() && t[i] == '-' && t[i + 1] != ']') { ++i; int hi = (unsigned char)t[i++]; for (int k = lo; k <= hi; ++k) a.set(k); }
            s |= a;
        }
        return one(neg ? ~s : s);
    }
    P atom() {
        char c = t[i++];
        if (c == '[') return setAtom();
        if (c == '.') { Set s; s.set(); if (!(flags & kS)) s.reset('\n'); return one(s); }
        if (c == '^') return mk(Node::Bol);
        if (c == '$') return mk(Node::Eol);
        if (c == '\\') {
            if (t[i] == 'b') { ++i; return mk(Node::Wb); }
            if (t[i] == 'B') { ++i; return mk(Node::Nwb); }
            if (t[i] >= '1' && t[i] <= '9') { P n = mk(Node::Ref); n->id = t[i++] - '0'; return n; }
            return one(escape());
        }
        if (c != '(') { Set s; s.set((unsigned char)c); return one(s); }
        P n;
        if (t.compare(i, 2, "?:") == 0) { i += 2; n = alt(); }
        else if (t.compare(i, 3, "?P=") == 0) { size_t e = t.find(')', i); n = mk(Node::Ref); n->id = names.at(t.substr(i + 3, e - i - 3)); i = e; }
        else if (t.compare(i, 2, "?=") == 0 || t.compare(i, 2, "?!") == 0) { n = mk(Node::Look); n->neg = t[i + 1] == '!'; i += 2; n->sub.push_back(alt()); }
        else if (t.compare(i, 3, "?<=") == 0 || t.compare(i, 3, "?<!") == 0) { n = mk(Node::Look); n->behind = true; n->neg = t[i + 2] == '!'; i += 3; n->sub.push_back(alt()); n->lo = width(*n->sub[0]); }
        else {
            int id = ++groups;
            if (t.compare(i, 3, "?P<") == 0) { size_t e = t.find('>', i); names[t.substr(i + 3, e - i - 3)] = id; i = e + 1; }
            else if (more() && t[i] == '?') bad("unknown group");
            n = mk(Node::Grp); n->id = id; n->sub.push_back(alt());
        }
        if (!more() || t[i++] != ')') bad("unclosed (");
        return n;
    }
    int width(const Node& n) const {
        int w = 0;
        switch (n.k) {
            case Node::SetK: return 1;
            case Node::Cat: for (auto& s : n.sub) w += width(*s); return w;
            case Node::Alt: w = width(*n.sub[0]); for (auto& s : n.sub) if (width(*s) != w) bad("look-behind of varying width"); return w;
            case Node::Bol: case Node::Eol: case Node::Wb: case Node::Nwb: case Node::Look: return 0;
            default: bad("look-behind of varying width");
        }
    }
    // `{m}`, `{m,}` or `{m,n}` here; any other `{` is just a character
    bool counted(int& lo, int& hi) const {
        size_t p = i; if (t[p] != '{') return false;
        auto num = [&](int& v) { size_t a = ++p; v = 0; while (p < t.size() && isdigit((unsigned char)t[p])) v = v * 10 + t[p++] - '0'; return p > a; };
        if (!num(lo)) return false;
        hi = lo; if (p < t.size() && t[p] == ',' && !num(hi)) hi = -1;
        return p < t.size() && t[p] == '}';
    }
    P cat() {
        P n = mk(Node::Cat);
        while (more() && t[i] != '|' && t[i] != ')') {
            P a = atom();
            for (int lo, hi; more() && (strchr("*+?", t[i]) || counted(lo, hi));) {
                P r = mk(Node::Rep); if (strchr("*+?", t[i])) lo = t[i] == '+', hi = t[i] == '?' ? 1 : -1, ++i;
                else { i = t.find('}', i) + 1; if (a->k != Node::SetK) bad("{m,n} on more than one character"); }
                r->lo = lo; r->hi = hi;
                if (more() && t[i] == '?') { r->lazy = true; ++i; }
                r->sub.push_back(std::move(a)); a = std::move(r);
            }
            n->sub.push_back(std::move(a));
        }
        return n;
    }
    P alt() {
        P a = cat(); if (!more() || t[i] != '|') return a;
        P n = mk(Node::Alt); n->sub.push_back(std::move(a));
        while (more() && t[i] == '|') { ++i; n->sub.push_back(cat()); }
        return n;
    }
    int put(Op o, int x = 0, int y = 0) { Ins n; n.op = o; n.x = x; n.y = y; code.push_back(n); return (int)code.size() - 1; }
    void gen(const Node& n) {
        switch (n.k) {
            case Node::SetK:
                if (n.set.count() == 1) { int c = 0; while (!n.set[c]) ++c; put(CHAR, c); } else code[put(SET)].set = n.set;
                break;
            case Node::Cat: for (auto& s : n.sub) gen(*s); break;
            case Node::Alt: {
                std::vector<int> out;
                for (size_t k = 0; k + 1 < n.sub.size(); ++k) { int s = put(SPLIT); code[s].x = s + 1; gen(*n.sub[k]); out.push_back(put(JMP)); code[s].y = (int)code.size(); }
                gen(*n.sub.back()); for (int o : out) code[o].x = (int)code.size();
                break;
            }
            case Node::Rep: {
                const Node& b = *n.sub[0];
                if (b.k == Node::SetK) { int r = put(n.lazy ? LAZYRUN : RUN, n.lo, n.hi); code[r].set = b.set; break; }
                if (n.hi == 1) { int s = put(SPLIT); gen(b); int e = (int)code.size(); code[s].x = n.lazy ? e : s + 1; code[s].y = n.lazy ? s + 1 : e; break; }
                if (n.lo) gen(b);                          // x+ is x x*
                int slot = slots++, s = put(SPLIT); put(MARK, slot); gen(b); put(MOVED, slot); put(JMP, s);
                int e = (int)code.size(); code[s].x = n.lazy ? e : s + 1; code[s].y = n.lazy ? s + 1 : e;
                break;
            }
            case Node::Grp: put(SAVE, 2 * n.id); gen(*n.sub[0]); put(SAVE, 2 * n.id + 1); break;
            case Node::Bol: put(BOL); break;
            case Node::Eol: put(EOL); break;
            case Node::Wb: put(WB); break;
            case Node::Nwb: put(NWB); break;
            case Node::Ref: put(BACK, n.id); break;
            case Node::Look: { int l = put(LOOK, 0, n.lo); code[l].neg = n.neg; code[l].behind = n.behind; gen(*n.sub[0]); put(MATCH); code[l].x = (int)code.size(); break; }
        }
    }
    // the bytes a match can start with; false: it can be empty up to here
    bool starts(const Node& n, Set& s) {
        switch (n.k) {
            case Node::SetK: s |= n.set; return true;
            case Node::Cat: for (auto& k : n.sub) if (starts(*k, s)) return true; return false;
            case Node::Alt: { bool all = true; for (auto& k : n.sub) all &= starts(*k, s); return all; }
            case Node::Rep: { bool b = starts(*n.sub[0], s); return b && n.lo; }
            case Node::Grp: return starts(*n.sub[0], s);
            case Node::Ref: s.set(); return false;
            default: return false;
        }
    }
    struct Back { int pc, pos, lo, slot, old; };           // slot >= 0: put a register back; lo >= 0: a run to shorten (greedy) or, ~lo, to lengthen
    // whole: only a match that ends at the end of s counts
    bool run(const std::string& s, int pc, int pos, std::vector<int>& r, bool whole) const {
        const int n = (int)s.size(); std::vector<Back> st;
        auto w = [&](int p) { return p >= 0 && p < n && IsWord((unsigned char)s[p]); };
        for (;;) {
            const Ins& c = code[pc]; bool ok = true;
            switch (c.op) {
                case CHAR: if (pos < n && (unsigned char)s[pos] == c.x) ++pos, ++pc; else ok = false; break;
                case SET: if (pos < n && c.set[(unsigned char)s[pos]]) ++pos, ++pc; else ok = false; break;
                case RUN: {
                    int lo = pos + c.x, e = pos, max = c.y < 0 ? n : std::min(n, pos + c.y);
                    while (e < max && c.set[(unsigned char)s[e]]) ++e;
                    if (e < lo) { ok = false; break; }
                    if (e > lo) st.push_back({ pc + 1, e - 1, lo, -1, 0 });
                    pos = e; ++pc; break;
                }
                case LAZYRUN: {
                    int e = pos;
                    while (e < pos + c.x && e < n && c.set[(unsigned char)s[e]]) ++e;
                    if (e < pos + c.x) { ok = false; break; }
                    if ((c.y < 0 || e < pos + c.y) && e < n && c.set[(unsigned char)s[e]]) st.push_back({ pc, e + 1, -2, -1, pos });
                    pos = e; ++pc; break;
                }
                case SPLIT: st.push_back({ c.y, pos, -1, -1, 0 }); pc = c.x; break;
                case JMP: pc = c.x; break;
                case SAVE: st.push_back({ 0, 0, 0, c.x, r[c.x] }); r[c.x] = pos; ++pc; break;
                case MARK: { int k = 2 * (groups + 1) + c.x; st.push_back({ 0, 0, 0, k, r[k] }); r[k] = pos; ++pc; break; }
                case MOVED: if (r[2 * (groups + 1) + c.x] != pos) ++pc; else ok = false; break;
                case BOL: if (pos == 0 || ((flags & kM) && s[pos - 1] == '\n')) ++pc; else ok = false; break;
                case EOL: if (pos == n || (pos == n - 1 && s[pos] == '\n') || ((flags & kM) && s[pos] == '\n')) ++pc; else ok = false; break;
                case WB: if (w(pos - 1) != w(pos)) ++pc; else ok = false; break;
                case NWB: if (w(pos - 1) == w(pos)) ++pc; else ok = false; break;
                case BACK: {
                    int a = r[2 * c.x], b = r[2 * c.x + 1];
                    if (a < 0 || b < 0 || s.compare(pos, b - a, s, a, b - a) != 0 || pos + b - a > n) ok = false; else pos += b - a, ++pc;
                    break;
                }
                case LOOK: {
                    int at = c.behind ? pos - c.y : pos; std::vector<int> r2 = r;
                    if ((at >= 0 && run(s, pc + 1, at, r2, false)) == c.neg) ok = false; else pc = c.x;
                    break;
                }
                case MATCH: if (!whole || pos == n) { r[1] = pos; return true; } ok = false; break;
            }
            while (!ok) {
                if (st.empty()) return false;
                Back& b = st.back();
                if (b.slot >= 0) { r[b.slot] = b.old; st.pop_back(); continue; }
                ok = true; pos = b.pos;
                if (b.lo == -2) {                          // lengthen: b.old = where the run began
                    const Ins& q = code[b.pc]; pc = b.pc + 1;
                    if ((q.y < 0 || b.pos < b.old + q.y) && b.pos < n && q.set[(unsigned char)s[b.pos]]) ++b.pos; else st.pop_back();
                } else { pc = b.pc; if (b.lo >= 0 && b.pos > b.lo) --b.pos; else st.pop_back(); }
            }
        }
    }
    bool at(const std::string& s, int pos, Match& m, bool whole) const {
        std::vector<int> r(2 * (groups + 1) + slots, -1); r[0] = pos;
        if (!run(s, 0, pos, r, whole)) return false;
        r.resize(2 * (groups + 1)); m.s = &s; m.g = std::move(r); return true;
    }
public:
    Re(const std::string& pattern, int f = 0) : t(pattern), flags(f) {
        P n = alt(); if (more()) bad("unbalanced )");
        gen(*n); put(MATCH); any = !starts(*n, first);
    }
    // A Match points into the text it was found in: the text has to outlive it.
    bool match(const std::string& s, Match& m, int pos = 0) const { return at(s, pos, m, false); }
    bool full(const std::string& s, Match& m) const { return at(s, 0, m, true); }
    bool search(const std::string& s, Match& m, int pos = 0) const {
        for (int n = (int)s.size(); pos <= n; ++pos) if ((any || (pos < n && first[(unsigned char)s[pos]])) && at(s, pos, m, false)) return true;
        return false;
    }
    bool match(const std::string& s) const { Match m; return match(s, m); }
    bool full(const std::string& s) const { Match m; return full(s, m); }
    bool search(const std::string& s) const { Match m; return search(s, m); }
    std::vector<Match> all(const std::string& s, int pos = 0) const {
        std::vector<Match> out; Match m;
        while (search(s, m, pos)) { pos = m.end() > m.start() ? m.end() : m.end() + 1; out.push_back(m); }
        return out;
    }
    std::string sub(const std::string& s, const std::function<std::string(const Match&)>& f, int* count = nullptr) const {
        std::string o; int p = 0;
        for (auto& m : all(s)) { o.append(s, p, m.start() - p); o += f(m); p = m.end(); if (count) ++*count; }
        return o.append(s, p, std::string::npos);
    }
    std::string sub(const std::string& s, const std::string& with, int* count = nullptr) const { return sub(s, [&](const Match&) { return with; }, count); }
    int group(const std::string& name) const { return names.at(name); }
};

}   // namespace rx
