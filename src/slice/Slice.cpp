// slice/Slice.cpp -- the closure over the graph's dependences, and its answer in printed lines.
//
// Two closures are taken. One follows only dependences that are certain; the other also those the analysis cannot rule out (a store
// through an unrelated pointer, memory a call may change or read). The second is the slice, what only it holds is "uncertain".
#include "slice/Slice.h"
#include "dc/Dc.h"
#include "rm_json.h"
#include <algorithm>
#include <cstdio>

namespace slicer {
using namespace dc;

namespace {

constexpr uint64_t kMaxSteps = 300000000;   // about two seconds of walking

struct Closure {
    const Graph& g; const bool all;            // all: uncertain dependences too
    std::vector<char> in; std::vector<int> work;
    const std::vector<std::vector<int>>& units; // vertices per printed line
    std::set<int> inputs;
    std::vector<char> argsOnly;                // a target call: its arguments matter, not what the callee reads -- until something depends on its effects
    uint64_t steps = 0;
    std::map<int, std::vector<char>> seenVar; std::vector<char> seenMem;
    Closure(const Graph& gr, bool a, const std::vector<std::vector<int>>& u) : g(gr), all(a), units(u) { in.assign(g.v.size(), 0); argsOnly.assign(g.v.size(), 0); }

    bool privateFrame(const Place& p) const { return !g.frameTaken && (p.k == Place::Frame || p.k == Place::FrameIdx); }
    void add(int v) { if (v > 1 && (!in[v] || argsOnly[v])) { in[v] = 1; argsOnly[v] = 0; work.push_back(v); } }
    void addCall(int v) { if (!in[v]) { in[v] = argsOnly[v] = 1; work.push_back(v); } }
    static bool has(const std::vector<int>& l, int x) { return std::binary_search(l.begin(), l.end(), x); }
    bool moves(const Vtx& x, const Place& p) const {   // the vertex changes a variable of the address
        for (int w : p.webs) if (has(x.def, w) || has(x.maybeDef, w)) return true;
        return false;
    }

    // ---- backwards ----
    void defsOf(int from, int w) {             // the definitions of w that reach `from`
        auto& seen = seenVar[w]; if (seen.empty()) seen.assign(g.v.size(), 0);
        std::vector<int> st(g.pred[from]);
        while (!st.empty()) {
            int u = st.back(); st.pop_back();
            if (seen[u]) continue;
            seen[u] = 1; ++steps;
            if (u == 0) { inputs.insert(w); continue; }
            if (has(g.v[u].def, w)) { add(u); continue; }
            if (all && has(g.v[u].maybeDef, w)) add(u);
            for (int q : g.pred[u]) st.push_back(q);
        }
    }
    void storesTo(int from, const Mem& m) {    // the writes the read may see
        const bool priv = privateFrame(m.p);
        std::vector<char> seen(g.v.size() * 2, 0);
        std::vector<std::pair<int, bool>> st; for (int q : g.pred[from]) st.push_back({ q, false });
        while (!st.empty()) {
            auto [u, moved] = st.back(); st.pop_back();
            if (seen[u * 2 + moved]) continue;
            if (!priv && !seenMem.empty() && seenMem[u]) continue;   // everything above is in already
            seen[u * 2 + moved] = 1; ++steps;
            if (u == 0) continue;
            const Vtx& x = g.v[u];
            const bool mv = moved || (!m.p.webs.empty() && moves(x, m.p));
            bool stop = false;
            for (auto& s : x.stores) {
                Alias a = Overlap(s, m, !mv, g.frameTaken);
                if (a == Alias::Covers) { add(u); stop = true; }
                else if (a == Alias::Yes || (a == Alias::Maybe && all)) add(u);
            }
            if (stop) continue;
            if (x.writesAll && !priv && all) add(u);
            for (int q : g.pred[u]) st.push_back({ q, mv });
        }
    }
    void allStores(int from) {                 // a call may read anything a pointer leads to
        if (!all) return;
        if (seenMem.empty()) seenMem.assign(g.v.size(), 0);
        std::vector<int> st(g.pred[from]);
        while (!st.empty()) {
            int u = st.back(); st.pop_back();
            if (seenMem[u]) continue;
            seenMem[u] = 1; ++steps;
            if (u == 0) continue;
            const Vtx& x = g.v[u];
            bool hit = x.writesAll; for (auto& s : x.stores) hit |= !privateFrame(s.p);
            if (hit) add(u);
            for (int q : g.pred[u]) st.push_back(q);
        }
    }
    void mates(int v) { if (g.v[v].unit >= 0) for (int u : units[g.v[v].unit]) if (u != v) add(u); }
    void around(int v) {                       // what stands around it in the text, so that what is shown runs as shown
        if (g.v[v].parent >= 0) add(g.v[v].parent);
        if (g.v[v].gotoBlock >= 0) { auto it = g.labelParent.find(g.v[v].gotoBlock); if (it != g.labelParent.end() && it->second >= 0) add(it->second); }
    }
    bool over() {                              // past the budget: everything stays, as uncertain
        if (steps < kMaxSteps) return false;
        if (all) std::fill(in.begin(), in.end(), 1);
        work.clear(); return true;
    }
    void backward() {
        while (!work.empty() && !over()) {
            int v = work.back(); work.pop_back();
            const Vtx& x = g.v[v];
            for (int c : g.cd[v]) add(c);
            for (int w : x.use) defsOf(v, w);
            for (auto& m : x.loads) storesTo(v, m);
            if (x.readsAll && !argsOnly[v]) allStores(v);
            for (int q : x.callBefore) add(q);
            mates(v); around(v);
        }
    }

    // ---- forwards ----
    void usesOf(int from, int w, bool self = false) {
        auto& seen = seenVar[w]; if (seen.empty()) seen.assign(g.v.size(), 0);
        std::vector<int> st; if (self) st.push_back(from); else st = g.v[from].succ;
        while (!st.empty()) {
            int u = st.back(); st.pop_back();
            if (seen[u]) continue;
            seen[u] = 1; ++steps;
            const Vtx& x = g.v[u];
            if (has(x.use, w)) add(u);
            if (has(x.def, w)) continue;
            for (int q : x.succ) st.push_back(q);
        }
    }
    void readsOf(int from, const Mem& m) {
        const bool priv = privateFrame(m.p);
        std::vector<char> seen(g.v.size() * 2, 0);
        const bool m0 = moves(g.v[from], m.p);
        std::vector<std::pair<int, bool>> st; for (int q : g.v[from].succ) st.push_back({ q, m0 });
        while (!st.empty()) {
            auto [u, moved] = st.back(); st.pop_back();
            if (seen[u * 2 + moved]) continue;
            seen[u * 2 + moved] = 1; ++steps;
            const Vtx& x = g.v[u];
            for (auto& l : x.loads) { Alias a = Overlap(m, l, !moved, g.frameTaken); if (a == Alias::Yes || a == Alias::Covers || (a == Alias::Maybe && all)) add(u); }
            if (x.readsAll && !priv && all) add(u);
            const bool mv = moved || moves(x, m.p);
            bool stop = false; for (auto& s : x.stores) stop |= Overlap(s, m, !mv, g.frameTaken) == Alias::Covers;
            if (stop) continue;
            for (int q : x.succ) st.push_back({ q, mv });
        }
    }
    void allReads(int from) {
        if (!all) return;
        if (seenMem.empty()) seenMem.assign(g.v.size(), 0);
        std::vector<int> st(g.v[from].succ);
        while (!st.empty()) {
            int u = st.back(); st.pop_back();
            if (seenMem[u]) continue;
            seenMem[u] = 1; ++steps;
            const Vtx& x = g.v[u];
            bool hit = x.readsAll; for (auto& l : x.loads) hit |= !privateFrame(l.p);
            if (hit) add(u);
            for (int q : x.succ) st.push_back(q);
        }
    }
    void forward() {
        while (!work.empty() && !over()) {
            int v = work.back(); work.pop_back();
            const Vtx& x = g.v[v];
            for (int w : x.def) usesOf(v, w);
            if (all) for (int w : x.maybeDef) usesOf(v, w);
            for (auto& s : x.stores) readsOf(v, s);
            if (x.writesAll) allReads(v);
            for (int c : g.cdKids[v]) add(c);
        }
    }
};

std::string Trim(const std::string& s) { size_t a = s.find_first_not_of(" \t"), b = s.find_last_not_of(" \t\r"); return a == std::string::npos ? std::string() : s.substr(a, b - a + 1); }
size_t Indent(const std::string& s) { size_t a = s.find_first_not_of(' '); return a == std::string::npos ? 0 : a; }
bool WordCh(char c) { return isalnum((unsigned char)c) || c == '_'; }
bool HasWord(const std::string& t, const std::string& w) {
    for (size_t p = 0; !w.empty() && (p = t.find(w, p)) != std::string::npos; p += w.size())
        if ((p == 0 || !WordCh(t[p - 1])) && (p + w.size() == t.size() || !WordCh(t[p + w.size()]))) return true;
    return false;
}
bool Calls(const std::string& t, const std::string& name) {
    for (size_t p = 0; (p = t.find(name, p)) != std::string::npos; p += name.size())
        if ((p == 0 || !WordCh(t[p - 1])) && p + name.size() < t.size() && t[p + name.size()] == '(') return true;
    return false;
}
std::vector<std::string> Lines(const std::string& text) {
    std::vector<std::string> l;
    for (size_t a = 0; a < text.size();) { size_t e = text.find('\n', a); if (e == std::string::npos) e = text.size(); l.push_back(text.substr(a, e - a)); a = e + 1; }
    return l;
}
std::string Hex(uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }

// The name a declaration line declares ("" = not one): the last identifier before the array bounds.
std::string Declared(std::string t) {
    size_t c = t.find(" //"); if (c != std::string::npos) t.resize(c);
    c = t.find(" __attribute__"); if (c != std::string::npos) t.resize(c);
    while (!t.empty() && (t.back() == ';' || t.back() == ' ')) t.pop_back();
    while (!t.empty() && t.back() == ']') { size_t b = t.rfind('['); if (b == std::string::npos) return ""; t.resize(b); }
    size_t b = t.size(); while (b && WordCh(t[b - 1])) --b;
    return t.substr(b);
}

enum class LK : uint8_t { Other, Code, Label, Case, Open, Close, Else, Do, Note };

} // namespace

bool Slice(const PrintedFn& p, const LineMap& lm, const Request& q, const EffectFn& effect, Result& r, std::string& err) {
    Graph g;
    if (!BuildGraph(p, effect, g, err)) return false;
    const std::vector<std::string> T = Lines(p.text);
    const size_t H = p.head, N = T.size();
    r = Result{}; r.lines.assign(N, OutLine{}); r.semi.assign(N, 0);

    // ---- printed lines <-> vertices ----
    std::vector<LK> kind(N, LK::Other); std::vector<std::vector<int>> at(N);
    auto ref = [&](size_t i) -> const PrintedLine& { static const PrintedLine none; return i >= H && i - H < p.body.size() ? p.body[i - H] : none; };
    for (size_t i = H; i < N && i - H < p.body.size(); ++i) {
        const PrintedLine& L = ref(i); const std::string t = Trim(T[i]);
        if (!L.node) continue;
        if (t.rfind("//", 0) == 0) { kind[i] = LK::Note; continue; }
        if (t.rfind("LABEL_", 0) == 0 && t.back() == ':') { kind[i] = LK::Label; continue; }
        if (L.node->k == NK::Block) { for (int s : L.st) { auto it = g.stmtAt.find({ L.node, s }); if (it != g.stmtAt.end()) at[i].push_back(it->second); } }
        else if (t == "{") kind[i] = LK::Open;
        else if (t == "}") kind[i] = LK::Close;
        else if (t == "else") kind[i] = LK::Else;
        else if (t == "do") kind[i] = LK::Do;
        else if (L.node->k == NK::Switch && L.kase) {
            if (t != "break;") kind[i] = LK::Case;
            else if (auto it = g.breakAt.find(L.kase); it != g.breakAt.end()) at[i].push_back(it->second);
        }
        else if (auto it = g.headAt.find(L.node); it != g.headAt.end()) at[i] = it->second;
        if (!at[i].empty()) { kind[i] = LK::Code; r.lines[i].counts = true; ++r.total; }
    }
    std::vector<std::vector<int>> units;
    for (size_t i = H; i < N; ++i) if (!at[i].empty()) {
        for (int v : at[i]) g.v[v].unit = (int)units.size();
        units.push_back(at[i]);
    }

    // ---- where to start ----
    std::vector<int> sure, maybe;              // starting vertices; maybe: only in the full slice
    auto lineAt = [&](std::vector<size_t>& out) {
        if (q.line > 0) {
            if ((size_t)q.line > N || at[q.line - 1].empty()) { err = "line " + std::to_string(q.line) + " of the function is not a statement or a condition"; return false; }
            out.push_back(q.line - 1); return true;
        }
        for (int pass = 0; pass < 2 && out.empty(); ++pass)
            for (size_t i = H; i < N && i < lm.lines.size(); ++i) {
                if (at[i].empty()) continue;
                const auto& x = lm.lines[i].insns;
                if (pass ? std::find(x.begin(), x.end(), q.at) != x.end() : lm.lines[i].primary == q.at) out.push_back(i);
            }
        if (!out.empty()) return true;
        bool inside = false; for (auto& x : lm.ranges) inside |= x.first <= q.at && q.at < x.second;
        if (!inside) { err = Hex(q.at) + " is not an instruction of this function"; return false; }
        uint64_t best = 0;                     // no line names it (a folded or dead instruction): the next one that is named, in address order
        size_t bi = 0; bool up = true;
        for (size_t i = H; i < N && i < lm.lines.size(); ++i) if (!at[i].empty()) for (uint64_t a : lm.lines[i].insns)
            if (a > q.at ? (!best || !up || a < best) : false) { best = a; bi = i; }
        if (!best) { up = false; for (size_t i = H; i < N && i < lm.lines.size(); ++i) if (!at[i].empty()) for (uint64_t a : lm.lines[i].insns) if (a < q.at && a > best) { best = a; bi = i; } }
        if (!best) { err = "no printed line comes from " + Hex(q.at); return false; }
        out.push_back(bi);
        r.notes.push_back("no printed line comes from " + Hex(q.at) + " itself: this is a guess, the line of the nearest instruction that has one (" + Hex(best) + ")");
        return true;
    };
    std::vector<size_t> tl; std::vector<PrintedVar> vars;
    std::vector<size_t> only;                  // lines shown as the target whose own inputs were not asked for
    if (q.haveAt || q.line) { if (!lineAt(tl)) return false; }
    if (!q.var.empty()) {
        for (auto& v : p.vars) if (v.name == q.var) vars.push_back(v);
        if (vars.empty()) { err = "no variable named " + q.var + " in the decompiled text"; return false; }
    }
    auto region = [](const PrintedVar& v) { Mem m; m.p.k = Place::Frame; m.p.off = v.lo; m.size = v.hi - v.lo; return m; };
    if (q.haveTo) {
        const std::string nm = q.to;
        for (size_t i = H; i < N; ++i) {
            bool hit = false;
            for (int v : at[i]) for (const Expr* c : g.v[v].calls) hit |= (q.toRva && c->a[0]->op == Op::Global && (uint32_t)c->a[0]->k == q.toRva) || Calls(T[i], nm);
            if (hit) tl.push_back(i);
        }
        if (tl.empty()) { err = "no call of " + q.to + " in the decompiled text"; return false; }
        if (tl.size() > 1) r.notes.push_back(std::to_string(tl.size()) + " calls of " + q.to + ": the slice is for all of them (pick one with --at)");
    }

    Closure P(g, false, units), F(g, true, units);
    auto both = [&](const std::function<void(Closure&)>& f) { f(P); f(F); };
    std::vector<char> isTarget(N, 0);
    if (vars.empty()) {
        bool callee = false;
        for (size_t i : tl) {
            isTarget[i] = 1;
            for (int v : at[i]) {              // `f(x);`, or any call asked for by name: what f is given
                const Vtx& x = g.v[v];
                // (with a second call in the line, what that one reads can be the argument)
                const bool call = x.isCall && !q.forward && x.calls.size() <= 1 && !x.otherReads && (q.haveTo || (x.bareCall && (x.k == VK::Stmt && std::all_of(x.def.begin(), x.def.end(), [&](int d) { return d >= g.nVar; }))));
                callee |= call && x.readsAll;
                both([&](Closure& c) { call ? c.addCall(v) : c.add(v); });
            }
        }
        if (callee) r.notes.push_back("the slice explains the call and its arguments, not the memory the called function reads by itself");
    } else if (!tl.empty()) {                  // the variable's value at a line
        for (size_t i : tl) {
            only.push_back(i); isTarget[i] = 1;
            const int v0 = at[i].front();
            both([&](Closure& c) {
                for (auto& v : vars) {
                    if (q.forward) {
                        if (v.web >= 0) c.usesOf(v0, v.web, true);
                        else for (int u : g.pred[v0]) c.readsOf(u, region(v));
                    } else {
                        // the value before the line: from the first thing the line runs (a for-header runs its start value first)
                        for (int a : at[i]) { if (v.web >= 0) c.defsOf(a, v.web); else c.storesTo(a, region(v)); for (int k : g.cd[a]) c.add(k); c.around(a); }
                    }
                }
            });
        }
        if (!q.forward) r.notes.push_back("the slice explains " + q.var + " as the marked line finds it, not the line's other operands");
    } else {                                   // every place that sets it
        bool any = false, param = false;
        for (auto& v : vars) {
            param |= v.param;
            for (size_t i = H; i < N; ++i) for (int u : at[i]) {
                bool yes = false, may = false;
                if (v.web >= 0) yes = Closure::has(g.v[u].def, v.web);
                else {
                    for (auto& s : g.v[u].stores) { Alias a = Overlap(s, region(v), true, g.frameTaken); yes |= a == Alias::Yes || a == Alias::Covers; may |= a == Alias::Maybe; }
                    for (int64_t o : g.v[u].frameArgs) if (o >= v.lo && o < v.hi) (g.v[u].writesAll ? yes : may) = true;
                    may |= g.v[u].writesAll && g.frameTaken;
                }
                if (yes) { P.add(u); F.add(u); isTarget[i] = 1; any = true; }
                else if (may) { F.add(u); any = true; }
            }
            if (q.forward && v.param) { any = true; both([&](Closure& c) { if (v.web >= 0) c.usesOf(0, v.web); else c.readsOf(0, region(v)); }); }
        }
        if (!any) { err = q.var + (param ? " is a parameter and no statement sets it: its value comes from the caller (see `callsites`)" : " is set by no statement"); return false; }
    }
    both([&](Closure& c) { q.forward ? c.forward() : c.backward(); });
    if (F.steps >= kMaxSteps) r.notes.push_back("the search was stopped at its limit: everything is kept, and what was not proven by then counts as uncertain");

    // ---- which lines ----
    auto in = [&](const Closure& c, size_t i) { for (int v : at[i]) if (c.in[v]) return true; return false; };
    std::vector<char> show(N, 0);
    auto keep = [&](size_t i, Role role) { show[i] = 1; r.lines[i].role = role; };
    for (size_t i = H; i < N; ++i) {
        if (isTarget[i]) keep(i, Role::Target);
        else if (!at[i].empty() && in(F, i)) keep(i, in(P, i) ? Role::Kept : Role::Uncertain);
    }
    if (q.forward || !only.empty()) {          // the conditions around what is shown, for orientation
        std::set<int> ctx;
        for (size_t i = H; i < N; ++i) if (show[i]) for (int v : at[i]) for (int a = g.v[v].parent; a >= 0 && ctx.insert(a).second; a = g.v[a].parent) {}
        for (size_t i = H; i < N; ++i) if (!show[i]) for (int v : at[i]) if (ctx.count(v)) { keep(i, Role::Context); break; }
    }
    std::set<int> labels;
    for (size_t i = H; i < N; ++i) if (show[i]) for (int v : at[i]) if (g.v[v].gotoBlock >= 0) labels.insert(g.v[v].gotoBlock);
    for (size_t i = H; i < N; ++i) if (kind[i] == LK::Label && labels.count(ref(i).node->block)) keep(i, Role::Kept);

    // a line's region: the deeper lines below it, and the braces of its own node
    auto regionEnd = [&](size_t i) {
        const Node* n = ref(i).node; const size_t ind = Indent(T[i]); size_t k = i + 1;
        for (; k < N && k - H < p.body.size(); ++k) {
            if (kind[k] == LK::Label) continue;
            if (Indent(T[k]) > ind) continue;
            if (ref(k).node == n && (kind[k] == LK::Open || kind[k] == LK::Close)) continue;
            break;
        }
        return k;
    };
    auto any = [&](size_t a, size_t b) { for (size_t k = a; k < b; ++k) if (show[k]) return true; return false; };
    for (size_t i = H; i < N; ++i) {           // case labels: with their code, and all of them when `default` would catch what they no longer do
        if (kind[i] != LK::Case || i == 0) continue;
        const Node* sw = ref(i).node; const Node* kase = ref(i).kase;
        const auto h = g.headAt.find(sw); if (h == g.headAt.end()) continue;
        bool head = false; for (size_t k = H; k < i; ++k) if (ref(k).node == sw && kind[k] == LK::Code && !ref(k).kase && show[k]) head = true;
        if (!head) continue;
        auto body = [&](const Node* c) { size_t a = 0, b = 0; for (size_t k = H; k < N; ++k) if (ref(k).node == sw && ref(k).kase == c && kind[k] == LK::Case) { if (!a) a = k; b = regionEnd(k); } return std::make_pair(a, b); };
        auto [a, b] = body(kase);
        bool want = false; for (size_t k = a; k < b; ++k) want |= show[k] && kind[k] != LK::Case;
        if (!want) for (auto& c : sw->kids) if (c.isDefault && &c != kase) { auto [x, y] = body(&c); for (size_t k = x; k < y; ++k) want |= show[k] && kind[k] != LK::Case; }
        if (want) keep(i, Role::Kept);
    }
    for (size_t i = H; i < N; ++i) {           // braces, else, do
        if (!show[i] || at[i].empty()) continue;
        const Node* n = ref(i).node; const NK k = n->k;
        if (k != NK::If && k != NK::While && k != NK::For && k != NK::Switch && k != NK::DoWhile) continue;
        if (k == NK::Switch && ref(i).kase) continue;
        auto braces = [&](size_t a, size_t b) { for (size_t z = a; z < b; ++z) if (ref(z).node == n && (kind[z] == LK::Open || kind[z] == LK::Close)) keep(z, Role::Kept); };
        if (k == NK::DoWhile) {                // (its condition is the last line)
            size_t a = i; while (a > H && !(ref(a).node == n && kind[a] == LK::Do)) --a;
            keep(a, Role::Kept); braces(a, i); continue;
        }
        const size_t e = regionEnd(i);
        if (k == NK::Switch) { braces(i, e); continue; }
        if (any(i + 1, e)) braces(i + 1, e); else r.semi[i] = 1;
        if (k == NK::If && e < N && kind[e] == LK::Else && ref(e).node == n) { const size_t z = regionEnd(e); if (any(e + 1, z)) { keep(e, Role::Kept); braces(e + 1, z); } }
    }
    for (size_t i = H; i < N; ++i) if (show[i] && (kind[i] == LK::Case || kind[i] == LK::Label)) r.semi[i] = 1;
    for (size_t i = H; i + 1 < N; ++i) if (kind[i] == LK::Note) { size_t k = i; while (k + 1 < N && kind[k] == LK::Note) ++k; if (show[k]) keep(i, Role::Kept); }

    // ---- the head: signature, the variables still named, warnings about code outside the text ----
    std::string used; for (size_t i = H; i < N; ++i) if (show[i]) used += T[i] + "\n";
    bool inBody = false, decl = false;
    for (size_t i = 0; i < H && i < N; ++i) {
        const std::string t = Trim(T[i]);
        if (!inBody) { keep(i, Role::Kept); inBody = t == "{"; continue; }
        if (t.empty()) { if (decl) keep(i, Role::Kept); continue; }
        bool want = false;
        if (t.rfind("//", 0) == 0) want = t.rfind("// inlined:", 0) != 0 && t.rfind("// repeated code", 0) != 0;
        else if (t.find('=') != std::string::npos || t.rfind("va_start(", 0) == 0) { for (auto& v : p.vars) want |= HasWord(t, v.name) && HasWord(used, v.name); }
        else want = HasWord(used, Declared(t));
        if (want) { keep(i, Role::Kept); decl = true; }
        if (t.rfind("// C++ try/catch", 0) == 0 || t.rfind("// SEH __try", 0) == 0) r.notes.push_back("the function has exception handlers outside this text: what they do is not part of the slice");
    }
    for (size_t i = H + p.body.size(); i < N; ++i) keep(i, Role::Kept);   // the closing brace

    for (size_t i = H; i < N; ++i) {
        if (isTarget[i]) r.targets.push_back((int)i + 1);
        if (!r.lines[i].counts) continue;
        if (show[i]) { ++r.shown; r.uncertain += r.lines[i].role == Role::Uncertain; continue; }
        bool call = false, loop = false; for (int v : at[i]) { call |= g.v[v].isCall; loop |= g.v[v].loop; }
        r.calls += call; r.loops += loop;
    }
    if (!q.forward) for (auto& v : p.vars) if (v.param && v.web >= 0 && F.inputs.count(v.web)) r.inputs.push_back(v.name);
    for (auto& n : g.notes) r.notes.push_back(n);
    return true;
}

std::string Render(const std::string& text, const Result& r) {
    const std::vector<std::string> T = Lines(text);
    std::string o; size_t gap = 0, first = 0, last = 0; bool open = false, semi = false;
    auto flush = [&](size_t i) {
        if (open && (gap || semi)) {
            size_t ind = Indent(T[first]);
            for (size_t k = first; k < i && ind == 0; ++k) ind = Indent(T[k]);
            o += std::string(ind, ' ') + (semi ? ";  " : "") + "// ... " + std::to_string(gap) + (gap == 1 ? " line" : " lines") + "\n";
        }
        open = false; gap = 0;
    };
    for (size_t i = 0; i < T.size(); ++i) {
        const OutLine& L = i < r.lines.size() ? r.lines[i] : OutLine{};
        if (L.role == Role::Out) { if (!open) { open = true; first = i; semi = i && last + 1 == i && r.semi[last]; } gap += L.counts; continue; }
        flush(i); last = i;
        o += T[i];
        if (L.role == Role::Target) o += "  /*<== target*/"; else if (L.role == Role::Uncertain) o += "  /*?*/";
        o += "\n";
    }
    flush(T.size());
    return o;
}

std::string Json(const std::string& text, const Result& r, const LineMap& lm, int offset) {
    const std::vector<std::string> T = Lines(text);
    static const char* kRole[] = { "", "kept", "uncertain", "context", "target" };
    std::string o = "["; bool first = true;
    for (size_t i = 0; i < T.size() && i < r.lines.size(); ++i) {
        const OutLine& L = r.lines[i]; if (L.role == Role::Out) continue;
        o += std::string(first ? "" : ",") + "\n{\"n\":" + std::to_string(i + 1 + offset) + ",\"role\":\"" + (L.counts ? kRole[(int)L.role] : "frame") + "\",\"text\":\"" + rmjson::Esc(T[i]) + "\"";
        first = false;
        if (i < lm.lines.size() && !lm.lines[i].insns.empty()) {
            o += ",\"primary\":\"" + Hex(lm.lines[i].primary) + "\",\"insns\":[";
            for (size_t j = 0; j < lm.lines[i].insns.size(); ++j) o += std::string(j ? "," : "") + "\"" + Hex(lm.lines[i].insns[j]) + "\"";
            o += "]";
        }
        o += "}";
    }
    return o + "]";
}

} // namespace slicer
