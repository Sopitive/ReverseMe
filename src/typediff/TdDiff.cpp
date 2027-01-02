// typediff/TdDiff.cpp -- pairs the types, fields, values and methods of two builds and says what each difference breaks.
#include "Td.h"
#include <algorithm>
#include <map>
#include <set>
#include <unordered_map>

namespace td {

size_t Result::count(Grade g) const { size_t n = 0; for (auto& t : types) for (auto& c : t.changes) n += c.grade == g; return n; }

namespace {
std::string Num(int64_t v) { char b[24]; snprintf(b, sizeof b, v < 0 ? "-0x%llX" : "0x%llX", (unsigned long long)(v < 0 ? -(uint64_t)v : (uint64_t)v)); return b; }
std::string Plus(int64_t d) { return (d < 0 ? "" : "+") + Num(d); }
bool Word(char c) { return isalnum((unsigned char)c) || c == '_' || (unsigned char)c >= 0x80; }
std::string Tail(const std::string& s) { const size_t k = s.rfind("::"); return k == std::string::npos ? s : s.substr(k + 2); }        // EMode::High -> High
std::string Short(const std::string& s) { const size_t k = s.find_last_of("./+:"); return k == std::string::npos ? s : s.substr(k + 1); }
std::string Place(const Member& m) { return m.off < 0 ? "?" : Num(m.off) + (m.bit ? " mask " + Num(m.bit) : ""); }
std::string TypeOf(const Member& m) { return (m.fixed ? "static " : "") + (m.type.empty() ? std::string("?") : m.type); }
// how alike two names are, 0..1: the longest common run of letters against the longer name
double Alike(std::string a, std::string b) {
    for (auto* s : { &a, &b }) for (char& c : *s) c = (char)tolower((unsigned char)c); if (a.empty() || b.empty() || a.size() > 256 || b.size() > 256) return 0;
    std::vector<int> row(b.size() + 1); int best = 0; for (char c : a) { int diag = 0; for (size_t j = 1; j <= b.size(); ++j) { const int up = row[j]; row[j] = c == b[j - 1] ? diag + 1 : 0; best = std::max(best, row[j]); diag = up; } }
    return (double)best / (double)std::max(a.size(), b.size()); }

struct Differ {
    const Model &a, &b; Result r; std::vector<int> toNew, toOld;                         // pairs of types, -1 = none
    std::map<std::string, std::string> renamed; std::map<int, std::string> evidence;      // old name -> new name; old type -> why it is the same one
    Differ(const Model& x, const Model& y) : a(x), b(y), toNew(x.types.size(), -1), toOld(y.types.size(), -1) {}

    void pair(size_t i, size_t j) { toNew[i] = (int)j; toOld[j] = (int)i; }
    static std::string key(const Type& t) { return t.scope + "\1" + t.name; }
    // a type's text with renamed types under their new names, so that a renamed type is one change and not one in every field that uses it
    std::string now(const std::string& s) const {
        if (renamed.empty()) return s; std::string o;
        for (size_t i = 0; i < s.size();) { if (!Word(s[i])) { o += s[i++]; continue; } size_t e = i; while (e < s.size() && (Word(s[e]) || (s[e] == '.' && e + 1 < s.size() && Word(s[e + 1])))) ++e; const std::string w = s.substr(i, e - i); auto k = renamed.find(w); o += k == renamed.end() ? w : k->second; i = e; }
        return o; }

    // ---- which type is which ----
    static std::vector<std::string> features(const Type& t) {
        std::vector<std::string> v; const std::string me = Short(t.name);
        auto self = [&](std::string s) { for (size_t p = 0; !me.empty() && (p = s.find(me, p)) != std::string::npos;) if ((!p || !Word(s[p - 1])) && (p + me.size() >= s.size() || !Word(s[p + me.size()]))) { s.replace(p, me.size(), "\1"); ++p; } else p += me.size(); return s; };
        for (auto& m : t.members) v.push_back("f" + m.name + "\2" + self(m.type)); for (auto& x : t.values) v.push_back("v" + Tail(x.name) + "\2" + std::to_string(x.v)); for (auto& m : t.methods) v.push_back("m" + m.name);
        std::sort(v.begin(), v.end()); v.erase(std::unique(v.begin(), v.end()), v.end()); return v; }
    static size_t shared(const std::vector<std::string>& x, const std::vector<std::string>& y) { size_t n = 0; for (size_t i = 0, j = 0; i < x.size() && j < y.size();) if (x[i] == y[j]) { ++n; ++i; ++j; } else x[i] < y[j] ? ++i : ++j; return n; }
    void match() {
        std::map<std::string, std::pair<std::vector<size_t>, std::vector<size_t>>> by; for (size_t i = 0; i < a.types.size(); ++i) by[key(a.types[i])].first.push_back(i); for (size_t j = 0; j < b.types.size(); ++j) by[key(b.types[j])].second.push_back(j);
        size_t doubles = 0;
        for (auto& kv : by) { auto& x = kv.second.first; auto& y = kv.second.second; if (x.empty() || y.empty()) continue; if (x.size() == 1 && y.size() == 1) { pair(x[0], y[0]); continue; }
            doubles += std::max(x.size(), y.size()); std::vector<std::vector<std::string>> fx, fy; if (x.size() > 64 || y.size() > 64) { for (size_t k = 0; k < std::min(x.size(), y.size()); ++k) pair(x[k], y[k]); continue; }
            for (size_t i : x) fx.push_back(features(a.types[i])); for (size_t j : y) fy.push_back(features(b.types[j]));      // several of one name: the most alike first
            std::vector<std::tuple<double, size_t, size_t>> c; for (size_t i = 0; i < x.size(); ++i) for (size_t j = 0; j < y.size(); ++j) c.push_back({ -(double)(shared(fx[i], fy[j]) + 1) / (double)(std::max(fx[i].size(), fy[j].size()) + 1) - (a.types[x[i]].size == b.types[y[j]].size ? .001 : 0), i, j });
            std::sort(c.begin(), c.end()); for (auto& q : c) if (toNew[x[std::get<1>(q)]] < 0 && toOld[y[std::get<2>(q)]] < 0) pair(x[std::get<1>(q)], y[std::get<2>(q)]); }
        if (doubles) r.notes.push_back(std::to_string(doubles) + " types share their name with another type; those are paired by how alike they are");
        renames(); }
    void renames() {
        std::vector<size_t> gone, fresh; for (size_t i = 0; i < a.types.size(); ++i) if (toNew[i] < 0) gone.push_back(i); for (size_t j = 0; j < b.types.size(); ++j) if (toOld[j] < 0) fresh.push_back(j);
        if (gone.empty() || fresh.empty()) return;
        std::unordered_map<std::string, std::vector<uint32_t>> has; std::vector<std::vector<std::string>> fg(gone.size()), ff(fresh.size());
        for (size_t j = 0; j < fresh.size(); ++j) { ff[j] = features(b.types[fresh[j]]); for (auto& f : ff[j]) has[f].push_back((uint32_t)j); }
        struct Best { double s = 0, second = 0; int with = -1; }; std::vector<Best> bo(gone.size()), bn(fresh.size()); std::vector<std::map<uint32_t, size_t>> common(gone.size());
        auto take = [](Best& x, double s, int w) { if (s > x.s) { x.second = x.s; x.s = s; x.with = w; } else x.second = std::max(x.second, s); };
        for (size_t i = 0; i < gone.size(); ++i) { const Type& o = a.types[gone[i]]; fg[i] = features(o); for (auto& f : fg[i]) { auto h = has.find(f); if (h != has.end() && h->second.size() <= 200) for (uint32_t j : h->second) ++common[i][j]; }     // what 200 types have proves nothing
            for (auto& [j, n] : common[i]) { const Type& w = b.types[fresh[j]]; if (w.kind != o.kind) continue; double s = (double)n / (double)std::max(fg[i].size(), ff[j].size()); const bool name = Short(o.name) == Short(w.name), size = o.size >= 0 && o.size == w.size;
                if (!(n >= 3 && s >= .6) && !(n == 2 && s == 1 && (size || o.size < 0)) && !(name && s >= .3)) continue; s += name ? .5 : 0; s += size ? .05 : 0; s += now(o.base) == w.base ? .02 : 0; take(bo[i], s, (int)j); take(bn[j], s, (int)i); } }
        for (size_t i = 0; i < gone.size(); ++i) { const int j = bo[i].with; if (j < 0 || bn[(size_t)j].with != (int)i || bo[i].second >= bo[i].s || bn[(size_t)j].second >= bn[(size_t)j].s) continue;            // two equally good ones: neither
            const Type &o = a.types[gone[i]], &w = b.types[fresh[(size_t)j]]; pair(gone[i], fresh[(size_t)j]); auto plain = [](const std::string& s) { return s.substr(0, s.find_first_of("<`", 1)); }; const std::string on = plain(o.name), wn = plain(w.name);      // a use of it names its own arguments
            if (on != wn) renamed[on] = wn; if (Short(on) != Short(wn)) renamed.emplace(Short(on), Short(wn));
            evidence[(int)gone[i]] = std::to_string(common[i][(uint32_t)j]) + " of " + std::to_string(std::max(fg[i].size(), ff[(size_t)j].size())) + " members are the same" + (o.size >= 0 && o.size == w.size ? ", same size" : "") + (Short(o.name) == Short(w.name) ? ", same name in another place" : ""); } }

    // ---- inside one type ----
    Grade hard(bool silent) const { return silent && !a.managed ? Grade::Silent : Grade::Breaks; }
    static void add(TypeDiff& d, Grade g, Kind k, const std::string& m, const std::string& was, const std::string& now, const std::string& why = "", int64_t o = -1, int64_t n = -1) { Change c; c.grade = g; c.kind = k; c.member = m; c.was = was; c.now = now; c.why = why; c.oldOff = o; c.newOff = n; d.changes.push_back(std::move(c)); }
    size_t unknownOff = 0, unknownType = 0;
    void compare(TypeDiff& d, const Member& x, const Member& y) {
        if (x.fixed == y.fixed) { if ((x.off < 0) != (y.off < 0)) ++unknownOff; else if (x.off != y.off || x.bit != y.bit) { add(d, hard(true), Kind::FieldMoved, x.name, Place(x), Place(y), "", x.off, y.off); if (x.fixed) d.changes.back().why = "static"; } }
        const bool known = !x.type.empty() && !y.type.empty(); if (!known && x.type != y.type) ++unknownType;
        if (known && (now(x.type) != y.type || x.fixed != y.fixed)) add(d, hard(true), Kind::FieldType, x.name, TypeOf(x), TypeOf(y), "", x.off, y.off); }
    void members(TypeDiff& d, const Type& o, const Type& n) {
        std::map<std::string, std::vector<int>> in; for (size_t j = n.members.size(); j-- > 0;) in[n.members[j].name].push_back((int)j);
        std::vector<int> to(o.members.size(), -1), from(n.members.size(), -1); for (size_t i = 0; i < o.members.size(); ++i) { auto& v = in[o.members[i].name]; if (!v.empty()) { to[i] = v.back(); from[(size_t)v.back()] = (int)i; v.pop_back(); } }
        // a field that went and one that came in the same gap between two that stayed, with the same type: most likely one field with a new name
        std::vector<int> why(o.members.size());
        struct Gaps { std::vector<int> p, q; explicit Gaps(const std::vector<int>& m) : p(m.size()), q(m.size()) { int l = -1; for (size_t k = 0; k < m.size(); ++k) { p[k] = l; if (m[k] >= 0) l = (int)k; } l = -1; for (size_t k = m.size(); k-- > 0;) { q[k] = l; if (m[k] >= 0) l = (int)k; } } std::pair<int, int> operator()(size_t i) const { return { p[i], q[i] }; } };
        const auto to0 = to, from0 = from; const Gaps gapO(to0), gapN(from0); std::map<std::pair<int, int>, std::vector<int>> gapsNew; for (size_t j = 0; j < n.members.size(); ++j) if (from0[j] < 0) { auto g = gapN(j); gapsNew[{ g.first < 0 ? -1 : from0[(size_t)g.first], g.second < 0 ? -1 : from0[(size_t)g.second] }].push_back((int)j); }
        std::map<int, int> claims; std::vector<int> pick(o.members.size(), -1);
        for (size_t i = 0; i < o.members.size(); ++i) { if (to0[i] >= 0) continue; const Member& x = o.members[i]; auto g = gapsNew.find(gapO(i)); if (g == gapsNew.end() || x.type.empty()) continue; int hit = -1, hits = 0;
            for (int j : g->second) { const Member& y = n.members[(size_t)j]; if (now(x.type) != y.type || x.fixed != y.fixed || x.bit != y.bit) continue;
                if (x.off >= 0 && y.off >= 0) { const auto e = gapO(i); bool fits = e.first < 0 && e.second < 0 && x.off == y.off; for (int k : { e.first, e.second }) if (k >= 0 && o.members[(size_t)k].fixed == x.fixed && o.members[(size_t)k].off >= 0) fits |= n.members[(size_t)to0[(size_t)k]].off - o.members[(size_t)k].off == y.off - x.off; if (!fits && x.off != y.off) continue; }
                else if (Alike(x.name, y.name) < .5) continue;                            // without offsets the place alone says too little
                hit = j; ++hits; }
            if (hits == 1) { pick[i] = hit; ++claims[hit]; } }
        for (size_t i = 0; i < pick.size(); ++i) if (pick[i] >= 0 && claims[pick[i]] == 1) { to[i] = pick[i]; from[(size_t)pick[i]] = (int)i; why[i] = 1; }
        for (size_t i = 0; i < o.members.size(); ++i) { const Member& x = o.members[i];
            if (to[i] < 0) { add(d, Grade::Breaks, Kind::FieldRemoved, x.name, TypeOf(x) + (x.off < 0 ? "" : " at " + Place(x)), "", "", x.off); continue; }
            const Member& y = n.members[(size_t)to[i]]; compare(d, x, y);
            if (why[i]) { const auto g = gapO(i); std::string e = "same type"; if (g.first >= 0 || g.second >= 0) e += g.first < 0 ? ", still before " + o.members[(size_t)g.second].name : g.second < 0 ? ", still after " + o.members[(size_t)g.first].name : ", still between " + o.members[(size_t)g.first].name + " and " + o.members[(size_t)g.second].name; else e += ", same place"; if (Alike(x.name, y.name) >= .5) e += ", similar name";
                add(d, Grade::Breaks, Kind::FieldRenamed, x.name, x.name, y.name, e, x.off, y.off); d.changes.back().newName = y.name; d.changes.back().guess = true; } }
        for (size_t j = 0; j < n.members.size(); ++j) if (from[j] < 0) add(d, Grade::Info, Kind::FieldAdded, n.members[j].name, "", TypeOf(n.members[j]) + (n.members[j].off < 0 ? "" : " at " + Place(n.members[j])), "", -1, n.members[j].off); }
    static bool endMark(const std::string& s) { std::string t; for (char c : Tail(s)) t += (char)toupper((unsigned char)c); return t == "MAX" || t == "COUNT" || t == "NUM" || (t.size() > 4 && (!t.compare(t.size() - 4, 4, "_MAX") || !t.compare(t.size() - 4, 4, "_NUM"))) || (t.size() > 6 && !t.compare(t.size() - 6, 6, "_COUNT")); }
    void values(TypeDiff& d, const std::vector<Value>& o, const std::vector<Value>& n, bool constant) {
        std::map<std::string, size_t> in; for (size_t j = 0; j < n.size(); ++j) in.emplace(Tail(n[j].name), j); std::vector<int> from(n.size(), -1); std::vector<size_t> gone;
        for (size_t i = 0; i < o.size(); ++i) { auto k = in.find(Tail(o[i].name)); if (k == in.end() || from[k->second] >= 0) { gone.push_back(i); continue; } from[k->second] = (int)i; const Value& y = n[k->second]; if (o[i].v == y.v) continue;
            const bool end = !constant && endMark(o[i].name); add(d, end ? Grade::Info : Grade::Silent, Kind::ValueChanged, Tail(o[i].name), std::to_string(o[i].v), std::to_string(y.v), end ? "marks the end of the list" : constant ? "a constant: old code holds a copy of the old value" : ""); }
        std::map<int64_t, std::pair<int, int>> one; for (size_t i : gone) { auto& p = one[o[i].v]; p.first = p.first ? -1 : (int)i + 1; } for (size_t j = 0; j < n.size(); ++j) if (from[j] < 0) { auto& p = one[n[j].v]; p.second = p.second ? -1 : (int)j + 1; }
        for (size_t i : gone) { const auto p = constant ? std::make_pair(0, 0) : one[o[i].v]; if (p.first > 0 && p.second > 0) { const Value& y = n[(size_t)p.second - 1]; from[(size_t)p.second - 1] = (int)i; add(d, Grade::Breaks, Kind::ValueRenamed, Tail(o[i].name), Tail(o[i].name), Tail(y.name), "same value " + std::to_string(y.v)); d.changes.back().newName = Tail(y.name); d.changes.back().guess = true; }
            else add(d, Grade::Breaks, Kind::ValueRemoved, Tail(o[i].name), std::to_string(o[i].v), ""); }
        for (size_t j = 0; j < n.size(); ++j) if (from[j] < 0) add(d, Grade::Info, Kind::ValueAdded, Tail(n[j].name), "", std::to_string(n[j].v)); }
    void methods(TypeDiff& d, const Type& o, const Type& n) {
        std::map<std::string, std::vector<int>> in; std::vector<int> to(o.methods.size(), -1); std::vector<char> used(n.methods.size()); for (size_t j = n.methods.size(); j-- > 0;) in[n.methods[j].name].push_back((int)j);
        for (size_t i = 0; i < to.size(); ++i) for (int j : in[o.methods[i].name]) if (!used[(size_t)j] && now(o.methods[i].sig) == n.methods[(size_t)j].sig) { to[i] = j; used[(size_t)j] = 1; break; }      // overloads: the same signature first
        std::map<std::string, std::pair<int, int>> left; for (size_t i = 0; i < to.size(); ++i) if (to[i] < 0) ++left[o.methods[i].name].first; for (size_t j = 0; j < used.size(); ++j) if (!used[j]) ++left[n.methods[j].name].second;
        for (size_t i = 0; i < to.size(); ++i) { const Method& x = o.methods[i]; if (to[i] < 0 && left[x.name] == std::make_pair(1, 1)) for (int j : in[x.name]) if (!used[(size_t)j]) { to[i] = j; used[(size_t)j] = 1; break; } }
        std::map<int, int> atSlot; for (size_t j = 0; j < used.size(); ++j) if (!used[j] && n.methods[j].slot >= 0) atSlot[n.methods[j].slot] = (int)j;
        std::vector<int> slots; for (size_t i = 0; i < to.size(); ++i) if (to[i] >= 0 && o.methods[i].slot >= 0 && n.methods[(size_t)to[i]].slot >= 0) slots.push_back(n.methods[(size_t)to[i]].slot - o.methods[i].slot);
        const bool still = !slots.empty() && std::all_of(slots.begin(), slots.end(), [&](int s) { return s == slots[0]; });
        for (size_t i = 0; i < to.size(); ++i) { const Method& x = o.methods[i]; bool ren = false;
            if (to[i] < 0 && x.slot >= 0 && still && !x.sig.empty()) { auto k = atSlot.find(x.slot + slots[0]); if (k != atSlot.end() && !used[(size_t)k->second]) { const Method& y = n.methods[(size_t)k->second]; std::string s = now(x.sig); const size_t p = s.find(x.name); if (p != std::string::npos) s.replace(p, x.name.size(), y.name); if (s == y.sig) { to[i] = k->second; used[(size_t)k->second] = 1; ren = true; } } }
            if (to[i] < 0) { add(d, Grade::Breaks, Kind::MethodRemoved, x.name, x.sig, ""); continue; }
            const Method& y = n.methods[(size_t)to[i]];
            if (ren) { add(d, Grade::Breaks, Kind::MethodRenamed, x.name, x.name, y.name, "same signature, same virtual slot among methods that stayed"); d.changes.back().newName = y.name; d.changes.back().guess = true; }
            if (x.slot != y.slot) { if (x.slot >= 0 && y.slot >= 0) add(d, Grade::Silent, Kind::SlotMoved, x.name, std::to_string(x.slot), std::to_string(y.slot)); else if (!x.sig.empty() && !y.sig.empty()) add(d, Grade::Silent, Kind::SlotMoved, x.name, x.slot < 0 ? "not virtual" : std::to_string(x.slot), y.slot < 0 ? "not virtual" : std::to_string(y.slot)); }
            if (!ren) { if (x.sig.empty() != y.sig.empty()) ++unknownType; else if (now(x.sig) != y.sig) add(d, hard(true), Kind::Signature, x.name, x.sig, y.sig); } }
        for (size_t j = 0; j < used.size(); ++j) if (!used[j]) add(d, Grade::Info, Kind::MethodAdded, n.methods[j].name, "", n.methods[j].sig); }

    void type(size_t i, size_t j, const std::map<std::string, std::pair<int64_t, int64_t>>& sizes) {
        const Type &o = a.types[i], &n = b.types[j]; TypeDiff d; d.kind = n.kind; d.name = o.name; d.scope = o.scope;
        auto ev = evidence.find((int)i); if (ev != evidence.end()) { d.newName = n.name; add(d, Grade::Breaks, Kind::TypeRenamed, "", o.name + (o.name == n.name ? " in " + o.scope : ""), n.name + (o.name == n.name ? " in " + n.scope : ""), ev->second); d.changes.back().guess = true; d.changes.back().newName = n.name; }
        if (o.kind != n.kind) add(d, hard(true), Kind::BaseChanged, "", o.kind, n.kind, "another kind of type");
        else if (!o.base.empty() && !n.base.empty() && now(o.base) != n.base) add(d, hard(true), Kind::BaseChanged, "", o.base, n.base, o.kind == "enum" ? "how it is stored" : o.kind == "typedef" ? "what it stands for" : "");
        if (o.size >= 0 && n.size >= 0 && o.size != n.size) add(d, o.byValue || n.byValue ? hard(true) : Grade::Info, Kind::SizeChanged, "", Num(o.size), Num(n.size), o.byValue || n.byValue ? "arrays of it and objects that hold it change too" : "matters only to code that creates, copies or extends it");
        members(d, o, n); values(d, o.values, n.values, false); values(d, o.consts, n.consts, true); methods(d, o, n);
        // everything moved by what its base grew by: one reason, said once
        auto s = sizes.find(o.base); int64_t by = s == sizes.end() ? 0 : s->second.second - s->second.first; size_t moved = 0; bool all = by != 0;
        for (auto& c : d.changes) if (c.kind == Kind::FieldMoved && c.why.empty()) { ++moved; all &= c.newOff - c.oldOff == by; } if (moved && all) d.cause = "its base " + o.base + (by > 0 ? " grew by " + Num(by) : " shrank by " + Num(-by));
        ++r.compared; if (d.changes.empty()) { ++r.same; return; } r.types.push_back(std::move(d)); }
    void run() {
        r.source = a.source; r.managed = a.managed; r.oldTypes = a.types.size(); r.newTypes = b.types.size(); match();
        std::map<std::string, std::pair<int64_t, int64_t>> sizes; for (size_t i = 0; i < a.types.size(); ++i) if (toNew[i] >= 0 && a.types[i].size >= 0 && b.types[(size_t)toNew[i]].size >= 0) sizes[a.types[i].name] = { a.types[i].size, b.types[(size_t)toNew[i]].size };
        for (size_t i = 0; i < a.types.size(); ++i) { const Type& t = a.types[i]; if (toNew[i] >= 0) { type(i, (size_t)toNew[i], sizes); continue; } TypeDiff d; d.kind = t.kind; d.name = t.name; d.scope = t.scope; add(d, Grade::Breaks, Kind::TypeRemoved, "", t.kind + " " + t.name, ""); r.types.push_back(std::move(d)); }
        for (size_t j = 0; j < b.types.size(); ++j) if (toOld[j] < 0) { const Type& t = b.types[j]; TypeDiff d; d.kind = t.kind; d.name = t.name; d.scope = t.scope; add(d, Grade::Info, Kind::TypeAdded, "", "", t.kind + " " + t.name); r.types.push_back(std::move(d)); }
        for (auto& d : r.types) std::stable_sort(d.changes.begin(), d.changes.end(), [](const Change& x, const Change& y) { return std::make_tuple(x.grade, x.kind, x.oldOff) < std::make_tuple(y.grade, y.kind, y.oldOff); });
        std::stable_sort(r.types.begin(), r.types.end(), [](const TypeDiff& x, const TypeDiff& y) { return std::make_tuple(x.changes[0].grade, x.changes[0].kind, x.name) < std::make_tuple(y.changes[0].grade, y.changes[0].kind, y.name); });
        for (auto* m : { &a, &b }) for (auto& n : m->notes) { const auto& o = m == &a ? b.notes : a.notes; if (std::find(o.begin(), o.end(), n) == o.end()) r.notes.push_back((m == &a ? "old: " : "new: ") + n); else if (m == &a) r.notes.push_back(n); }
        if (unknownOff) r.notes.push_back(std::to_string(unknownOff) + " field(s) have a known place in only one build: whether they moved is not known");
        if (unknownType) r.notes.push_back(std::to_string(unknownType) + " field(s) or method(s) have a known type in only one build: whether it changed is not known"); }
};
}

Result Diff(const Model& a, const Model& b) { Differ d(a, b); d.run(); return std::move(d.r); }

} // namespace td
