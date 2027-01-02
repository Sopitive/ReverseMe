// proto/PbParse.cpp -- one serialized FileDescriptorProto: reading, and checking that it is one.
#include "PbDesc.h"
#include <cstring>

namespace pbd {

bool Reader::varint(uint64_t& v) {
    v = 0; size_t i = at;
    for (int s = 0; s < 70 && i < n; s += 7) { uint8_t c = p[i++]; if (s < 64) v |= (uint64_t)(c & 0x7F) << s; if (!(c & 0x80)) { at = i; return true; } }
    return false;
}
bool Reader::next(Item& it, int depth) {
    const size_t from = at; uint64_t t; it = Item{}; it.at = from;
    auto fail = [&] { at = from; return false; };
    if (!varint(t) || t > 0xFFFFFFFFull || !(t >> 3)) return fail();
    it.no = (uint32_t)(t >> 3); it.wt = (int)(t & 7);
    switch (it.wt) {
        case 0: return varint(it.v) ? true : fail();
        case 1: case 5: { const size_t k = it.wt == 1 ? 8 : 4; if (n - at < k) return fail(); for (size_t i = 0; i < k; ++i) it.v |= (uint64_t)p[at + i] << (8 * i); at += k; return true; }
        case 2: { uint64_t k; if (!varint(k) || k > n - at) return fail(); it.p = p + at; it.n = (size_t)k; at += (size_t)k; return true; }
        case 3: {                                        // a group: up to its own end mark
            if (depth > 30) return fail();
            const size_t body = at;
            for (;;) { const size_t here = at; uint64_t e; if (!varint(e)) return fail();
                if ((e & 7) == 4) { if ((e >> 3) != it.no) return fail(); it.p = p + body; it.n = here - body; return true; }
                at = here; Item in; if (!next(in, depth + 1)) return fail(); } }
    }
    return fail();
}

bool IsUtf8(const uint8_t* p, size_t n) {
    for (size_t i = 0; i < n;) {
        const uint8_t c = p[i]; int k = c < 0x80 ? 0 : c >= 0xC2 && c < 0xE0 ? 1 : (c & 0xF0) == 0xE0 ? 2 : c >= 0xF0 && c < 0xF5 ? 3 : -1;
        if (k < 0 || (size_t)k >= n - i) return false;
        uint32_t v = k ? c & (0x3F >> k) : c; for (int j = 1; j <= k; ++j) { if ((p[i + j] & 0xC0) != 0x80) return false; v = v << 6 | (p[i + j] & 0x3F); }
        if ((k == 2 && (v < 0x800 || (v >= 0xD800 && v < 0xE000))) || (k == 3 && (v < 0x10000 || v > 0x10FFFF))) return false;
        i += (size_t)k + 1;
    }
    return true;
}
static bool Alpha(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; }
static bool Digit(char c) { return c >= '0' && c <= '9'; }
bool IsIdent(const std::string& s) { if (s.empty() || !Alpha(s[0])) return false; for (char c : s) if (!Alpha(c) && !Digit(c)) return false; return true; }
bool IsDotted(const std::string& s) {
    for (size_t i = 0;;) { size_t e = s.find('.', i); if (!IsIdent(s.substr(i, e == std::string::npos ? e : e - i))) return false; if (e == std::string::npos) return true; i = e + 1; }
}

namespace {
constexpr int kMaxDepth = 100;                           // protoc's own limit for nested messages
struct P {
    std::string why; size_t unknown = 0;
    bool bad(const char* what, const Item& it) { if (why.empty()) why = std::string(what) + " field " + std::to_string(it.no); return false; }
    bool str(const Item& it, std::string& o) { if (it.wt != 2 || !IsUtf8(it.p, it.n)) return false; o.assign((const char*)it.p, it.n); return true; }
    static bool raw(const Item& it, std::string& o) {    // options stay bytes until all files are known; they must at least be fields throughout
        if (it.wt != 2) return false;
        Reader r(it.p, it.n); Item x; while (!r.end()) if (!r.next(x)) return false;
        o.append((const char*)it.p, it.n); return true; }
    static bool i32(const Item& it, int64_t& o) { if (it.wt) return false; o = (int32_t)it.v; return o == (int64_t)it.v; }
    static bool i32(const Item& it, int& o) { int64_t v; if (!i32(it, v)) return false; o = (int)v; return true; }
    static bool flag(const Item& it, bool& o) { if (it.wt || it.v > 1) return false; o = it.v; return true; }
    template <class F> bool each(const char* what, const Item& m, F f) {     // f: 1 read, 0 wrong, -1 not a field of this message
        if (m.wt != 2) return bad(what, m);
        Reader r(m.p, m.n); Item it;
        while (!r.end()) { if (!r.next(it)) { if (why.empty()) why = std::string("cut off or overwritten inside ") + what; return false; } int k = f(it); if (!k) return bad(what, it); if (k < 0) ++unknown; }
        return true; }
    bool range(const Item& m, Range& x, bool opts) { return each("a range", m, [&](const Item& i) { return i.no == 1 ? i32(i, x.start) : i.no == 2 ? i32(i, x.end) : i.no == 3 && opts ? raw(i, x.opts) : -1; }); }
    bool field(const Item& m, Field& x) {
        return each("a field", m, [&](const Item& i) -> int { switch (i.no) {
            case 1: return str(i, x.name); case 2: return str(i, x.extendee); case 3: return i32(i, x.number); case 4: return i32(i, x.label); case 5: return i32(i, x.type);
            case 6: return str(i, x.typeName); case 7: x.hasDef = true; return str(i, x.def); case 8: return raw(i, x.opts); case 9: return i32(i, x.oneof); case 10: x.hasJson = true; return str(i, x.json); case 17: return flag(i, x.optional3); }
            return -1; }); }
    bool value(const Item& m, EnumVal& x) { return each("an enum value", m, [&](const Item& i) -> int { return i.no == 1 ? str(i, x.name) : i.no == 2 ? i32(i, x.number) : i.no == 3 ? raw(i, x.opts) : -1; }); }
    bool enumeration(const Item& m, Enum& x) {
        return each("an enum", m, [&](const Item& i) -> int { switch (i.no) {
            case 1: return str(i, x.name); case 2: x.values.emplace_back(); return value(i, x.values.back()); case 3: return raw(i, x.opts); case 4: x.reserved.emplace_back(); return range(i, x.reserved.back(), false);
            case 5: x.reservedNames.emplace_back(); return str(i, x.reservedNames.back()); case 6: return i32(i, x.visibility); }
            return -1; }); }
    bool message(const Item& m, Message& x, int depth) {
        if (depth > kMaxDepth) { why = "messages nested too deeply"; return false; }
        if (!each("a message", m, [&](const Item& i) -> int { switch (i.no) {
            case 1: return str(i, x.name); case 2: x.fields.emplace_back(); return field(i, x.fields.back()); case 3: x.nested.emplace_back(); return message(i, x.nested.back(), depth + 1);
            case 4: x.enums.emplace_back(); return enumeration(i, x.enums.back()); case 5: x.extRanges.emplace_back(); return range(i, x.extRanges.back(), true); case 6: x.extensions.emplace_back(); return field(i, x.extensions.back());
            case 7: return raw(i, x.opts); case 8: x.oneofs.emplace_back(); return each("a oneof", i, [&](const Item& q) -> int { return q.no == 1 ? str(q, x.oneofs.back().name) : q.no == 2 ? raw(q, x.oneofs.back().opts) : -1; });
            case 9: x.reserved.emplace_back(); return range(i, x.reserved.back(), false); case 10: x.reservedNames.emplace_back(); return str(i, x.reservedNames.back()); case 11: return i32(i, x.visibility); }
            return -1; })) return false;
        Reader r(x.opts); Item it; while (r.next(it)) if (it.no == 7 && !it.wt) x.mapEntry = it.v != 0;
        return true; }
    bool service(const Item& m, Service& x) {
        return each("a service", m, [&](const Item& i) -> int { switch (i.no) {
            case 1: return str(i, x.name); case 3: return raw(i, x.opts);
            case 2: { x.methods.emplace_back(); auto& q = x.methods.back(); return each("a method", i, [&](const Item& k) -> int { switch (k.no) {
                case 1: return str(k, q.name); case 2: return str(k, q.in); case 3: return str(k, q.out); case 4: q.block = true; return raw(k, q.opts); case 5: return flag(k, q.clientStream); case 6: return flag(k, q.serverStream); }
                return -1; }); } }
            return -1; }); }
};
bool PathText(const std::string& s) { if (s.empty() || s.size() > 1024) return false; for (unsigned char c : s) if (c < 0x20 || c == 0x7F || c == '"' || c == '\\') return false; return true; }
bool EndsProto(const std::string& s) { return s.size() > 6 && !s.compare(s.size() - 6, 6, ".proto"); }
// Does a payload that failed to parse still start as a named declaration? Then the description goes on here and is broken.
bool NamedStart(const uint8_t* p, size_t n) { if (n < 3 || p[0] != 0x0A || !p[1] || p[1] >= 0x80 || (size_t)p[1] + 2 > n) return false; return IsIdent(std::string((const char*)p + 2, p[1])); }
bool NamedTag(const uint8_t* p, size_t n) { Reader r(p, n); uint64_t t, k; return r.varint(t) && r.varint(k) && NamedStart(p + r.at, n - r.at); }
}

Parsed ParseFile(const uint8_t* p, size_t n, bool exact) {
    Parsed R; File& f = R.f; Reader r(p, n); Item it; P c;
    if (n < 3 || p[0] != 0x0A || !r.next(it) || !c.str(it, f.name) || !PathText(f.name)) return R;
    R.used = r.at; uint32_t last = 1; const bool named = EndsProto(f.name);
    auto stop = [&](bool broken, const std::string& why) { if (broken) { R.started = named || exact; R.damaged = true; R.why = why; } };
    while (!r.end()) {
        const size_t here = r.at; const std::string where = " at byte " + std::to_string(here);
        uint64_t tag = 0; { Reader q(p + here, n - here); if (!q.varint(tag)) tag = 0; }
        const uint32_t no = (uint32_t)(tag >> 3); const int wt = (int)(tag & 7); const bool many = (no >= 3 && no <= 7) || no == 10 || no == 11 || no == 15, decl = no >= 4 && no <= 7;
        // C++, Go, Java, C# and Rust all write the fields in the order of their numbers, which is what shows where one ends
        const bool fits = (no >= 2 && no <= 12 && (wt == 2 || (!wt && (no == 10 || no == 11)))) || (no == 14 && !wt && (exact || f.editions())) || (no == 15 && wt == 2 && (exact || f.edition > 1000));
        if (!fits || (!exact && (no < last || (no == last && !many)))) { if (exact && !(no > 15 && r.next(it) && ++c.unknown)) { stop(true, "unexpected data" + where); break; } if (!exact) break; R.used = r.at; continue; }
        if (!r.next(it)) { stop(exact || (wt == 2 && decl && NamedTag(p + here, n - here)), "cut off" + where); break; }
        c.why.clear(); const size_t unk = c.unknown; bool ok = true, sure = exact; std::string s; int64_t v;
        switch (no) {
            case 2: ok = c.str(it, s) && IsDotted(s); if (ok) f.package = s; break;
            case 3: case 15: ok = c.str(it, s) && PathText(s); if (no == 15 && !exact) ok = ok && EndsProto(s);      // a Python file has 'z', a length and a text next
                if (ok) (no == 3 ? f.deps : f.optionDeps).push_back(s); break;
            case 4: { Message m; ok = c.message(it, m, 0) && IsIdent(m.name); if (ok) f.messages.push_back(std::move(m)); break; }
            case 5: { Enum e; ok = c.enumeration(it, e) && IsIdent(e.name); if (ok) f.enums.push_back(std::move(e)); break; }
            case 6: { Service e; ok = c.service(it, e) && IsIdent(e.name); if (ok) f.services.push_back(std::move(e)); break; }
            case 7: { Field e; ok = c.field(it, e) && IsIdent(e.name) && !e.extendee.empty(); if (ok) f.extensions.push_back(std::move(e)); break; }
            case 8: ok = P::raw(it, f.opts); if (!ok && !sure) { Reader q(it.p, it.n); Item x; sure = q.next(x) && q.next(x); } break;
            case 9: { Reader q(it.p, it.n); Item x; while (ok && !q.end()) ok = q.next(x) && x.no == 1 && x.wt == 2; f.sourceInfo = ok; break; }
            case 10: case 11: { auto& to = no == 10 ? f.publicDeps : f.weakDeps;
                if (wt) { Reader q(it.p, it.n); uint64_t k; while (ok && !q.end()) { ok = q.varint(k) && k < f.deps.size(); if (ok) to.push_back((int)k); } } else { ok = it.v < f.deps.size(); if (ok) to.push_back((int)it.v); } break; }
            case 12: ok = c.str(it, s) && (s == "proto2" || s == "proto3" || s == "editions"); if (ok) f.syntax = s; break;
            case 14: ok = P::i32(it, v) && ((v >= 998 && v <= 1100) || v == 9999); if (ok) f.edition = (int)v; break;
        }
        if (!ok) { c.unknown = unk; stop(sure || (decl && NamedStart(it.p, it.n)), (c.why.empty() ? std::string("wrong data") : c.why) + where); break; }
        last = no; R.used = r.at;
    }
    f.unknown = c.unknown;
    if (R.damaged) return R;
    const bool some = !f.messages.empty() || !f.enums.empty() || !f.services.empty() || !f.extensions.empty();
    // a name alone is a string, not a description; without the usual ending more has to be there
    R.started = named ? R.used > f.name.size() + 2 + (f.name.size() > 127) : some && (!f.package.empty() || !f.syntax.empty());
    return R;
}

// ---- what must hold in a file the compiler accepted ----------------------------------------------
namespace {
struct Checker {
    const File& f; std::string why; std::set<std::string> types; std::vector<std::string> refs;
    bool no(const std::string& w) { if (why.empty()) why = w; return false; }
    bool ref(const std::string& t, const std::string& of) { if (t.size() < 2 || t[0] != '.' || !IsDotted(t.substr(1))) return no("the type of " + of + " is not a type name"); refs.push_back(t.substr(1)); return true; }
    bool field(const Field& x, const std::string& in, bool ext, size_t oneofs) {
        const std::string n = in + "." + x.name;
        if (!IsIdent(x.name)) return no("a field of " + in + " has no proper name");
        if (x.number < 1 || x.number > (ext ? 0x7FFFFFFE : 0x1FFFFFFF)) return no(n + " has no valid number");
        if (x.type < 1 || x.type > 18 || x.label < 1 || x.label > 3) return no(n + " has no valid type");
        const bool named = x.type == Group || x.type == Msg || x.type == EnumT;
        if (named ? !ref(x.typeName, n) : !x.typeName.empty()) return no(n + " has a type name that does not fit its type");
        if (ext ? !ref(x.extendee, n) : !x.extendee.empty()) return no(n + " extends something it cannot");
        if (x.oneof < -1 || (x.oneof >= 0 && (size_t)x.oneof >= oneofs)) return no(n + " belongs to a oneof that is not there");
        if (x.oneof >= 0 && x.label != 1) return no(n + " is repeated inside a oneof");
        if (x.type == Group && f.syntax != "" && f.syntax != "proto2") return no(n + " is a group, which its syntax does not have");
        if (x.label == 2 && f.syntax != "" && f.syntax != "proto2") return no(n + " is required, which its syntax does not have");
        if (x.optional3 && !f.proto3()) return no(n + " is marked as a proto3 optional field in another syntax");
        if (x.hasDef && (x.label == 3 || x.type == Msg || x.type == Group || f.proto3())) return no(n + " has a default value it cannot have");
        if (x.hasDef && !defaultFits(x)) return no(n + " has a default value of another type");
        if (x.hasJson && x.json.find('\0') != std::string::npos) return no(n + " has no proper JSON name");
        return true; }
    static bool defaultFits(const Field& x) {
        const std::string& d = x.def; size_t i = !d.empty() && d[0] == '-';
        switch (x.type) {
            case String: return true; case Bytes: for (i = 0; i < d.size(); ++i) { if ((unsigned char)d[i] < 0x20 || d[i] == '"' || (d[i] == '\\' && ++i >= d.size())) return false; } return true;      // stored escaped
            case Bool: return d == "true" || d == "false"; case EnumT: return IsIdent(d);
            case Double: case Float: if (d == "inf" || d == "-inf" || d == "nan" || d == "-nan") return true; if (i >= d.size()) return false; for (; i < d.size(); ++i) if (!Digit(d[i]) && !strchr(".eE+-", d[i])) return false; return true; }
        if (i >= d.size()) return false; for (; i < d.size(); ++i) if (!Digit(d[i])) return false; return true; }
    bool add(const std::string& n, std::set<std::string>& s) { return s.insert(n).second ? true : no(n + " is declared twice"); }
    bool reserved(const std::vector<std::string>& v, const std::string& n) { if (f.editions()) for (auto& x : v) if (!IsIdent(x)) return no(n + " reserves something that is not a name"); return true; }
    bool enumeration(const Enum& e, const std::string& in, std::set<std::string>& names) {
        const std::string n = in + (in.empty() ? "" : ".") + e.name; if (!IsIdent(e.name)) return no("an enum has no proper name");
        if (!add(e.name, names)) return false; types.insert(n); if (e.values.empty()) return no(n + " has no values");
        for (auto& v : e.values) { if (!IsIdent(v.name)) return no("a value of " + n + " has no proper name"); if (!add(v.name, names)) return false; }      // values live beside their enum
        for (auto& r : e.reserved) if (r.end < r.start) return no(n + " reserves a range that ends before it starts");
        return reserved(e.reservedNames, n) && e.visibility >= 0 && e.visibility <= 2 ? true : no(n + " has an unknown visibility"); }
    bool message(const Message& m, const std::string& in, std::set<std::string>& names) {
        const std::string n = in + (in.empty() ? "" : ".") + m.name; if (!IsIdent(m.name)) return no("a message has no proper name");
        if (!add(m.name, names)) return false; types.insert(n); std::set<std::string> mine; std::set<int64_t> nums; std::vector<int> used(m.oneofs.size());
        for (auto& x : m.fields) { if (!field(x, n, false, m.oneofs.size()) || !add(x.name, mine)) return false; if (!nums.insert(x.number).second) return no(n + " uses the number " + std::to_string(x.number) + " twice"); if (x.oneof >= 0) ++used[(size_t)x.oneof]; }
        for (size_t i = 0; i < m.oneofs.size(); ++i) { if (!IsIdent(m.oneofs[i].name)) return no("a oneof of " + n + " has no proper name"); if (!used[i]) return no(n + "." + m.oneofs[i].name + " is a oneof without fields"); if (!add(m.oneofs[i].name, mine)) return false; }
        for (auto& x : m.fields) if (x.optional3 && (x.oneof < 0 || used[(size_t)x.oneof] != 1)) return no(n + "." + x.name + " is a proto3 optional field without its own oneof");
        for (auto& x : m.extensions) if (!field(x, n, true, 0) || !add(x.name, mine)) return false;
        for (auto* v : { &m.extRanges, &m.reserved }) for (auto& r : *v) if (r.start < 1 || r.end <= r.start) return no(n + " has an empty range of numbers");
        for (auto& x : m.nested) if (!message(x, n, mine)) return false;
        for (auto& x : m.enums) if (!enumeration(x, n, mine)) return false;
        if (m.mapEntry && (m.fields.size() != 2 || m.fields[0].number != 1 || m.fields[1].number != 2 || m.fields[0].name != "key" || m.fields[1].name != "value")) return no(n + " is marked as a map entry but is not one");
        return reserved(m.reservedNames, n) && m.visibility >= 0 && m.visibility <= 2 ? true : no(n + " has an unknown visibility"); }
    bool all() {
        std::set<std::string> top; if (f.editions() ? !f.edition : f.edition != 0) return no("the syntax and the edition do not agree");
        for (auto& m : f.messages) if (!message(m, f.package, top)) return false;
        for (auto& e : f.enums) if (!enumeration(e, f.package, top)) return false;
        for (auto& x : f.extensions) if (!field(x, f.package, true, 0) || !add(x.name, top)) return false;
        for (auto& s : f.services) { if (!IsIdent(s.name)) return no("a service has no proper name"); if (!add(s.name, top)) return false; std::set<std::string> ms;
            for (auto& m : s.methods) { if (!IsIdent(m.name)) return no("a method of " + s.name + " has no proper name"); if (!add(m.name, ms) || !ref(m.in, s.name + "." + m.name) || !ref(m.out, s.name + "." + m.name)) return false; } }
        if (f.deps.empty()) for (auto& r : refs) if (!types.count(r)) return no("it uses " + r + ", which it neither declares nor imports");
        return true; }
};
}
std::string Check(const File& f) { Checker c{ f }; return c.all() ? "" : c.why; }

} // namespace pbd
