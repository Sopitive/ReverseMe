// live/StructView.cpp -- see StructView.h.
#include "live/StructView.h"
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace livestruct {

using namespace types;

namespace {

constexpr uint32_t kMaxRead = 1u << 16;     // of one struct; fields past it are read one by one
constexpr uint32_t kElems = 32, kGapRows = 32, kRawRows = 16;
constexpr int kMaxDepth = 64;

std::string Hx(uint64_t v) { char b[24]; snprintf(b, sizeof b, "%llX", (unsigned long long)v); return b; }
std::string Bytes(const uint8_t* p, size_t n) { std::string s; char b[4]; for (size_t i = 0; i < n; ++i) { snprintf(b, sizeof b, "%02X", p[i]); s += b; } return s; }
bool Print(uint8_t c) { return c >= 0x20 && c < 0x7F; }
std::string Flt(double d) { char b[40]; snprintf(b, sizeof b, "%.7g", d); return b; }
std::string Int(const uint8_t* p, uint32_t n, bool sgn) {
    uint64_t v = 0; memcpy(&v, p, std::min<uint32_t>(n, 8));
    if (sgn && n < 8 && (v >> (8 * n - 1)) & 1) v |= ~0ull << (8 * n);
    char b[24]; if (sgn) snprintf(b, sizeof b, "%lld", (long long)v); else snprintf(b, sizeof b, "%llu", (unsigned long long)v); return b;
}

// Text at p: printable up to a 0 (or the end of an array). wide: UTF-16, ASCII part. "" = not text.
std::string Text(const uint8_t* p, size_t n, bool wide, bool needZero, size_t least) {
    std::string s; size_t w = wide ? 2 : 1, i = 0;
    for (; i + w <= n; i += w) { if (!p[i] && (!wide || !p[i + 1])) break; if (!Print(p[i]) || (wide && p[i + 1])) return ""; s += (char)p[i]; }
    if (i + w > n && needZero) s += "...";
    return s.size() < least ? "" : s;
}

bool IsChar(const UTy& t) { return !t.isPtr() && t.sid < 0 && (t.base == "char" || t.base == "wchar_t" || t.base == "char16_t"); }

class Viewer {
public:
    const UserTypes& u; const Open& open; const Reader& rd; const Describe& what; std::vector<Row>& out; bool full = false;

    void add(Row r) { if (out.size() < kMaxRows) out.push_back(std::move(r)); else full = true; }
    uint64_t shown(const std::string& path, uint64_t dflt) const { auto it = open.find(path); return it == open.end() || !it->second ? dflt : it->second; }
    bool isOpen(const std::string& path) const { return open.count(path) != 0; }
    void more(const std::string& path, int depth, uint64_t left, const std::string& of) {
        Row r; r.kind = Row::Note; r.path = path; r.depth = depth; r.more = left; r.value = std::to_string(left) + " more " + of; add(r);
    }

    // Bytes of one struct (or what part of it reads).
    struct Mem { uint64_t at = 0; std::vector<uint8_t> b; };
    bool get(const Mem& m, uint64_t a, uint8_t* d, uint32_t n) const {
        if (!n) return true;
        if (a >= m.at && a - m.at + n <= m.b.size()) { memcpy(d, &m.b[a - m.at], n); return true; }
        return rd(a, d, n) == n;
    }
    Mem load(uint64_t a, uint64_t n) const { Mem m; m.at = a; m.b.resize((size_t)std::min<uint64_t>(n, kMaxRead)); m.b.resize(std::min(rd(a, m.b.data(), m.b.size()), m.b.size())); return m; }

    void pointer(Row& r, const uint8_t* p, const UTy* to) {
        memcpy(&r.ptr, p, 8);
        if (!r.ptr) { r.value = "0"; return; }
        r.leads = what(r.ptr); r.value = Hx(r.ptr);
        if (r.leads.empty()) { r.leads = "not readable"; return; }
        r.expandable = true;
        uint8_t b[64]; size_t n = rd(r.ptr, b, sizeof b); n = std::min(n, sizeof b);
        const bool known = to && IsChar(*to);
        // shown as text: what the type says is text, and for raw rows and void * what looks like it
        std::string t = known ? Text(b, n, to->bsize == 2, true, 0) : !to || to->base == "void" ? Text(b, n, false, true, 4) : "";
        if (t.empty() && !to) t = Text(b, n, true, true, 4);
        if (!t.empty()) r.leads += "  \"" + t + "\"";
    }

    void raw(const Mem& m, uint64_t a, uint32_t off, uint32_t n, int depth, const std::string& path, const std::string& owner) {
        Row r; r.kind = Row::Raw; r.addr = a; r.off = off; r.size = n; r.depth = depth; r.path = path; r.owner = owner; r.name = "+" + Hx(off);
        uint8_t b[8] = {}; r.readable = get(m, a, b, n);
        if (r.readable) {
            r.hex = Bytes(b, n);
            r.i64 = Int(b, n, true); r.value = r.i64;
            for (uint32_t i = 0; i < n; ++i) r.text += Print(b[i]) ? (char)b[i] : '.';
            auto f32 = [&](uint32_t o) { float f; memcpy(&f, b + o, 4); double x = std::fabs((double)f); return f == 0 || (std::isfinite(f) && x >= 1e-6 && x < 1e9) ? Flt(f) : std::string("-"); };
            if (n >= 4) r.f32a = f32(0);
            if (n == 8) {
                r.f32b = f32(4);
                double d; memcpy(&d, b, 8); double x = std::fabs(d); r.f64 = d == 0 || (std::isfinite(d) && x >= 1e-6 && x < 1e12) ? Flt(d) : "-";
                uint64_t v; memcpy(&v, b, 8);
                if (v >= 0x10000 && !what(v).empty()) pointer(r, b, nullptr);
                r.value = r.i64;
            }
        } else r.value = "??";
        r.open = r.expandable && isOpen(r.path);
        uint64_t to = r.ptr; bool go = r.open; add(r);
        if (go) rawBlock(to, path, depth + 1, shown(path, kRawRows));
    }
    void rawBlock(uint64_t a, const std::string& path, int depth, uint64_t rows) {
        if (depth > kMaxDepth) return;
        rows = std::min<uint64_t>(rows, kMaxRows);
        Mem m = load(a, rows * 8);
        for (uint64_t i = 0; i < rows && !full; ++i) raw(m, a + i * 8, (uint32_t)(i * 8), 8, depth, path + "/r" + Hx(i * 8), "");
    }

    void gap(const Mem& m, uint64_t base, uint32_t lo, uint32_t hi, int depth, const std::string& path, const std::string& owner) {
        std::string key = path + "g" + Hx(lo); uint64_t rows = shown(key, kGapRows), n = 0;
        for (uint32_t o = lo; o < hi && !full;) {
            uint32_t k = std::min<uint32_t>(hi - o, 8 - (o & 7));
            if (n++ == rows) { more(key, depth, ((uint64_t)hi - o + 7) / 8, "rows with no type"); return; }
            raw(m, base + o, o, k, depth, path + "r" + Hx(o), owner); o += k;
        }
    }

    void structure(const Mem& m, int sid, uint64_t base, int depth, const std::string& path, const std::string& owner) {
        const UStruct& S = u.structs[(size_t)sid];
        if (depth > kMaxDepth) return;
        if (!S.defined || !S.size) { Row r; r.kind = Row::Note; r.path = path + "!"; r.depth = depth; r.value = S.name + " has no fields yet: only its name is known"; add(r); return; }
        std::vector<size_t> ix(S.m.size()); for (size_t i = 0; i < ix.size(); ++i) ix[i] = i;
        std::stable_sort(ix.begin(), ix.end(), [&](size_t a, size_t b) { return S.m[a].off < S.m[b].off; });
        uint32_t at = 0; int nth = 0; uint32_t prev = ~0u;
        for (size_t i : ix) {
            const UMember& f = S.m[i];
            if (full) return;
            if (!S.isUnion && f.off > at) gap(m, base, at, std::min(f.off, S.size), depth, path, owner);
            nth = f.off == prev ? nth + 1 : 0; prev = f.off;
            member(m, f, base + f.off, depth, path + Hx(f.off) + (nth ? "#" + std::to_string(nth) : ""), owner, nth);
            at = std::max<uint64_t>(at, std::min<uint64_t>((uint64_t)f.off + f.total(), ~0u));
        }
        if (at < S.size) { if (!S.isUnion || S.m.empty()) gap(m, base, at, S.size, depth, path, owner); }
    }

    void member(const Mem& m, const UMember& f, uint64_t a, int depth, const std::string& path, const std::string& owner, int nth) {
        const std::string inner = owner + "@" + Hx(f.off) + "#" + std::to_string(nth);
        if (f.anon >= 0) { structure(m, f.anon, a, depth, path + "/", inner); return; }   // reached without a name: its fields stand here
        Row r; r.path = path; r.depth = depth; r.addr = a; r.off = f.off; r.size = f.total(); r.name = f.name; r.owner = owner; r.nth = nth;
        element(m, f.ty, f.dims, f.elemSize, a, std::move(r), inner);
    }

    // One value: a whole array (dims left), a struct, a pointer or a scalar.
    void element(const Mem& m, const UTy& t, std::vector<uint32_t> dims, uint32_t es, uint64_t a, Row r, const std::string& inner) {
        const bool anon = t.isStructVal() && u.structs[(size_t)t.sid].anon;
        r.type = anon ? (u.structs[(size_t)t.sid].isUnion ? "union" : "struct") : u.spell(t);
        for (auto d : dims) r.type += "[" + std::to_string(d) + "]";
        if (!dims.empty()) {
            uint64_t n = dims[0], one = es; for (size_t i = 1; i < dims.size(); ++i) one *= dims[i];
            if (dims.size() == 1 && IsChar(t)) {
                std::vector<uint8_t> b(std::min<size_t>(n * es, 256)); r.readable = get(m, a, b.data(), (uint32_t)b.size());
                if (r.readable) { r.hex = Bytes(b.data(), std::min<size_t>(b.size(), 16)); std::string s; for (size_t i = 0; i + es <= b.size() && (b[i] || (es == 2 && b[i + 1])); i += es) s += Print(b[i]) && (es == 1 || !b[i + 1]) ? (char)b[i] : '.'; r.value = "\"" + s + "\""; }
                else r.value = "??";
            } else { r.value = std::to_string(n) + " elements"; uint8_t b[16]; uint32_t k = (uint32_t)std::min<uint64_t>(r.size, 16); r.readable = k && get(m, a, b, k); if (r.readable) r.hex = Bytes(b, k); }
            r.expandable = n && one; r.open = r.expandable && isOpen(r.path);
            add(r); if (!r.open) return;
            uint64_t show = std::min<uint64_t>(n, shown(r.path, kElems));
            std::vector<uint32_t> rest(dims.begin() + 1, dims.end());
            for (uint64_t i = 0; i < show && !full; ++i) {
                Row e; e.depth = r.depth + 1; e.name = "[" + std::to_string(i) + "]"; e.path = r.path + "/" + e.name; e.addr = a + i * one; e.off = (uint32_t)(i * one); e.size = (uint32_t)one;
                element(m, t, rest, es, e.addr, std::move(e), inner);
            }
            if (show < n) more(r.path, r.depth + 1, n - show, "elements");
            return;
        }
        if (t.isStructVal()) {
            uint8_t b[16]; uint32_t k = std::min<uint32_t>(r.size, 16); r.readable = !k || get(m, a, b, k); if (r.readable) r.hex = Bytes(b, k); else r.value = "??";
            r.expandable = true; r.open = isOpen(r.path); add(r);
            if (r.open) structure(m, t.sid, a, r.depth + 1, r.path + "/", anon ? inner : u.structs[(size_t)t.sid].name);
            return;
        }
        uint8_t b[16] = {}; const uint32_t n = u.sizeOf(t);
        r.readable = n && n <= 16 && get(m, a, b, n);
        if (!r.readable) { r.value = "??"; add(r); return; }
        r.hex = Bytes(b, n);
        if (t.isPtr()) {
            UTy to = t; if (t.fnptr) { to = UTy{}; to.base = "void"; } else --to.ptr;
            pointer(r, b, &to); r.open = r.expandable && isOpen(r.path);
            uint64_t p = r.ptr; bool go = r.open; r.scan = "8bytes"; add(r);
            if (!go || r.depth + 1 > kMaxDepth) return;
            if (to.isStructVal()) { const UStruct& S = u.structs[(size_t)to.sid]; structure(load(p, S.size), to.sid, p, r.depth + 1, r.path + "/", S.name); }
            else if (!to.isPtr() && to.base == "void") rawBlock(p, r.path, r.depth + 1, shown(r.path, kRawRows));
            else { Row e; e.depth = r.depth + 1; e.name = "*"; e.path = r.path + "/*"; e.addr = p; e.size = u.sizeOf(to); element(load(p, e.size), to, {}, e.size, p, std::move(e), ""); }
            return;
        }
        if (t.bfloat) { double d; if (n == 4) { float f; memcpy(&f, b, 4); d = f; } else memcpy(&d, b, 8); r.value = Flt(d); r.scan = n == 4 ? "float" : "double"; }
        else {
            r.value = Int(b, n, t.bsigned); r.scan = n == 1 ? "byte" : n == 2 ? "2bytes" : n == 4 ? "4bytes" : n == 8 ? "8bytes" : "";
            if (IsChar(t) && Print(b[0]) && (n == 1 || !b[1])) r.value += std::string("  '") + (char)b[0] + "'";
            int64_t v = strtoll(r.value.c_str(), nullptr, 10);
            if (auto* en = u.enumerator(t.base, v)) r.value += "  " + *en;
            else if (!t.bsigned && n < 8) { int64_t sx = (int64_t)((uint64_t)v << (64 - 8 * n)) >> (64 - 8 * n); if (sx != v) if (auto* e2 = u.enumerator(t.base, sx)) r.value += "  " + *e2; }
        }
        add(r);
    }
};

// ---- edits -------------------------------------------------------------------------------------------------------
bool Ident(const std::string& s) {
    if (s.empty() || s.size() > 200 || isdigit((unsigned char)s[0])) return false;
    for (unsigned char c : s) if (!(c < 0x80 && (isalnum(c) || c == '_'))) return false;
    return true;
}
bool PadName(const std::string& n) { for (auto p : { "_pad", "__pad", "pad_", "padding" }) if (n.rfind(p, 0) == 0) return true; return false; }   // a header import drops these (UserParse3.cpp)

int At(const UStruct& S, uint32_t off, int nth) {   // the nth member at that offset, in the order the view shows
    for (size_t i = 0; i < S.m.size(); ++i) if (S.m[i].off == off && nth-- == 0) return (int)i;
    return -1;
}
// "s_node", "s_node@10#0" (the unnamed struct or union at +10), nested.
int Owner(const UserTypes& u, const std::string& path) {
    size_t a = path.find('@'); int sid = u.find(path.substr(0, a));
    while (sid >= 0 && a != std::string::npos) {
        char* e = nullptr; uint32_t off = (uint32_t)strtoul(path.c_str() + a + 1, &e, 16); if (*e != '#') return -1;
        int i = At(u.structs[(size_t)sid], off, (int)strtol(e + 1, &e, 10)); if (i < 0) return -1;
        const UMember& m = u.structs[(size_t)sid].m[(size_t)i];
        sid = m.anon >= 0 ? m.anon : m.ty.isStructVal() && u.structs[(size_t)m.ty.sid].anon ? m.ty.sid : -1;
        a = path.find('@', a + 1);
    }
    return sid;
}
bool Holds(const UserTypes& u, int outer, int inner, int depth = 0) {   // outer is inner, or has one by value
    if (outer == inner) return true;
    if (outer < 0 || depth > 200) return depth > 200;
    for (auto& m : u.structs[(size_t)outer].m) if ((m.anon >= 0 || m.ty.isStructVal()) && Holds(u, m.anon >= 0 ? m.anon : m.ty.sid, inner, depth + 1)) return true;
    return false;
}
void Names(const UserTypes& u, int sid, std::vector<std::string>& out, int depth = 0) {   // the names reachable without a path (through unnamed members)
    if (depth > 50) return;
    for (auto& m : u.structs[(size_t)sid].m) if (m.anon >= 0) Names(u, m.anon, out, depth + 1); else out.push_back(m.name);
}
std::string Spell(const UserTypes& u, const UMember& m) { std::string s = u.spell(m.ty); for (auto d : m.dims) s += "[" + std::to_string(d) + "]"; return s; }

// "float", "s_node *", "uint32_t[4]", "char[2][8]"
bool ParseTy(const UserTypes& u, const std::string& text0, UTy& ty, std::vector<uint32_t>& dims, uint64_t& total, std::string& err) {
    std::string text = text0; dims.clear(); uint64_t n = 1;
    auto trim = [](std::string& s) { while (!s.empty() && isspace((unsigned char)s.back())) s.pop_back(); };
    trim(text);
    while (!text.empty() && text.back() == ']') {
        size_t o = text.rfind('['); char* e = nullptr;
        uint64_t d = o == std::string::npos ? 0 : strtoull(text.c_str() + o + 1, &e, 0);
        if (!d || d > 0xFFFFFFFFull || e != text.c_str() + text.size() - 1 || text[o + 1] == '-') { err = "'" + text0 + "': write an array as uint32_t[4], with a number from 1 up"; return false; }
        dims.insert(dims.begin(), (uint32_t)d); n *= d; if (n > 0xFFFFFFFFull || dims.size() > 2) { err = "'" + text0 + "': at most two dimensions and 4 GB"; return false; }
        text.resize(o); trim(text);
    }
    if (!u.parseType(text, ty, err)) {
        if (err.find("unknown type") == 0) err += ". Use a known type (int32_t, float, uint8_t[16], void *, ...) or create the type first";
        return false;
    }
    if (ty.isStructVal() && (!u.structs[(size_t)ty.sid].defined || !u.structs[(size_t)ty.sid].size)) { err = ty.base + " has no size yet: use a pointer (" + ty.base + " *), or give it a size first"; return false; }
    total = n * u.sizeOf(ty);
    return true;
}

// The header's own layout checks travel with the types and are checked again on the next import: the ones an edit makes
// untrue go with it. Only asserts on this struct's own members are looked at.
size_t DropAsserts(UserTypes& u, int sid, const std::vector<std::string>& gone) {
    size_t n = u.asserts.size();
    u.asserts.erase(std::remove_if(u.asserts.begin(), u.asserts.end(), [&](const UAssert& a) {
        if (u.find(a.type) != sid) return false;
        if (!a.offsetOf) return a.value != u.structs[(size_t)sid].size;
        std::string top = a.field.substr(0, a.field.find_first_of(".["));
        return std::find(gone.begin(), gone.end(), top) != gone.end();
    }), u.asserts.end());
    return n - u.asserts.size();
}

} // namespace

bool View(const UserTypes& u, const std::string& type, uint64_t addr, const Open& open, size_t rawRows, const Reader& rd, const Describe& what, std::vector<Row>& out, std::string& err) {
    out.clear();
    Viewer v{ u, open, rd, what, out };
    size_t a = type.find_first_not_of(" \t");
    if (a == std::string::npos) v.rawBlock(addr, "", 0, rawRows ? rawRows : 64);
    else {
        UTy t; std::vector<uint32_t> dims; uint64_t total = 0;
        if (!ParseTy(u, type, t, dims, total, err)) return false;
        if (t.isStructVal() && dims.empty()) v.structure(v.load(addr, total), t.sid, addr, 0, "", u.structs[(size_t)t.sid].name);
        else { Row r; r.path = "0"; r.addr = addr; r.size = (uint32_t)std::min<uint64_t>(total, 0xFFFFFFFFull); v.element(v.load(addr, total), t, dims, u.sizeOf(t), addr, r, ""); }
    }
    if (v.full) { Row r; r.kind = Row::Note; r.path = "!"; r.value = "only the first " + std::to_string(kMaxRows) + " rows are shown: close some of them"; out.push_back(r); }
    return true;
}

bool Apply(UserTypes& u, const Edit& e, std::string& note, std::string& err) {
    note.clear();
    if (e.op == "new") {
        if (!Ident(e.owner)) { err = "'" + e.owner + "' cannot be a type's name: letters, digits and _ only, not starting with a digit"; return false; }
        UTy t; std::string x;
        if (u.parseType(e.owner, t, x) || u.typedefs.count(e.owner)) { err = e.owner + " exists already: choose it in the type box, or take another name"; return false; }
        if (!e.size || e.size > 0x10000000) { err = "a new type needs a size from 1 to 0x10000000 bytes (it can be changed later)"; return false; }
        UStruct S; S.name = e.owner; S.size = (uint32_t)e.size; S.defined = true;
        u.byName[S.name] = (int)u.structs.size(); u.structs.push_back(S);
        return true;
    }
    const int sid = Owner(u, e.owner);
    if (sid < 0) { err = "there is no type " + e.owner + " any more: choose the type again"; return false; }
    UStruct& S = u.structs[(size_t)sid];
    if (e.op == "resize") {
        if (S.anon) { err = "an unnamed part gets its size from the type around it: edit it in the app's type editor"; return false; }
        uint64_t end = 0; std::string last; for (auto& m : S.m) if ((uint64_t)m.off + m.total() > end) { end = (uint64_t)m.off + m.total(); last = m.name; }
        if (!e.size || e.size > 0x10000000) { err = "the size has to be from 1 to 0x10000000 bytes"; return false; }
        if (e.size < end) { err = "the fields need 0x" + Hx(end) + " bytes (" + last + " ends there): delete it first, or use a larger size"; return false; }
        if (e.size != S.size) for (size_t i = 0; i < u.structs.size(); ++i) for (auto& m : u.structs[i].m)
            if (m.anon < 0 && m.ty.isStructVal() && m.ty.sid == sid) { err = u.structs[i].name + "." + m.name + " holds a " + S.name + " by value and would move: change that field first"; return false; }
        S.size = (uint32_t)e.size; S.defined = true;
        if (size_t n = DropAsserts(u, sid, {})) note = std::to_string(n) + " size check(s) of the imported header no longer hold and were removed";
        return true;
    }
    int i = At(S, e.off, e.nth);
    if (e.check && ((i < 0) != (e.wasName.empty() && e.wasType.empty()) || (i >= 0 && S.m[(size_t)i].anon < 0 && (S.m[(size_t)i].name != e.wasName || (!e.wasType.empty() && Spell(u, S.m[(size_t)i]) != e.wasType))))) {
        err = "the types were changed somewhere else meanwhile: look at the field again, then repeat the change"; return false;
    }
    if (i >= 0 && S.m[(size_t)i].anon >= 0) { err = "an unnamed struct or union starts here: edit its fields, or use the app's type editor"; return false; }
    std::vector<std::string> gone;
    auto dropped = [&] { size_t n = DropAsserts(u, sid, gone); if (n) note += (note.empty() ? "" : "; ") + std::to_string(n) + " offset check(s) of the imported header went with the field"; };
    if (e.op == "delete") {
        if (i < 0) { err = "there is no field at +" + Hx(e.off); return false; }
        gone.push_back(S.m[(size_t)i].name);
        if (S.m[(size_t)i].off == 0 && S.m[(size_t)i].name == "base") S.base.clear();
        S.m.erase(S.m.begin() + i); dropped();
        return true;
    }
    if (e.op != "set") { err = "unknown edit '" + e.op + "'"; return false; }
    UMember m; if (i >= 0) m = S.m[(size_t)i]; else { m.off = e.off; m.name = "field_" + Hx(e.off); }
    if (i < 0 && e.type.empty()) {
        if (e.name.empty()) { err = "choose a type for the field at +" + Hx(e.off); return false; }
        m.ty = UTy{}; std::string x; const char* t = e.off % 8 == 0 && e.off + 8ull <= S.size ? "uint64_t" : e.off % 4 == 0 && e.off + 4ull <= S.size ? "uint32_t" : "uint8_t";
        if (!u.parseType(t, m.ty, x)) { err = x; return false; }
        m.elemSize = u.sizeOf(m.ty);
    }
    if (!e.name.empty() && e.name != m.name) m.name = e.name;
    if (i < 0 || !e.name.empty()) {
        if (!Ident(m.name)) { err = "'" + m.name + "' cannot be a field's name: letters, digits and _ only, not starting with a digit"; return false; }
        if (PadName(m.name)) { err = "names starting with pad mean unused bytes and would be lost in a header: use another name"; return false; }
        std::vector<std::string> names; Names(u, sid, names);
        size_t same = (size_t)std::count(names.begin(), names.end(), m.name);
        if (same > (i >= 0 && S.m[(size_t)i].name == m.name ? 1u : 0u)) { err = S.name + " already has a field " + m.name + ": take another name"; return false; }
    }
    if (!e.type.empty()) {
        uint64_t total = 0;
        if (!ParseTy(u, e.type, m.ty, m.dims, total, err)) return false;
        if (m.ty.isStructVal() && Holds(u, m.ty.sid, sid)) { err = m.ty.base + " would contain itself: use a pointer (" + m.ty.base + " *)"; return false; }
        m.elemSize = u.sizeOf(m.ty);
        if (m.off + total > S.size) { err = e.type + " needs 0x" + Hx(total) + " bytes, " + (S.size > m.off ? "0x" + Hx(S.size - m.off) + " are left" : "none are left") + " in " + S.name + ": make the type larger first"; return false; }
        if (i >= 0 && m.name == "base" && m.off == 0 && !S.base.empty()) S.base.clear();
    }
    if (m.off + (uint64_t)m.total() > S.size) { err = "+" + Hx(m.off) + " is outside " + S.name; return false; }
    if (!S.isUnion) {
        std::string over; std::vector<size_t> ix;
        for (size_t k = 0; k < S.m.size(); ++k) {
            auto& o = S.m[k]; if ((int)k == i || o.off >= (uint64_t)m.off + m.total() || m.off >= (uint64_t)o.off + o.total()) continue;
            if (i >= 0) { auto& w = S.m[(size_t)i]; if (o.off < (uint64_t)w.off + w.total() && w.off < (uint64_t)o.off + o.total()) continue; }   // overlapped before already
            ix.push_back(k); over += (over.empty() ? "" : ", ") + (o.anon >= 0 ? "an unnamed part" : o.name) + " (+" + Hx(o.off) + ")";
        }
        if (!ix.empty() && !e.replace) { err = "the field would cover " + over + ": take a smaller type, or allow replacing them"; return false; }
        for (size_t k = ix.size(); k-- > 0;) { if (S.m[ix[k]].anon < 0) gone.push_back(S.m[ix[k]].name); S.m.erase(S.m.begin() + (std::ptrdiff_t)ix[k]); if (i > (int)ix[k]) --i; }
        if (!ix.empty()) note = "replaced " + over;
    }
    if (i >= 0) {
        if (S.m[(size_t)i].name != m.name) for (auto& a : u.asserts) if (a.offsetOf && u.find(a.type) == sid && a.field == S.m[(size_t)i].name) a.field = m.name;
        if (S.m[(size_t)i].name == "base" && m.off == 0 && m.name != "base") S.base.clear();
        S.m[(size_t)i] = m;
    } else {
        auto at = std::find_if(S.m.begin(), S.m.end(), [&](const UMember& o) { return o.off > m.off; });
        S.m.insert(at, m);
    }
    dropped();
    return true;
}

} // namespace livestruct
