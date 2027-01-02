// dwarf/DwModel2.cpp -- contents of structs, functions, variables, and address -> source (see DwModel.h).
#include "dwarf/DwModel.h"
#include "rust_demangle.h"
#include <algorithm>

namespace rmdwarf {

bool Model::type(Ref r, TypeInfo& t) {
    t = TypeInfo{}; Die e; Unit* u; if (!d.dieAt(r, e, u)) return false;
    t.tag = e.tag; t.declared = e.flag(A_declaration) || e.get(A_signature); t.name = nameOf(r);
    if (const Attr* a = e.get(A_byte_size); a && Dwarf::isConst(*a)) { t.size = a->u; t.sized = true; }
    t.enumClass = e.flag(A_enum_class);
    if (e.tag == T_enum) {
        if (const Attr* a = e.get(A_type)) { t.under = d.ref(*u, *a); if (!t.sized) t.size = sizeOf(t.under); }
        d.children(*u, e, [&](Die& v) { if (v.tag == T_enumerator) { const Attr *n = v.get(A_name), *c = v.get(A_const_value); if (c) t.values.push_back({ n ? d.str(*u, *n) : "", (int64_t)c->u }); } return true; });
        return true;
    }
    if (e.tag != T_struct && e.tag != T_class && e.tag != T_union && e.tag != T_interface) return false;
    members(*u, e, t, "", 0); return true;
}

void Model::members(Unit& u, const Die& e, TypeInfo& t, const std::string& when, int depth) {
    if (depth > 8) return;
    const bool be = d.file->be;
    d.children(u, e, [&](Die& m) {
        if (m.tag == T_variantpart) {                                        // Rust enum: a discriminant and one payload per value
            if (const Attr* a = m.get(A_discr)) { Die x; Unit* xu; if (d.dieAt(d.ref(u, *a), x, xu) && x.tag == T_member) { MemberInfo i; i.name = "__discriminant"; if (const Attr* y = x.get(A_type)) i.type = d.ref(*xu, *y); if (const Attr* y = x.get(A_member_loc); y && Dwarf::isConst(*y)) i.off = (int64_t)y->u; i.size = sizeOf(i.type); t.members.push_back(i); } }
            d.children(u, m, [&](Die& v) { if (v.tag == T_variant) { const Attr* k = v.get(A_discr_value); members(u, v, t, k ? std::to_string((int64_t)k->u) : "any other value", depth + 1); } return true; });
            return true;
        }
        if (m.tag == T_subprogram) {
            const Attr* v = m.get(A_vtable_loc); if (!m.get(A_virtuality) || !m.get(A_virtuality)->u || !v) return true;
            int64_t slot = -1; if (Dwarf::isConst(*v)) slot = (int64_t)v->u; else if (Dwarf::isBlock(*v)) { Cur c = d.block(u, *v); const uint8_t op = c.u8(); if (op == 0x10) slot = (int64_t)c.uleb(); else if (op >= 0x30 && op < 0x50) slot = op - 0x30; else if (op == 0x08) slot = c.u8(); if (c.bad) slot = -1; }
            if (slot >= 0 && slot < 1 << 20) { const Attr* n = m.get(A_name); t.methods.push_back({ n ? d.str(u, *n) : "", slot * u.addr, MakeRef(u.space, m.off) }); }
            return true;
        }
        if (m.tag != T_member && m.tag != T_inherit) return true;
        if (m.flag(A_external) || m.flag(A_declaration)) return true;        // static
        MemberInfo i; i.base = m.tag == T_inherit; i.when = when;
        if (const Attr* a = m.get(A_name)) i.name = d.str(u, *a);
        if (const Attr* a = m.get(A_type)) i.type = d.ref(u, *a);
        i.size = sizeOf(i.type);
        if (const Attr* a = m.get(A_member_loc)) {
            if (Dwarf::isConst(*a)) i.off = (int64_t)a->u;
            else if (Dwarf::isBlock(*a)) { Cur c = d.block(u, *a); const uint8_t op = c.u8(); if (op == 0x23 || op == 0x10) i.off = (int64_t)c.uleb(); else if (op == 0x11) i.off = c.sleb(); else if (op >= 0x30 && op < 0x50) i.off = op - 0x30; else i.dynamic = true; if (c.bad || c.p != c.e) i.dynamic = true; }
            else i.dynamic = true;
        }
        if (i.base && m.get(A_virtuality) && m.get(A_virtuality)->u && m.get(A_member_loc) && !Dwarf::isConst(*m.get(A_member_loc))) i.dynamic = true;
        if (const Attr* b = m.get(A_bit_size); b && Dwarf::isConst(*b)) {
            i.bit = true; i.bitSize = (int)std::min<uint64_t>(b->u, 1 << 20); const Attr* own = m.get(A_byte_size); const int64_t unit = own && own->u ? (int64_t)own->u : i.size ? (int64_t)i.size : 1; int64_t at = i.off * 8;
            if (const Attr* x = m.get(A_data_bit_offset)) at += (int64_t)x->u;                       // from the start of the struct
            else if (const Attr* y = m.get(A_bit_offset)) at += be ? (int64_t)y->u : unit * 8 - (int64_t)y->u - i.bitSize;     // DWARF 2, 3: from the top bit of the unit
            const int64_t w = (i.size && i.size <= 8 ? (int64_t)i.size : 1) * 8; i.off = at >= 0 ? at / w * (w / 8) : 0; i.bitOff = (int)(at - i.off * 8);
        }
        Die x; Unit* xu; if (!i.size && d.dieAt(strip(i.type), x, xu) && x.tag == T_array) i.flexible = true;
        t.members.push_back(i); return t.members.size() < 1u << 20;
    });
}

// ---- places ------------------------------------------------------------------------------------------------------------
std::string Model::regName(int r) const {
    static const char* const x64[] = { "rax", "rdx", "rcx", "rbx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip" };
    static const char* const x86[] = { "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "eip" };
    const DwFile& f = *d.prog; const bool i386 = (f.kind == DwFile::Elf && f.machine == 3) || (f.kind == DwFile::Pe && f.machine == 0x14C) || (f.kind == DwFile::MachO && f.machine == 7);
    if (f.isX64()) { if (r >= 0 && r < 17) return x64[r]; if (r >= 17 && r < 33) return "xmm" + std::to_string(r - 17); }
    else if (i386 && r >= 0 && r < 9) return x86[r];
    else if (f.isArm64()) { if (r >= 0 && r < 31) return "x" + std::to_string(r); if (r == 31) return "sp"; if (r >= 64 && r < 96) return "v" + std::to_string(r - 64); }
    return "register " + std::to_string(r);
}
static std::string Off(int64_t v) { char b[32]; snprintf(b, sizeof b, "%s0x%llX", v < 0 ? "-" : "+", (unsigned long long)(v < 0 ? 0 - (uint64_t)v : (uint64_t)v)); return b; }

Place Model::expr(Unit& u, Cur c, const Place* fb) {
    Place p; if (c.p >= c.e) return p;                                       // (empty: optimized out)
    const uint8_t op = c.u8(); auto end = [&] { return !c.bad && c.p == c.e; };
    auto other = [&](const char* s) { p.k = Place::Other; p.text = s; return p; };
    if (op == 0x03) { p.addr = c.un(u.addr); p.k = Place::Addr; }
    else if (op == 0xA1 || op == 0xFB) { if (d.addrIndex(u, c.uleb(), p.addr)) p.k = Place::Addr; else return other("unknown"); }
    else if (op >= 0x50 && op < 0x70) { p.k = Place::Reg; p.reg = op - 0x50; } else if (op == 0x90) { p.k = Place::Reg; p.reg = (int)std::min<uint64_t>(c.uleb(), 4096); }
    else if ((op >= 0x70 && op < 0x90) || op == 0x92) { p.k = Place::Base; p.reg = op == 0x92 ? (int)std::min<uint64_t>(c.uleb(), 4096) : op - 0x70; p.off = c.sleb(); }
    else if (op == 0x9C) p.k = Place::Cfa;
    else if (op == 0x91) { const int64_t o = c.sleb(); if (!fb || fb->k == Place::None || fb->k == Place::Other) return other("on the stack"); p = *fb; if (p.k == Place::Reg) { p.k = Place::Base; p.off = 0; } p.off = (int64_t)((uint64_t)p.off + (uint64_t)o); p.text.clear(); }
    else if (op == 0xA3 || op == 0xF3) return other("its value at the start of the function");
    else {                                                                   // constants, TLS, computed values
        uint64_t v = 0; bool num = true; switch (op) { case 0x08: v = c.u8(); break; case 0x0A: v = c.u16(); break; case 0x0C: v = c.u32(); break; case 0x0E: v = c.u64(); break; case 0x10: v = c.uleb(); break; case 0x09: case 0x0B: case 0x0D: c.un(op == 9 ? 1 : op == 0xB ? 2 : 4); break; case 0x11: c.sleb(); break; case 0xA2: case 0xFC: d.addrIndex(u, c.uleb(), v); break; default: num = op >= 0x30 && op < 0x50; v = op - 0x30; }
        if (num && c.p < c.e && !c.bad) { const uint8_t n = c.u8(); if (n == 0xE0 || n == 0x9B) { p.k = Place::Tls; p.addr = v; p.text = "thread-local"; return p; } if (n == 0x9F) { p.k = Place::Const; p.text = "a constant"; return p; } }
        return other("computed");
    }
    if (!end()) {
        Cur n = c; const uint8_t x = n.u8(); if (p.k == Place::Addr && (x == 0xE0 || x == 0x9B)) { p.k = Place::Tls; p.text = "thread-local"; return p; }
        if (p.k == Place::Addr && x == 0x23) { p.addr += n.uleb(); if (!n.bad && n.p == n.e) return p; }
        return other(x == 0x93 ? "in pieces" : "computed");
    }
    if (p.k == Place::Reg) p.text = regName(p.reg); else if (p.k == Place::Base) p.text = "[" + regName(p.reg) + Off(p.off) + "]"; else if (p.k == Place::Cfa) p.text = "[CFA" + Off(p.off) + "]";
    return p;
}

Place Model::place(Unit& u, const Attr& a, uint64_t at, const Place* fb) {
    if (Dwarf::isBlock(a)) return expr(u, d.block(u, a), fb);
    Place first, here; size_t n = 0; bool got = false;
    d.locations(u, a, [&](uint64_t lo, uint64_t hi, Cur c) { Place p = expr(u, c, fb); if (!n++) first = p; if (at >= lo && at < hi && !got) { here = p; got = true; } return n < 4096; });
    if (!n) return {};
    Place p = got ? here : first; p.always = false; if (!got) { p.k = Place::Other; p.text = "later: " + p.text; } else if (!p.text.empty()) p.text += " at the start"; return p;
}

bool Model::declaration(Ref r, FuncInfo& f) {
    f = FuncInfo{}; Die e; Unit* u; if (!d.dieAt(r, e, u)) return false;
    Unit* ou; Attr a; f.die = r; f.name = fnName(*u, e); if (via(*u, e, A_type, ou, a)) f.ret = d.ref(*ou, a);
    d.children(*u, e, [&](Die& p) { if (p.tag == T_variadic) f.variadic = true; if (p.tag == T_param) { VarInfo v; v.param = true; if (const Attr* n = p.get(A_name)) v.name = d.str(*u, *n); if (const Attr* t = p.get(A_type)) v.type = d.ref(*u, *t); f.params.push_back(v); } return true; });
    return true;
}

// ---- functions and variables -------------------------------------------------------------------------------------------
std::string Model::fnName(Unit& u, const Die& e) {
    Unit* ou; Attr a; std::string n = plain(u, e);
    if (via(u, e, A_linkage, ou, a) || via(u, e, A_mips_linkage, ou, a)) { const std::string l = d.str(*ou, a); std::string r; if (u.rust() && rustdemangle::rustDemangle(l, r) && !r.empty()) return r; if (n.empty()) return l; }
    return n;
}

bool Model::function(Unit& u, Die& e, FuncInfo& f, bool withLocals) {
    f = FuncInfo{}; if (!d.ranges(u, e, f.parts)) return false;
    f.die = MakeRef(u.space, e.off); f.lo = f.parts[0].lo; f.hi = f.parts[0].hi;
    if (const Attr* a = e.get(A_low_pc)) { uint64_t v; if (d.address(u, *a, v)) for (auto& r : f.parts) if (r.lo == v) { f.lo = v; f.hi = r.hi; } }
    if (const Attr* a = e.get(0x52)) { uint64_t v; if (Dwarf::isConst(*a) ? (v = f.lo + a->u, true) : d.address(u, *a, v)) for (auto& r : f.parts) if (r.lo == v) { f.lo = v; f.hi = r.hi; } }
    Unit* ou; Attr a; f.name = fnName(u, e); f.rust = u.rust(); f.cxx = u.cxx();
    if (via(u, e, A_linkage, ou, a) || via(u, e, A_mips_linkage, ou, a)) f.linkage = d.str(*ou, a);
    if (via(u, e, A_type, ou, a)) f.ret = d.ref(*ou, a);
    f.external = via(u, e, A_external, ou, a) && a.u; f.noReturn = via(u, e, A_noreturn, ou, a) && a.u; f.changed = via(u, e, A_callconv, ou, a) && a.u == 3;
    f.prototyped = u.cxx() || u.rust() || (via(u, e, A_prototyped, ou, a) && a.u); f.method = via(u, e, A_object_ptr, ou, a);
    if (via(u, e, A_decl_line, ou, a)) f.line = (uint32_t)a.u;
    if (via(u, e, A_decl_file, ou, a)) f.file = source(*ou, a.u, false);
    Place fb; if (const Attr* b = e.get(A_frame_base)) fb = place(u, *b, f.lo, nullptr);
    if (withLocals) body(u, e, f, fb, 0);
    else d.children(u, e, [&](Die& p) { if (p.tag == T_param || p.tag == T_variadic) { VarInfo v; v.param = true; v.die = MakeRef(u.space, p.off); Unit* pu; Attr x;
            if (p.tag == T_variadic) { f.variadic = true; return true; }
            if (via(u, p, A_name, pu, x)) v.name = d.str(*pu, x);
            if (via(u, p, A_type, pu, x)) v.type = d.ref(*pu, x);
            if (const Attr* l = p.get(A_location)) v.at = place(u, *l, f.lo, &fb);
            f.params.push_back(v); } return true; });
    if (const Attr* o = e.get(A_origin)) {                                   // an optimizer may drop, reorder or repeat parameters in the copy it made; the declaration has the real list
        Die x; Unit* xu; std::vector<VarInfo> all; if (d.dieAt(d.ref(u, *o), x, xu)) {
            d.children(*xu, x, [&](Die& p) { if (p.tag == T_variadic) f.variadic = true; if (p.tag == T_param) { VarInfo v; v.param = true; v.die = MakeRef(xu->space, p.off); Unit* pu; Attr y; if (via(*xu, p, A_name, pu, y)) v.name = d.str(*pu, y); if (via(*xu, p, A_type, pu, y)) v.type = d.ref(*pu, y); all.push_back(v); } return true; });
            const bool same = all.size() == f.params.size() && std::equal(all.begin(), all.end(), f.params.begin(), [](const VarInfo& a, const VarInfo& b) { return a.name == b.name && a.type == b.type; });
            if (!all.empty() && !same) { f.changed = true; for (auto& w : all) for (auto& p : f.params) if (p.name == w.name && p.type == w.type && p.at.k != Place::None) w.at = p.at; f.params = all; } } }
    f.untyped = f.params.empty() && f.ret == kNone && !index(u)->typed;
    return true;
}

void Model::body(Unit& u, const Die& e, FuncInfo& f, const Place& fb, int depth) {
    if (depth > 200) return;
    d.children(u, e, [&](Die& p) {
        if (p.tag == T_variadic && !depth) { f.variadic = true; return true; }
        if (p.tag == T_lexical) { body(u, p, f, fb, depth + 1); return true; }
        if (p.tag != T_variable && !(p.tag == T_param && !depth)) return true;
        VarInfo v; v.param = p.tag == T_param; v.die = MakeRef(u.space, p.off); Unit* pu; Attr x;
        if (via(u, p, A_name, pu, x)) v.name = d.str(*pu, x);
        if (via(u, p, A_type, pu, x)) v.type = d.ref(*pu, x);
        if (const Attr* l = p.get(A_location)) v.at = place(u, *l, f.lo, &fb); else if (p.get(A_const_value)) { v.at.k = Place::Const; v.at.text = "a constant"; }
        if (v.param) f.params.push_back(v); else if (!v.name.empty() && !p.flag(A_declaration)) f.locals.push_back(v);
        return f.locals.size() < 1u << 16; });
}

bool Model::variable(Unit& u, Die& e, GlobalInfo& g) {
    g = GlobalInfo{}; const Attr* l = e.get(A_location); if (!l) return false;
    const Place p = place(u, *l, 0, nullptr); if (p.k != Place::Addr && p.k != Place::Tls) return false;
    Unit* ou; Attr a; g.name = plain(u, e); g.va = p.addr; g.tls = p.k == Place::Tls; g.placed = p.k == Place::Addr;
    if (via(u, e, A_linkage, ou, a) || via(u, e, A_mips_linkage, ou, a)) { g.linkage = d.str(*ou, a); if (g.name.empty()) g.name = g.linkage; }
    if (via(u, e, A_type, ou, a)) g.type = d.ref(*ou, a);
    g.external = via(u, e, A_external, ou, a) && a.u; return !g.name.empty();
}

// ---- address -> source -------------------------------------------------------------------------------------------------
bool Model::inlineAt(Unit& u, const Die& e, uint64_t va, std::vector<Frame>& out, std::vector<std::pair<uint64_t, uint32_t>>& calls, int depth) {
    if (depth > 200) return false;
    bool hit = false; std::vector<Range> r;
    d.children(u, e, [&](Die& p) {
        if (p.tag != T_inlined && p.tag != T_lexical) return true;
        const bool has = d.ranges(u, p, r); if (has && std::none_of(r.begin(), r.end(), [&](const Range& x) { return va >= x.lo && va < x.hi; })) return true;
        if (!has && p.tag == T_inlined) return true;
        const Die k = p;
        if (k.tag == T_inlined) {
            Frame f; f.inlined = true; f.name = fnName(u, k); uint64_t lo = ~0ull; for (auto& x : r) lo = std::min(lo, x.lo); f.offset = va - lo;
            const Attr *cf = k.get(A_call_file), *cl = k.get(A_call_line); calls.push_back({ cf ? cf->u : ~0ull, cl ? (uint32_t)cl->u : 0 }); out.push_back(f); inlineAt(u, k, va, out, calls, depth + 1); hit = true; return false;
        }
        hit = inlineAt(u, k, va, out, calls, depth + 1); return !hit; });
    return hit;
}

std::vector<Frame> Model::frames(uint64_t va, bool fullPath) {
    std::vector<Frame> out; std::vector<Range> r; Die e;
    if (!whereDone_) {
        whereDone_ = true;
        for (size_t i = 0; i < d.unitCount(); ++i) { Unit& u = d.unitAt(i); if (!d.root(u) || u.tag == T_partial || u.tag == T_typeunit || !d.parse(u, u.die, e)) continue; if (d.ranges(u, e, r)) for (auto& x : r) where_.push_back({ x.lo, x.hi, i }); else if (u.hasLine || e.kids) noRange_.push_back(i); }
        std::sort(where_.begin(), where_.end(), [](const Span1& a, const Span1& b) { return a.lo != b.lo ? a.lo < b.lo : a.hi < b.hi; });
    }
    std::vector<size_t> cand; { auto i = std::upper_bound(where_.begin(), where_.end(), va, [](uint64_t v, const Span1& s) { return v < s.lo; }); for (int k = 0; i != where_.begin() && k < 64; ++k) { --i; if (va < i->hi) cand.push_back(i->unit); } }
    if (cand.empty()) cand = noRange_;
    for (size_t c : cand) {
        Unit& head = d.unitAt(c); if (lineUnit_ != c) { lines_ = Lines{}; lineUnit_ = c; if (d.lineHead(head, lines_.head)) d.lineRows(lines_.head, [&](const Row& x) { lines_.rows.push_back(x); }); }
        uint32_t file = 0, line = 0; bool have = false; const auto& R = lines_.rows;
        for (size_t i = 0; i + 1 < R.size() && !have; ++i) if (!R[i].end && va >= R[i].addr && va < R[i + 1].addr) { file = R[i].file; line = R[i].line; have = true; }
        Unit* u = d.full(head); std::vector<std::pair<uint64_t, uint32_t>> calls;
        if (u) { auto x = index(*u); for (auto& k : x->v) { if (k.tag != T_subprogram || !d.parse(*u, u->off + k.off, e) || !d.ranges(*u, e, r)) continue;
            if (std::none_of(r.begin(), r.end(), [&](const Range& y) { return va >= y.lo && va < y.hi; })) continue;
            FuncInfo fi; Die copy = e; function(*u, copy, fi, false); Frame f; f.name = fi.name; f.offset = va - fi.lo; out.push_back(f); inlineAt(*u, e, va, out, calls, 0); break; } }
        if (out.empty() && !have) continue;
        if (out.empty()) out.push_back({});
        // the line table gives the innermost place; each inlined call says where it was made
        auto path = [&](uint64_t f) { return f == ~0ull ? std::string() : source(u ? *u : head, f, fullPath); };
        std::string f = have ? d.filePath(head, lines_.head, file, fullPath) : ""; uint32_t l = line;
        for (size_t i = out.size(); i-- > 0;) { out[i].file = f; out[i].line = l; if (i) { f = path(calls[i - 1].first); l = calls[i - 1].second; } }
        std::reverse(out.begin(), out.end()); return out;
    }
    return out;
}

}  // namespace rmdwarf
