// dwarf/DwRead.cpp -- see DwRead.h. From the DWARF 2, 3, 4 and 5 specifications and the published notes on the GNU split
// format (DWARF 4 with .dwo files) and dwz's shared file.
#include "dwarf/DwRead.h"
#include "SafePath.h"
#include <algorithm>
#include <filesystem>

namespace rmdwarf {

const Abbrev* AbbrevTab::find(uint64_t code) const {
    if (code - 1 < v.size()) return &v[code - 1];
    auto i = far.find(code); return i == far.end() ? nullptr : &i->second;
}

namespace {
// bytes of a form whose size does not depend on the data; -1 otherwise
int FormSize(uint16_t f, const Unit& u) {
    switch (f) {
    case 0x0B: case 0x0C: case 0x11: case 0x25: case 0x29: return 1;
    case 0x05: case 0x12: case 0x26: case 0x2A: return 2;
    case 0x27: case 0x2B: return 3;
    case 0x06: case 0x13: case 0x1C: case 0x28: case 0x2C: return 4;
    case 0x07: case 0x14: case 0x20: case 0x24: return 8;
    case 0x1E: return 16;
    case 0x01: return u.addr;
    case 0x0E: case 0x17: case 0x1D: case 0x1F: case 0x1F20: case 0x1F21: return u.osz;
    case 0x10: return u.ver <= 2 ? u.addr : u.osz;
    case 0x19: case 0x21: return 0;
    }
    return -1;
}
std::string Hex(uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }
}  // namespace

void Dwarf::note(const std::string& s) { if (notes.size() < 100 && std::find(notes.begin(), notes.end(), s) == notes.end()) notes.push_back(s); }
std::vector<std::string> Dwarf::allNotes() const {
    std::vector<std::string> v = notes; std::vector<const DwFile*> seen;
    for (auto& s : spaces_) if (s.f && std::find(seen.begin(), seen.end(), s.f.get()) == seen.end()) { seen.push_back(s.f.get()); for (auto& n : s.f->notes) v.push_back(seen.size() == 1 ? n : s.f->path + ": " + n); }
    return v;
}

bool Dwarf::open(std::shared_ptr<DwFile> dbg, std::shared_ptr<DwFile> program, std::string& err) {
    file = dbg; prog = program ? program : dbg;
    if (!dbg->hasDwarf()) { err = dbg->path + " has no DWARF debug data"; return false; }
    if (dbg->relocatable) { err = dbg->path + " is an object file that was not linked yet: its debug data has no final addresses. Use the linked program"; return false; }
    spaces_.reserve(70000);                         // (Unit pointers stay valid)
    spaces_.emplace_back(); spaces_.back().f = dbg; // number 0 stays unused
    for (Sect s : { S_INFO, S_TYPES }) if (dbg->sect(s).n) order_.push_back(addSpace(dbg, false, s));
    if (order_.empty()) { err = dbg->path + ": the debug data cannot be read"; for (auto& n : dbg->notes) err += "; " + n; return false; }
    if (!dbg->altLink.empty()) {
        std::string why; auto a = FindAlt(*dbg, why);
        if (!a) note("part of the debug data is in a shared file that was not found (" + why + "); names and types kept there are missing");
        else if (a->sect(S_INFO).n) { alt_ = addSpace(a, false, S_INFO); order_.push_back(alt_); }
    }
    if (!unitCount()) { err = dbg->path + ": no readable unit in the debug data"; for (auto& n : notes) err += "; " + n; return false; }
    return true;
}

uint32_t Dwarf::addSpace(std::shared_ptr<DwFile> f, bool dwo, Sect s) {
    Space sp; sp.f = f; sp.dwo = dwo; sp.sec = s; sp.info = f->sect(s, dwo);
    spaces_.push_back(std::move(sp)); const uint32_t n = (uint32_t)spaces_.size() - 1; readUnits(n); return n;
}

size_t Dwarf::unitCount() const { size_t n = 0; for (auto o : order_) n += spaces_[o].units.size(); return n; }
Unit& Dwarf::unitAt(size_t i) { for (auto o : order_) { auto& u = spaces_[o].units; if (i < u.size()) return u[i]; i -= u.size(); } return spaces_[order_[0]].units[0]; }

void Dwarf::readUnits(uint32_t space) {
    Space& sp = spaces_[space]; Cur c; c.b = sp.info.p; c.e = sp.info.n; c.be = sp.f->be;
    const std::string where = sp.sec == S_TYPES ? "debug_types" : "debug_info";
    while (c.p < c.e) {
        Unit u; u.space = space; u.off = c.p;
        uint64_t len = c.u32(); if (len == 0xFFFFFFFF) { len = c.u64(); u.osz = 8; }
        if (c.bad || len > c.e - c.p) { note(where + " is damaged or cut off at " + Hex(u.off) + "; what follows is not read"); break; }
        if (!len) continue;                                                  // padding
        u.end = c.p + len; Cur h = c; h.e = u.end; c.p = u.end;
        u.ver = h.u16();
        if (u.ver < 2 || u.ver > 5) { note("a unit of DWARF version " + std::to_string(u.ver) + " (2 to 5 are supported) is left out"); continue; }
        if (u.ver >= 5) {
            u.kind = h.u8(); u.addr = h.u8(); u.abbrev = h.un(u.osz);
            if (u.kind == 4 || u.kind == 5) { u.dwoId = h.u64(); u.hasDwoId = true; }
            else if (u.kind == 2 || u.kind == 6) { u.sig = h.u64(); u.typeDie = h.un(u.osz); }
            else if (u.kind != 1 && u.kind != 3) { note("a unit of unknown kind " + std::to_string(u.kind) + " is left out"); continue; }
        } else {
            u.abbrev = h.un(u.osz); u.addr = h.u8();
            if (sp.sec == S_TYPES) { u.kind = 2; u.sig = h.u64(); u.typeDie = h.un(u.osz); }
        }
        u.die = h.p;
        if (h.bad || (u.addr != 4 && u.addr != 8 && u.addr != 2)) { note("a unit with a damaged header at " + Hex(u.off) + " is left out"); continue; }
        if (u.sig || u.kind == 2 || u.kind == 6) if (u.typeDie < u.end - u.off) sigs_.emplace(u.sig, MakeRef(space, u.off + u.typeDie));
        sp.units.push_back(std::move(u));
    }
    if (sp.dwo) { readIndex(space, false); readIndex(space, true); }
}

// .debug_cu_index / .debug_tu_index of a package: where the unit's own part of each section begins
void Dwarf::readIndex(uint32_t space, bool types) {
    Space& sp = spaces_[space]; const Span s = sp.f->sect(types ? S_TUINDEX : S_CUINDEX, true); if (!s.n) return;
    Cur c; c.b = s.p; c.e = s.n; c.be = sp.f->be;
    uint32_t ver = c.u32(); if (ver != 2) { c.p = 0; ver = c.u16(); c.u16(); }
    const uint32_t cols = c.u32(), used = c.u32(), slots = c.u32();
    if (c.bad || (ver != 2 && ver != 5) || !cols || cols > 32 || used > slots || (uint64_t)slots * 12 + ((uint64_t)used * 2 + 1) * cols * 4 > s.n) { note("the index of the .dwp package is damaged"); return; }
    c.skip((uint64_t)slots * 12); std::vector<uint32_t> id(cols); for (auto& x : id) x = c.u32();
    std::unordered_map<uint64_t, Unit*> by; for (auto& u : sp.units) by[u.off] = &u;
    const uint32_t info = ver == 2 && sp.sec == S_TYPES ? 2 : 1;
    std::vector<uint32_t> row(cols);
    for (uint32_t i = 0; i < used; ++i) {
        for (auto& x : row) x = c.u32();
        if (c.bad) break;
        uint64_t at = kNone; for (uint32_t k = 0; k < cols; ++k) if (id[k] == info) at = row[k];
        auto it = by.find(at); if (it == by.end()) continue;
        Unit& u = *it->second;
        for (uint32_t k = 0; k < cols; ++k) switch (id[k]) { case 3: u.abbrev += row[k]; break; case 4: u.cLine = row[k]; break; case 5: u.cLoc = row[k]; break; case 6: u.cStr = row[k]; break; case 8: u.cRng = row[k]; break; }
    }
}

Unit* Dwarf::unitOf(Ref r) {
    const uint32_t s = (uint32_t)(r >> 48); const uint64_t off = r & 0xFFFFFFFFFFFFull;
    if (!s || s >= spaces_.size()) return nullptr;
    auto& v = spaces_[s].units; auto i = std::upper_bound(v.begin(), v.end(), off, [](uint64_t o, const Unit& u) { return o < u.off; });
    if (i == v.begin()) return nullptr;
    --i; if (off < i->die || off >= i->end || !root(*i)) return nullptr;
    return &*i;
}

std::shared_ptr<AbbrevTab> Dwarf::table(const DwFile* f, bool dwo, const Unit& u) {
    const uint64_t off = u.abbrev; const std::tuple<const DwFile*, uint64_t, int> key{ f, off, dwo | u.osz << 1 | u.addr << 6 | (u.ver <= 2) << 12 }; auto it = tabs_.find(key); if (it != tabs_.end()) return it->second;
    if (tabs_.size() > 4096) tabs_.clear();        // (units in use hold their own)
    auto t = std::make_shared<AbbrevTab>(); const Span s = const_cast<DwFile*>(f)->sect(S_ABBREV, dwo); Cur c; c.b = s.p; c.e = s.n; c.p = off; if (off > s.n) c.bad = true;
    for (;;) {
        const uint64_t code = c.uleb(); if (c.bad || !code) break;
        Abbrev a; a.tag = (uint16_t)c.uleb(); a.kids = c.u8() != 0; a.first = (uint32_t)t->a.size();
        for (;;) { const uint64_t at = c.uleb(), fm = c.uleb(); int64_t k = 0; if (fm == 0x21) k = c.sleb(); if (c.bad || (!at && !fm)) break; t->a.push_back({ (uint16_t)at, (uint16_t)fm, k }); }
        if (c.bad) break;
        a.n = (uint32_t)t->a.size() - a.first; a.fixed = 0;
        for (uint32_t i = a.first; i < t->a.size() && a.fixed >= 0; ++i) { const int k = FormSize(t->a[i].form, u); a.fixed = k < 0 ? -1 : a.fixed + k; }
        if (code == t->v.size() + 1) t->v.push_back(a); else t->far.emplace(code, a);
    }
    if (c.bad) note("an abbreviation table is damaged or cut off (" + Hex(off) + ")");
    tabs_[key] = t; return t;
}

bool Dwarf::root(Unit& u) {
    if (u.rooted) return !u.bad;
    u.rooted = true; Space& sp = spaces_[u.space]; u.strOff = u.addrBase = u.rngl = u.locl = u.gnuRanges = 0;
    u.tab = table(sp.f.get(), sp.dwo, u);
    Die d; if (!parse(u, u.die, d)) { u.bad = true; note("a unit at " + Hex(u.off) + " cannot be read"); return false; }
    u.tag = d.tag;
    // the bases first: strings and addresses in the same entry already need them
    if (sp.dwo && u.ver >= 5) { const uint64_t h = u.osz == 8 ? 16 : 8; u.strOff = h; }
    if (const Attr* a = d.get(A_str_off_base)) u.strOff = a->u;
    u.strOff += u.cStr;
    if (const Attr* a = d.get(A_addr_base)) u.addrBase = a->u; else if (const Attr* g = d.get(A_gnu_addr_base)) u.addrBase = g->u; else if (u.ver >= 5) u.addrBase = u.osz == 8 ? 16 : 8;
    const uint64_t lh = u.osz == 8 ? 20 : 12;
    if (const Attr* a = d.get(A_rngl_base)) u.rngl = a->u; else if (u.ver >= 5) u.rngl = lh;
    if (const Attr* a = d.get(A_loc_base)) u.locl = a->u; else if (u.ver >= 5) u.locl = lh;
    u.rngl += u.cRng; u.locl += u.cLoc;
    if (const Attr* a = d.get(A_gnu_ranges_base)) u.gnuRanges = a->u;
    if (const Attr* a = d.get(A_language)) u.lang = (uint16_t)a->u;
    if (const Attr* a = d.get(A_gnu_dwo_id)) { u.dwoId = a->u; u.hasDwoId = true; }
    if (const Attr* a = d.get(A_stmt_list)) { u.line = a->u + u.cLine; u.hasLine = true; } else if (sp.dwo) { u.line = u.cLine; u.hasLine = true; }
    if (const Attr* a = d.get(A_name)) u.name = str(u, *a);
    if (const Attr* a = d.get(A_comp_dir)) u.dir = str(u, *a);
    if (const Attr* a = d.get(A_producer)) u.producer = str(u, *a);
    if (const Attr* a = d.get(A_dwo_name)) u.dwo = str(u, *a); else if (const Attr* g = d.get(A_gnu_dwo_name)) u.dwo = str(u, *g);
    if (sp.dwo) u.dwo.clear();
    if (const Attr* a = d.get(A_low_pc)) u.hasLow = address(u, *a, u.low);
    return true;
}

Unit* Dwarf::full(Unit& u) {
    if (!root(u)) return nullptr;
    if (u.dwo.empty() || spaces_[u.space].dwo) return &u;
    namespace fs = std::filesystem; std::error_code ec;
    auto adopt = [&](Unit& t) -> Unit* { t.skel = &u; t.rooted = false; t.bad = false; if (!root(t)) return nullptr; if (!t.lang) t.lang = u.lang; if (t.dir.empty()) t.dir = u.dir; if (t.name.empty()) t.name = u.name; ++dwoRead; return &t; };
    if (!dwpTried_) {
        dwpTried_ = true; std::vector<std::string> c = { prog->path + ".dwp", file->path + ".dwp" };
        { fs::path p(file->path); if (p.extension() == ".debug") c.push_back(p.replace_extension(".dwp").string()); }
        for (auto& p : c) if (!dwp_ && fs::is_regular_file(p, ec)) { auto f = std::make_shared<DwFile>(); std::string e; if (f->open(p, e) && f->hasDwo()) { dwp_ = f; dwpSpace_ = addSpace(f, true, S_INFO); if (f->sect(S_TYPES, true).n) addSpace(f, true, S_TYPES); } else note(p + ": " + (e.empty() ? "not a debug package" : e)); }
        if (dwp_) for (size_t i = 0; i < spaces_[dwpSpace_].units.size(); ++i) { Unit& t = spaces_[dwpSpace_].units[i]; if (root(t) && t.hasDwoId) dwpIds_.emplace(t.dwoId, i); }
    }
    if (auto i = dwpIds_.find(u.dwoId); i != dwpIds_.end()) return adopt(spaces_[dwpSpace_].units[i->second]);
    std::vector<std::string> c; const std::string here = fs::path(prog->path).parent_path().string(), base = fs::path(u.dwo).filename().string();
    if (fs::path(u.dwo).is_absolute()) c.push_back(u.dwo); else { c.push_back((fs::path(u.dir) / u.dwo).string()); c.push_back((fs::path(here) / u.dwo).string()); }
    c.push_back((fs::path(here) / base).string());
    for (auto& p : c) {
        if (safepath::IsRemote(p) || !fs::is_regular_file(p, ec)) continue;
        auto f = std::make_shared<DwFile>(); std::string e; if (!f->open(p, e) || !f->hasDwo()) continue;
        if (spaces_.size() + 2 >= 65000) { note("more than 65000 .dwo files; the rest is not read"); break; }
        if (twin_) { spaces_[twin_] = Space{}; if (twinTypes_) spaces_[twinTypes_] = Space{}; tabs_.clear(); }     // one at a time
        twin_ = addSpace(f, true, S_INFO); twinTypes_ = f->sect(S_TYPES, true).n ? addSpace(f, true, S_TYPES) : 0;
        for (auto& t : spaces_[twin_].units) if (root(t) && t.kind != 6 && t.kind != 2 && (!u.hasDwoId || t.dwoId == u.dwoId)) return adopt(t);
        note(p + " belongs to another build (its id differs); it is not used");
    }
    if (!u.lost) { u.lost = true; ++dwoMissing; }
    return nullptr;
}

bool Dwarf::form(Unit& u, Cur& c, Attr& a, int64_t k, int depth) {
    a.u = 0; a.blk = nullptr; a.len = 0;
    auto block = [&](uint64_t n) { if (!c.need(n)) return; a.blk = c.b + c.p; a.len = n; c.p += n; };
    switch (a.form) {
    case 0x01: a.u = c.un(u.addr); break;
    case 0x03: block(c.u16()); break;
    case 0x04: block(c.u32()); break;
    case 0x09: case 0x18: block(c.uleb()); break;
    case 0x0A: block(c.u8()); break;
    case 0x0B: case 0x0C: case 0x11: case 0x25: case 0x29: a.u = c.u8(); break;
    case 0x05: case 0x12: case 0x26: case 0x2A: a.u = c.u16(); break;
    case 0x27: case 0x2B: a.u = c.un(3); break;
    case 0x06: case 0x13: case 0x1C: case 0x28: case 0x2C: a.u = c.u32(); break;
    case 0x07: case 0x14: case 0x20: case 0x24: a.u = c.u64(); break;
    case 0x1E: block(16); break;
    case 0x08: { const uint64_t s = c.p; if (s >= c.e) { c.bad = true; break; } const void* z = memchr(c.b + s, 0, (size_t)(c.e - s)); if (!z) { c.bad = true; break; } a.blk = c.b + s; a.len = (uint64_t)((const uint8_t*)z - a.blk); c.p += a.len + 1; break; }
    case 0x0D: a.u = (uint64_t)c.sleb(); break;
    case 0x0F: case 0x15: case 0x1A: case 0x1B: case 0x22: case 0x23: case 0x1F01: case 0x1F02: a.u = c.uleb(); break;
    case 0x0E: case 0x17: case 0x1D: case 0x1F: case 0x1F20: case 0x1F21: a.u = c.un(u.osz); break;
    case 0x10: a.u = c.un(u.ver <= 2 ? u.addr : u.osz); break;
    case 0x16: a.form = (uint16_t)c.uleb(); if (depth > 4 || c.bad) { c.bad = true; break; } return form(u, c, a, 0, depth + 1);
    case 0x19: a.u = 1; break;
    case 0x21: a.u = (uint64_t)k; break;
    default: note("an entry uses the unknown data form " + Hex(a.form) + "; the rest of its unit is not read"); c.bad = true;
    }
    return !c.bad;
}

bool Dwarf::parse(Unit& u, uint64_t off, Die& d) {
    const Space& sp = spaces_[u.space]; d.a.clear(); d.tag = 0; d.kids = false; d.off = d.next = off;
    if (off < u.die || off >= u.end || u.bad || !u.tab) return false;
    Cur c; c.b = sp.info.p; c.p = off; c.e = u.end; c.be = sp.f->be;
    const uint64_t code = c.uleb(); d.next = c.p; if (c.bad) { u.bad = true; return false; }
    if (!code) return false;
    const Abbrev* ab = u.tab->find(code);
    if (!ab) { u.bad = true; note("a unit refers to an abbreviation that does not exist (damaged, or not a file of one build); the rest of it is not read"); return false; }
    d.tag = ab->tag; d.kids = ab->kids; d.a.resize(ab->n);
    for (uint32_t i = 0; i < ab->n; ++i) { const AbbrevAttr& s = u.tab->a[ab->first + i]; Attr& a = d.a[i]; a.at = s.at; a.form = s.form; if (!form(u, c, a, s.k)) { d.a.clear(); d.tag = 0; u.bad = true; note("an entry at " + Hex(off) + " is cut off or damaged; the rest of its unit is not read"); return false; } }
    d.next = c.p; return true;
}

uint64_t Dwarf::skip(Unit& u, const Die& d) {
    if (!d.kids) return d.next;
    if (const Attr* s = d.get(A_sibling)) { const Ref r = ref(u, *s); if (r != kNone && (r >> 48) == u.space) { const uint64_t o = r & 0xFFFFFFFFFFFFull; if (o > d.off && o <= u.end) return o; } }
    uint64_t at = d.next; Die x; uint64_t depth = 1; const Space& sp = spaces_[u.space];
    while (depth && at < u.end && !u.bad) {
        Cur c; c.b = sp.info.p; c.p = at; c.e = u.end; c.be = sp.f->be; const uint64_t code = c.uleb();
        if (!code) { --depth; at = c.p; if (c.bad) break; continue; }
        const Abbrev* ab = u.tab->find(code);
        if (ab && ab->fixed >= 0) { at = c.p + (uint64_t)ab->fixed; depth += ab->kids; continue; }
        if (!parse(u, at, x)) break;
        at = x.next; depth += x.kids;
    }
    return std::min(at, u.end);
}

void Dwarf::children(Unit& u, const Die& d, const std::function<bool(Die&)>& fn) {
    if (!d.kids) return;
    Die x; for (uint64_t at = d.next; at < u.end && parse(u, at, x); at = skip(u, x)) if (!fn(x)) return;
}

std::string Dwarf::strAt(const DwFile* f, bool dwo, Sect s, uint64_t off) {
    const Span x = const_cast<DwFile*>(f)->sect(s, dwo); if (off >= x.n) return "";
    const uint8_t* z = (const uint8_t*)memchr(x.p + off, 0, (size_t)(x.n - off)); return z ? std::string((const char*)x.p + off, (const char*)z) : "";
}

std::string Dwarf::str(Unit& u, const Attr& a) {
    const Space& sp = spaces_[u.space]; std::string s;
    switch (a.form) {
    case 0x08: s.assign((const char*)a.blk, (size_t)a.len); break;
    case 0x0E: s = strAt(sp.f.get(), sp.dwo, S_STR, a.u); break;
    case 0x1F: s = strAt(sp.f.get(), false, S_LINESTR, a.u); break;
    case 0x1D: case 0x1F21: if (alt_) s = strAt(spaces_[alt_].f.get(), false, S_STR, a.u); break;
    case 0x1A: case 0x25: case 0x26: case 0x27: case 0x28: case 0x1F02:
        if (a.u < 1ull << 40) { Cur c = cur(u, S_STROFF, u.strOff + a.u * u.osz); const uint64_t o = c.un(u.osz); if (!c.bad) s = strAt(sp.f.get(), sp.dwo, S_STR, o); } break;
    }
    for (char& c : s) if ((unsigned char)c < ' ' || c == 127) c = '?';       // nothing in a name may move the cursor of a terminal
    return s;
}

bool Dwarf::addrIndex(Unit& u, uint64_t i, uint64_t& v) {
    Unit& o = u.skel ? *u.skel : u; if (i > 1ull << 40) return false;
    Cur c = cur(o, S_ADDR, o.addrBase + i * u.addr); v = c.un(u.addr); return !c.bad;
}
bool Dwarf::address(Unit& u, const Attr& a, uint64_t& v) {
    switch (a.form) { case 0x01: v = a.u; return true; case 0x1B: case 0x29: case 0x2A: case 0x2B: case 0x2C: case 0x1F01: return addrIndex(u, a.u, v); }
    return false;
}
Ref Dwarf::ref(Unit& u, const Attr& a) {
    switch (a.form) {
    case 0x11: case 0x12: case 0x13: case 0x14: case 0x15: return a.u < u.end - u.off ? MakeRef(u.space, u.off + a.u) : kNone;
    case 0x10: return MakeRef(u.space, a.u);
    case 0x1C: case 0x24: case 0x1F20: return alt_ ? MakeRef(alt_, a.u) : kNone;
    case 0x20: { auto i = sigs_.find(a.u); return i == sigs_.end() ? kNone : i->second; }
    }
    return kNone;
}
bool Dwarf::isConst(const Attr& a) { switch (a.form) { case 0x0B: case 0x05: case 0x06: case 0x07: case 0x0D: case 0x0F: case 0x21: return true; } return false; }
int64_t Dwarf::svalue(const Attr& a) { return (int64_t)a.u; }

// ---- ranges and location lists -----------------------------------------------------------------------------------------
void Dwarf::rangeList(Unit& u, uint64_t at, bool v5, std::vector<Range>& r) {
    constexpr size_t kMax = 1u << 20; const Unit& o = u.skel ? *u.skel : u; uint64_t base = o.hasLow ? o.low : 0;
    if (!v5) {
        Unit& m = u.skel ? *u.skel : u;                   // (never in the .dwo file)
        Cur c = cur(m, S_RANGES, at); const uint64_t top = u.addr == 4 ? 0xFFFFFFFFull : ~0ull;
        while (!c.bad && r.size() < kMax) { const uint64_t a = c.un(u.addr), b = c.un(u.addr); if (c.bad || (!a && !b)) break; if (a == top) base = b; else if (b > a) r.push_back({ base + a, base + b }); }
        return;
    }
    Cur c = cur(u, S_RNGLISTS, at);
    while (!c.bad && r.size() < kMax) {
        uint64_t a = 0, b = 0; const uint8_t k = c.u8();
        if (c.bad || !k) break;
        if (k == 1) { if (!addrIndex(u, c.uleb(), base)) break; continue; }
        if (k == 5) { base = c.un(u.addr); continue; }
        bool ok = true;
        if (k == 2) { ok = addrIndex(u, c.uleb(), a); ok &= addrIndex(u, c.uleb(), b); }
        else if (k == 3) { ok = addrIndex(u, c.uleb(), a); b = a + c.uleb(); }
        else if (k == 4) { a = base + c.uleb(); b = base + c.uleb(); }
        else if (k == 6) { a = c.un(u.addr); b = c.un(u.addr); }
        else if (k == 7) { a = c.un(u.addr); b = a + c.uleb(); }
        else { note("a range list with an unknown entry kind"); break; }
        if (ok && !c.bad && b > a) r.push_back({ a, b });
    }
}

bool Dwarf::ranges(Unit& u, const Die& d, std::vector<Range>& r) {
    r.clear();
    if (const Attr* a = d.get(A_ranges)) {
        uint64_t at = a->u; const bool v5 = u.ver >= 5;
        if (a->form == 0x23) { if (a->u > 1ull << 40) return false; Cur c = cur(u, S_RNGLISTS, u.rngl + a->u * u.osz); at = u.rngl + c.un(u.osz); if (c.bad) return false; }
        else if (!v5 && u.skel) at += u.skel->gnuRanges;
        rangeList(u, at, v5, r); return !r.empty();
    }
    uint64_t lo, hi; const Attr *l = d.get(A_low_pc), *h = d.get(A_high_pc);
    if (!l || !h || !address(u, *l, lo)) return false;
    if (isConst(*h)) hi = lo + h->u; else if (!address(u, *h, hi)) return false;
    if (hi <= lo) return false;
    r.push_back({ lo, hi }); return true;
}

void Dwarf::locations(Unit& u, const Attr& a, const std::function<bool(uint64_t, uint64_t, Cur)>& fn) {
    if (isBlock(a)) { fn(0, ~0ull, block(u, a)); return; }
    const Unit& o = u.skel ? *u.skel : u; uint64_t base = o.hasLow ? o.low : 0; const bool split4 = u.ver < 5 && u.skel; uint64_t at = a.u;
    if (a.form == 0x22) { if (a.u > 1ull << 40) return; Cur c = cur(u, S_LOCLISTS, u.locl + a.u * u.osz); at = u.locl + c.un(u.osz); if (c.bad) return; }
    else if (a.form != 0x17 && a.form != 0x06 && a.form != 0x07) return;
    else if (split4) at += u.cLoc;
    Cur c = cur(u, u.ver >= 5 ? S_LOCLISTS : S_LOC, at);
    auto expr = [&](uint64_t n) { Cur e = c; if (!c.need(n)) { e.bad = true; return e; } e.e = c.p + n; c.p += n; return e; };
    for (int guard = 0; guard < 1 << 20 && !c.bad; ++guard) {
        uint64_t lo = 0, hi = ~0ull;
        if (u.ver < 5 && !split4) {
            lo = c.un(u.addr); hi = c.un(u.addr); if (c.bad || (!lo && !hi)) return;
            if (lo == (u.addr == 4 ? 0xFFFFFFFFull : ~0ull)) { base = hi; continue; }
            lo += base; hi += base; const Cur e = expr(c.u16()); if (e.bad || !fn(lo, hi, e)) return; continue;
        }
        const uint8_t k = c.u8(); if (c.bad || !k) return;
        bool ok = true;
        if (split4) {                                                        // GNU's first version of these lists
            if (k == 1) { ok = addrIndex(u, c.uleb(), base); continue; }
            if (k == 2) { ok = addrIndex(u, c.uleb(), lo); ok &= addrIndex(u, c.uleb(), hi); } else if (k == 3) { ok = addrIndex(u, c.uleb(), lo); hi = lo + c.u32(); } else if (k == 4) { lo = base + c.u32(); hi = base + c.u32(); } else return;
            const Cur e = expr(c.u16()); if (e.bad || (ok && !fn(lo, hi, e))) return; continue;
        }
        switch (k) {
        case 1: if (!addrIndex(u, c.uleb(), base)) return; continue;
        case 2: ok = addrIndex(u, c.uleb(), lo); ok &= addrIndex(u, c.uleb(), hi); break;
        case 3: ok = addrIndex(u, c.uleb(), lo); hi = lo + c.uleb(); break;
        case 4: lo = base + c.uleb(); hi = base + c.uleb(); break;
        case 5: break;                                                       // the default
        case 6: base = c.un(u.addr); continue;
        case 7: lo = c.un(u.addr); hi = c.un(u.addr); break;
        case 8: lo = c.un(u.addr); hi = lo + c.uleb(); break;
        case 9: c.uleb(); c.uleb(); continue;                                // GNU view pair
        default: note("a location list with an unknown entry kind"); return;
        }
        const Cur e = expr(c.uleb()); if (e.bad || (ok && !fn(lo, hi, e))) return;
    }
}

// ---- line programs -----------------------------------------------------------------------------------------------------
bool Dwarf::lineHead(Unit& u, LineHead& h) {
    h = LineHead{}; if (!u.hasLine) return false;
    Cur c = cur(u, S_LINE, u.line); uint8_t osz = 4; uint64_t len = c.u32(); if (len == 0xFFFFFFFF) { len = c.u64(); osz = 8; }
    if (c.bad || len > c.e - c.p) { if (!spaces_[u.space].dwo) note("a line table is damaged or cut off"); return false; }
    c.e = c.p + len; h.be = c.be; h.ver = c.u16(); h.addr = u.addr;
    if (h.ver < 2 || h.ver > 5) { note("a line table of version " + std::to_string(h.ver) + " (2 to 5 are supported) is left out"); return false; }
    if (h.ver >= 5) { h.addr = c.u8(); c.u8(); if (h.addr != 4 && h.addr != 8 && h.addr != 2) return false; }
    const uint64_t hl = c.un(osz); if (hl > c.e - c.p) { note("a line table is damaged or cut off"); return false; }
    const uint64_t start = c.p + hl; Cur prog = c; prog.p = start; c.e = start;
    h.minInst = c.u8(); if (h.ver >= 4) h.maxOps = c.u8(); h.stmt = c.u8() != 0; h.base = (int8_t)c.u8(); h.range = c.u8(); h.opBase = c.u8();
    for (int i = 1; i < h.opBase; ++i) h.lens.push_back(c.u8());
    if (c.bad || !h.range || !h.opBase) { note("a line table with a damaged header is left out"); return false; }
    constexpr size_t kMax = 1u << 20;
    if (h.ver < 5) {
        h.dirs.push_back(u.dir); while (!c.bad && h.dirs.size() < kMax) { std::string s = c.str(); if (s.empty()) break; h.dirs.push_back(s); }
        h.files.push_back({ u.name, 0 }); while (!c.bad && h.files.size() < kMax) { LineFile f; f.name = c.str(); if (f.name.empty()) break; f.dir = c.uleb(); c.uleb(); c.uleb(); h.files.push_back(f); }
    } else for (int pass = 0; pass < 2; ++pass) {
        std::vector<std::pair<uint64_t, uint16_t>> fm(c.u8()); for (auto& x : fm) { x.first = c.uleb(); x.second = (uint16_t)c.uleb(); }
        const uint64_t n = c.uleb(); Unit v = u; v.osz = osz;
        for (uint64_t i = 0; i < n && !c.bad && i < kMax && !fm.empty(); ++i) {
            LineFile f; const uint64_t at = c.p;
            for (auto& x : fm) { Attr a; a.form = x.second; if (!form(v, c, a, 0)) break; if (x.first == 1) f.name = str(v, a); else if (x.first == 2) f.dir = a.u; }
            if (c.bad || c.p == at) break;
            if (pass) h.files.push_back(f); else h.dirs.push_back(f.name);
        }
    }
    if (c.bad) note("a file list of a line table is damaged; some source names are missing");
    h.prog = { prog.b + prog.p, prog.e - prog.p }; return true;
}

void Dwarf::lineRows(const LineHead& h, const std::function<void(const Row&)>& fn) {
    Cur c; c.b = h.prog.p; c.e = h.prog.n; c.be = h.be; Row r; uint32_t op = 0; uint64_t file, line;
    auto reset = [&] { r = Row{ 0, 1, 1, 0, h.stmt, false }; op = 0; file = line = 1; }; reset();
    auto advance = [&](uint64_t n) { if (h.maxOps <= 1) r.addr += n * h.minInst; else { r.addr += h.minInst * ((op + n) / h.maxOps); op = (uint32_t)((op + n) % h.maxOps); } };
    auto emit = [&] { r.file = (uint32_t)file; r.line = (uint32_t)line; fn(r); };
    while (c.p < c.e && !c.bad) {
        const uint8_t o = c.u8();
        if (o >= h.opBase) { const unsigned a = o - h.opBase; advance(a / h.range); line += (int64_t)h.base + a % h.range; emit(); continue; }
        switch (o) {
        case 0: {
            const uint64_t n = c.uleb(); if (!n || !c.need(n)) { c.bad = true; break; }
            const uint64_t end = c.p + n; const uint8_t x = c.u8();
            if (x == 1) { r.end = true; emit(); reset(); } else if (x == 2) { r.addr = c.un((unsigned)std::min<uint64_t>(n - 1, 8)); op = 0; }
            c.p = end; break; }
        case 1: emit(); break;
        case 2: advance(c.uleb()); break;
        case 3: line += (uint64_t)c.sleb(); break;
        case 4: file = c.uleb(); break;
        case 5: r.col = (uint32_t)c.uleb(); break;
        case 6: r.stmt = !r.stmt; break;
        case 7: case 10: case 11: break;
        case 8: advance((255 - h.opBase) / h.range); break;
        case 9: r.addr += c.u16(); op = 0; break;
        case 12: c.uleb(); break;
        default: for (int i = 0; i < h.lens[o - 1]; ++i) c.uleb();
        }
    }
    if (c.bad) note("a line program ends in the middle of an instruction");
}

std::string Dwarf::filePath(Unit& u, const LineHead& h, uint64_t f, bool full) const {
    if (f >= h.files.size()) return "";
    auto abs = [](const std::string& s) { return !s.empty() && (s[0] == '/' || s[0] == '\\' || (s.size() > 1 && s[1] == ':')); };
    std::string s = h.files[f].name; const uint64_t d = h.files[f].dir; for (char& c : s) if ((unsigned char)c < ' ' || c == 127) c = '?';
    if (abs(s)) return s;
    if (d < h.dirs.size() && !h.dirs[d].empty() && (d || full)) s = h.dirs[d] + "/" + s;
    if (full && !abs(s) && !u.dir.empty()) s = u.dir + "/" + s;
    for (char& c : s) if ((unsigned char)c < ' ' || c == 127) c = '?';
    return s;
}

}  // namespace rmdwarf
