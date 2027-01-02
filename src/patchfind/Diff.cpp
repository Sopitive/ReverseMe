// patchfind/Diff.cpp -- two images of one layout: every changed byte, put together to whole instructions, with what the change does.
// The list is exact about the bytes; where one change ends and the next begins follows the instructions of the original.
#include "patchfind/PatchFind.h"
#include "dc/Detour.h"
#include <cmath>

namespace patchfind {
namespace {

using dc::Image;
struct One {   // one decoded instruction with its operands
    cs_insn* p = nullptr;
    One(const Cs& cs, const Image& im, uint32_t a) { if (im.valid(a) && cs_disasm(cs.h, &im.img[a], std::min<size_t>(16, im.img.size() - a), im.base + a, 1, &p) != 1) p = nullptr; }
    ~One() { if (p) cs_free(p, 1); }
    One(const One&) = delete; One& operator=(const One&) = delete;
    const cs_x86& x() const { return p->detail->x86; }
};
bool Nop(const Ins& i) { return i.id == X86_INS_NOP && !i.bad; }
bool Ends(const Ins& i) { return !i.bad && (i.id == X86_INS_JMP || i.id == X86_INS_RET); }
bool Setup(const Ins& i) { return Nop(i) || i.id == X86_INS_MOV || i.id == X86_INS_MOVABS || i.id == X86_INS_PUSH || i.id == X86_INS_XCHG; }

class Differ {
public:
    Mod& o; const Image& now; const NameFn& name; const DiffOptions& opt; Report& r; Cs cs;
    std::map<uint32_t, uint32_t> caves;
    Differ(Mod& o, const Image& n, const NameFn& nm, const DiffOptions& op, Report& r) : o(o), now(n), name(nm), opt(op), r(r) {}

    bool diff(uint32_t a) const { return o.im.u8(a) != now.u8(a); }
    bool diffIn(uint32_t a, uint32_t b) const { for (; a < b; ++a) if (diff(a)) return true; return false; }
    std::string place(uint64_t va) const {
        const uint32_t t = now.vaToRva(va);
        if (t != 0xFFFFFFFFu) { auto it = o.im.iat.find(t); return it != o.im.iat.end() ? "import " + it->second : o.im.sectionOf(t) || !now.sectionOf(t) ? Place(o, name, t) : now.sectionOf(t)->name + "+" + Num(t - now.sectionOf(t)->va) + " (an added section)"; }
        std::string s = opt.outside ? opt.outside(va) : ""; return s.empty() ? Num(va) + " (outside the program)" : s;
    }

    // Leaf functions are in no table; the calls to them say where they start. Only looked for when a change has no owner.
    bool leaves = false;
    uint32_t owner(uint32_t a) {
        uint32_t f = Owner(o, a); if (f || leaves) return f;
        leaves = true;
        for (auto& s : o.im.secs) if (s.exec()) for (uint32_t q = s.va; q + 5 <= s.va + std::max(s.vsize, s.rawsize) && o.im.valid(q, 5); ++q) if (o.im.u8(q) == 0xE8 && o.im.pdataAt(q)) {
            const uint64_t t = (uint64_t)((int64_t)q + 5 + (int32_t)o.im.u32(q + 1)); if (t >= o.im.sizeOfImage || !o.im.isExec((uint32_t)t) || o.im.pdataAt((uint32_t)t) || !t) continue;
            const uint8_t before = o.im.u8((uint32_t)t - 1); if (before == 0xCC || before == 0xC3 || before == 0x90 || before == 0 || t % 16 == 0) o.starts.emplace((uint32_t)t, "");
        }
        return Owner(o, a);
    }

    void put(Patch& p) {
        if (p.oldB.empty()) p.oldB = BytesAt(o.im, p.rva, p.size);
        if (p.newB.empty()) p.newB = BytesAt(now, p.rva, p.size);
        if (auto s = o.im.sectionOf(p.rva)) p.section = s->name; else if (auto s2 = now.sectionOf(p.rva)) p.section = s2->name;
        if (opt.loader && opt.loader(p)) { r.harm("loader", "call sites Windows rewrote itself when it loaded the file", p.rva); return; }
        r.patches.push_back(p);
    }

    // ---- code ----------------------------------------------------------------------------------------------------------
    uint32_t fb = 0, fe = 0; std::vector<Ins> fi;    // the original's instructions around the change
    size_t at(uint32_t a) const { size_t lo = 0, hi = fi.size(); while (lo + 1 < hi) { size_t m = (lo + hi) / 2; (fi[m].rva <= a ? lo : hi) = m; } return lo; }
    void around(uint32_t a, uint32_t fn) {
        if (a >= fb && a < fe) return;
        auto p = o.im.pdataAt(a); auto s = o.im.sectionOf(a); const uint32_t top = s->va + std::max(s->vsize, s->rawsize);
        if (p) { fb = p->begin; fe = p->end; } else { fb = fn ? fn : a; fe = std::min(o.im.nextPdataBegin(a), std::min(top, a + 0x400)); }
        fe = std::max(fe, a + 1); fi = Decode(cs, o.im, fb, std::min(fe, top)); if (!fi.empty()) fe = std::max(fe, fi.back().rva + fi.back().len);
    }

    void code(uint32_t& a, uint32_t top) {
        const uint32_t fn = owner(a);
        if (!o.im.pdataAt(a) && Filler(o.im, a, a + 1)) {   // free space between functions, or behind them?
            uint32_t b = a, e = a; while (b > 0 && a - b < 16 && Filler(o.im, b - 1, b)) --b; while (e < top && e - a < 16 && Filler(o.im, e, e + 1)) ++e;
            if (e - b >= 5) { cave(a, top); return; }
        }
        if (!o.im.pdataAt(a)) {   // or in the long nops behind a function
            auto& pd = o.im.pdata; auto it = std::upper_bound(pd.begin(), pd.end(), a, [](uint32_t v, const dc::RuntimeFn& f) { return v < f.begin; });
            if (it != pd.begin() && a - std::prev(it)->end < 32) {
                bool pad = true; for (auto& x : Decode(cs, o.im, std::prev(it)->end, a + 1)) pad &= x.id == X86_INS_NOP || x.id == X86_INS_INT3;
                if (pad) { cave(a, top); return; }
            }
        }
        around(a, fn);
        if (fi.empty()) { ++a; return; }
        size_t i = at(a); const uint32_t s = fi[i].rva; uint32_t end = s + fi[i].len;
        auto same = [&](size_t k) { auto v = Decode(cs, now, fi[k].rva, fi[k].rva + 1); return !v.empty() && !v[0].bad && v[0].id == fi[k].id && v[0].len == fi[k].len; };   // only its operands changed
        if (!same(i) && !(now.u8(s) == 0xCC && !diffIn(s + 1, end))) {
            uint32_t p = s; bool done = false;
            auto bound = [&](uint32_t x) { size_t k = at(x); return x >= fi.back().rva + fi.back().len ? x : fi[k].rva == x ? x : fi[k].rva + fi[k].len; };
            for (int guard = 0; guard < 4096 && !done; ++guard) {
                while (p < end || (p == end && p < fe && p < fi.back().rva + fi.back().len && diffIn(p, p + fi[at(p)].len) && !same(at(p)))) {
                    auto v = Decode(cs, now, p, p + 1); if (v.empty()) { p = end; break; }
                    p = v.back().rva + v.back().len; end = std::max(end, bound(p));
                    if (Ends(v[0])) {   // what follows is not run: only filler, or the rest of a cut instruction, still belongs to it
                        while (p < fe && end < fi.back().rva + fi.back().len && (now.u8(end) == 0x90 || now.u8(end) == 0xCC) && diff(end)) end = bound(end + 1);
                        done = true; break;
                    }
                }
                if (p <= end || done) break;
            }
        }
        std::vector<Ins> O, N; for (size_t k = i; k < fi.size() && fi[k].rva < end; ++k) O.push_back(fi[k]);
        for (uint32_t q = s; q < end;) {
            auto v = Decode(cs, now, q, q + 1); if (v.empty()) break;
            if (v.back().rva + v.back().len > end) { Ins x; x.rva = q; x.len = end - q; x.bad = true; x.text = "db " + HexBytes(BytesAt(now, q, end - q)); v = { x }; }
            N.insert(N.end(), v.begin(), v.end()); q = v.back().rva + v.back().len;
            if (Ends(v[0]) && q < end && now.u8(q) != 0x90 && now.u8(q) != 0xCC) { Ins x; x.rva = q; x.len = end - q; x.bad = true; x.text = "db " + HexBytes(BytesAt(now, q, end - q)) + " (left over)"; N.push_back(x); break; }
        }
        Patch p; p.rva = s; p.size = end - s; p.fn = fn; if (fn) p.fnName = Place(o, name, fn);
        p.oldAsm = Join(O); p.newAsm = Join(N); what(p, O, N);
        put(p); a = end;
    }

    void cave(uint32_t& a, uint32_t top) {
        uint32_t e = a + 1, last = a;
        for (; e < top && e - last <= 16; ++e) { if (o.im.pdataAt(e) || o.starts.count(e)) break; if (diff(e)) last = e; }
        Patch p; p.rva = a; p.size = last + 1 - a; p.kind = "added-code";
        auto v = Decode(cs, now, a, last + 1); p.newAsm = Join(v);
        size_t bad = 0; for (auto& x : v) bad += x.bad && x.len == 1;
        p.text = std::to_string(p.size) + (bad ? " bytes written into free space (not all of it is code)" : " bytes of added code in free space");
        caves[a] = last + 1; put(p); a = last + 1;
    }

    void what(Patch& p, const std::vector<Ins>& O, const std::vector<Ins>& N) {
        p.kind = "code"; p.text = std::to_string(O.size()) + " instruction(s) rewritten";
        if (O.empty() || N.empty()) return;
        if (now.u8(p.rva) == 0xCC && !diffIn(p.rva + 1, p.rva + p.size)) { p.kind = "breakpoint"; p.text = "breakpoint (int3), as a debugger sets it"; return; }
        const bool start = p.fn && p.rva == p.fn;
        // a jump to a fixed place, with what loads the address in front of it
        for (size_t k = 0; k < N.size(); ++k) {
            const Ins& j = N[k]; if (!Setup(j) && !Ends(j)) break; if (!Ends(j)) continue;
            uint64_t t = j.to ? j.to : k || j.id == X86_INS_JMP ? dc::ConstTarget(cs.h, now, p.rva, j.rva) : 0;
            if (!t) break;
            p.target = t; p.targetText = place(t);
            if (const uint32_t h = now.vaToRva(t); h != 0xFFFFFFFFu && now.valid(h, 5) && now.u8(h) == 0xE9 && !now.pdataAt(h)) p.targetText += ", which jumps on to " + place(t + 5 + (int64_t)(int32_t)now.u32(h + 1));
            if (IsJcc(O[0].id) && O.size() == 1 && O[0].to == t) { p.kind = "branch"; p.text = "the condition was removed: always jumps to " + p.targetText; return; }
            if (O.size() == 1 && O[0].id == X86_INS_JMP && O[0].to) { p.kind = "redirect"; p.text = "jump goes to " + p.targetText + " instead of " + place(O[0].to); return; }
            p.kind = "redirect"; const uint32_t tr = now.vaToRva(t); dc::Detour d;
            auto inside = [&](uint32_t a) { return p.fn && (o.im.pdataAt(a) ? o.im.ownerOf(a) == p.fn : a >= p.fn && a < p.fn + 0x10000 && Owner(o, a) == p.fn); };
            if (tr != 0xFFFFFFFFu && dc::FindDetour(cs.h, now, tr, inside, d)) p.back = d.back;
            p.text = (start ? "the whole function is redirected to " : "redirected to ") + p.targetText;
            if (p.back) p.text += p.back == p.rva + p.size ? ", then goes on behind the jump" : ", which can go on at rva " + Num(p.back);
            return;
        }
        bool nops = true; for (auto& x : N) nops &= Nop(x);
        if (nops) {
            if (O.size() == 1 && IsJcc(O[0].id)) { p.kind = "branch"; p.text = "the condition was removed: never jumps to " + place(O[0].to); return; }
            p.kind = "skip"; std::string s;
            for (auto& x : O) if (x.id == X86_INS_CALL) s += (s.empty() ? "call to " : ", call to ") + callee(x, o.im);
            p.text = "skipped: " + (s.empty() ? std::to_string(O.size()) + " instruction(s)" : s + (O.size() > 1 ? " and " + std::to_string(O.size() - 1) + " other instruction(s)" : "")); return;
        }
        if (start) for (size_t k = 0; k < N.size() && k < 4; ++k) {
            if (N[k].id == X86_INS_RET && !N[k].bad) { p.kind = "return"; p.text = "the function returns at once" + value(N, k); return; }
            if (!Nop(N[k]) && N[k].id != X86_INS_MOV && N[k].id != X86_INS_XOR && N[k].id != X86_INS_OR) break;
        }
        size_t nn = 0; for (auto& x : N) nn += !Nop(x);
        if (O.size() == 1 && nn == 1 && O[0].id == X86_INS_CALL) for (auto& x : N) if (x.id == X86_INS_CALL) {
            p.kind = "call-redirect"; p.target = x.to; p.targetText = callee(x, now); p.text = "call goes to " + p.targetText + " instead of " + callee(O[0], o.im); return; }
        if (O.size() == 1 && nn == 1 && IsJcc(O[0].id) && IsJcc(N[0].id)) {
            p.kind = "branch"; p.text = O[0].id != N[0].id ? "the condition was changed: " + word(O[0]) + " -> " + word(N[0]) : "jumps to " + place(N[0].to) + " instead of " + place(O[0].to);
            if (O[0].id != N[0].id && O[0].to != N[0].to) p.text += ", to " + place(N[0].to); return; }
        if (O.size() == 1 && N.size() == 1 && O[0].id == N[0].id) operands(p);
    }
    static std::string word(const Ins& i) { return i.text.substr(0, i.text.find(' ')); }
    std::string callee(const Ins& x, const Image& im) const {
        if (x.to) return place(x.to);
        One i(cs, im, x.rva); if (i.p && i.x().op_count == 1 && i.x().operands[0].type == X86_OP_MEM && i.x().operands[0].mem.base == X86_REG_RIP) return place(x.rva + x.len + i.x().operands[0].mem.disp + im.base);
        const size_t s = x.text.find(' '); return s == std::string::npos ? x.text : x.text.substr(s + 1);
    }
    std::string value(const std::vector<Ins>& N, size_t ret) const {
        std::string s;
        for (size_t k = 0; k < ret; ++k) {
            One i(cs, now, N[k].rva); if (!i.p || i.x().op_count != 2) continue; const auto* q = i.x().operands;
            if (q[0].type != X86_OP_REG || (q[0].reg != X86_REG_EAX && q[0].reg != X86_REG_RAX && q[0].reg != X86_REG_AL)) continue;
            if (i.p->id == X86_INS_XOR && q[1].type == X86_OP_REG && q[1].reg == q[0].reg) s = " with the value 0";
            else if (i.p->id == X86_INS_MOV && q[1].type == X86_OP_IMM) s = " with the value " + Num((uint64_t)q[1].imm); else s.clear();
        }
        return s;
    }
    void operands(Patch& p) const {   // the same instruction with another number in it
        One a(cs, o.im, p.rva), b(cs, now, p.rva); if (!a.p || !b.p || a.x().op_count != b.x().op_count) return;
        std::string s, kind;
        auto add = [&](const char* k, const std::string& t) { if (kind.empty()) kind = k; s += (s.empty() ? "" : "; ") + t; };
        auto mask = [](int64_t v, int size) { return size > 0 && size < 8 && v < -4095 ? (uint64_t)v & ((1ull << (size * 8)) - 1) : (uint64_t)v; };
        for (int k = 0; k < a.x().op_count; ++k) {
            const cs_x86_op &x = a.x().operands[k], &y = b.x().operands[k]; if (x.type != y.type) return;
            if (x.type == X86_OP_IMM && x.imm != y.imm) add("constant", "constant changed " + Num(mask(x.imm, x.size)) + " -> " + Num(mask(y.imm, y.size)));
            else if (x.type == X86_OP_REG && x.reg != y.reg) add("code", "uses " + std::string(cs_reg_name(cs.h, y.reg)) + " instead of " + cs_reg_name(cs.h, x.reg));
            else if (x.type == X86_OP_MEM) {
                if (x.mem.base != y.mem.base || x.mem.index != y.mem.index || x.mem.scale != y.mem.scale || x.mem.segment != y.mem.segment) add("code", "another memory address is used");
                else if (x.mem.disp != y.mem.disp) {
                    if (x.mem.base == X86_REG_RIP) { const uint64_t n = o.im.base + p.rva + p.size; add("address", "uses " + place(n + y.mem.disp) + " instead of " + place(n + x.mem.disp)); }
                    else add("constant", "offset changed " + Num((uint64_t)x.mem.disp) + " -> " + Num((uint64_t)y.mem.disp));
                }
            }
        }
        if (!s.empty()) { p.kind = kind; p.text = s; }
    }

    // ---- data ----------------------------------------------------------------------------------------------------------
    void data(uint32_t& a, uint32_t top) {
        auto it = std::upper_bound(o.relocs.begin(), o.relocs.end(), a);
        Patch p;
        if (it != o.relocs.begin() && a - *std::prev(it) < 8) {
            p.rva = *std::prev(it); p.size = 8; p.kind = "pointer"; p.target = now.u64(p.rva); p.targetText = place(p.target);
            p.text = "pointer leads to " + p.targetText + " instead of " + place(o.im.u64(p.rva)); put(p); a = p.rva + 8; return;
        }
        uint32_t last = a; for (uint32_t e = a + 1; e < top && e - last <= 4; ++e) { if (std::binary_search(o.relocs.begin(), o.relocs.end(), e)) break; if (diff(e)) last = e; }
        p.rva = a; p.size = last + 1 - a; p.kind = "data";
        auto text = [&](const Image& im, std::string& s, uint32_t& b) {
            auto pr = [&](uint32_t q) { const uint8_t c = im.u8(q); return c >= 0x20 && c < 0x7F; };
            b = a; while (b > 0 && a - b < 200 && pr(b - 1)) --b; uint32_t e = b; while (e - b < 400 && pr(e)) s += (char)im.u8(e++); return s.size() >= 4 && !im.u8(e) && e > a; };
        std::string s1, s2; uint32_t b1, b2;
        if (text(o.im, s1, b1) && text(now, s2, b2) && b1 == b2) { p.text = "text changed \"" + s1 + "\" -> \"" + s2 + "\""; a = std::max<uint32_t>(last + 1, b1 + (uint32_t)std::max(s1.size(), s2.size())); while (last + 1 < a && diffIn(last + 1, a)) { ++last; } p.size = last + 1 - p.rva; put(p); return; }
        uint32_t u = 0; for (uint32_t n : { 1u, 2u, 4u, 8u }) if ((p.rva & ~(n - 1)) + n > last) { u = n; break; }
        if (u == 1 || u == 2) { const uint32_t q = a & ~3u; if (!diffIn(q, a) && o.im.u32(q) < 0x10000000u && now.u32(q) < 0x10000000u) u = 4; }   // a small 32-bit number, most likely
        if (u == 1 || u == 2) {   // the upper bytes of a number with a fraction
            const uint32_t q = a & ~3u, w = a & ~7u; auto part = [](uint32_t v) { const uint32_t h = v >> 24 & 0x7F; return h >= 0x38 && h <= 0x4B; };
            if (a >= q + 2 && part(o.im.u32(q)) && part(now.u32(q))) u = q == w + 4 && !o.im.u32(w) && !now.u32(w) ? 8 : 4;
        }
        if (!u) { p.text = std::to_string(p.size) + " bytes of data changed"; put(p); a = last + 1; return; }
        p.rva = a & ~(u - 1); p.size = u;
        auto val = [&](const Image& im) { return u == 8 ? im.u64(p.rva) : u == 4 ? im.u32(p.rva) : u == 2 ? im.u16(p.rva) : im.u8(p.rva); };
        const uint64_t x = val(o.im), y = val(now); p.text = "value changed " + Num(x) + " -> " + Num(y);
        auto sane = [](double d) { const double f = std::fabs(d); return d == 0 || (f > 1e-5 && f < 1e7); };
        char t[96] = ""; if (u == 4) { float f, g; const uint32_t i = (uint32_t)x, j = (uint32_t)y; memcpy(&f, &i, 4); memcpy(&g, &j, 4); if (sane(f) && sane(g)) snprintf(t, sizeof t, " (as float: %g -> %g)", f, g); }
        if (u == 8) { double f, g; memcpy(&f, &x, 8); memcpy(&g, &y, 8); if (sane(f) && sane(g)) snprintf(t, sizeof t, " (as double: %g -> %g)", f, g); }
        p.text += t; p.evidence.push_back("read as a " + std::to_string(u * 8) + "-bit value; the file does not say what type it is"); put(p); a = p.rva + u;
    }
};

const char* const kDir[16] = { "export table", "import table", "resources", "unwind table", "", "relocation table", "debug information", "", "", "", "load configuration", "", "import addresses", "delay-import table", "", "" };

} // namespace

void DiffImages(Mod& o, const Image& now, const NameFn& name, const DiffOptions& opt, Report& r) {
    Differ d(o, now, name, opt, r); uint32_t tables[16] = {}, tabAt[16] = {};
    if (!d.cs.h) { r.notes.push_back("the disassembler could not be started"); return; }
    for (size_t i = 0; i < o.im.secs.size(); ++i) {
        auto& s = o.im.secs[i]; if (!s.exec() && !opt.data) continue;
        uint32_t top = s.va + std::max(s.vsize, s.rawsize); if (i + 1 < o.im.secs.size() && o.im.secs[i + 1].va > s.va) top = std::min(top, o.im.secs[i + 1].va);
        top = (uint32_t)std::min<uint64_t>(top, std::max(o.im.img.size(), now.img.size()));
        if (s.exec()) r.codeBytes += top - s.va;
        for (uint32_t a = s.va; a < top;) {
            if (!d.diff(a)) { ++a; continue; }
            if (r.patches.size() >= 20000) { r.notes.push_back("more than 20000 changes: the rest is not listed"); return; }
            int t = -1; if (!s.exec()) for (int k = 0; k < 16; ++k) if (*kDir[k] && o.dir[k][0] && a >= o.dir[k][0] && a - o.dir[k][0] < o.dir[k][1]) t = k;
            if (t >= 0) { if (!tables[t]++) tabAt[t] = a; ++a; continue; }
            if (s.exec()) d.code(a, top); else d.data(a, top);
        }
    }
    for (int k = 0; k < 16; ++k) if (tables[k]) r.changes.push_back({ "table", std::string(kDir[k]) + ": " + std::to_string(tables[k]) + " byte(s) changed", Conf::Exact, tabAt[k] });
}

// Who leads to each piece of added code.
void LinkCaves(Report& r, const Image& now) {
    for (auto& c : r.patches) if (c.kind == "added-code") for (auto& p : r.patches) {
        const uint32_t t = p.target ? now.vaToRva(p.target) : 0xFFFFFFFFu;
        if (&p != &c && t != 0xFFFFFFFFu && t + 4 >= c.rva && t < c.rva + c.size) c.from.push_back(p.rva);
    }
}

bool Against(const Mod& n, Mod& o, const NameFn& name, Report& r, std::string& err) {
    r.mode = "against"; r.file = n.im.path; r.other = o.im.path; r.base = n.im.base;
    for (auto& x : n.notes) r.notes.push_back(x); for (auto& x : o.notes) r.notes.push_back("original: " + x);
    auto section = [](const Mod& m, const dc::Section& s) { for (size_t i = 0; i < m.im.secs.size(); ++i) if (m.im.secs[i].va == s.va) return (int)i; return -1; };
    const std::string diffBuild = "these are two different builds, not a program and its patched copy; compare them with: reverseme builddiff";
    for (auto& s : o.im.secs) if (section(n, s) < 0) { err = "section " + s.name + " of the original is not at the same place (rva " + Num(s.va) + ") in the other file: " + diffBuild; return false; }
    if (o.im.base != n.im.base) { r.changes.push_back({ "header", "image base changed " + Num(o.im.base) + " -> " + Num(n.im.base) + " (addresses were adjusted before comparing)" }); Rebase(o, n.im.base); }
    uint64_t code = 0, ch = 0;
    for (auto& s : o.im.secs) if (s.exec()) for (uint32_t a = s.va; a < s.va + std::min(s.vsize ? s.vsize : s.rawsize, s.rawsize); ++a) { ++code; ch += o.im.u8(a) != n.im.u8(a); }
    if (ch > 4096 && ch * 5 > code) { err = Num(ch * 100 / code) + " percent of the code bytes differ: " + diffBuild; return false; }
    if (o.stamp != n.stamp) r.changes.push_back({ "header", "time stamp changed " + Num(o.stamp) + " -> " + Num(n.stamp) });

    DiffOptions opt; DiffImages(o, n.im, name, opt, r);
    Cs cs;
    for (size_t i = 0; i < n.im.secs.size(); ++i) {
        auto& s = n.im.secs[i]; const int k = section(o, s);
        if (k < 0) {
            r.changes.push_back({ "section", "section " + s.name + " was added (" + Num(n.sec[i].mapped) + " bytes" + (s.exec() ? ", code" : "") + (s.write() ? ", writable" : "") + ")", Conf::Exact, s.va });
            Patch p; if (AddedCode(cs, n, i, p)) r.patches.push_back(p);
            continue;
        }
        auto& q = o.im.secs[k];
        if (q.name != s.name) r.changes.push_back({ "section", "section " + q.name + " is now called " + s.name, Conf::Exact, s.va });
        if (q.vsize != s.vsize || q.rawsize != s.rawsize) r.changes.push_back({ "section", "section " + s.name + " changed its size " + Num(q.vsize) + " -> " + Num(s.vsize) + " (in the file " + Num(q.rawsize) + " -> " + Num(s.rawsize) + ")", Conf::Exact, s.va });
        if (q.chars != s.chars) r.changes.push_back({ "section", "section " + s.name + " changed its rights: " + (q.write() != s.write() ? s.write() ? "now writable" : "no longer writable" : q.exec() != s.exec() ? s.exec() ? "now code" : "no longer code" : "flags " + Num(q.chars) + " -> " + Num(s.chars)), Conf::Exact, s.va });
    }
    if (o.entry != n.entry) r.changes.push_back({ "entry", "entry point changed: " + (o.entry ? Place(o, name, o.entry) : "none") + " -> " + (n.entry ? Place(n, name, n.entry) : "none"), Conf::Exact, n.entry });
    auto imports = [](const Mod& m) { std::map<std::string, int> v; for (auto& x : m.im.iat) { auto d = m.im.iatDll.find(x.first); ++v[(d == m.im.iatDll.end() ? "" : d->second) + "!" + x.second]; } return v; };
    auto a = imports(o), b = imports(n);
    for (auto& x : b) if (!a.count(x.first)) r.changes.push_back({ "import", "import added: " + x.first });
    for (auto& x : a) if (!b.count(x.first)) r.changes.push_back({ "import", "import removed: " + x.first });
    std::map<std::string, uint32_t> ea, eb; for (auto& x : o.im.exports) ea[x.second] = x.first; for (auto& x : n.im.exports) eb[x.second] = x.first;
    for (auto& x : eb) { auto it = ea.find(x.first); if (it == ea.end()) r.changes.push_back({ "export", "export added: " + x.first, Conf::Exact, x.second }); else if (it->second != x.second) r.changes.push_back({ "export", "export " + x.first + " leads to " + Place(n, name, x.second) + " instead of " + Place(o, name, it->second), Conf::Exact, x.second }); }
    for (auto& x : ea) if (!eb.count(x.first)) r.changes.push_back({ "export", "export removed: " + x.first });
    if (o.sig != Mod::None && n.sig == Mod::None) r.changes.push_back({ "signature", "the signature was removed" });
    else if (o.sig == Mod::Matches && n.sig == Mod::Differs) r.changes.push_back({ "signature", "the signature no longer matches the contents" });
    if (o.checksum != n.checksum) r.changes.push_back({ "header", "checksum changed " + Num(o.checksum) + " -> " + Num(n.checksum) });
    LinkCaves(r, n.im);
    std::sort(r.patches.begin(), r.patches.end(), [](const Patch& x, const Patch& y) { return x.rva < y.rva; });
    return true;
}

} // namespace patchfind
