// lua/LuaLoad.cpp -- reading a compiled Lua chunk (ldump.c / lundump.c of each version). What changed:
//   5.1  widths in the header; the debug block last
//   5.2  upvalue descriptions, the source name moved to the debug block
//   5.3  integers and floats apart, short string sizes in one byte, the source back in front
//   5.4  variable-length integers, line numbers as deltas with an absolute entry now and then
//   5.5  the other variable-length order, repeated strings by index, code and line tables aligned in the file
#include "lua/LuaProto.h"
#include <cstdio>

namespace lua {
namespace {

const int kDeepest = 200;                              // Lua's own limit on nested functions (LUAI_MAXCCALLS)

struct Loader {
    Rd& r; int v; size_t base; int szInteger = 8;      // base: where the chunk starts, for 5.5's alignment
    std::vector<std::string> saved;                    // 5.5: strings already read
    Loader(Rd& rd, int version, size_t start) : r(rd), v(version), base(start) {}

    uint64_t var() {                                   // 5.4: the last byte is marked; 5.5: all but the last are
        uint64_t x = 0; for (int k = 0; k < 10; ++k) { uint8_t b = r.u8(); x = x << 7 | (b & 0x7F); if (((b & 0x80) != 0) == (v == 0x54)) return x; }
        r.bad = true; return 0;
    }
    int integer() { uint64_t x = v >= 0x54 ? var() : r.raw(r.szInt); if (x > 0x7FFFFFFF) { r.bad = true; return 0; } return (int)x; }
    int count() { int n = integer(); if ((size_t)n > r.n) { r.bad = true; return 0; } return n; }   // each item takes a byte at least
    void align(size_t a) { while ((r.pos - base) % a && !r.bad) r.u8(); }

    bool str(std::string& s) {                         // false: no string there
        s.clear(); uint64_t n;
        if (v == 0x55) {
            n = var();
            if (!n) { uint64_t i = var(); if (!i) return false; if (i > saved.size()) { r.bad = true; return false; } s = saved[(size_t)i - 1]; return true; }
            s = r.bytes(n); if (!s.empty()) s.pop_back();              // stored with its NUL
            saved.push_back(s); return true;
        }
        if (v == 0x54) n = var(); else if (v == 0x53) { n = r.u8(); if (n == 0xFF) n = r.raw(r.szSizeT); } else n = r.raw(r.szSizeT);
        if (!n) return false;
        if (v >= 0x53) s = r.bytes(n - 1); else { s = r.bytes(n); if (!s.empty()) s.pop_back(); }
        return true;
    }

    K constant() {
        K k; int t = r.u8();
        switch (t) {
            case 0: return k;
            case 1: k.t = v >= 0x54 ? K::False : r.u8() ? K::True : K::False; return k;
            case 0x11: if (v < 0x54) break; k.t = K::True; return k;
            case 3: case 0x13:
                if (v < 0x53 ? t == 0x13 : false) break;
                if (v >= 0x53 && (t == 3) == (v >= 0x54)) {            // 5.3 numbers the kinds the other way round
                    k.t = K::Int; if (v == 0x55) { uint64_t x = var(); k.i = (int64_t)(x & 1 ? ~(x >> 1) : x >> 1); } else k.i = szInteger == 4 ? (int64_t)(int32_t)r.raw(4) : (int64_t)r.raw(szInteger);
                } else { k.t = K::Num; k.d = r.num(); }
                return k;
            case 4: case 0x14: if (v < 0x53 && t == 0x14) break; k.t = K::Str; str(k.s); return k;
        }
        r.bad = true; return k;
    }

    void code(Proto& f) { int n = count(); if (v == 0x55) align(4); for (int i = 0; i < n && !r.bad; ++i) f.code.push_back((uint32_t)r.raw(4)); }
    void constants(Proto& f) { int n = count(); for (int i = 0; i < n && !r.bad; ++i) f.consts.push_back(constant()); }
    void children(Proto& f, int depth) { int n = count(); for (int i = 0; i < n && !r.bad; ++i) f.protos.push_back(func(f.source, depth + 1)); }
    void upvalues(Proto& f) { f.nups = count(); for (int i = 0; i < f.nups && !r.bad; ++i) { r.u8(); r.u8(); if (v >= 0x54) r.u8(); } }
    void debug(Proto& f) {
        int n = count();
        if (v < 0x54) for (int i = 0; i < n && !r.bad; ++i) f.lines.push_back(integer());
        else {
            std::vector<int8_t> d; for (int i = 0; i < n && !r.bad; ++i) d.push_back((int8_t)r.u8());
            std::vector<std::pair<int, int>> at; int m = count(); if (v == 0x55 && m) align((size_t)r.szInt);
            for (int i = 0; i < m && !r.bad; ++i) { int pc = v == 0x55 ? (int)r.raw(r.szInt) : integer(), l = v == 0x55 ? (int)r.raw(r.szInt) : integer(); at.push_back({ pc, l }); }
            int line = f.lineDefined; size_t a = 0;
            for (int pc = 0; pc < (int)d.size(); ++pc) { if (a < at.size() && at[a].first == pc) line = at[a++].second; else line = (int)((unsigned)line + (unsigned)(int)d[(size_t)pc]); f.lines.push_back(line); }
        }
        std::string s; n = count(); f.locals = (size_t)n; for (int i = 0; i < n && !r.bad; ++i) { str(s); integer(); integer(); }
        n = count(); for (int i = 0; i < n && !r.bad; ++i) { str(s); f.upvalNames.push_back(s); }
    }

    ProtoP func(const std::string& parent, int depth) {
        auto f = std::make_shared<Proto>(); if (depth > kDeepest) { r.bad = true; return f; }
        auto source = [&] { if (!str(f->source)) f->source = parent; };
        if (v == 0x51 || v == 0x53 || v == 0x54) source();
        f->lineDefined = integer(); f->lastLineDefined = integer();
        if (v == 0x51) f->nups = r.u8();
        f->numparams = r.u8(); int flag = r.u8(); f->isVararg = v == 0x55 ? (flag & 3) != 0 : flag != 0; f->maxStack = r.u8();
        code(*f); constants(*f);
        if (v == 0x52) { children(*f, depth); upvalues(*f); source(); }
        else { if (v != 0x51) upvalues(*f); children(*f, depth); if (v == 0x55) source(); }
        debug(*f); return f;
    }
};

// 5.2's functions name their source after their children, so those have not seen it.
void NameChildren(Proto& f) { for (auto& p : f.protos) { if (p->source.empty()) p->source = f.source; NameChildren(*p); } }

} // namespace

ProtoP LoadChunk(Rd& r, int v, std::string& about, std::string& err) {
    Loader L(r, v, r.pos - 5); int insn = 4; char b[160];
    if (r.u8() != 0) { err = "the chunk says it is not in the official format (a modified Lua)"; return nullptr; }
    static const char kData[] = "\x19\x93\r\n\x1a\n";
    auto data = [&] { return r.bytes(6) == std::string(kData, 6); };
    if (v <= 0x52) {
        r.little = r.u8() != 0; r.szInt = r.u8(); r.szSizeT = r.u8(); insn = r.u8(); r.szNum = r.u8(); r.intNumbers = r.u8() != 0;
        if (v == 0x52 && !data()) { err = "damaged header (converted as text?)"; return nullptr; }
    } else {
        if (!data()) { err = "damaged header (converted as text?)"; return nullptr; }
        auto order = [&](int w, uint8_t low) { size_t at = r.pos; r.raw(w); r.little = at < r.n && r.p[at] == low; };   // a known number shows the byte order
        if (v == 0x55) { r.szInt = r.u8(); order(r.szInt, 0x88); insn = r.u8(); r.raw(insn); L.szInteger = r.u8(); r.raw(L.szInteger); r.szNum = r.u8(); r.raw(r.szNum); }
        else { if (v == 0x53) { r.szInt = r.u8(); r.szSizeT = r.u8(); } insn = r.u8(); L.szInteger = r.u8(); r.szNum = r.u8(); order(L.szInteger, 0x78); r.raw(r.szNum); }
        r.u8();                                        // the main function's upvalue count again
    }
    auto width = [](int w) { return w == 4 || w == 8; };
    if (r.bad || insn != 4 || !width(r.szInt) || !width(r.szSizeT) || !width(r.szNum) || !width(L.szInteger)) { err = "sizes in the header this reader does not know"; return nullptr; }
    if (v <= 0x53) snprintf(b, sizeof b, "Lua %d.%d chunk  (%s-endian, int=%d, size_t=%d, number=%d%s)", v >> 4, v & 15, r.little ? "little" : "big", r.szInt, r.szSizeT, r.szNum, r.intNumbers ? ", integer" : "");
    else snprintf(b, sizeof b, "Lua %d.%d chunk  (%s-endian, integer=%d, number=%d)", v >> 4, v & 15, r.little ? "little" : "big", L.szInteger, r.szNum);
    about = b; auto f = L.func("", 0); if (r.bad) { err = "malformed or truncated chunk (parse ran past the end)"; return nullptr; }
    if (v == 0x52) NameChildren(*f);
    return f;
}

} // namespace lua
