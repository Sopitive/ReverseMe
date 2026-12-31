// lua/LuaJitDis.cpp -- LuaJIT's own bytecode (ESC "LJ": `luajit -b`, string.dump), 2.0 and 2.1. The dump format is in
// LuaJIT's lj_bcdump.h, the instructions in lj_bc.h; the listing is `luajit -bl`'s (jit/bc.lua).
#include "lua/LuaProto.h"
#include <algorithm>
#include <cstdio>

namespace lua {
namespace {

// The operands of each opcode, A B D: . none, v variable or slot, u upvalue, l literal, s signed literal, p nil/false/true,
// n number, S string, T table, F function, J jump, C cdata.
struct Op { const char *name, *m; };
const Op kOps[] = {
    {"ISLT", "v.v"}, {"ISGE", "v.v"}, {"ISLE", "v.v"}, {"ISGT", "v.v"}, {"ISEQV", "v.v"}, {"ISNEV", "v.v"}, {"ISEQS", "v.S"}, {"ISNES", "v.S"}, {"ISEQN", "v.n"}, {"ISNEN", "v.n"}, {"ISEQP", "v.p"}, {"ISNEP", "v.p"},
    {"ISTC", "v.v"}, {"ISFC", "v.v"}, {"IST", "..v"}, {"ISF", "..v"}, {"ISTYPE", "v.l"}, {"ISNUM", "v.l"}, {"MOV", "v.v"}, {"NOT", "v.v"}, {"UNM", "v.v"}, {"LEN", "v.v"},
    {"ADDVN", "vvn"}, {"SUBVN", "vvn"}, {"MULVN", "vvn"}, {"DIVVN", "vvn"}, {"MODVN", "vvn"}, {"ADDNV", "vvn"}, {"SUBNV", "vvn"}, {"MULNV", "vvn"}, {"DIVNV", "vvn"}, {"MODNV", "vvn"},
    {"ADDVV", "vvv"}, {"SUBVV", "vvv"}, {"MULVV", "vvv"}, {"DIVVV", "vvv"}, {"MODVV", "vvv"}, {"POW", "vvv"}, {"CAT", "vvv"}, {"KSTR", "v.S"}, {"KCDATA", "v.C"}, {"KSHORT", "v.s"}, {"KNUM", "v.n"}, {"KPRI", "v.p"}, {"KNIL", "v.v"},
    {"UGET", "v.u"}, {"USETV", "u.v"}, {"USETS", "u.S"}, {"USETN", "u.n"}, {"USETP", "u.p"}, {"UCLO", "v.J"}, {"FNEW", "v.F"}, {"TNEW", "v.l"}, {"TDUP", "v.T"}, {"GGET", "v.S"}, {"GSET", "v.S"},
    {"TGETV", "vvv"}, {"TGETS", "vvS"}, {"TGETB", "vvl"}, {"TGETR", "vvv"}, {"TSETV", "vvv"}, {"TSETS", "vvS"}, {"TSETB", "vvl"}, {"TSETM", "v.n"}, {"TSETR", "vvv"},
    {"CALLM", "vll"}, {"CALL", "vll"}, {"CALLMT", "v.l"}, {"CALLT", "v.l"}, {"ITERC", "vll"}, {"ITERN", "vll"}, {"VARG", "vll"}, {"ISNEXT", "v.J"}, {"RETM", "v.l"}, {"RET", "v.l"}, {"RET0", "v.l"}, {"RET1", "v.l"},
    {"FORI", "v.J"}, {"JFORI", "v.J"}, {"FORL", "v.J"}, {"IFORL", "v.J"}, {"JFORL", "v.l"}, {"ITERL", "v.J"}, {"IITERL", "v.J"}, {"JITERL", "v.l"}, {"LOOP", "v.J"}, {"ILOOP", "v.J"}, {"JLOOP", "v.l"}, {"JMP", "v.J"},
    {"BNOT", "v.v"}, {"BAND", "vvv"}, {"BOR", "vvv"}, {"BXOR", "vvv"}, {"BSHL", "vvv"}, {"BSHR", "vvv"}, {"BSAR", "vvv"},
    {"FUNCF", "v.."}, {"IFUNCF", "v.."}, {"JFUNCF", "v.l"}, {"FUNCV", "v.."}, {"IFUNCV", "v.."}, {"JFUNCV", "v.l"}, {"FUNCC", "v.."}, {"FUNCCW", "v.."} };
const int kCount = (int)(sizeof kOps / sizeof *kOps);

const Op* Find(int op, int version) {                  // 2.0 has no ISTYPE, ISNUM, TGETR, TSETR and no bit operators
    if (version < 2) { if (op >= 16) op += 2; if (op >= 59) ++op; if (op >= 64) ++op; if (op >= 92) op += 7; }
    return op < kCount ? &kOps[op] : nullptr;
}

double Double(uint32_t lo, uint32_t hi) { uint64_t b = (uint64_t)hi << 32 | lo; double d; memcpy(&d, &b, 8); return d; }
std::string Number(double d) { char b[40]; snprintf(b, sizeof b, "%.14g", d); return b; }

struct Loader {
    Rd& r; bool strip = false; std::string name; int version = 2; std::vector<ProtoP> stack;
    explicit Loader(Rd& rd) : r(rd) {}

    uint32_t uleb() { uint64_t v = 0; for (int s = 0; s < 35; s += 7) { uint8_t b = r.u8(); v |= (uint64_t)(b & 0x7F) << s; if (!(b & 0x80)) return (uint32_t)v; } r.bad = true; return 0; }
    uint32_t uleb33(bool& flag) {                      // the first byte's low bit is a flag, 6 bits of the number follow it
        uint8_t b = r.u8(); flag = b & 1; uint64_t v = b >> 1; if (v < 0x40) return (uint32_t)v;
        v &= 0x3F; for (int s = 6; s < 36; s += 7) { b = r.u8(); v |= (uint64_t)(b & 0x7F) << s; if (!(b & 0x80)) return (uint32_t)v; }
        r.bad = true; return 0;
    }
    std::string value() {                              // of a table constant
        uint32_t t = uleb();
        if (t >= 5) return Quote(r.bytes(t - 5));
        if (t == 3) return std::to_string((int32_t)uleb());
        if (t == 4) { uint32_t lo = uleb(), hi = uleb(); return Number(Double(lo, hi)); }
        return t == 0 ? "nil" : t == 1 ? "false" : "true";
    }
    K table() {
        K k; k.t = K::Other; uint32_t na = uleb(), nh = uleb(); if (na > r.n || nh > r.n) { r.bad = true; return k; }
        std::vector<std::string> items; for (uint32_t i = 0; i < na && !r.bad; ++i) { std::string v = value(); if (i || v != "nil") items.push_back((i ? "" : "[0]=") + v); }   // slot 0 is seldom used
        for (uint32_t i = 0; i < nh && !r.bad; ++i) { std::string a = value(), b = value(); items.push_back("[" + a + "]=" + b); }
        k.s = "{"; for (size_t i = 0; i < items.size(); ++i) { if (k.s.size() > 100) { k.s += ", ... " + std::to_string(items.size()) + " in all"; break; } k.s += (i ? ", " : "") + items[i]; }
        k.s += "}"; return k;
    }

    void proto(size_t end) {
        auto f = std::make_shared<Proto>(); int flags = r.u8(); f->isVararg = flags & 2; f->numparams = r.u8(); f->maxStack = r.u8(); f->nups = r.u8(); f->source = name;
        uint32_t nkgc = uleb(), nkn = uleb(), nbc = uleb(), dbg = 0, numline = 0; if (nkgc > r.n || nkn > r.n || nbc > r.n) { r.bad = true; return; }
        if (!strip && (dbg = uleb())) { f->lineDefined = (int)uleb(); numline = uleb(); f->lastLineDefined = f->lineDefined + (int)numline; }
        for (uint32_t i = 0; i < nbc && !r.bad; ++i) f->code.push_back((uint32_t)r.raw(4));
        for (int i = 0; i < f->nups; ++i) r.raw(2);
        for (uint32_t i = 0; i < nkgc && !r.bad; ++i) {
            K k; k.t = K::Other; uint32_t t = uleb(); int child = -1;
            if (t >= 5) { k.t = K::Str; k.s = r.bytes(t - 5); }
            else if (t == 1) k = table();
            else if (t == 0) { if (stack.empty()) { r.bad = true; break; } child = (int)f->protos.size(); f->protos.push_back(stack.back()); stack.pop_back(); k.s = "function"; }
            else {
                uint32_t lo = uleb(), hi = uleb(); uint64_t v = (uint64_t)hi << 32 | lo;
                if (t == 2) k.s = std::to_string((int64_t)v) + "LL"; else if (t == 3) k.s = std::to_string(v) + "ULL"; else { uint32_t l2 = uleb(), h2 = uleb(); k.s = Number(Double(lo, hi)) + "+" + Number(Double(l2, h2)) + "i"; }
            }
            f->consts.push_back(k); f->child.push_back(child);
        }
        for (uint32_t i = 0; i < nkn && !r.bad; ++i) { bool num; uint32_t lo = uleb33(num); K k; k.t = K::Num; k.d = num ? Double(lo, uleb()) : (double)(int32_t)lo; f->nums.push_back(k); }
        if (dbg && !r.bad) {
            size_t stop = std::min(r.pos + dbg, r.n); int w = numline < 256 ? 1 : numline < 65536 ? 2 : 4;
            for (uint32_t i = 0; i < nbc && r.pos < stop; ++i) f->lines.push_back(f->lineDefined + (int)r.raw(w));
            for (int i = 0; i < f->nups && r.pos < stop; ++i) { std::string s; while (r.pos < stop) { char c = (char)r.u8(); if (!c) break; s += c; } f->upvalNames.push_back(s); }
            while (r.pos < stop) { int t = r.u8(); if (!t) break; if (t >= 7) while (r.pos < stop && r.u8()) {} uleb(); uleb(); ++f->locals; }   // 1..6: the hidden loop variables
        }
        if (r.pos > end) r.bad = true;
        r.pos = end; stack.push_back(f);
    }
};

} // namespace

ProtoP LoadJit(Rd& r, int& version, std::string& about, std::string& err) {
    Loader L(r); version = L.version = r.u8(); if (version != 1 && version != 2) { err = "LuaJIT bytecode version " + std::to_string(version) + " is not supported (1 = LuaJIT 2.0, 2 = LuaJIT 2.1)"; return nullptr; }
    uint32_t flags = L.uleb(); L.strip = flags & 2; r.little = !(flags & 1); if (!L.strip) L.name = r.bytes(L.uleb());
    while (!r.bad) { uint32_t n = L.uleb(); if (!n) break; if (n > r.n - r.pos) { r.bad = true; break; } L.proto(r.pos + n); }
    if (r.bad || L.stack.size() != 1) { err = "malformed or truncated LuaJIT bytecode"; return nullptr; }
    about = std::string("LuaJIT 2.") + (version == 2 ? "1" : "0") + " bytecode  (" + (r.little ? "little" : "big") + "-endian" + (L.strip ? ", no debug information" : "") + (flags & 4 ? ", uses FFI" : "") + (flags & 8 ? ", 64-bit frames" : "") + ")";
    return L.stack[0];
}

void DisasmJit(std::string& out, const Proto& f, const std::string& label, int version, Queue& queue) {
    out += FuncHeader(f, label); std::vector<bool> target(f.code.size() + 2);
    auto jump = [](size_t pc, uint32_t i) { return (long)pc + (long)(i >> 16) - 0x7FFF; };        // pc counted from 1
    for (size_t n = 1; n <= f.code.size(); ++n) { const Op* o = Find((int)(f.code[n - 1] & 0xFF), version); if (o && o->m[2] == 'J') { long t = jump(n, f.code[n - 1]); if (t > 0 && (size_t)t < target.size()) target[(size_t)t] = true; } }
    for (size_t n = 1; n <= f.code.size(); ++n) {
        uint32_t i = f.code[n - 1], a = i >> 8 & 0xFF, d = i >> 16, b = i >> 24; const Op* o = Find((int)(i & 0xFF), version); char s[96];
        if (!o) { snprintf(s, sizeof s, "%04zu    OP_%u (unknown)\n", n, i & 0xFF); out += s; continue; }
        snprintf(s, sizeof s, "%04zu %s %-6s %3s ", n, target[n] ? "=>" : "  ", o->name, o->m[0] == '.' ? "" : std::to_string(a).c_str()); out += s;
        if (o->m[2] == 'J') { snprintf(s, sizeof s, "=> %04ld\n", jump(n, i)); out += s; continue; }
        bool three = o->m[1] != '.'; if (three) d &= 0xFF; else if (o->m[2] == '.') { out += "\n"; continue; }
        std::string c; size_t g = f.consts.size() - 1 - d; bool haveG = d < f.consts.size();
        switch (o->m[2]) {
            case 'S': c = haveG && f.consts[g].t == K::Str ? Quote(f.consts[g].s) : "?"; break;
            case 'n': c = d < f.nums.size() ? Number(f.nums[d].d - (!strcmp(o->name, "TSETM") ? 4503599627370496.0 : 0)) : "?"; break;
            case 'F': if (haveG && f.child[g] >= 0) { std::string sub = label + "." + std::to_string(f.child[g]); queue.push_back({ sub, f.protos[(size_t)f.child[g]].get() }); c = "function " + sub; } else c = "?"; break;
            case 'T': case 'C': c = haveG ? f.consts[g].s : "?"; break;
            case 'p': c = d == 0 ? "nil" : d == 1 ? "false" : "true"; break;
            case 'u': c = UpvalText(f, (int)d); break;
        }
        if (o->m[0] == 'u') c = UpvalText(f, (int)a) + (c.empty() ? "" : " ; " + c);
        long dd = o->m[2] == 's' && d > 32767 ? (long)d - 65536 : (long)d;
        if (three) snprintf(s, sizeof s, "%3u %3ld", b, dd); else snprintf(s, sizeof s, "%3ld", dd);
        out += s; if (!c.empty()) out += (three ? "  ; " : "      ; ") + c;
        out += "\n";
    }
}

} // namespace lua
