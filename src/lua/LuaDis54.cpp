// lua/LuaDis54.cpp -- the instructions of Lua 5.4 and 5.5: 7-bit opcodes, a k bit, and operands that differ per opcode.
// The listing is `luac -l`'s, from its PrintCode.
#include "lua/LuaProto.h"
#include <cstdio>

namespace lua {
namespace {

// args: a b c; v w = 5.5's vB vC; S = sB, s = sC; x = Bx, X = sBx; J = sJ; m = Ax; i = the k bit as a number; k = "k" when it is set.
// note: what the comment resolves (Note() below).
struct Op { const char *name, *args; char note; };
const Op kOps[] = {
    {"MOVE", "ab", 0}, {"LOADI", "aX", 0}, {"LOADF", "aX", 0}, {"LOADK", "ax", 'k'}, {"LOADKX", "a", 'e'}, {"LOADFALSE", "a", 0}, {"LFALSESKIP", "a", 0}, {"LOADTRUE", "a", 0}, {"LOADNIL", "ab", 'o'},
    {"GETUPVAL", "ab", 'u'}, {"SETUPVAL", "ab", 'u'}, {"GETTABUP", "abc", 'f'}, {"GETTABLE", "abc", 0}, {"GETI", "abc", 0}, {"GETFIELD", "abc", 'c'},
    {"SETTABUP", "abck", 't'}, {"SETTABLE", "abck", 'q'}, {"SETI", "abck", 'q'}, {"SETFIELD", "abck", 'g'}, {"NEWTABLE", "abc", 'n'}, {"SELF", "abck", 'q'}, {"ADDI", "abs", 0},
    {"ADDK", "abc", 'c'}, {"SUBK", "abc", 'c'}, {"MULK", "abc", 'c'}, {"MODK", "abc", 'c'}, {"POWK", "abc", 'c'}, {"DIVK", "abc", 'c'}, {"IDIVK", "abc", 'c'}, {"BANDK", "abc", 'c'}, {"BORK", "abc", 'c'}, {"BXORK", "abc", 'c'},
    {"SHRI", "abs", 0}, {"SHLI", "abs", 0}, {"ADD", "abc", 0}, {"SUB", "abc", 0}, {"MUL", "abc", 0}, {"MOD", "abc", 0}, {"POW", "abc", 0}, {"DIV", "abc", 0}, {"IDIV", "abc", 0}, {"BAND", "abc", 0}, {"BOR", "abc", 0}, {"BXOR", "abc", 0}, {"SHL", "abc", 0}, {"SHR", "abc", 0},
    {"MMBIN", "abc", 'M'}, {"MMBINI", "aSci", 'F'}, {"MMBINK", "abci", 'G'}, {"UNM", "ab", 0}, {"BNOT", "ab", 0}, {"NOT", "ab", 0}, {"LEN", "ab", 0}, {"CONCAT", "ab", 0}, {"CLOSE", "a", 0}, {"TBC", "a", 0}, {"JMP", "J", 'j'},
    {"EQ", "abi", 0}, {"LT", "abi", 0}, {"LE", "abi", 0}, {"EQK", "abi", 'b'}, {"EQI", "aSi", 0}, {"LTI", "aSi", 0}, {"LEI", "aSi", 0}, {"GTI", "aSi", 0}, {"GEI", "aSi", 0}, {"TEST", "ai", 0}, {"TESTSET", "abi", 0},
    {"CALL", "abc", 'C'}, {"TAILCALL", "abck", 'T'}, {"RETURN", "abck", 'R'}, {"RETURN0", "", 0}, {"RETURN1", "a", 0}, {"FORLOOP", "ax", 'l'}, {"FORPREP", "ax", 'p'}, {"TFORPREP", "ax", 'P'}, {"TFORCALL", "ac", 0}, {"TFORLOOP", "ax", 'l'},
    {"SETLIST", "abc", 'L'}, {"CLOSURE", "ax", 'H'}, {"VARARG", "ac", 'V'}, {"VARARGPREP", "a", 0}, {"EXTRAARG", "m", 0} };
// 5.5: SHLI before SHRI, wider table sizes, and two opcodes more
const Op k55[] = { {"SHLI", "abs", 0}, {"SHRI", "abs", 0}, {"NEWTABLE", "avwk", 'N'}, {"SETLIST", "avwk", 'W'}, {"VARARG", "abck", 'V'}, {"GETVARG", "abc", 0}, {"ERRNNIL", "ax", 'E'}, {"VARARGPREP", "a", 0}, {"EXTRAARG", "m", 0} };
const int kCount = (int)(sizeof kOps / sizeof *kOps), kShri = 32, kNewTable = 19, kSetList = 78, kVararg = 80;

const Op* Find(int op, int v) {
    if (v == 0x55) {
        if (op == kShri || op == kShri + 1) return &k55[op - kShri];
        if (op == kNewTable) return &k55[2];
        if (op == kSetList) return &k55[3];
        if (op >= kVararg) return op - kVararg < 5 ? &k55[4 + op - kVararg] : nullptr;
    }
    return op < kCount ? &kOps[op] : nullptr;
}
const char* Event(int i) {
    static const char* const n[] = { "__index", "__newindex", "__gc", "__mode", "__len", "__eq", "__add", "__sub", "__mul", "__mod", "__pow", "__div", "__idiv", "__band", "__bor", "__bxor", "__shl", "__shr", "__unm", "__bnot", "__lt", "__le", "__concat", "__call", "__close" };
    return i >= 0 && i < (int)(sizeof n / sizeof *n) ? n[i] : "?";
}

} // namespace

void Disasm54(std::string& out, const Proto& f, const std::string& label, int v, Queue& queue) {
    out += FuncHeader(f, label);
    for (size_t at = 0; at < f.code.size(); ++at) {
        uint32_t i = f.code[at]; int pc = (int)at; const Op* o = Find((int)(i & 0x7F), v); out += LinePrefix(f, at);
        if (!o) { out += "OP_" + std::to_string(i & 0x7F) + " (unknown)\n"; continue; }
        int a = (int)(i >> 7 & 0xFF), k = (int)(i >> 15 & 1), b = (int)(i >> 16 & 0xFF), c = (int)(i >> 24), bx = (int)(i >> 15), ax = (int)(i >> 7), vb = b & 0x3F, vc = (int)(i >> 22);
        int extra = at + 1 < f.code.size() ? (int)(f.code[at + 1] >> 7) : 0, more = (int)((uint32_t)extra << 8);   // of the EXTRAARG that follows, if one does
        char name[16]; snprintf(name, sizeof name, "%-9s\t", o->name); out += name;
        bool first = true;
        for (const char* p = o->args; *p; ++p) {
            if (*p == 'k') { if (k) out += "k"; continue; }
            int x = 0;
            switch (*p) { case 'a': x = a; break; case 'b': x = b; break; case 'c': x = c; break; case 'v': x = vb; break; case 'w': x = vc; break; case 'S': x = b - 127; break; case 's': x = c - 127; break;
                          case 'x': x = bx; break; case 'X': x = bx - 65535; break; case 'J': x = ax - 16777215; break; case 'm': x = ax; break; case 'i': x = k; break; }
            if (!first) out += " ";
            first = false; out += std::to_string(x);
        }
        auto K = [&](int n) { return ConstText(f, n, v); }; auto N = [](int n) { return std::to_string(n); }; auto some = [&](int n, const char* w) { return (n ? N(n - 1) : "all") + w; };
        std::string s; bool has = true;
        switch (o->note) {
            case 'k': s = K(bx); break;
            case 'e': s = K(extra); break;
            case 'o': s = N(b + 1) + " out"; break;
            case 'u': s = UpvalText(f, b); break;
            case 'f': s = UpvalText(f, b) + " " + K(c); break;
            case 'c': s = K(c); break;
            case 't': s = UpvalText(f, a) + " " + K(b) + (k ? " " + K(c) : ""); break;
            case 'q': has = k != 0; if (k) s = K(c); break;
            case 'g': s = K(b) + (k ? " " + K(c) : ""); break;
            case 'n': s = N(c + more); break;
            case 'N': s = N(vc + more); break;
            case 'M': s = Event(c); break;
            case 'F': s = std::string(Event(c)) + (k ? " flip" : ""); break;
            case 'G': s = std::string(Event(c)) + " " + K(b) + (k ? " flip" : ""); break;
            case 'j': s = "to " + N(ax - 16777215 + pc + 2); break;
            case 'b': s = K(b); break;
            case 'C': s = some(b, " in ") + some(c, " out"); break;
            case 'T': s = N(b - 1) + " in"; break;
            case 'R': s = some(b, " out"); break;
            case 'l': s = "to " + N(pc - bx + 2); break;
            case 'p': s = "exit to " + N(pc + bx + 3); break;
            case 'P': s = "to " + N(pc + bx + 2); break;
            case 'L': has = k != 0; s = N(c + more); break;
            case 'W': has = k != 0; s = N(vc + more); break;
            case 'V': s = some(c, " out"); break;
            case 'E': s = bx ? K(bx - 1) : "?"; break;
            case 'H': { std::string sub = label + "." + N(bx); if (bx < (int)f.protos.size()) queue.push_back({ sub, f.protos[(size_t)bx].get() }); s = "function " + sub; break; }
            default: has = false;
        }
        if (has) out += "\t; " + s;
        out += "\n";
    }
}

} // namespace lua
