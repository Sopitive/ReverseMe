// lua/LuaDis.cpp -- `lua <file>`: compiled Lua of every version since 5.1, and LuaJIT's, as a listing.
//
// Game scripting is very often Lua, shipped pre-compiled. The chunk (what `luac` writes / `string.dump` produces) is read by
// LuaLoad.cpp / LuaJitDis.cpp; here are the command and the instructions of 5.1 - 5.3, which share one layout. The listings
// are the ones of the official `luac -l` and `luajit -bl`, so they can be checked against them (tests/lua.sh does).
#include "lua/LuaProto.h"
#include <cstdio>

namespace lua {

std::string Quote(const std::string& s) {
    std::string o = "\"";
    for (unsigned char c : s) switch (c) {
        case '"': o += "\\\""; break; case '\\': o += "\\\\"; break; case '\a': o += "\\a"; break; case '\b': o += "\\b"; break; case '\f': o += "\\f"; break;
        case '\n': o += "\\n"; break; case '\r': o += "\\r"; break; case '\t': o += "\\t"; break; case '\v': o += "\\v"; break;
        default: if (c < 32 || c >= 127) { char b[8]; snprintf(b, sizeof b, "\\%03d", c); o += b; } else o += (char)c;
    }
    return o + "\"";
}
std::string ConstText(const Proto& f, int idx, int v) {
    if (idx < 0 || idx >= (int)f.consts.size()) return "?";
    const K& k = f.consts[(size_t)idx];
    switch (k.t) {
        case K::Nil: return "nil"; case K::False: return "false"; case K::True: return "true"; case K::Int: return std::to_string(k.i); case K::Str: return Quote(k.s); case K::Other: return k.s;
        case K::Num: {
            char b[48]; snprintf(b, sizeof b, v >= 0x55 ? "%.15g" : "%.14g", k.d); std::string s = b;
            return v >= 0x53 && s.find_first_not_of("-0123456789") == std::string::npos ? s + ".0" : s; }     // a float, not an integer
    }
    return "?";
}
std::string UpvalText(const Proto& f, int i) { return i >= 0 && i < (int)f.upvalNames.size() && !f.upvalNames[(size_t)i].empty() ? f.upvalNames[(size_t)i] : "upval " + std::to_string(i); }
std::string FuncHeader(const Proto& f, const std::string& label) {
    char b[200]; snprintf(b, sizeof b, ":%d,%d> (%zu instructions)\n%d%s params, %d slots, %d upvalues, %zu locals, %zu constants, %zu functions\n", f.lineDefined, f.lastLineDefined, f.code.size(),
                          f.numparams, f.isVararg ? "+" : "", f.maxStack, f.nups, f.locals, f.consts.size() + f.nums.size(), f.protos.size());
    return "\n" + label + " <" + (f.source.empty() ? "?" : f.source) + b;
}
std::string LinePrefix(const Proto& f, size_t pc) {
    char b[40]; int line = pc < f.lines.size() ? f.lines[pc] : -1;
    if (line > 0) snprintf(b, sizeof b, "\t%zu\t[%d]\t", pc + 1, line); else snprintf(b, sizeof b, "\t%zu\t[-]\t", pc + 1);
    return b;
}

namespace {

// m: how the operands are packed (3 = A B C, x = A Bx, s = A sBx, m = Ax), then whether B and C are used
// (N no, U a number, R a register or jump, K a register or constant). note: what the comment resolves.
struct Op { const char *name, *m; char note; };
const Op k51[] = {
    {"MOVE", "3RN", 0}, {"LOADK", "xKN", 'k'}, {"LOADBOOL", "3UU", 0}, {"LOADNIL", "3RN", 0}, {"GETUPVAL", "3UN", 'u'}, {"GETGLOBAL", "xKN", 'g'}, {"GETTABLE", "3RK", 'c'}, {"SETGLOBAL", "xKN", 'g'}, {"SETUPVAL", "3UN", 'u'},
    {"SETTABLE", "3KK", 'b'}, {"NEWTABLE", "3UU", 0}, {"SELF", "3RK", 'c'}, {"ADD", "3KK", 'b'}, {"SUB", "3KK", 'b'}, {"MUL", "3KK", 'b'}, {"DIV", "3KK", 'b'}, {"MOD", "3KK", 'b'}, {"POW", "3KK", 'b'}, {"UNM", "3RN", 0}, {"NOT", "3RN", 0},
    {"LEN", "3RN", 0}, {"CONCAT", "3RR", 0}, {"JMP", "jRN", 'j'}, {"EQ", "3KK", 'b'}, {"LT", "3KK", 'b'}, {"LE", "3KK", 'b'}, {"TEST", "3RU", 0}, {"TESTSET", "3RU", 0}, {"CALL", "3UU", 0}, {"TAILCALL", "3UU", 0}, {"RETURN", "3UN", 0},
    {"FORLOOP", "sRN", 'j'}, {"FORPREP", "sRN", 'j'}, {"TFORLOOP", "3NU", 0}, {"SETLIST", "3UU", 'l'}, {"CLOSE", "3NN", 0}, {"CLOSURE", "xUN", 'h'}, {"VARARG", "3UN", 0} };
const Op k52[] = {
    {"MOVE", "3RN", 0}, {"LOADK", "xKN", 'k'}, {"LOADKX", "xNN", 0}, {"LOADBOOL", "3UU", 0}, {"LOADNIL", "3UN", 0}, {"GETUPVAL", "3UN", 'u'}, {"GETTABUP", "3UK", 'f'}, {"GETTABLE", "3RK", 'c'}, {"SETTABUP", "3KK", 't'}, {"SETUPVAL", "3UN", 'u'},
    {"SETTABLE", "3KK", 'b'}, {"NEWTABLE", "3UU", 0}, {"SELF", "3RK", 'c'}, {"ADD", "3KK", 'b'}, {"SUB", "3KK", 'b'}, {"MUL", "3KK", 'b'}, {"DIV", "3KK", 'b'}, {"MOD", "3KK", 'b'}, {"POW", "3KK", 'b'}, {"UNM", "3RN", 0}, {"NOT", "3RN", 0},
    {"LEN", "3RN", 0}, {"CONCAT", "3RR", 0}, {"JMP", "sRN", 'j'}, {"EQ", "3KK", 'b'}, {"LT", "3KK", 'b'}, {"LE", "3KK", 'b'}, {"TEST", "3NU", 0}, {"TESTSET", "3RU", 0}, {"CALL", "3UU", 0}, {"TAILCALL", "3UU", 0}, {"RETURN", "3UN", 0},
    {"FORLOOP", "sRN", 'j'}, {"FORPREP", "sRN", 'j'}, {"TFORCALL", "3NU", 0}, {"TFORLOOP", "sRN", 'j'}, {"SETLIST", "3UU", 'l'}, {"CLOSURE", "xUN", 'h'}, {"VARARG", "3UN", 0}, {"EXTRAARG", "mUU", 'x'} };
const Op k53[] = {
    {"MOVE", "3RN", 0}, {"LOADK", "xKN", 'k'}, {"LOADKX", "xNN", 0}, {"LOADBOOL", "3UU", 0}, {"LOADNIL", "3UN", 0}, {"GETUPVAL", "3UN", 'u'}, {"GETTABUP", "3UK", 'f'}, {"GETTABLE", "3RK", 'c'}, {"SETTABUP", "3KK", 't'}, {"SETUPVAL", "3UN", 'u'},
    {"SETTABLE", "3KK", 'b'}, {"NEWTABLE", "3UU", 0}, {"SELF", "3RK", 'c'}, {"ADD", "3KK", 'b'}, {"SUB", "3KK", 'b'}, {"MUL", "3KK", 'b'}, {"MOD", "3KK", 'b'}, {"POW", "3KK", 'b'}, {"DIV", "3KK", 'b'}, {"IDIV", "3KK", 'b'},
    {"BAND", "3KK", 'b'}, {"BOR", "3KK", 'b'}, {"BXOR", "3KK", 'b'}, {"SHL", "3KK", 'b'}, {"SHR", "3KK", 'b'}, {"UNM", "3RN", 0}, {"BNOT", "3RN", 0}, {"NOT", "3RN", 0}, {"LEN", "3RN", 0}, {"CONCAT", "3RR", 0}, {"JMP", "sRN", 'j'},
    {"EQ", "3KK", 'b'}, {"LT", "3KK", 'b'}, {"LE", "3KK", 'b'}, {"TEST", "3NU", 0}, {"TESTSET", "3RU", 0}, {"CALL", "3UU", 0}, {"TAILCALL", "3UU", 0}, {"RETURN", "3UN", 0}, {"FORLOOP", "sRN", 'j'}, {"FORPREP", "sRN", 'j'},
    {"TFORCALL", "3NU", 0}, {"TFORLOOP", "sRN", 'j'}, {"SETLIST", "3UU", 'l'}, {"CLOSURE", "xUN", 'h'}, {"VARARG", "3UN", 0}, {"EXTRAARG", "mUU", 'x'} };

void Disasm51(std::string& out, const Proto& f, const std::string& label, int v, Queue& queue) {
    const Op* ops = v == 0x51 ? k51 : v == 0x52 ? k52 : k53; size_t count = v == 0x51 ? sizeof k51 / sizeof *k51 : v == 0x52 ? sizeof k52 / sizeof *k52 : sizeof k53 / sizeof *k53;
    out += FuncHeader(f, label);
    for (size_t pc = 0; pc < f.code.size(); pc++) {
        uint32_t i = f.code[pc]; int op = (int)(i & 0x3F), a = (int)(i >> 6 & 0xFF), b = (int)(i >> 23), c = (int)(i >> 14 & 0x1FF), bx = (int)(i >> 14), sbx = bx - 131071, ax = (int)(i >> 6);
        out += LinePrefix(f, pc); if ((size_t)op >= count) { out += "OP_" + std::to_string(op) + " (unknown)\n"; continue; }
        const Op& o = ops[op]; char name[16]; snprintf(name, sizeof name, "%-9s\t", o.name); out += name;
        auto isK = [](int x) { return (x & 0x100) != 0; }; auto RK = [&](int x) { return " " + std::to_string(isK(x) ? -1 - (x & 0xFF) : x); };   // a constant k prints as -k-1
        auto C = [&](int x) { return ConstText(f, x & 0xFF, v); };
        switch (o.m[0]) {
            case '3': out += std::to_string(a); if (o.m[1] != 'N') out += RK(b); if (o.m[2] != 'N') out += RK(c); break;
            case 'x': out += std::to_string(a); if (o.m[1] != 'N') out += " " + std::to_string(o.m[1] == 'K' ? -1 - bx : bx); break;
            case 'j': out += std::to_string(sbx); break;
            case 's': out += std::to_string(a) + " " + std::to_string(sbx); break;
            case 'm': out += std::to_string(-1 - ax); break;
        }
        std::string s;
        switch (o.note) {
            case 'k': s = ConstText(f, bx, v); break;
            case 'x': s = ConstText(f, ax, v); break;
            case 'g': s = bx < (int)f.consts.size() && f.consts[(size_t)bx].t == K::Str ? f.consts[(size_t)bx].s : "?"; break;      // a global's name, without quotes
            case 'u': s = UpvalText(f, b); break;
            case 'f': s = UpvalText(f, b) + (isK(c) ? " " + C(c) : ""); break;
            case 't': s = UpvalText(f, a) + (isK(b) ? " " + C(b) : "") + (isK(c) ? " " + C(c) : ""); break;
            case 'c': if (isK(c)) s = C(c); break;
            case 'b': if (isK(b) || isK(c)) s = (isK(b) ? C(b) : "-") + " " + (isK(c) ? C(c) : "-"); break;
            case 'j': s = "to " + std::to_string((int)pc + sbx + 2); break;
            case 'h': { std::string sub = label + "." + std::to_string(bx); if (bx < (int)f.protos.size()) queue.push_back({ sub, f.protos[(size_t)bx].get() }); s = "function " + sub; break; }
            case 'l': if (c) s = std::to_string(c); else if (pc + 1 < f.code.size()) s = std::to_string((int)f.code[++pc]); break;     // too many for C: the next word holds the count
        }
        if (!s.empty()) out += "\t; " + s;
        out += "\n";
    }
}

} // namespace

// `lua <file> [--func LABEL] [--strings]`
int RunLua(int argc, char** argv) {
    std::string path, only; bool strings = false;
    for (int i = 2; i < argc; i++) { std::string a = argv[i];
        if (a == "--func" && i + 1 < argc) only = argv[++i];
        else if (a == "--strings") strings = true;
        else if (a.size() && a[0] != '-') path = a;
    }
    if (path.empty()) { fprintf(stderr, "usage: reverseme lua <file.luac> [--func LABEL] [--strings]\n"); return 1; }
    FILE* fp = fopen(path.c_str(), "rb");
    if (!fp) { fprintf(stderr, "[ERROR] cannot open %s\n", path.c_str()); return 2; }
    std::vector<uint8_t> buf; { fseek(fp, 0, SEEK_END); long sz = ftell(fp); fseek(fp, 0, SEEK_SET); if (sz > 0) { buf.resize((size_t)sz); buf.resize(fread(buf.data(), 1, (size_t)sz, fp)); } fclose(fp); }
    Rd r(buf.data(), buf.size()); std::string about, err; ProtoP top; int version = 0; bool jit = false;
    if (buf.size() >= 5 && memcmp(buf.data(), "\x1bLJ", 3) == 0) { jit = true; r.pos = 3; top = LoadJit(r, version, about, err); }
    else if (buf.size() >= 12 && memcmp(buf.data(), "\x1bLua", 4) == 0) {
        version = buf[4]; r.pos = 5;
        if (version >= 0x51 && version <= 0x55) top = LoadChunk(r, version, about, err);
        else { char b[96]; snprintf(b, sizeof b, "Lua %d.%d bytecode is not supported (5.1 to 5.5 and LuaJIT are)", version >> 4, version & 0xF); err = b; }
    } else err = "not compiled Lua (no \\x1bLua or \\x1bLJ at the start)";
    if (!top) { fprintf(stderr, "[ERROR] %s\n", err.c_str()); return 2; }
    printf("// %s\n// %s\n", path.c_str(), about.c_str());

    if (strings) {
        printf("// string constants:\n"); std::vector<const Proto*> stack = { top.get() }; int n = 0;
        while (!stack.empty()) { const Proto* f = stack.back(); stack.pop_back();
            for (auto& k : f->consts) if (k.t == K::Str) { printf("  %s\n", Quote(k.s).c_str()); n++; }
            for (auto& p : f->protos) stack.push_back(p.get());
        }
        printf("// %d string constant(s)\n", n); return 0;
    }
    // The whole tree (a function is listed once its parent creates it), or just --func.
    std::string out; Queue queue = { { "main", top.get() } };
    for (size_t q = 0; q < queue.size(); ++q) {
        auto [label, f] = queue[q]; std::string one;
        if (jit) DisasmJit(one, *f, label, version, queue); else if (version >= 0x54) Disasm54(one, *f, label, version, queue); else Disasm51(one, *f, label, version, queue);
        if (only.empty() || label == only) out += one;
    }
    if (!only.empty() && out.empty()) { fprintf(stderr, "[ERROR] no function labelled '%s' (try 'main', 'main.0', ...)\n", only.c_str()); return 1; }
    fputs(out.c_str(), stdout); return 0;
}

} // namespace lua
