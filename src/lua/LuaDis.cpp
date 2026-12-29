// lua/LuaDis.cpp -- read and disassemble compiled Lua bytecode (.luac chunks).
//
// Game scripting is very often Lua, shipped pre-compiled. This parses the dumped chunk (the format
// `luac` writes / `string.dump` produces), walks the function-prototype tree, and disassembles each
// function's bytecode -- opcodes, operands, resolved constants / globals / upvalues, jump targets --
// matching the official `luac -l` listing so the output is verifiable. Lua 5.1 is implemented (the
// most common game version, and LuaJIT's source dialect); other versions are detected and reported.
//
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <memory>

namespace lua {
namespace {

// ---------- byte reader (honours the chunk header's endianness + int/size widths) ----------
struct Rd {
    const uint8_t* p; size_t n, pos = 0; bool little = true; int szInt = 4, szSizeT = 8, szNum = 8; bool bad = false;
    Rd(const uint8_t* d, size_t len) : p(d), n(len) {}
    uint8_t u8() { if (pos >= n) { bad = true; return 0; } return p[pos++]; }
    uint64_t raw(int w) { uint64_t v = 0; for (int i = 0; i < w; i++) { uint8_t b = u8(); if (little) v |= (uint64_t)b << (8 * i); else v = (v << 8) | b; } return v; }
    int32_t i32() { return (int32_t)(uint32_t)raw(szInt); }
    uint64_t sizeT() { return raw(szSizeT); }
    uint32_t insn() { return (uint32_t)raw(4); }
    double num() { uint64_t b = raw(szNum); double d; memcpy(&d, &b, sizeof d); return d; }   // assumes IEEE double (integral flag handled by caller)
    std::string str() { uint64_t len = sizeT(); if (len == 0) return ""; std::string s; s.resize(len); for (uint64_t i = 0; i < len; i++) s[i] = (char)u8(); if (!s.empty() && s.back() == '\0') s.pop_back(); return s; }
};

// ---------- Lua 5.1 constant ----------
struct K { int type; bool b; double num; std::string str; };   // type: 0 nil, 1 bool, 3 number, 4 string

struct Proto {
    std::string source; int lineDefined = 0, lastLineDefined = 0;
    int nups = 0, numparams = 0, isVararg = 0, maxStack = 0;
    std::vector<uint32_t> code;
    std::vector<K> consts;
    std::vector<std::shared_ptr<Proto>> protos;
    std::vector<int> lines;                       // source line per instruction
    std::vector<std::string> upvalNames;
    struct Loc { std::string name; int startpc, endpc; };
    std::vector<Loc> locals;
};

std::shared_ptr<Proto> loadFunc(Rd& r) {
    auto f = std::make_shared<Proto>();
    f->source = r.str();
    f->lineDefined = r.i32();
    f->lastLineDefined = r.i32();
    f->nups = r.u8();
    f->numparams = r.u8();
    f->isVararg = r.u8();
    f->maxStack = r.u8();
    int ncode = r.i32();
    if (ncode < 0 || (size_t)ncode > r.n) { r.bad = true; return f; }
    f->code.reserve(ncode);
    for (int i = 0; i < ncode && !r.bad; i++) f->code.push_back(r.insn());
    int nk = r.i32();
    for (int i = 0; i < nk && !r.bad; i++) {
        K k; k.type = r.u8();
        switch (k.type) {
            case 0: break;                           // nil
            case 1: k.b = r.u8() != 0; break;        // boolean
            case 3: k.num = r.num(); break;          // number
            case 4: k.str = r.str(); break;          // string
            default: r.bad = true; break;
        }
        f->consts.push_back(std::move(k));
    }
    int np = r.i32();
    for (int i = 0; i < np && !r.bad; i++) f->protos.push_back(loadFunc(r));
    // debug: line info, locals, upvalue names
    int nl = r.i32();
    for (int i = 0; i < nl && !r.bad; i++) f->lines.push_back(r.i32());
    int nloc = r.i32();
    for (int i = 0; i < nloc && !r.bad; i++) { Proto::Loc lv; lv.name = r.str(); lv.startpc = r.i32(); lv.endpc = r.i32(); f->locals.push_back(std::move(lv)); }
    int nup = r.i32();
    for (int i = 0; i < nup && !r.bad; i++) f->upvalNames.push_back(r.str());
    return f;
}

// ---------- Lua 5.1 opcodes + modes ----------
enum { iABC, iABx, iAsBx };
enum { ArgN, ArgU, ArgR, ArgK };                     // operand kinds (N=unused)
struct OpInfo { const char* name; int mode, b, c; };
const OpInfo OPS[] = {
    {"MOVE", iABC, ArgR, ArgN}, {"LOADK", iABx, ArgK, ArgN}, {"LOADBOOL", iABC, ArgU, ArgU}, {"LOADNIL", iABC, ArgR, ArgN},
    {"GETUPVAL", iABC, ArgU, ArgN}, {"GETGLOBAL", iABx, ArgK, ArgN}, {"GETTABLE", iABC, ArgR, ArgK}, {"SETGLOBAL", iABx, ArgK, ArgN},
    {"SETUPVAL", iABC, ArgU, ArgN}, {"SETTABLE", iABC, ArgK, ArgK}, {"NEWTABLE", iABC, ArgU, ArgU}, {"SELF", iABC, ArgR, ArgK},
    {"ADD", iABC, ArgK, ArgK}, {"SUB", iABC, ArgK, ArgK}, {"MUL", iABC, ArgK, ArgK}, {"DIV", iABC, ArgK, ArgK},
    {"MOD", iABC, ArgK, ArgK}, {"POW", iABC, ArgK, ArgK}, {"UNM", iABC, ArgR, ArgN}, {"NOT", iABC, ArgR, ArgN},
    {"LEN", iABC, ArgR, ArgN}, {"CONCAT", iABC, ArgR, ArgR}, {"JMP", iAsBx, ArgR, ArgN}, {"EQ", iABC, ArgK, ArgK},
    {"LT", iABC, ArgK, ArgK}, {"LE", iABC, ArgK, ArgK}, {"TEST", iABC, ArgR, ArgU}, {"TESTSET", iABC, ArgR, ArgU},
    {"CALL", iABC, ArgU, ArgU}, {"TAILCALL", iABC, ArgU, ArgU}, {"RETURN", iABC, ArgU, ArgN}, {"FORLOOP", iAsBx, ArgR, ArgN},
    {"FORPREP", iAsBx, ArgR, ArgN}, {"TFORLOOP", iABC, ArgN, ArgU}, {"SETLIST", iABC, ArgU, ArgU}, {"CLOSE", iABC, ArgN, ArgN},
    {"CLOSURE", iABx, ArgU, ArgN}, {"VARARG", iABC, ArgU, ArgN},
};
const int NOPS = (int)(sizeof(OPS) / sizeof(OPS[0]));
enum { OP_LOADK = 1, OP_GETUPVAL = 4, OP_GETGLOBAL = 5, OP_GETTABLE = 6, OP_SETGLOBAL = 7, OP_SETUPVAL = 8,
       OP_SETTABLE = 9, OP_SELF = 11, OP_ADD = 12, OP_SUB = 13, OP_MUL = 14, OP_DIV = 15, OP_MOD = 16,
       OP_POW = 17, OP_JMP = 22, OP_EQ = 23, OP_LT = 24, OP_LE = 25,
       OP_FORLOOP = 31, OP_FORPREP = 32, OP_SETLIST = 34, OP_CLOSURE = 36 };

// instruction field extraction (Lua 5.1 layout)
inline int GETOP(uint32_t i) { return i & 0x3F; }
inline int GETA(uint32_t i) { return (i >> 6) & 0xFF; }
inline int GETC(uint32_t i) { return (i >> 14) & 0x1FF; }
inline int GETB(uint32_t i) { return (i >> 23) & 0x1FF; }
inline int GETBx(uint32_t i) { return (i >> 14) & 0x3FFFF; }
inline int GETsBx(uint32_t i) { return GETBx(i) - 131071; }
inline bool ISK(int x) { return (x & 0x100) != 0; }   // BITRK = 1<<8
inline int INDEXK(int x) { return x & ~0x100; }
inline int MYK(int x) { return -1 - x; }

std::string quoteStr(const std::string& s) {
    std::string o = "\"";
    for (unsigned char c : s) {
        switch (c) { case '"': o += "\\\""; break; case '\\': o += "\\\\"; break; case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break; case '\0': o += "\\0"; break; case '\t': o += "\\t"; break;
            default: if (c < 32 || c >= 127) { char b[8]; snprintf(b, sizeof b, "\\%d", c); o += b; } else o += (char)c; }
    }
    o += "\""; return o;
}
std::string constStr(const Proto& f, int idx) {
    if (idx < 0 || idx >= (int)f.consts.size()) return "?";
    const K& k = f.consts[idx];
    switch (k.type) {
        case 0: return "nil";
        case 1: return k.b ? "true" : "false";
        case 3: { char b[40]; snprintf(b, sizeof b, "%.14g", k.num); return b; }
        case 4: return quoteStr(k.str);
    }
    return "?";
}
// a global / upvalue name reads the raw string constant (no quotes)
std::string rawStr(const Proto& f, int idx) {
    if (idx >= 0 && idx < (int)f.consts.size() && f.consts[idx].type == 4) return f.consts[idx].str;
    return "?";
}

void disasmProto(std::string& out, const Proto& f, const std::string& label, int fnIndex, std::vector<std::pair<std::string, const Proto*>>& queue) {
    char hdr[256];
    snprintf(hdr, sizeof hdr, "\n%s <%s:%d,%d> (%d instructions)\n%d%s params, %d slots, %d upvalues, %d locals, %d constants, %d functions\n",
             label.c_str(), f.source.empty() ? "?" : f.source.c_str(), f.lineDefined, f.lastLineDefined, (int)f.code.size(),
             f.numparams, f.isVararg ? "+" : "", f.maxStack, f.nups, (int)f.locals.size(), (int)f.consts.size(), (int)f.protos.size());
    out += hdr;
    for (size_t pc = 0; pc < f.code.size(); pc++) {
        uint32_t ins = f.code[pc];
        int op = GETOP(ins);
        int a = GETA(ins), b = GETB(ins), c = GETC(ins), bx = GETBx(ins), sbx = GETsBx(ins);
        int line = pc < f.lines.size() ? f.lines[pc] : -1;
        char pre[32];
        if (line > 0) snprintf(pre, sizeof pre, "\t%zu\t[%d]\t", pc + 1, line); else snprintf(pre, sizeof pre, "\t%zu\t[-]\t", pc + 1);
        out += pre;
        if (op >= NOPS) { char b2[64]; snprintf(b2, sizeof b2, "OP_%d (unknown)\n", op); out += b2; continue; }
        const OpInfo& oi = OPS[op];
        char name[16]; snprintf(name, sizeof name, "%-9s\t", oi.name); out += name;
        char args[64] = {0};
        if (oi.mode == iABC) {
            std::string s = std::to_string(a);
            if (oi.b != ArgN) { s += " "; s += std::to_string(ISK(b) ? MYK(INDEXK(b)) : b); }
            if (oi.c != ArgN) { s += " "; s += std::to_string(ISK(c) ? MYK(INDEXK(c)) : c); }
            strncpy(args, s.c_str(), sizeof args - 1);
        } else if (oi.mode == iABx) {
            std::string s = std::to_string(a) + " " + std::to_string(oi.b == ArgK ? MYK(bx) : bx);
            strncpy(args, s.c_str(), sizeof args - 1);
        } else { // iAsBx
            std::string s = (op == OP_JMP) ? std::to_string(sbx) : (std::to_string(a) + " " + std::to_string(sbx));
            strncpy(args, s.c_str(), sizeof args - 1);
        }
        out += args;
        // trailing comment, matching luac
        std::string cm;
        switch (op) {
            case OP_LOADK: cm = constStr(f, bx); break;
            case OP_GETUPVAL: case OP_SETUPVAL: cm = (b < (int)f.upvalNames.size()) ? f.upvalNames[b] : std::string("upval ") + std::to_string(b); break;
            case OP_GETGLOBAL: case OP_SETGLOBAL: cm = rawStr(f, bx); break;
            case OP_GETTABLE: case OP_SELF: if (ISK(c)) cm = constStr(f, INDEXK(c)); break;
            case OP_SETTABLE: case OP_ADD: case OP_SUB: case OP_MUL: case OP_DIV: case OP_MOD: case OP_POW:
            case OP_EQ: case OP_LE: case 24 /*LT*/:
                if (ISK(b) || ISK(c)) { cm = (ISK(b) ? constStr(f, INDEXK(b)) : std::string("-")) + " " + (ISK(c) ? constStr(f, INDEXK(c)) : std::string("-")); }
                break;
            case OP_JMP: case OP_FORLOOP: case OP_FORPREP: { cm = "to " + std::to_string((int)pc + sbx + 2); break; }
            case OP_CLOSURE: { int idx = bx; std::string sub = label + "." + std::to_string(idx); if (idx >= 0 && idx < (int)f.protos.size()) queue.push_back({sub, f.protos[idx].get()}); cm = "function " + sub; break; }
            case OP_SETLIST:
                // c is the batch number; c==0 means the real count is stored in the next code word (skipped).
                if (c == 0) { if (pc + 1 < f.code.size()) cm = std::to_string((int)f.code[pc + 1]); }
                else cm = std::to_string(c);
                break;
            default: break;
        }
        if (!cm.empty()) { out += "\t; "; out += cm; }
        out += "\n";
        if (op == OP_SETLIST && c == 0) pc++;   // the following word held the count, not an instruction
    }
    (void)fnIndex;
}

} // namespace

// `lua <file.luac> [--func LABEL] [--strings]`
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
    std::vector<uint8_t> buf; { fseek(fp, 0, SEEK_END); long sz = ftell(fp); fseek(fp, 0, SEEK_SET); if (sz > 0) { buf.resize(sz); size_t rd = fread(buf.data(), 1, sz, fp); buf.resize(rd); } fclose(fp); }
    if (buf.size() < 12 || memcmp(buf.data(), "\x1bLua", 4) != 0) {
        if (buf.size() >= 4 && (memcmp(buf.data(), "\x1bLJ", 3) == 0)) { fprintf(stderr, "[ERROR] this is LuaJIT bytecode (its format differs from standard Lua); not yet supported\n"); return 2; }
        fprintf(stderr, "[ERROR] not a Lua bytecode chunk (missing \\x1bLua signature)\n"); return 2;
    }
    int version = buf[4];
    if (version != 0x51) {
        fprintf(stderr, "[ERROR] Lua %d.%d bytecode is not yet supported by the native reader (only 5.1); the chunk header is otherwise valid\n", version >> 4, version & 0xF);
        return 2;
    }
    Rd r(buf.data(), buf.size());
    r.pos = 6;                              // past signature(4) + version(1) + format(1)
    r.little = r.u8() != 0;                 // endianness byte
    r.szInt = r.u8(); r.szSizeT = r.u8();
    int szInsn = r.u8(); r.szNum = r.u8();
    int integral = r.u8();
    if (szInsn != 4) { fprintf(stderr, "[ERROR] unsupported instruction size %d (expected 4)\n", szInsn); return 2; }
    printf("// %s\n// Lua 5.1 chunk  (%s-endian, int=%d, size_t=%d, number=%d%s)\n",
           path.c_str(), r.little ? "little" : "big", r.szInt, r.szSizeT, r.szNum, integral ? ", integer" : "");
    auto top = loadFunc(r);
    if (r.bad) { fprintf(stderr, "[ERROR] malformed or truncated chunk (parse ran past the end)\n"); return 2; }

    if (strings) {
        printf("// string constants:\n");
        std::vector<const Proto*> stack = {top.get()};
        int n = 0;
        while (!stack.empty()) { const Proto* f = stack.back(); stack.pop_back();
            for (auto& k : f->consts) if (k.type == 4) { printf("  %s\n", quoteStr(k.str).c_str()); n++; }
            for (auto& p : f->protos) stack.push_back(p.get());
        }
        printf("// %d string constant(s)\n", n);
        return 0;
    }

    // Walk the whole prototype tree (CLOSURE enqueues children); print all, or just --func.
    std::string out;
    std::vector<std::pair<std::string, const Proto*>> queue = {{"main", top.get()}};
    size_t qi = 0;
    while (qi < queue.size()) {
        auto [label, f] = queue[qi++];
        std::string one;
        disasmProto(one, *f, label, 0, queue);
        if (only.empty() || label == only) out += one;
    }
    if (!only.empty() && out.empty()) { fprintf(stderr, "[ERROR] no function labelled '%s' (try 'main', 'main.0', ...)\n", only.c_str()); return 1; }
    fputs(out.c_str(), stdout);
    return 0;
}

} // namespace lua
