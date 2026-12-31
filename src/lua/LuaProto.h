#pragma once
// lua/LuaProto.h -- a compiled Lua function, as every version's chunk is read into, and the byte reader for them.
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace lua {

// Honours the chunk header's byte order and int / size_t / number widths.
struct Rd {
    const uint8_t* p; size_t n, pos = 0; bool little = true, bad = false, intNumbers = false; int szInt = 4, szSizeT = 8, szNum = 8;
    Rd(const uint8_t* d, size_t len) : p(d), n(len) {}
    uint8_t u8() { if (pos >= n) { bad = true; return 0; } return p[pos++]; }
    uint64_t raw(int w) { uint64_t v = 0; for (int i = 0; i < w; i++) { uint64_t b = u8(); if (little) v |= b << (8 * i); else v = v << 8 | b; } return v; }
    double num() {
        uint64_t b = raw(szNum);
        if (intNumbers) return szNum == 4 ? (double)(int32_t)b : (double)(int64_t)b;
        if (szNum == 4) { uint32_t w = (uint32_t)b; float f; memcpy(&f, &w, 4); return f; }
        double d; memcpy(&d, &b, sizeof d); return d;
    }
    std::string bytes(uint64_t len) { if (len > n - pos) { bad = true; return ""; } std::string s((const char*)p + pos, (size_t)len); pos += (size_t)len; return s; }
};

struct K { enum T { Nil, False, True, Int, Num, Str, Other } t = Nil; int64_t i = 0; double d = 0; std::string s; };   // Other: s says what (LuaJIT tables)

struct Proto {
    std::string source; int lineDefined = 0, lastLineDefined = 0, nups = 0, numparams = 0, maxStack = 0; bool isVararg = false;
    std::vector<uint32_t> code; std::vector<K> consts;             // LuaJIT: the collectable ones; its numbers are in nums
    std::vector<K> nums; std::vector<int> child;                   // LuaJIT: child[i] = the function constant i is, or -1
    std::vector<std::shared_ptr<Proto>> protos;
    std::vector<int> lines;                                        // source line per instruction
    std::vector<std::string> upvalNames; size_t locals = 0;
};
using ProtoP = std::shared_ptr<Proto>;
using Queue = std::vector<std::pair<std::string, const Proto*>>;   // label, function: CLOSURE adds to it

std::string Quote(const std::string& s);                           // as luac prints a string constant
std::string ConstText(const Proto& f, int idx, int version);
std::string UpvalText(const Proto& f, int idx);
std::string FuncHeader(const Proto& f, const std::string& label);
std::string LinePrefix(const Proto& f, size_t pc);                 // "\tPC\t[line]\t"

ProtoP LoadChunk(Rd& r, int version, std::string& about, std::string& err);   // 0x51 .. 0x55; r at the byte after the version
void Disasm54(std::string& out, const Proto& f, const std::string& label, int version, Queue& queue);
ProtoP LoadJit(Rd& r, int& version, std::string& about, std::string& err);    // r at the byte after ESC 'L' 'J'
void DisasmJit(std::string& out, const Proto& f, const std::string& label, int version, Queue& queue);

} // namespace lua
