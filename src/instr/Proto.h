// instr/Proto.h — a function's static prototype (the first line of its dc decompile, which
// carries the build's applied user types) parsed into typed parameters, and the formatting
// of live argument / return values by those types (trace, RM.proto).
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace instr {

class Target;

// One C type as the decompiler spells it ("__int64", "const char *", "it_point_t *").
struct CType {
    std::string text;          // as written, trimmed
    std::string base;          // without const/volatile/struct and pointer stars
    int ptr = 0;
    uint8_t size = 8;          // scalar size (pointers: 8; void: 0)
    bool isFloat = false, isSigned = true, isVoid = false;
};
CType ParseCType(const std::string& text);

struct Param { CType ty; std::string name; };
struct Proto {
    bool ok = false;
    std::string text;          // the signature line, e.g. "__int64 __fastcall it_add(__int64 a1, __int64 a2)"
    std::string name;
    CType ret;
    std::vector<Param> params;
    bool variadic = false;
};
// Parses a signature line; ok = false when it is not one.
Proto ParseProto(const std::string& line);
// The signature line of a decompile (the text before the body's '{').
std::string SignatureOf(const std::string& decompile);

// Where argument i lives at a function's entry (MS x64): rcx/rdx/r8/r9 or xmm0-3 by type for
// the first four, then the stack. Returns its raw 64-bit value.
struct ArgSource { virtual uint64_t gpr(int i) = 0; virtual uint64_t xmm(int i) = 0; virtual uint64_t stack(int i) = 0; virtual ~ArgSource() = default; };
uint64_t ArgBits(ArgSource& src, const CType& t, int i);

// A value of type t for display: integers in decimal (hex when large and unsigned), floats,
// strings behind char / wchar_t pointers, user structs behind pointers (one level), else hex.
std::string FormatValue(Target& tg, const CType& t, uint64_t bits, int depth = 0);

} // namespace instr
