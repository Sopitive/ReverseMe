// instr/Instr.h — `reverseme instrument` (JavaScript, a Frida-compatible API subset, run in
// the reverseme process by QuickJS-ng) and `reverseme trace` (frida-trace-like call logging),
// both on the live hook-session API (LiveSession.h). docs/INSTRUMENT.md is the user guide.
//
// The static side (names, decompiler, user types) lives in Cli.cpp; it reaches this code only
// through StaticHost, filled by instr/CliHook.h (compiled inside Cli.cpp), so nothing here
// includes a CLI header. `module` is a file name ("game.dll"), `path` that file on disk (the
// live process's mapping of it), rvas are relative to the image.
#pragma once
#include <cstdint>
#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace instr {

// A user type (types/User.h) as readers need it. Anonymous members are flattened into
// their parent with their offsets adjusted.
struct TypeRef {
    std::string spelled;       // "it_point_t *", "uint32_t", "char"
    std::string base;          // the base type ("it_point" for a struct), no pointer stars
    int ptr = 0;               // pointer depth (a function pointer counts as 1)
    uint8_t size = 0;          // scalar base size (0: void or struct)
    bool isFloat = false, isSigned = false, isStruct = false;
};
struct Field {
    std::string name;
    uint32_t off = 0, elemSize = 0;
    std::vector<uint32_t> dims;    // array dimensions (empty: one element)
    TypeRef ty;
    uint32_t count() const { uint32_t n = 1; for (auto d : dims) n *= d; return n; }
};
struct StructInfo { std::string name; uint32_t size = 0; bool isUnion = false; std::vector<Field> fields; };

struct StaticHost {
    // The name at exactly rva ("" = none), and the nearest named address at or below rva.
    std::function<std::string(const std::string& module, const std::string& path, uint32_t rva)> nameAt;
    std::function<bool(const std::string& module, const std::string& path, uint32_t rva, std::string& name, uint32_t& at)> nameBelow;
    // <name|rva|module+off> -> rva. 1 found, 0 unknown, -1 refused: the name is on several
    // addresses (err lists them; the duplicate-name refusal every verb applies).
    std::function<int(const std::string& module, const std::string& path, const std::string& tok, uint32_t& rva, std::string& err)> resolve;
    // Name rva in the annotation store (by "instrument"); refused when the name is already
    // on another address.
    std::function<bool(const std::string& module, const std::string& path, uint32_t rva, const std::string& name, std::string& err)> setName;
    // Every named address (project, store, exports), for trace patterns.
    std::function<std::vector<std::pair<uint32_t, std::string>>(const std::string& module, const std::string& path)> names;
    // The function containing rva (.pdata / discovery). `cheap`: .pdata only (symbolizing).
    std::function<bool(const std::string& module, const std::string& path, uint32_t rva, bool cheap, uint32_t& start, uint32_t& end)> functionAt;
    // Static decompile (dc, with the build's user types and names) of the function at rva.
    std::function<bool(const std::string& module, const std::string& path, uint32_t rva, std::string& out, std::string& err)> decompile;
    // A user type of the module's build: "it_point_t", "struct s_x", "s_x *" (pointers ignored).
    std::function<bool(const std::string& module, const std::string& path, const std::string& type, StructInfo& out, std::string& err)> structInfo;
};

int RunInstrument(int argc, char** argv, const StaticHost& host);
int RunTrace(int argc, char** argv, const StaticHost& host);

} // namespace instr
