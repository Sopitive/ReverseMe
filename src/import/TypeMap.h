#pragma once
//
// import/TypeMap.h -- IDA / Ghidra / Windows C type spellings -> the user-types subset (types/User.h).
//
// A database type is a C-like STRING ("unsigned __int8[8]", "struct _GUID *", "undefined4", "HANDLE",
// "int (__cdecl *)(void *)"). The mapper turns it into
//   spelling  what types::UserTypes::parseType accepts ("uint8_t", "s_x *", "void *")
//   dims      array dimensions peeled off the end ("[8]" -> {8})
//   fnptr     a function pointer (kept as `void *`)
// or fails with a reason ("unknown type 'X'", "128-bit integer"). Callers degrade, never abort.
//
#include <map>
#include <set>
#include <string>
#include <vector>
#include <cstdint>

namespace rmimport {

struct Mapped {
    bool ok = false;
    std::string spelling, why;
    std::vector<uint32_t> dims;
    bool fnptr = false;
    bool isVoid = false;           // plain `void` (a return type)
    bool structRef = false;        // names a struct/union (by value or through pointers)
    std::string structName;        // its C name
    int ptr = 0;                   // pointer depth
};

// A type the compiler defines itself (`__m128`, `__m256i`, `__int128`...): never emitted as a user struct (it would clash with
// <immintrin.h> / the keyword); members of that type become byte blobs, pointers to it `void *`.
bool IsCompilerBuiltin(const std::string& name);

// C identifier for a database type name ("Concurrency::details::_X", "_L::$ABC123" -> "Concurrency_details__X")
std::string CName(const std::string& orig);

class Mapper {
public:
    std::map<std::string, std::string> structC;     // database struct/union name -> C name
    std::map<std::string, std::string> typedefC;    // database typedef/enum name -> C name
    std::set<std::string> fnDefs;                   // database names of function definitions (a pointer to one is a function pointer)
    std::set<std::string> fnptrC;                   // C names of typedefs that are function pointers (spelled void *)
    std::set<std::string> forwardWanted;            // struct names referenced but not defined (forward-declared in the output)
    bool allowForward = true;

    Mapped map(const std::string& cType);
    // fixed-size scalar words only (no typedef or struct lookup): "unsigned __int16" -> "uint16_t"
    static bool Scalar(const std::string& words, std::string& spelling);
};

} // namespace rmimport
