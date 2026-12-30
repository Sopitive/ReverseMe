#pragma once
// import/IdbTypes.h -- IDA type-string (tinfo_t) decoder + TIL (local types) parser.
//
// Used by IdbNative.cpp to turn the serialized type info in an IDA database into readable C:
// function prototypes (ret/cc/params), typed globals, typedefs, enums, and struct/union layouts
// (members + offsets, computed by natural alignment -- see DecodeStruct). Verified byte-for-byte
// against ida-pro-mcp ground truth. A UDT whose type string we can't fully model (image-base-relative
// pointers, some bitfield packings) is detected (incomplete consumption of the type string) and left
// for --idalib rather than emitted wrong; bitmask ("bitfield") enums are likewise skipped.
//
#include <cstdint>
#include <string>
#include <vector>
#include <map>
#include <set>

namespace rmimport {

// Parsed TIL "Local type definitions" section.
struct TilTypes {
    struct Def { std::string name, typeInfo, fields; uint64_t ordinal = 0; };
    std::string title, base;
    uint32_t format = 0, flags = 0;
    std::vector<Def> defs;                      // the 'types' bucket (ordinal-numbered)
    std::map<uint64_t, std::string> ord2name;   // ordinal -> type name (for #N resolution)
    bool parse(const uint8_t* buf, size_t n);   // buf points at "IDATIL"; false if not a TIL
};

// A decoded function signature.
struct DecodedFunc {
    bool isFunc = false, voidArg = false;
    std::string ret, cc;                        // return type spelling, calling convention
    std::vector<std::pair<std::string, std::string>> params;  // (type, name)
};

// Decode a serialized tinfo into a C type-name spelling. `fields` supplies member/arg names.
// `ord2name` resolves #N ordinal refs. If `fn` != null and the type is a function, it is filled.
std::string RenderType(const uint8_t* bytes, size_t n, const std::vector<std::string>& fields,
                       int wordsize, const std::map<uint64_t, std::string>& ord2name, DecodedFunc* fn);

// Split a TIL/netnode length-prefixed name list ({len, name[len-1]} ...) into names.
std::vector<std::string> SplitFieldNames(const std::string& buf);

// A decoded typedef (name -> target spelling) and enum (name + values).
struct DecodedTypedef { std::string name, target; bool ok = false; };
struct DecodedEnum { std::string name; int bytes = 4; bool bitmask = false; std::vector<std::pair<std::string, uint64_t>> values; bool ok = false; };

DecodedTypedef DecodeTypedef(const TilTypes::Def& d, int wordsize, const std::map<uint64_t, std::string>& ord2name);
DecodedEnum    DecodeEnum(const TilTypes::Def& d, int wordsize);
bool IsEnumDef(const std::string& typeInfo);
bool IsTypedefDef(const std::string& typeInfo);
bool IsUdtDef(const std::string& typeInfo);

// A decoded struct/union member and the whole UDT, with offsets computed by natural (compiler-
// default) alignment. See DecodeStruct.
struct DecMember { std::string name, type; int64_t off = 0, size = 0; bool bitfield = false; int bitSize = 0; };
struct DecodedStruct { std::string name, alias; bool isUnion = false; int64_t size = 0; std::vector<DecMember> members; bool ok = false; };
// `alias` non-empty means the def is really `typedef <alias> <name>;` (e.g. `typedef _FOO FOO;`) --
// the caller should emit a typedef, not a struct. `ok` stays false in that case.

// Type-size resolver shared across a database's structs: maps each TIL type name to its
// (size, align) once, so member offsets can be laid out. Build once, reuse for every DecodeStruct.
struct TypeDB {
    std::map<std::string, const TilTypes::Def*> byName;
    const std::map<uint64_t, std::string>* ord2name = nullptr;
    int wordsize = 8;
    std::map<std::string, std::pair<int64_t, int64_t>> memo;   // name -> (size, align)
    std::set<std::string> inProg;                              // cycle guard
};
TypeDB BuildTypeDB(const TilTypes& til, int wordsize);

// Decode one UDT def into members with offsets (natural alignment). ok=false when a member's size
// can't be resolved (the layout would be unreliable) -- caller should fall back for that type.
DecodedStruct DecodeStruct(const TilTypes::Def& d, TypeDB& db);

} // namespace rmimport
