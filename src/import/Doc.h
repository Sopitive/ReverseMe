#pragma once
//
// import/Doc.h -- the neutral interchange document `rm-import-v1` (docs/release/IMPORT.md).
//
// IDA (tools/import/ida_export.py) and Ghidra (tools/import/ghidra_export.java) both write this
// document; the importer (import/Apply*.cpp) reads only this, so it never depends on either tool.
// Every address is an RVA (image-base relative); every size and offset is in bytes.
//
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace rmimport {

struct NameRec { uint32_t rva = 0; std::string name, kind /* function|data|label */, decorated; bool user = true, library = false; };

struct Loc { std::string kind, reg; int64_t off = 0; bool hasOff = false; };          // stack | reg | other
struct Param { std::string name, type; Loc loc; };
struct Local { std::string name, type, comment, source; Loc loc; };
struct FrameVar { std::string name, type, comment; int64_t off = 0, frameOff = 0, size = 0; };

struct FuncRec {
    uint32_t start = 0, end = 0;
    std::string name, cc, prototype, ret;
    bool hasName = false, userName = false, userProto = false, hasProto = false;
    bool variadic = false, noreturn = false, usercall = false, library = false, thunk = false;
    std::vector<Param> params;
    std::vector<Local> locals;
    std::vector<FrameVar> frame;
    std::string comment;                       // Ghidra: the function's plate comment
};

struct Member {
    std::string name, type, comment;
    int64_t off = 0, size = 0;
    std::vector<uint32_t> dims;
    bool bitfield = false, baseclass = false;
    int bitOff = 0, bitSize = 0;
};
struct VMethodRec { std::string name, proto; int64_t slot = 0; int nargs = -1; };   // a virtual method: vtable byte offset, signature, total arg count incl. `this` (-1 unknown)
struct StructRec { std::string name, comment; bool isUnion = false; int64_t size = 0; std::vector<Member> members; std::vector<VMethodRec> vmethods; };
struct TypedefRec { std::string name, type, comment; bool funcptr = false; int64_t size = 0; };
struct EnumVal { std::string name; uint64_t value = 0; };
struct EnumRec { std::string name, comment; int64_t width = 4; bool bitfield = false; std::vector<EnumVal> values; };
struct FuncPtrRec { std::string name, type, ret; std::vector<Param> params; };

struct GlobalRec { uint32_t rva = 0; std::string name, type; int64_t size = 0; std::vector<uint32_t> dims; };
struct CommentRec { uint32_t rva = 0; std::string text, kind; uint32_t fn = 0; };    // kind: regular|repeatable|function|...
struct BookmarkRec { uint32_t rva = 0; std::string description, category; };
struct SegmentRec { std::string name, cls, perm; uint32_t start = 0, end = 0; };

struct Doc {
    std::string format, tool, toolVersion, module, database, inputFile, sha, md5, from;
    uint64_t imageBase = 0; bool haveBase = false;
    std::set<std::string> parts;               // which categories the exporter filled in
    std::vector<std::string> notes;            // exporter notes (e.g. "Hex-Rays not available")
    std::vector<NameRec> names;
    std::vector<FuncRec> funcs;
    std::vector<StructRec> structs;
    std::vector<TypedefRec> typedefs;
    std::vector<EnumRec> enums;
    std::vector<FuncPtrRec> funcptrs;
    std::vector<std::string> forward;          // declared-only types
    std::vector<GlobalRec> globals;
    std::vector<CommentRec> comments;
    std::vector<BookmarkRec> bookmarks;
    std::vector<SegmentRec> segments;
    bool has(const char* part) const { return parts.empty() || parts.count(part) != 0; }
};

// text -> Doc. Accepts the rm-import-v1 document; false with err on a document that is not one.
bool ParseDoc(const std::string& text, Doc& d, std::string& err);

} // namespace rmimport
