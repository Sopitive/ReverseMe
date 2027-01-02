#pragma once
// proto/PbDesc.h -- Protocol Buffers descriptions that generated code carries: a serialized FileDescriptorProto per .proto
// file. Model and steps of the `protobuf` verb: PbParse.cpp reads and checks one, PbScan.cpp finds them in a program,
// PbPrint.cpp writes them as .proto source, PbRun.cpp is the command. Written from the public format description
// (descriptor.proto and the encoding guide).
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

namespace pbd {

// ---- wire format --------------------------------------------------------------------------------
struct Item { uint32_t no = 0; int wt = 0; uint64_t v = 0; const uint8_t* p = nullptr; size_t n = 0; size_t at = 0; };   // one field; p, n: the payload of wire type 2 (and of a group)
struct Reader {
    const uint8_t* p; size_t n; size_t at = 0;
    Reader(const uint8_t* d, size_t k) : p(d), n(k) {}
    explicit Reader(const std::string& s) : p((const uint8_t*)s.data()), n(s.size()) {}
    bool end() const { return at >= n; }
    bool varint(uint64_t& v);
    bool next(Item& it, int depth = 0);              // false: not a field (at stays where it was)
};

// ---- the description of one file ----------------------------------------------------------------
struct Range { int64_t start = 0, end = 0; std::string opts; };     // as stored: the end is exclusive in messages, inclusive in enums
struct EnumVal { std::string name, opts; int32_t number = 0; };
struct Enum { std::string name, opts; std::vector<EnumVal> values; std::vector<Range> reserved; std::vector<std::string> reservedNames; int visibility = 0; };
struct Field { std::string name, extendee, typeName, def, json, opts; int64_t number = 0; int label = 1, type = 0, oneof = -1; bool hasDef = false, hasJson = false, optional3 = false; };
struct Oneof { std::string name, opts; };
struct Message { std::string name, opts; std::vector<Field> fields, extensions; std::vector<Message> nested; std::vector<Enum> enums; std::vector<Range> extRanges, reserved;
                 std::vector<Oneof> oneofs; std::vector<std::string> reservedNames; int visibility = 0; bool mapEntry = false; };
struct Method { std::string name, in, out, opts; bool clientStream = false, serverStream = false, block = false; };     // block: options are there, even if empty
struct Service { std::string name, opts; std::vector<Method> methods; };
struct File {
    std::string name, package, syntax, opts; std::vector<std::string> deps, optionDeps; std::vector<int> publicDeps, weakDeps; int edition = 0;
    std::vector<Message> messages; std::vector<Enum> enums; std::vector<Service> services; std::vector<Field> extensions;
    bool sourceInfo = false; size_t unknown = 0;     // unknown: fields of a newer description format, left out
    bool proto3() const { return syntax == "proto3"; } bool editions() const { return syntax == "editions"; }
};
enum Ty { Double = 1, Float, Int64, UInt64, Int32, Fixed64, Fixed32, Bool, String, Group, Msg, Bytes, UInt32, EnumT, SFixed32, SFixed64, SInt32, SInt64 };

struct Parsed { File f; size_t used = 0; bool started = false, damaged = false; std::string why; };   // started: it began as a description; damaged: and did not end as one
// exact: the n bytes are the whole description. Otherwise it ends where the next byte cannot continue it.
Parsed ParseFile(const uint8_t* p, size_t n, bool exact);
std::string Check(const File& f);                    // "" or the first thing in it that cannot be true of a compiled file
bool IsIdent(const std::string& s); bool IsDotted(const std::string& s); bool IsUtf8(const uint8_t* p, size_t n);

// ---- finding them -------------------------------------------------------------------------------
struct Place { uint64_t off = 0, va = 0; bool hasVa = false; };
struct Block {
    Place at; std::vector<Place> copies;             // copies: the same bytes again elsewhere
    size_t size = 0, stored = 0;                     // of the description; of what the file holds (compressed or as text)
    const char* form = "plain"; bool complete = false; std::string why; std::string raw; File f;
    const char* sized = "";                          // what else states where it ends: "checksum", "length"; "" = only its own structure
};
struct Map { struct Seg { uint64_t off, size, va; }; std::vector<Seg> segs; std::string kind; int ptr = 8; uint64_t head = 0;      // head: where the file's own headers end
             bool va(uint64_t off, uint64_t& v) const; bool off(uint64_t va, uint64_t& o) const; };
Map MapOf(const std::vector<uint8_t>& b);            // PE, ELF or Mach-O segments; empty for anything else
struct Found { std::vector<Block> blocks; Map map; std::vector<std::string> limits; };
Found Scan(const std::vector<uint8_t>& b);

// ---- .proto source ------------------------------------------------------------------------------
class Pool {
public:
    explicit Pool(const std::vector<const File*>& files);
    std::string source(const File& f, const std::string& head, std::vector<std::string>& notes) const;    // notes: what the source does not say, and why
    std::vector<std::string> missing(const File& f) const;                                               // types no description here has, though every import is here
    ~Pool();
private:
    struct Impl; std::unique_ptr<Impl> d; friend struct Writer;
};

// ---- the command --------------------------------------------------------------------------------
using Resolver = std::function<bool(const std::string& token, std::string& path)>;
int Run(int argc, char** argv, const Resolver& resolve);

} // namespace pbd
