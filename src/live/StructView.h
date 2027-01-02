#pragma once
// live/StructView.h -- memory shown as a tree of named fields, over the user types of src/types/User.h (the ones
// `types <module> import` fills and the decompiler prints with), and edits of those types. No process and no files in
// here: bytes come through a Reader, the types are the caller's.
//
// A row's `path` names its place in the tree and stays the same while values change: what is open is kept by path. Parts
// are joined with '/': "<hex offset>" a field ("<hex offset>#1" the second one at that offset, in a union),
// "r<hex offset>" a raw row, "[3]" an element, "*" what a pointer leads to.
#include "types/User.h"
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace livestruct {

using Reader = std::function<size_t(uint64_t addr, void* dst, size_t n)>;
using Describe = std::function<std::string(uint64_t addr)>;   // "game.exe+1234", "heap"; "" = not readable

struct Row {
    enum Kind { Field, Raw, Note } kind = Field;
    std::string path; int depth = 0;
    uint64_t addr = 0; uint32_t off = 0, size = 0;
    std::string name, type, value, hex;
    bool readable = true, expandable = false, open = false;
    uint64_t ptr = 0; std::string leads;      // a pointer's target, and what is there
    std::string scan;                         // the value scanner's type for it ("4bytes", "float"): can be written; "" = not
    std::string owner; int nth = 0;           // the struct it is a member of (or a gap in) and which one at that offset: what an edit names
    uint64_t more = 0;                        // Note: rows left out after this one; opening `path` with a larger count shows them
    std::string i64, f32a, f32b, f64, text;   // Raw: the same 8 bytes as each kind
};

// What is open: path -> how many elements / raw rows to show (0 = the default number).
using Open = std::map<std::string, uint64_t>;
constexpr size_t kMaxRows = 5000;
// type "" = the raw view (`rawRows` rows of 8 bytes). False with err when the type is not known.
bool View(const types::UserTypes& u, const std::string& type, uint64_t addr, const Open& open, size_t rawRows, const Reader& rd, const Describe& what, std::vector<Row>& out, std::string& err);

struct Edit {
    std::string op;                  // "set" a field's type and name (a new field when nothing is at the offset), "delete", "new" type, "resize"
    std::string owner;               // Row::owner, or the type's name ("new", "resize")
    uint32_t off = 0; int nth = 0;
    std::string name, type;          // "set": empty = as it is. type: "s_node *", "float", "uint32_t[4]"
    bool replace = false;            // "set": take out the fields the new type covers
    uint64_t size = 0;               // "new", "resize"
    bool check = false; std::string wasName, wasType;   // what the editor showed: refuse when the store has something else now
};
bool Apply(types::UserTypes& u, const Edit& e, std::string& note, std::string& err);

} // namespace livestruct
