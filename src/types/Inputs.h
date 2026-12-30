#pragma once
//
// types/Inputs.h — everything the type DB takes from the rest of ReverseMe.
//
// The CLI glue (types/CliHook.h, compiled inside Cli.cpp where the module resolver,
// the name provider, the RTTI model and the tagdefs reader live) fills this in; the
// types code itself never includes CLI headers.
//
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace types {

// One RTTI vtable (ClassModel): the class, the subobject offset the vtable belongs to,
// and its slots.
struct VtableSeed { uint32_t rva = 0; std::string cls; uint32_t offset = 0; std::vector<uint32_t> fns; };
struct ClassSeed { std::string name; std::vector<std::pair<std::string, uint32_t>> bases; /* (base, mdisp) all ancestors */ };

// A tag-definition struct (tagdefs, tool builds only): exact layout with names.
struct TagField {
    uint32_t off = 0, size = 0;
    std::string name, type;          // field name, tag field type name ("real", "short integer", "block", ...)
    uint8_t kind = 0;                // K_* (Facts.h)
    int sub = -1;                    // struct/array: index of the inline TagStruct; block: element TagStruct
    uint32_t count = 1;              // array element count
};
struct TagStruct { std::string name; uint32_t size = 0; uint32_t rva = 0; bool exact = true; /* false: fields stop at the first unsizable one */ std::vector<TagField> fields; };
struct TagGroupSeed { uint32_t tag = 0; std::string name; int root = -1; /* TagStruct of the whole group (parents prefixed) */ };

struct Inputs {
    std::string module, pePath, cacheDir;
    uint64_t base = 0;
    std::function<std::string(uint32_t)> fnName;      // "" = unnamed
    std::function<std::string(uint32_t)> dataName;    // "" = unnamed
    std::function<bool(const std::string&, uint32_t&)> resolve;   // <fn|rva|name> -> rva
    std::vector<VtableSeed> vtables;
    // the class layer (src/cls, docs/CLASSES.md): functions the user (or an applied inference) put in a class -> that class; the function's `this` is a `Class *`
    std::map<uint32_t, std::string> thisClass;
    std::map<std::string, ClassSeed> classes;
    std::vector<TagStruct> tagStructs;
    std::vector<TagGroupSeed> tagGroups;
    uint32_t tagBlockSize = 0;                         // runtime size of a tag block field (tagdefs)
    // user-supplied types (User.h): the store directory and this build's sha256 (CliHook fills both)
    std::string userDir, sha256;
};

// `types <module> ...` (Verb.cpp)
int RunVerb(Inputs& in, const std::vector<std::string>& args);

} // namespace types
