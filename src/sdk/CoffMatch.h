#pragma once
// sdk/CoffMatch.h -- find a library's compiled functions in an image, byte for byte.
//
// A function matches where every byte outside its relocation fields is equal. That alone is weak for small functions, so
// the relocations are used too: in a match, each `call X` / `lea [X]` field of the image gives X's address, and every match
// that mentions X must agree. A function is accepted when it is unambiguous and nothing contradicts it; what the references
// say then settles the small and the repeated ones.
#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace libmatch {

struct Rel { uint32_t at; int width; uint16_t type; int sym; int64_t add; };   // sym: Intern()
struct Fn {
    std::string name, obj, code;                    // code: relocation fields zeroed; name: as in the object (latin-1)
    int key = 0;                                    // the symbol: by name when external, by object and name when static
    std::vector<Rel> rel; uint32_t fixed = 0;       // fixed: bytes outside the fields
    int64_t at = -1; std::vector<std::string> also; // the match, and other names the same bytes could have
};
using FnP = std::shared_ptr<Fn>;

int Intern(const std::string& s);

const char* Unusable(const std::string& object);    // why an object holds no x64 machine code, or null
std::vector<FnP> ReadCoff(const std::string& bytes, const std::string& obj);
std::vector<FnP> ReadArchive(const std::string& bytes, const std::string& name, std::map<std::string, int>& skipped);

struct Image {
    std::string d; uint64_t base = 0;
    std::vector<std::pair<uint32_t, std::string>> text;                         // executable sections: rva, bytes
    std::unordered_map<uint32_t, std::vector<uint32_t>> heads;                  // first 4 bytes -> the function starts that have them
    std::unordered_set<uint32_t> starts; std::unordered_map<uint32_t, uint32_t> sizes;   // what is known of its functions
    bool Load(const std::string& path, std::string& err);
    void SetStarts(const std::set<uint32_t>& s);
    const char* At(uint32_t rva, size_t n) const;                               // null when not all in one section
};

struct Stats { size_t compiled = 0, alone = 0, byReference = 0, contradicted = 0, crossChecked = 0; };
struct Result { std::vector<FnP> ok; std::vector<std::pair<uint32_t, FnP>> near; Stats st; };   // near: located by references, other bytes
Result MatchAll(const Image& img, const std::vector<FnP>& fns);

} // namespace libmatch
