#pragma once
// types/UserLex.h — tokens of the C subset `types <m> import` reads (UserParse*.cpp).
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace types {
namespace ulex {

enum class T : uint8_t { Ident, Num, Punct, Pack, End };

struct Tok {
    T k = T::End;
    std::string s;      // identifier / punctuation text; Pack: the packing ("1", "pop", "8", ...)
    uint64_t v = 0;     // Num
    int line = 0;
};

// Comments and preprocessor lines are dropped, except `#pragma pack(...)`, which becomes a Pack
// token ("push,1" -> "1", "pop" -> "pop", "1" -> "1", "()" -> "default"). `#define NAME <number>`
// (optionally parenthesised) lands in *defs when given, for array dimensions.
std::vector<Tok> Lex(const std::string& text, std::map<std::string, uint64_t>* defs = nullptr);

} // namespace ulex
} // namespace types
