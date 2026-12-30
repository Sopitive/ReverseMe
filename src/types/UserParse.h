#pragma once
// types/UserParse.h — the C-subset parser behind `types <m> import <file.h>` (private).
//
// Grammar (what a packed reverse-engineering header uses):
//   top level:  struct/union/enum definitions and forward declarations, typedefs of those or of
//               scalars, _Static_assert / static_assert / *_ASSERT_SIZE / *_ASSERT_OFFSET, other
//               `NAME(...);` macro uses and `extern` declarations (skipped), `#pragma pack`.
//   members:    <type> <declarator> [, <declarator>]... ;   declarator = `*`... name [N][M],
//               or a function pointer `(*name)(...)`; anonymous `struct { } ;` / `union { } ;`;
//               nested named definitions `struct s_y { } y;`.
// Layout follows #pragma pack (pack(1): no padding at all) else MSVC natural alignment.
#include "types/User.h"
#include "types/UserLex.h"
#include <map>
#include <string>
#include <vector>

namespace types {

// Scalar spelling -> size/kind ("uint32_t", "unsigned int", "float", "_DWORD", "bool", ...).
bool ScalarInfo(const std::string& spelling, uint8_t& size, bool& fl, bool& sgn);

class UParser {
public:
    UParser(const std::string& text, UserTypes& u, std::vector<std::string>& diags);
    bool run(std::string& err);

private:
    std::vector<ulex::Tok> t;
    size_t p = 0;
    UserTypes& u;
    std::vector<std::string>& diags;
    std::map<std::string, uint64_t> defs;     // #define NAME <number>
    std::vector<int> packStack;
    int pack = 0;                             // 0 = natural alignment, else max alignment
    std::map<int, uint32_t> align;            // struct index -> alignment
    std::string err;
    int anonN = 0;

    const ulex::Tok& cur() const { return t[p]; }
    bool is(const char* s) const { return t[p].k != ulex::T::End && t[p].s == s && t[p].k != ulex::T::Num; }
    bool accept(const char* s) { if (is(s)) { ++p; return true; } return false; }
    bool expect(const char* s);
    bool fail(const std::string& m);
    void diag(int line, const std::string& m);
    void skipBalanced();                       // at '(' / '{' / '[': past its match
    void skipStatement();                      // to past the next ';' at depth 0

    bool topLevel();
    bool assertion(bool isStatic);             // after the macro / keyword name
    bool typedefDecl();
    // specifiers: scalar words / typedef name / struct|union|enum [tag] [{...}]
    bool typeSpec(UTy& base, int& definedSid);
    bool aggregate(int sid, bool isUnion);     // at '{': members until '}'
    bool declarator(const UTy& base, std::string& name, UTy& ty, std::vector<uint32_t>& dims, bool& bitfield);
    bool constExpr(uint64_t& v);               // NUM / #define name / sizeof(T), with + - * << and parens
    int structRef(const std::string& tag, bool isUnion, int line);   // find or forward-declare
    uint32_t alignOf(const UTy& ty) const;
    bool addMember(int sid, UMember mbr, uint32_t& at, uint32_t& maxAlign, int line);
};

} // namespace types
