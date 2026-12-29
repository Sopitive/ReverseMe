// types/UserTypes.cpp — scalar spellings and C type strings of user-supplied types.
#include "types/UserParse.h"
#include <algorithm>
#include <sstream>

namespace types {

namespace {
struct Named { const char* n; uint8_t size; bool fl, sgn; };
const Named kNamed[] = {
    { "int8_t", 1, false, true }, { "uint8_t", 1, false, false }, { "int16_t", 2, false, true },
    { "uint16_t", 2, false, false }, { "int32_t", 4, false, true }, { "uint32_t", 4, false, false },
    { "int64_t", 8, false, true }, { "uint64_t", 8, false, false }, { "intptr_t", 8, false, true },
    { "uintptr_t", 8, false, false }, { "size_t", 8, false, false }, { "ptrdiff_t", 8, false, true },
    { "ssize_t", 8, false, true }, { "float", 4, true, true }, { "double", 8, true, true },
    { "bool", 1, false, false }, { "_Bool", 1, false, false }, { "BOOL", 4, false, true },
    { "BYTE", 1, false, false }, { "WORD", 2, false, false }, { "DWORD", 4, false, false },
    { "QWORD", 8, false, false }, { "_BYTE", 1, false, false }, { "_WORD", 2, false, false },
    { "_DWORD", 4, false, false }, { "_QWORD", 8, false, false }, { "wchar_t", 2, false, false },
    { "char16_t", 2, false, false }, { "char32_t", 4, false, false }, { "__int8", 1, false, true },
    { "__int16", 2, false, true }, { "__int32", 4, false, true }, { "__int64", 8, false, true },
    { "char", 1, false, true }, { "short", 2, false, true }, { "int", 4, false, true }, { "long", 4, false, true },
};
} // namespace

// One spelling ("uint32_t") or a word sequence ("unsigned long long", "long unsigned int").
bool ScalarInfo(const std::string& sp, uint8_t& size, bool& fl, bool& sgn) {
    std::istringstream is(sp); std::string w; std::vector<std::string> ws;
    while (is >> w) ws.push_back(w);
    if (ws.size() == 1) for (auto& n : kNamed) if (ws[0] == n.n) { size = n.size; fl = n.fl; sgn = n.sgn; return true; }
    int uns = 0, sig = 0, sh = 0, lg = 0; std::string core;
    for (auto& x : ws) {
        if (x == "unsigned") ++uns; else if (x == "signed") ++sig; else if (x == "short") ++sh; else if (x == "long") ++lg;
        else if (x == "int" || x == "char" || x == "__int8" || x == "__int16" || x == "__int32" || x == "__int64" || x == "double") {
            if (!core.empty()) return false; core = x; }
        else return false;
    }
    if (core == "double") { if (uns || sig || sh) return false; size = 8; fl = true; sgn = true; return true; }
    fl = false; sgn = !uns;
    if (core == "char" || core == "__int8") size = 1;
    else if (core == "__int16" || sh) size = 2;
    else if (core == "__int64" || lg >= 2) size = 8;
    else size = 4;   // int, long, __int32, bare signed/unsigned
    return !(uns && sig);
}

uint32_t UserTypes::sizeOf(const UTy& t) const {
    if (t.isPtr()) return 8;
    if (t.sid >= 0 && t.sid < (int)structs.size()) return structs[t.sid].size;
    return t.bsize;
}

std::string UserTypes::spell(const UTy& t) const {
    if (t.fnptr) return "void *";
    std::string b = t.sid >= 0 && t.sid < (int)structs.size() ? structs[t.sid].name : t.base;
    if (!t.ptr) return b;
    return b + " " + std::string(t.ptr, '*');
}

bool UserTypes::parseType(const std::string& text, UTy& out, std::string& err) const {
    auto tk = ulex::Lex(text);
    size_t i = 0; out = UTy{};
    std::vector<std::string> words; std::string tag;
    for (; tk[i].k == ulex::T::Ident; ++i) {
        const std::string& w = tk[i].s;
        if (w == "const" || w == "volatile" || w == "struct" || w == "union" || w == "enum") continue;
        uint8_t sz; bool fl, sg;
        if (ScalarInfo(w, sz, fl, sg) || w == "unsigned" || w == "signed" || w == "void") { words.push_back(w); continue; }
        if (!tag.empty() || !words.empty()) { err = "unexpected '" + w + "' in type '" + text + "'"; return false; }
        tag = w;
    }
    for (; tk[i].k == ulex::T::Punct && tk[i].s == "*"; ++i) { ++out.ptr; while (tk[i + 1].k == ulex::T::Ident && tk[i + 1].s == "const") ++i; }
    if (tk[i].k != ulex::T::End) { err = "can't parse type '" + text + "' (expected `[struct] name` or a scalar, then `*`s)"; return false; }
    if (!tag.empty()) {
        auto td = typedefs.find(tag);
        if (td != typedefs.end() && td->second.dims.empty()) {
            int extra = out.ptr; out = td->second.ty;
            if (!out.isPtr() && out.sid < 0) out.base = tag;   // the user's spelling
            out.ptr += extra; return true;
        }
        int s = find(tag);
        if (s < 0) { err = "unknown type '" + tag + "' (not in the imported user types)"; return false; }
        out.sid = s; out.base = structs[s].name; return true;
    }
    std::string sp; for (auto& w : words) sp += (sp.empty() ? "" : " ") + w;
    if (sp == "void") { out.base = "void"; if (!out.ptr) { err = "a value of type void"; return false; } return true; }
    if (!ScalarInfo(sp, out.bsize, out.bfloat, out.bsigned)) { err = "unknown scalar type '" + sp + "'"; return false; }
    out.base = sp; return true;
}

} // namespace types
