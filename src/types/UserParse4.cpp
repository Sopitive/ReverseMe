// types/UserParse4.cpp — declarators, constant expressions, typedefs; ParseUserHeader.
#include "types/UserParse.h"
#include <functional>

namespace types {

using ulex::T;

static bool SkipWord(const std::string& w) {
    return w == "const" || w == "volatile" || w == "restrict" || w == "__restrict" || w == "__ptr64" || w == "__unaligned" ||
           w == "__cdecl" || w == "__stdcall" || w == "__fastcall" || w == "__thiscall" || w == "__vectorcall";
}

bool UParser::declarator(const UTy& base, std::string& name, UTy& ty, std::vector<uint32_t>& dims, bool& bf) {
    ty = base; bf = false; name.clear(); dims.clear();
    for (;;) {
        if (accept("*")) { ++ty.ptr; continue; }
        if (cur().k == T::Ident && SkipWord(cur().s)) { ++p; continue; }
        break;
    }
    auto readDims = [&]() -> bool {
        while (accept("[")) {
            uint64_t v = 0; if (!constExpr(v) || !expect("]")) return false;
            if (v == 0 || v > 0x10000000) return fail("array dimension " + std::to_string(v) + " is not supported");
            dims.push_back((uint32_t)v);
        }
        if (dims.size() > 2) return fail("arrays of more than 2 dimensions are not supported");
        return true;
    };
    if (is("(")) {   // (*name[N])(params): a function pointer
        ++p;
        while (accept("*") || (cur().k == T::Ident && SkipWord(cur().s) && (++p, true))) {}
        if (cur().k != T::Ident) return fail("expected a function pointer name");
        name = cur().s; ++p;
        if (!readDims() || !expect(")")) return false;
        if (is("(")) skipBalanced();
        ty = UTy{}; ty.fnptr = true; ty.base = "void";
        return true;
    }
    if (cur().k == T::Ident) { name = cur().s; ++p; }
    if (!readDims()) return false;
    if (accept(":")) bf = true;
    return true;
}

// NUM | NAME (#define) | sizeof(type) | (expr), combined with * / << then + -
bool UParser::constExpr(uint64_t& v) {
    std::function<bool(uint64_t&)> sum, prod, atom;
    atom = [&](uint64_t& x) -> bool {
        if (cur().k == T::Num) { x = cur().v; ++p; return true; }
        if (accept("(")) { if (!sum(x)) return false; return expect(")"); }
        if (cur().k == T::Ident && cur().s == "sizeof") {
            ++p; if (!expect("(")) return false;
            UTy b; int d; std::string n; UTy ty; std::vector<uint32_t> dm; bool bf;
            if (!typeSpec(b, d) || !declarator(b, n, ty, dm, bf) || !expect(")")) return false;
            x = u.sizeOf(ty); for (auto k : dm) x *= k; return true;
        }
        if (cur().k == T::Ident) {
            auto it = defs.find(cur().s);
            if (it == defs.end()) return fail("'" + cur().s + "' is not a number (#define it as a plain number)");
            x = it->second; ++p; return true;
        }
        return fail("expected a number, found '" + cur().s + "'");
    };
    prod = [&](uint64_t& x) -> bool {
        if (!atom(x)) return false;
        for (;;) {
            uint64_t y;
            if (accept("*")) { if (!atom(y)) return false; x *= y; }
            else if (accept("/")) { if (!atom(y)) return false; if (!y) return fail("division by zero"); x /= y; }
            else if (accept("<<")) { if (!atom(y)) return false; x <<= y; }
            else return true;
        }
    };
    sum = [&](uint64_t& x) -> bool {
        if (!prod(x)) return false;
        for (;;) {
            uint64_t y;
            if (accept("+")) { if (!prod(y)) return false; x += y; }
            else if (accept("-")) { if (!prod(y)) return false; x -= y; }
            else return true;
        }
    };
    return sum(v);
}

} // namespace types
