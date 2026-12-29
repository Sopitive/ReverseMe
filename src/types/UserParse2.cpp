// types/UserParse2.cpp — type specifiers, declarators and constant expressions of the user header.
#include "types/UserParse.h"
#include <algorithm>

namespace types {

using ulex::T;

static bool Qualifier(const std::string& w) {
    return w == "const" || w == "volatile" || w == "restrict" || w == "__restrict" || w == "__unaligned" ||
           w == "__ptr64" || w == "__cdecl" || w == "__stdcall" || w == "__fastcall" || w == "__thiscall" ||
           w == "__vectorcall" || w == "static" || w == "extern" || w == "inline";
}
static bool Attribute(const std::string& w) {   // followed by a parenthesised argument list
    return w == "__declspec" || w == "__attribute__" || w == "alignas" || w == "_Alignas" || w == "__align";
}

int UParser::structRef(const std::string& tag, bool isUnion, int line) {
    int s = u.find(tag);
    if (s >= 0) return s;
    UStruct S; S.name = tag; S.isUnion = isUnion; S.line = line;
    u.structs.push_back(S); s = (int)u.structs.size() - 1; u.byName[tag] = s;
    return s;
}

uint32_t UParser::alignOf(const UTy& ty) const {
    if (ty.isPtr()) return 8;
    if (ty.sid >= 0) { auto it = align.find(ty.sid); return it == align.end() ? 1 : it->second; }
    return std::max<uint32_t>(1, std::min<uint32_t>(8, ty.bsize));
}

bool UParser::typeSpec(UTy& base, int& def) {
    base = UTy{}; def = -1;
    std::vector<std::string> words;
    while (cur().k == T::Ident) {
        const std::string w = cur().s; int line = cur().line;
        if (Qualifier(w)) { ++p; continue; }
        if (Attribute(w)) { ++p; if (is("(")) skipBalanced(); continue; }
        if (w == "struct" || w == "union") {
            if (!words.empty()) return fail("a struct after scalar words");
            ++p; bool un = w == "union"; std::string tag;
            if (cur().k == T::Ident) { tag = cur().s; ++p; }
            while (cur().k == T::Ident && Attribute(cur().s)) { ++p; if (is("(")) skipBalanced(); }
            if (is("{")) {
                bool anon = tag.empty();
                if (anon) tag = "__anon" + std::to_string(++anonN);
                int s = structRef(tag, un, line);
                if (u.structs[s].defined) return fail("struct " + tag + " defined twice");
                u.structs[s].anon = anon; u.structs[s].isUnion = un; u.structs[s].line = line;
                if (!aggregate(s, un)) return false;
                def = s; base.sid = s; base.base = u.structs[s].name; return true;
            }
            if (tag.empty()) return fail("expected a struct tag or '{'");
            base.sid = structRef(tag, un, line); base.base = tag; return true;
        }
        if (w == "enum") {   // an int (or `enum e : T`)
            ++p; if (cur().k == T::Ident) ++p;
            base.base = "int32_t"; base.bsize = 4; base.bsigned = true;
            if (accept(":")) { UTy ut; int d2; if (!typeSpec(ut, d2)) return false; base = ut; }
            if (is("{")) skipBalanced();
            return true;
        }
        uint8_t sz; bool fl, sg;
        bool keyword = w == "unsigned" || w == "signed" || w == "void" || w == "int" || w == "short" || w == "long" ||
                       w == "char" || w == "float" || w == "double" || w == "_Bool" || w.rfind("__int", 0) == 0;
        if (!words.empty() && !keyword) break;   // `typedef short int16_t;`: a scalar name as the declarator
        if (ScalarInfo(w, sz, fl, sg) || keyword) { words.push_back(w); ++p; continue; }
        if (!words.empty()) break;
        auto td = u.typedefs.find(w);
        if (td != u.typedefs.end()) {
            if (!td->second.dims.empty()) return fail("array typedef '" + w + "' is not supported");
            base = td->second.ty; ++p;
            if (!base.isPtr() && base.sid < 0) base.base = w;   // keep the user's spelling (datum_index)
            return true;
        }
        int s = u.find(w);
        if (s >= 0 && t[p + 1].k != T::Punct) { base.sid = s; base.base = u.structs[s].name; ++p; return true; }
        if (s >= 0 && (t[p + 1].s == "*" || t[p + 1].s == "(")) { base.sid = s; base.base = u.structs[s].name; ++p; return true; }
        break;
    }
    if (words.empty()) return fail("expected a type, found '" + cur().s + "'");
    std::string sp; for (auto& x : words) sp += (sp.empty() ? "" : " ") + x;
    if (sp == "void") { base.base = "void"; return true; }
    if (!ScalarInfo(sp, base.bsize, base.bfloat, base.bsigned)) return fail("unknown scalar type '" + sp + "'");
    base.base = sp; return true;
}

} // namespace types
