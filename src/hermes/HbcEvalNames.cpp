// hermes/HbcEvalNames.cpp -- opcode base names and operator tables.
#include "hermes/HbcEvalInt.h"
#include <cstring>
namespace hbc {

std::string BaseName(const char* n) {
    std::string s = n;
    for (const char* suf : { "LongIndex", "Long", "Short" }) { size_t k = strlen(suf); if (s.size() > k && s.compare(s.size() - k, k, suf) == 0) return s.substr(0, s.size() - k); }
    static const char* const l[] = { "LoadFromEnvironmentL", "StoreToEnvironmentL", "StoreNPToEnvironmentL", "PutOwnByIndexL" };
    for (const char* x : l) if (s == x) return s.substr(0, s.size() - 1);
    return s;
}

bool BinOp(const std::string& n, const char** sym, int* prec) {
    static const struct { const char* n; const char* s; int p; } t[] = {
        { "Add", "+", 13 }, { "AddN", "+", 13 }, { "Sub", "-", 13 }, { "SubN", "-", 13 }, { "Mul", "*", 14 }, { "MulN", "*", 14 }, { "Div", "/", 14 }, { "DivN", "/", 14 },
        { "Mod", "%", 14 }, { "LShift", "<<", 12 }, { "RShift", ">>", 12 }, { "URshift", ">>>", 12 }, { "BitAnd", "&", 9 }, { "BitXor", "^", 8 }, { "BitOr", "|", 7 },
        { "Eq", "==", 10 }, { "StrictEq", "===", 10 }, { "Neq", "!=", 10 }, { "StrictNeq", "!==", 10 }, { "Less", "<", 11 }, { "LessEq", "<=", 11 },
        { "Greater", ">", 11 }, { "GreaterEq", ">=", 11 }, { "InstanceOf", "instanceof", 11 }, { "IsIn", "in", 11 } };
    for (auto& e : t) if (n == e.n) { *sym = e.s; *prec = e.p; return true; }
    return false;
}

std::string LitKey(const Bundle& b, const Lit& k) {
    if (k.kind == Lit::Str) { const std::string& s = b.Str(k.str); return IsIdent(s) ? s : Quote(s); }
    return b.LitText(k);
}

std::string RenderLit(const Expr& e) {
    std::string o = e.lit == 1 ? "{" : "["; if (e.parts.empty()) return o + (e.lit == 1 ? "}" : "]");
    if (e.lit == 1) o += " ";
    for (size_t i = 0; i < e.parts.size(); ++i) o += (i ? ", " : "") + e.parts[i];
    return o + (e.lit == 1 ? " }" : "]");
}

} // namespace hbc
