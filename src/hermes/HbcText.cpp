// hermes/HbcText.cpp -- JS text helpers for the pseudo-decompiler.
#include "hermes/HbcEvalInt.h"
#include <cstdio>
namespace hbc {

std::string Quote(const std::string& s, size_t max) {
    std::string o = "\""; size_t n = 0;
    for (unsigned char c : s) {
        if (max && n++ >= max) { o += "..."; break; }
        if (c == '"' || c == '\\') { o += '\\'; o += (char)c; }
        else if (c == '\n') o += "\\n"; else if (c == '\r') o += "\\r"; else if (c == '\t') o += "\\t";
        else if (c < 0x20 || c == 0x7f) { char b[8]; snprintf(b, sizeof b, "\\x%02x", c); o += b; }
        else o += (char)c;
    }
    return o + "\"";
}

bool IsIdent(const std::string& s) {
    if (s.empty() || (s[0] >= '0' && s[0] <= '9')) return false;
    for (unsigned char c : s) if (!(c == '_' || c == '$' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80)) return false;
    return true;
}

std::string Paren(const Expr& e, int need) { return e.prec < need ? "(" + e.text + ")" : e.text; }

Expr Prop(const Expr& obj, const std::string& name, uint32_t strId) {
    Expr e; e.strs = obj.strs; if (strId != 0xFFFFFFFFu) e.strs.push_back(strId);
    std::string o = Paren(obj, 20);
    if (IsIdent(name)) { e.text = o + "." + name; e.member = name; } else { e.text = o + "[" + Quote(name) + "]"; e.member = name; }
    e.objText = o; return e;
}

Expr Txt(const std::string& text, uint32_t strId) { Expr e; e.text = text; if (strId != 0xFFFFFFFFu) e.strs.push_back(strId); return e; }

} // namespace hbc
