// instr/Proto.cpp — prototype parsing (Proto.h). Value formatting is in Format.cpp.
#include "instr/Proto.h"

#include <cctype>
#include <cstring>

namespace instr {
namespace {

std::string Trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n");
    return a == std::string::npos ? std::string() : s.substr(a, b - a + 1);
}
bool IsId(char c) { return isalnum((unsigned char)c) || c == '_'; }

struct Scalar { const char* name; uint8_t size; bool isFloat, isSigned; };
const Scalar kScalars[] = {
    { "char", 1, false, true }, { "signed char", 1, false, true }, { "__int8", 1, false, true }, { "int8_t", 1, false, true },
    { "_BYTE", 1, false, false }, { "unsigned char", 1, false, false }, { "uint8_t", 1, false, false }, { "BYTE", 1, false, false },
    { "bool", 1, false, false }, { "_BOOL1", 1, false, false }, { "UCHAR", 1, false, false },
    { "short", 2, false, true }, { "__int16", 2, false, true }, { "int16_t", 2, false, true }, { "SHORT", 2, false, true },
    { "_WORD", 2, false, false }, { "unsigned short", 2, false, false }, { "uint16_t", 2, false, false },
    { "unsigned __int16", 2, false, false }, { "wchar_t", 2, false, false }, { "WORD", 2, false, false }, { "WCHAR", 2, false, false },
    { "int", 4, false, true }, { "long", 4, false, true }, { "__int32", 4, false, true }, { "int32_t", 4, false, true },
    { "BOOL", 4, false, true }, { "LONG", 4, false, true }, { "HRESULT", 4, false, true }, { "_BOOL4", 4, false, false },
    { "_DWORD", 4, false, false }, { "unsigned int", 4, false, false }, { "unsigned", 4, false, false },
    { "unsigned long", 4, false, false }, { "uint32_t", 4, false, false }, { "unsigned __int32", 4, false, false },
    { "DWORD", 4, false, false }, { "UINT", 4, false, false }, { "ULONG", 4, false, false },
    { "__int64", 8, false, true }, { "long long", 8, false, true }, { "int64_t", 8, false, true }, { "intptr_t", 8, false, true },
    { "ssize_t", 8, false, true }, { "ptrdiff_t", 8, false, true }, { "LONG_PTR", 8, false, true }, { "INT_PTR", 8, false, true },
    { "_QWORD", 8, false, false }, { "unsigned __int64", 8, false, false }, { "unsigned long long", 8, false, false },
    { "uint64_t", 8, false, false }, { "size_t", 8, false, false }, { "uintptr_t", 8, false, false },
    { "ULONG_PTR", 8, false, false }, { "UINT_PTR", 8, false, false }, { "SIZE_T", 8, false, false }, { "QWORD", 8, false, false },
    { "float", 4, true, true }, { "double", 8, true, true }, { "long double", 8, true, true },
};

} // namespace

CType ParseCType(const std::string& text) {
    CType t; t.text = Trim(text);
    std::string s = " " + t.text + " ";
    for (char& c : s) if (c == '*' || c == '&') { ++t.ptr; c = ' '; }
    for (const char* kw : { " const ", " volatile ", " struct ", " union ", " enum ", " class ", " __restrict ", " __unaligned " }) {
        size_t p; while ((p = s.find(kw)) != std::string::npos) s.replace(p, strlen(kw), " ");
    }
    std::string base; bool sp = false;                    // collapse whitespace
    for (char c : Trim(s)) { if (isspace((unsigned char)c)) sp = true; else { if (sp && !base.empty()) base += ' '; base += c; sp = false; } }
    t.base = base;
    if (t.ptr) { t.size = 8; t.isSigned = false; return t; }
    if (base == "void" || base.empty()) { t.isVoid = true; t.size = 0; return t; }
    for (auto& k : kScalars) if (base == k.name) { t.size = k.size; t.isFloat = k.isFloat; t.isSigned = k.isSigned; return t; }
    if (base.rfind("unsigned ", 0) == 0) { CType u = ParseCType(base.substr(9)); u.text = t.text; u.isSigned = false; return u; }
    t.size = 8; t.isSigned = false;                       // a struct / unknown name: raw bits
    return t;
}

Proto ParseProto(const std::string& lineIn) {
    Proto p; std::string line = Trim(lineIn);
    p.text = line;
    size_t close = line.rfind(')');
    if (close == std::string::npos) return p;
    int depth = 0; size_t open = std::string::npos;
    for (size_t i = close + 1; i-- > 0;) {
        if (line[i] == ')') ++depth;
        else if (line[i] == '(' && --depth == 0) { open = i; break; }
    }
    if (open == std::string::npos || open == 0) return p;
    size_t ne = open; while (ne > 0 && isspace((unsigned char)line[ne - 1])) --ne;
    size_t nb = ne; while (nb > 0 && (IsId(line[nb - 1]) || line[nb - 1] == ':' || line[nb - 1] == '~')) --nb;
    if (nb == ne) return p;
    p.name = line.substr(nb, ne - nb);
    std::string ret = " " + line.substr(0, nb) + " ";
    for (const char* cc : { " __fastcall ", " __cdecl ", " __stdcall ", " __thiscall ", " __vectorcall ", " __usercall ",
                            " __noreturn ", " static ", " inline ", " __declspec(noreturn) " }) {
        size_t q; while ((q = ret.find(cc)) != std::string::npos) ret.replace(q, strlen(cc), " ");
    }
    p.ret = ParseCType(ret);
    std::string params = line.substr(open + 1, close - open - 1);
    std::vector<std::string> parts; std::string cur; depth = 0;
    for (char c : params) {
        if (c == '(') ++depth; else if (c == ')') --depth;
        if (c == ',' && depth == 0) { parts.push_back(cur); cur.clear(); } else cur += c;
    }
    if (!Trim(cur).empty()) parts.push_back(cur);
    if (parts.size() == 1 && Trim(parts[0]) == "void") parts.clear();
    for (size_t i = 0; i < parts.size(); ++i) {
        std::string a = Trim(parts[i]);
        if (a == "...") { p.variadic = true; continue; }
        Param pr;
        if (a.find('(') != std::string::npos) {           // function pointer: "void (__fastcall *a2)(int)"
            size_t st = a.find('*', a.find('(')); size_t en = st == std::string::npos ? st : st + 1;
            while (en != std::string::npos && en < a.size() && IsId(a[en])) ++en;
            pr.name = st == std::string::npos ? "" : a.substr(st + 1, en - st - 1);
            pr.ty = ParseCType("void *"); pr.ty.text = a;
        } else {
            size_t e = a.size(); bool arr = false;
            if (e > 0 && a[e - 1] == ']') { size_t lb = a.find('['); if (lb != std::string::npos) { e = lb; arr = true; } }   // "char s[16]"
            while (e > 0 && isspace((unsigned char)a[e - 1])) --e;
            size_t b = e; while (b > 0 && IsId(a[b - 1])) --b;
            std::string type = Trim(a.substr(0, b));
            if (b < e && !type.empty() && type != "unsigned" && type != "signed") { pr.name = a.substr(b, e - b); pr.ty = ParseCType(type); }
            else pr.ty = ParseCType(a);
            if (arr) { ++pr.ty.ptr; pr.ty.size = 8; pr.ty.isVoid = false; }   // an array parameter decays
        }
        if (pr.name.empty()) pr.name = "a" + std::to_string(p.params.size() + 1);
        p.params.push_back(pr);
    }
    p.ok = true;
    return p;
}

std::string SignatureOf(const std::string& dec) {
    std::string sig; size_t pos = 0;
    while (pos < dec.size()) {
        size_t nl = dec.find('\n', pos);
        std::string ln = Trim(dec.substr(pos, nl == std::string::npos ? std::string::npos : nl - pos));
        pos = nl == std::string::npos ? dec.size() : nl + 1;
        if (ln.empty() || ln.rfind("//", 0) == 0 || ln[0] == '#') { if (!sig.empty()) break; continue; }
        if (ln[0] == '{') break;
        size_t br = ln.find('{');
        sig += (sig.empty() ? "" : " ") + (br == std::string::npos ? ln : Trim(ln.substr(0, br)));
        if (br != std::string::npos || ln.back() == ';') break;
    }
    while (!sig.empty() && sig.back() == ';') sig.pop_back();
    return sig;
}

uint64_t ArgBits(ArgSource& src, const CType& t, int i) {
    if (i < 4) return t.isFloat && !t.ptr ? src.xmm(i) : src.gpr(i);
    return src.stack(i);
}

} // namespace instr
