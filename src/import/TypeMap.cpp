// import/TypeMap.cpp -- the scalar vocabulary of IDA, Ghidra and the Windows headers.
#include "import/TypeMap.h"
#include <cctype>
#include <cstring>

namespace rmimport {

namespace {
struct Pair { const char* from; const char* to; };
// exact (whole-spelling) matches; value is what UserTypes::parseType accepts. "" = void.
const Pair kScalar[] = {
    // IDA
    { "__int8", "int8_t" }, { "unsigned __int8", "uint8_t" }, { "signed __int8", "int8_t" }, { "__int16", "int16_t" },
    { "unsigned __int16", "uint16_t" }, { "signed __int16", "int16_t" }, { "__int32", "int32_t" }, { "unsigned __int32", "uint32_t" },
    { "__int64", "int64_t" }, { "unsigned __int64", "uint64_t" }, { "signed __int64", "int64_t" }, { "_BYTE", "uint8_t" },
    { "_WORD", "uint16_t" }, { "_DWORD", "uint32_t" }, { "_QWORD", "uint64_t" }, { "_BOOL1", "uint8_t" }, { "_BOOL2", "uint16_t" },
    { "_BOOL4", "int32_t" }, { "_BOOL8", "uint64_t" }, { "_UNKNOWN", "" }, { "_TBYTE", "" },
    // C
    { "char", "char" }, { "signed char", "int8_t" }, { "unsigned char", "uint8_t" }, { "short", "int16_t" }, { "short int", "int16_t" },
    { "unsigned short", "uint16_t" }, { "unsigned short int", "uint16_t" }, { "int", "int32_t" }, { "signed", "int32_t" },
    { "signed int", "int32_t" }, { "unsigned", "uint32_t" }, { "unsigned int", "uint32_t" }, { "long", "int32_t" },
    { "long int", "int32_t" }, { "unsigned long", "uint32_t" }, { "unsigned long int", "uint32_t" }, { "long long", "int64_t" },
    { "long long int", "int64_t" }, { "unsigned long long", "uint64_t" }, { "unsigned long long int", "uint64_t" },
    { "float", "float" }, { "double", "double" }, { "long double", "double" }, { "bool", "bool" }, { "_Bool", "bool" },
    { "wchar_t", "wchar_t" }, { "char16_t", "uint16_t" }, { "char32_t", "uint32_t" }, { "size_t", "uint64_t" },
    { "ssize_t", "int64_t" }, { "intptr_t", "int64_t" }, { "uintptr_t", "uint64_t" }, { "ptrdiff_t", "int64_t" },
    { "int8_t", "int8_t" }, { "uint8_t", "uint8_t" }, { "int16_t", "int16_t" }, { "uint16_t", "uint16_t" }, { "int32_t", "int32_t" },
    { "uint32_t", "uint32_t" }, { "int64_t", "int64_t" }, { "uint64_t", "uint64_t" },
    // Ghidra
    { "undefined", "uint8_t" }, { "undefined1", "uint8_t" }, { "undefined2", "uint16_t" }, { "undefined4", "uint32_t" },
    { "undefined8", "uint64_t" }, { "byte", "uint8_t" }, { "sbyte", "int8_t" }, { "word", "uint16_t" }, { "sword", "int16_t" },
    { "dword", "uint32_t" }, { "sdword", "int32_t" }, { "qword", "uint64_t" }, { "sqword", "int64_t" }, { "uchar", "uint8_t" },
    { "ushort", "uint16_t" }, { "uint", "uint32_t" }, { "ulong", "uint32_t" }, { "longlong", "int64_t" }, { "ulonglong", "uint64_t" },
    { "wchar16", "uint16_t" }, { "wchar32", "uint32_t" }, { "char8", "uint8_t" }, { "char16", "uint16_t" },
    { "ImageBaseOffset32", "uint32_t" }, { "ImageBaseOffset64", "uint64_t" }, { "pointer32", "uint32_t" }, { "pointer", "void *" },
    { "pointer64", "void *" },
    // Windows headers
    { "BOOL", "BOOL" }, { "BOOLEAN", "uint8_t" }, { "BYTE", "uint8_t" }, { "WORD", "uint16_t" }, { "DWORD", "uint32_t" },
    { "QWORD", "uint64_t" }, { "CHAR", "char" }, { "UCHAR", "uint8_t" }, { "SHORT", "int16_t" }, { "USHORT", "uint16_t" },
    { "INT", "int32_t" }, { "UINT", "uint32_t" }, { "LONG", "int32_t" }, { "ULONG", "uint32_t" }, { "LONGLONG", "int64_t" },
    { "ULONGLONG", "uint64_t" }, { "DWORD32", "uint32_t" }, { "DWORD64", "uint64_t" }, { "INT8", "int8_t" }, { "UINT8", "uint8_t" },
    { "INT16", "int16_t" }, { "UINT16", "uint16_t" }, { "INT32", "int32_t" }, { "UINT32", "uint32_t" }, { "INT64", "int64_t" },
    { "UINT64", "uint64_t" }, { "LONG32", "int32_t" }, { "ULONG32", "uint32_t" }, { "LONG64", "int64_t" }, { "ULONG64", "uint64_t" },
    { "SIZE_T", "uint64_t" }, { "SSIZE_T", "int64_t" }, { "ULONG_PTR", "uint64_t" }, { "DWORD_PTR", "uint64_t" },
    { "UINT_PTR", "uint64_t" }, { "INT_PTR", "int64_t" }, { "LONG_PTR", "int64_t" }, { "WPARAM", "uint64_t" },
    { "LPARAM", "int64_t" }, { "LRESULT", "int64_t" }, { "NTSTATUS", "int32_t" }, { "HRESULT", "int32_t" }, { "LSTATUS", "int32_t" },
    { "ATOM", "uint16_t" }, { "FLOAT", "float" }, { "DOUBLE", "double" }, { "WCHAR", "wchar_t" }, { "TCHAR", "char" },
    { "PVOID", "void *" }, { "LPVOID", "void *" }, { "LPCVOID", "void *" }, { "HANDLE", "void *" }, { "PHANDLE", "void * *" },
    { "LPSTR", "char *" }, { "LPCSTR", "char *" }, { "PSTR", "char *" }, { "PCSTR", "char *" }, { "LPWSTR", "wchar_t *" },
    { "LPCWSTR", "wchar_t *" }, { "PWSTR", "wchar_t *" }, { "PCWSTR", "wchar_t *" }, { "PBYTE", "uint8_t *" }, { "LPBYTE", "uint8_t *" },
    { "PDWORD", "uint32_t *" }, { "LPDWORD", "uint32_t *" }, { "PULONG", "uint32_t *" }, { "PUINT", "uint32_t *" },
    { "PLONG", "int32_t *" }, { "PINT", "int32_t *" }, { "PBOOL", "BOOL *" }, { "LPBOOL", "BOOL *" }, { "PUCHAR", "uint8_t *" },
    { "PWORD", "uint16_t *" }, { "LPWORD", "uint16_t *" }, { "PUSHORT", "uint16_t *" }, { "PSIZE_T", "uint64_t *" },
    { "PULONG_PTR", "uint64_t *" }, { "PULONGLONG", "uint64_t *" }, { "PLONGLONG", "int64_t *" },
};
}  // namespace

bool Mapper::Scalar(const std::string& w, std::string& sp) {
    for (auto& p : kScalar) if (w == p.from) { sp = p.to; return true; }
    return false;
}

bool IsCompilerBuiltin(const std::string& n) {
    static const char* k[] = { "__m64", "__m128", "__m128i", "__m128d", "__m256", "__m256i", "__m256d", "__m512", "__m512i", "__m512d",
        "__int8", "__int16", "__int32", "__int64", "__int128", "_BYTE", "_WORD", "_DWORD", "_QWORD", "_OWORD", "_TBYTE", "_UNKNOWN", "va_list" };
    for (auto x : k) if (n == x) return true;
    return false;
}

std::string CName(const std::string& o) {
    std::string s; bool us = false;
    for (size_t i = 0; i < o.size(); ++i) {
        unsigned char c = (unsigned char)o[i];
        if (isalnum(c) || c == '_') { s += (char)c; us = false; continue; }
        if (c == '$' && i + 1 < o.size()) { s += "anon_"; us = true; continue; }   // IDA anonymous: Outer::$<hash>
        if (!us && !s.empty()) s += '_';
        us = true;
    }
    while (!s.empty() && s.back() == '_' && s.size() > 1 && o.back() != '_') s.pop_back();
    if (s.empty()) s = "unnamed";
    if (isdigit((unsigned char)s[0])) s = "_" + s;
    // keep the hash of an anonymous IDA name short
    size_t a = s.find("anon_");
    if (a != std::string::npos && s.size() - a > 13) s.resize(a + 13);
    return s;
}

} // namespace rmimport
