// etw/Types.cpp -- names of the public TDH_INTYPE / TDH_OUTTYPE values (winmeta.h / tdh.h), GUID and hex formatting.
#include "etw/Model.h"
#include <cstdio>

namespace etw {

const char* InTypeName(uint8_t t) {
    static const char* const n[] = { "null", "UnicodeString", "AnsiString", "Int8", "UInt8", "Int16", "UInt16", "Int32", "UInt32",
        "Int64", "UInt64", "Float", "Double", "Boolean", "Binary", "GUID", "Pointer", "FileTime", "SystemTime", "SID", "HexInt32",
        "HexInt64", "CountedString", "CountedAnsiString", "ReversedCountedString", "ReversedCountedAnsiString",
        "NonNullTerminatedString", "NonNullTerminatedAnsiString", "UnicodeChar", "AnsiChar", "SizeT", "HexDump", "WbemSID" };
    return t < sizeof n / sizeof n[0] ? n[t] : "?";
}

const char* OutTypeName(uint8_t t) {
    static const char* const n[] = { "null", "string", "datetime", "byte", "unsignedByte", "short", "unsignedShort", "int",
        "unsignedInt", "long", "unsignedLong", "float", "double", "boolean", "GUID", "hexBinary", "hexInt8", "hexInt16", "hexInt32",
        "hexInt64", "PID", "TID", "port", "IPv4", "IPv6", "socketAddress", "CIMDateTime", "ETWTIME", "xml", "errorCode", "win32Error",
        "NTSTATUS", "HRESULT", "fileTime", "signed", "unsigned", "cultureInsensitiveDateTime", "codePointer", "utf8", "pkcs7", "json" };
    return t < sizeof n / sizeof n[0] ? n[t] : "?";
}

std::string Hex(uint64_t v, int w) {
    char b[32]; snprintf(b, sizeof b, "0x%0*llX", w, (unsigned long long)v); return b;
}

std::string FormatGuid(const uint8_t* g) {
    char b[48];
    snprintf(b, sizeof b, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6], g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
    return b;
}

} // namespace etw
