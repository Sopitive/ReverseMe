// etw/TraceLogMeta.cpp -- decode the TraceLogging provider / event metadata blobs of a mapped image.
#include "etw/TraceLog.h"
#include "etw/Model.h"
#include "LibSig.h"
#include <cstring>

namespace etw {

static const char* const kIn[] = { "null", "UnicodeString", "AnsiString", "Int8", "UInt8", "Int16", "UInt16", "Int32", "UInt32", "Int64",
    "UInt64", "Float", "Double", "Bool32", "Binary", "GUID", "Pointer", "FileTime", "SystemTime", "SID", "HexInt32", "HexInt64",
    "CountedString", "CountedAnsiString", "Struct", "CountedBinary" };
static const char* const kOut[] = { "null", "noprint", "string", "boolean", "hex", "pid", "tid", "port", "ipv4", "ipv6", "socketaddress",
    "xml", "json", "win32error", "ntstatus", "hresult", "filetime", "signed", "unsigned" };

const char* TlInName(uint8_t t) { t &= 31; return t < sizeof kIn / sizeof kIn[0] ? kIn[t] : "?"; }
const char* TlOutName(uint8_t t) {
    t &= 127; if (t < sizeof kOut / sizeof kOut[0]) return kOut[t];
    switch (t) { case 35: return "utf8"; case 36: return "pkcs7"; case 37: return "codepointer"; case 38: return "datetimeutc"; default: return "?"; }
}

std::string FieldText(const TlField& f) {
    std::string s = f.name + ":" + TlInName(f.inType);
    if (f.structFields) return f.name + ":struct{" + std::to_string(f.structFields) + " fields}";
    if (f.hasOut && f.outType) s += std::string("/") + TlOutName(f.outType);
    if ((f.inType & 96) == 32) s += "[" + std::to_string(f.count) + "]";
    else if ((f.inType & 96) == 64) s += "[]";
    else if ((f.inType & 96) == 96) s += "[custom]";
    return s;
}

// tags: 1..4 bytes, the high bit of each byte but the last is set; the value is the 7-bit groups, first byte most significant
static uint32_t ReadTag(const uint8_t* p, size_t n, size_t& at) {
    uint32_t v = 0;
    for (int i = 0; i < 4 && at < n; ++i) { uint8_t b = p[at++]; v = v << 7 | (b & 0x7F); if (!(b & 0x80)) break; }
    return v;
}

static bool ParseFields(const uint8_t* p, size_t n, size_t at, std::vector<TlField>& out) {
    while (at < n) {
        TlField f; const uint8_t* z = (const uint8_t*)memchr(p + at, 0, n - at); if (!z) return false;
        f.name.assign((const char*)p + at, z - (p + at)); at = (size_t)(z - p) + 1;
        if (at >= n) return false;
        f.inType = p[at++];
        if (f.inType & 0x80) { if (at >= n) return false; f.outType = p[at++]; f.hasOut = true; if (f.outType & 0x80) { f.outType &= 0x7F; f.tag = ReadTag(p, n, at); } }
        if ((f.inType & 31) == 24) f.structFields = f.outType;
        if ((f.inType & 96) == 32) { if (at + 2 > n) return false; f.count = (uint16_t)(p[at] | p[at + 1] << 8); at += 2; }
        else if ((f.inType & 96) == 96) { if (at + 2 > n) return false; at += 2 + (p[at] | p[at + 1] << 8); }
        out.push_back(f);
    }
    return true;
}

static void ParseProvider(const uint8_t* b, size_t size, uint32_t rva, TlResult& out) {
    TlProvider p; p.rva = rva; p.size = (uint32_t)size; p.guid = FormatGuid(b + 1);
    size_t at = 19; const uint8_t* z = (const uint8_t*)memchr(b + at, 0, size - at);
    if (!z) { out.note = "provider name is not terminated"; return; }
    p.name.assign((const char*)b + at, z - (b + at)); at = (size_t)(z - b) + 1;
    while (at + 3 <= size) {                                      // traits: {u16 size, u8 type, data}
        uint16_t cs = (uint16_t)(b[at] | b[at + 1] << 8); uint8_t ty = b[at + 2];
        if (cs < 3 || at + cs > size) break;
        p.traits.push_back(ty);
        if (ty == 1 && cs >= 19) p.group = FormatGuid(b + at + 3);
        at += cs;
    }
    out.providers.push_back(std::move(p));
}

static void ParseEvent(const uint8_t* b, size_t size, uint32_t rva, TlResult& out) {
    TlEvent e; e.rva = rva; e.size = (uint32_t)size; e.channel = b[1]; e.level = b[2]; e.opcode = b[3];
    memcpy(&e.keyword, b + 4, 8);
    size_t at = 14; e.tag = ReadTag(b, size, at);
    const uint8_t* z = at < size ? (const uint8_t*)memchr(b + at, 0, size - at) : nullptr;
    if (!z) { out.note = "event name is not terminated"; return; }
    e.name.assign((const char*)b + at, z - (b + at)); at = (size_t)(z - b) + 1;
    if (!ParseFields(b, size, at, e.fields)) out.note = "event " + e.name + ": field list is cut short";
    out.events.push_back(std::move(e));
}

bool ScanTraceLoggingMeta(const libsig::Image& im, TlResult& out) {
    static const uint8_t magic[8] = { 0x86, 0x0E, 0x04, 0x88, 0x2B, 0x05, 0x8A, 0xBB };
    const auto& g = im.img;
    for (auto& s : im.secs) {
        if (s.name == ".reloc" || s.name == ".pdata") continue;
        uint64_t e = std::min<uint64_t>((uint64_t)s.va + s.vs, g.size());
        for (uint64_t i = s.va + 8; i + 8 <= e; ++i) {
            if (g[i] != magic[0] || memcmp(&g[i], magic, 8) || memcmp(&g[i - 8], "ETW0", 4)) continue;
            out.found = true; if (!out.headerRva) out.headerRva = (uint32_t)(i - 8);
            size_t at = (size_t)i + 8;
            while (at < g.size()) {
                uint8_t t = g[at];
                if (t == 0) { ++at; continue; }                        // padding
                if (t == 1) break;                                     // _TlgBlobEnd
                if (t == 4 && at + 19 <= g.size()) {
                    size_t sz = 17 + (size_t)(g[at + 17] | g[at + 18] << 8); if (at + sz > g.size()) break;
                    ParseProvider(&g[at], sz, (uint32_t)at, out); at += sz; continue;
                }
                if (t == 6 && at + 14 <= g.size()) {
                    size_t sz = 12 + (size_t)(g[at + 12] | g[at + 13] << 8); if (at + sz > g.size()) break;
                    ParseEvent(&g[at], sz, (uint32_t)at, out); at += sz; continue;
                }
                out.note = "stopped at an unknown blob type " + std::to_string(t) + " at rva " + Hex((uint64_t)at); break;
            }
        }
    }
    return out.found;
}

} // namespace etw
