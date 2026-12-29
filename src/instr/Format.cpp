// instr/Format.cpp — live values by static type, for trace lines and RM.proto (Proto.h).
#include "instr/Proto.h"
#include "instr/Target.h"

#include <cstdio>
#include <cstring>

namespace instr {
namespace {

std::string Num(const CType& t, uint64_t bits) {
    char b[64];
    if (t.isFloat) {
        if (t.size == 4) { float f; uint32_t l = (uint32_t)bits; memcpy(&f, &l, 4); snprintf(b, sizeof b, "%.9g", f); }
        else { double d; memcpy(&d, &bits, 8); snprintf(b, sizeof b, "%.17g", d); }
        return b;
    }
    if (t.base == "bool" || t.base == "_BOOL1") return (bits & 0xFF) ? "true" : "false";
    int sh = 64 - 8 * (t.size ? t.size : 8);
    uint64_t u = sh ? (bits << sh) >> sh : bits;
    if (t.isSigned) { int64_t s = sh ? ((int64_t)(bits << sh)) >> sh : (int64_t)bits; snprintf(b, sizeof b, "%lld", (long long)s); }
    else if (u < 0x10000) snprintf(b, sizeof b, "%llu", (unsigned long long)u);
    else snprintf(b, sizeof b, "0x%llx", (unsigned long long)u);
    return b;
}

std::string Quote(const std::string& s, bool cut, const char* pre = "") {
    std::string o = std::string(pre) + "\"";
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += (char)c; }
        else if (c == '\n') o += "\\n"; else if (c == '\t') o += "\\t"; else if (c == '\r') o += "\\r";
        else if (c < 0x20 || c == 0x7F) { char b[8]; snprintf(b, sizeof b, "\\x%02x", c); o += b; }
        else o += (char)c;
    }
    return o + (cut ? "\"..." : "\"");
}

bool ReadCStr(Target& tg, uint64_t a, size_t max, std::string& s, bool& cut) {
    char b[256]; size_t n = max < sizeof b ? max : sizeof b;
    if (!tg.read(a, b, n)) { n = 16; if (!tg.read(a, b, n)) return false; }
    size_t l = strnlen(b, n); s.assign(b, l); cut = l == n;
    return true;
}
bool ReadWStr(Target& tg, uint64_t a, size_t max, std::string& s, bool& cut) {
    uint16_t w[128]; size_t n = max < 128 ? max : 128;
    if (!tg.read(a, w, n * 2)) return false;
    s.clear(); cut = true;
    for (size_t i = 0; i < n; ++i) {
        if (!w[i]) { cut = false; break; }
        uint32_t c = w[i];
        if (c < 0x80) s += (char)c;
        else if (c < 0x800) { s += (char)(0xC0 | (c >> 6)); s += (char)(0x80 | (c & 0x3F)); }
        else { s += (char)(0xE0 | (c >> 12)); s += (char)(0x80 | ((c >> 6) & 0x3F)); s += (char)(0x80 | (c & 0x3F)); }
    }
    return true;
}

CType FromRef(const TypeRef& r) {
    CType t; t.text = r.spelled; t.base = r.base; t.ptr = r.ptr;
    t.size = r.ptr ? 8 : r.size; t.isFloat = r.isFloat && !r.ptr; t.isSigned = r.isSigned && !r.ptr; t.isVoid = !r.ptr && !r.size && !r.isStruct;
    return t;
}
bool IsCharBase(const std::string& b) { return b == "char" || b == "signed char" || b == "CHAR" || b == "int8_t"; }
bool IsWideBase(const std::string& b) { return b == "wchar_t" || b == "WCHAR" || b == "char16_t"; }

std::string Struct(Target& tg, const StructInfo& si, uint64_t addr, int depth);

std::string FieldText(Target& tg, const Field& f, const uint8_t* img, uint64_t addr, int depth) {
    uint32_t n = f.count();
    if (!f.dims.empty() && !f.ty.ptr && IsCharBase(f.ty.base)) {           // char tag[8] -> a string
        size_t l = strnlen((const char*)img + f.off, n); return Quote(std::string((const char*)img + f.off, l), false);
    }
    std::string o = f.dims.empty() ? "" : "[";
    for (uint32_t i = 0; i < n && i < 4; ++i) {
        uint32_t at = f.off + i * f.elemSize;
        if (i) o += ", ";
        if (f.ty.isStruct && !f.ty.ptr) {
            StructInfo sub; std::string err;
            o += depth < 2 && tg.structInfo(f.ty.base, nullptr, sub, err) ? Struct(tg, sub, addr + at, depth + 1) : "{...}";
        } else { uint64_t v = 0; memcpy(&v, img + at, f.elemSize < 8 ? f.elemSize : 8);
            CType t = FromRef(f.ty); o += t.ptr ? (v ? Hex(v) : "NULL") : Num(t, v); }
    }
    if (n > 4) o += ", ...";
    return o + (f.dims.empty() ? "" : "]");
}

std::string Struct(Target& tg, const StructInfo& si, uint64_t addr, int depth) {
    if (!si.size || si.size > (1u << 20)) return "{...}";
    std::vector<uint8_t> img(si.size);
    if (!tg.read(addr, img.data(), img.size())) return "{unreadable}";
    std::string o = "{";
    for (size_t i = 0; i < si.fields.size(); ++i) {
        if (i == 8) { o += ", ..."; break; }
        o += (i ? ", " : "") + si.fields[i].name + "=" + FieldText(tg, si.fields[i], img.data(), addr, depth);
    }
    return o + "}";
}

} // namespace

std::string FormatValue(Target& tg, const CType& t, uint64_t bits, int depth) {
    if (t.isVoid) return "";
    if (!t.ptr) return Num(t, bits);
    if (!bits) return "NULL";
    std::string s; bool cut = false;
    if (t.ptr == 1 && IsCharBase(t.base)) return ReadCStr(tg, bits, 64, s, cut) ? Hex(bits) + " " + Quote(s, cut) : Hex(bits) + " (unreadable)";
    if (t.ptr == 1 && IsWideBase(t.base)) return ReadWStr(tg, bits, 64, s, cut) ? Hex(bits) + " " + Quote(s, cut, "L") : Hex(bits) + " (unreadable)";
    StructInfo si; std::string err;
    if (t.ptr == 1 && depth < 2 && tg.structInfo(t.base, nullptr, si, err)) return Hex(bits) + " " + Struct(tg, si, bits, depth + 1);
    return Hex(bits);
}

} // namespace instr
