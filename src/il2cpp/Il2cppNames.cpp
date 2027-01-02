// il2cpp/Il2cppNames.cpp -- C# spellings: types, declarations, constants, and the names kept for functions and globals.
#include "Il2cpp.h"
#include <cmath>
#include <cstdio>
#include <cstring>

namespace il2cpp {

static const char* Builtin(Kind k) {
    switch (k) { case Void: return "void"; case Bool: return "bool"; case Char: return "char"; case I1: return "sbyte"; case U1: return "byte"; case I2: return "short"; case U2: return "ushort"; case I4: return "int"; case U4: return "uint";
                 case I8: return "long"; case U8: return "ulong"; case R4: return "float"; case R8: return "double"; case String: return "string"; case TypedByRef: return "TypedReference"; case I: return "IntPtr"; case U: return "UIntPtr"; case Object: return "object"; default: return nullptr; }
}
static std::string Plain(const std::string& n) { size_t t = n.rfind('`'); if (t == std::string::npos || t + 1 == n.size()) return n; for (size_t i = t + 1; i < n.size(); ++i) if (n[i] < '0' || n[i] > '9') return n; return n.substr(0, t); }   // List`1 -> List

bool Program::typeAt(uint64_t va, Type& t) const {
    if (!va || !img.at(va, img.P + 4)) return false; uint32_t b = img.u32(va + img.P);
    t.data = img.word(va); t.attrs = (uint16_t)b; t.kind = (Kind)(b >> 16); t.byref = b >> (newTypeBits ? 29 : 30) & 1; return true;
}
int32_t Program::classOf(const Type& t) const {
    switch (t.kind) {
        case Ptr: case ByRef: case Var: case MVar: case Array: case SzArray: case FnPtr: return -1;
        case GenericInst: { if (version < 27) { int32_t c = (int32_t)img.word(t.data); return c >= 0 && (size_t)c < classes.size() ? c : -1; } Type d; return typeAt(img.word(t.data), d) && (d.kind == Class || d.kind == ValueType) ? classOf(d) : -1; }
        default: return t.data < classes.size() ? (int32_t)t.data : -1;
    }
}
std::string Program::args(uint64_t list, bool full, int depth) const {
    std::string s; uint64_t n = img.word(list) & 0xffffffff, a = img.word(list + img.P); if (!n || n > 64) return "";
    for (uint64_t i = 0; i < n; ++i) { if (s.size() > 4096) { s += ", ..."; break; } /* lists that hold each other grow without end */ Type t; s += (i ? ", " : "") + (typeAt(img.word(a + i * img.P), t) ? typeName(t, full, depth + 1) : std::string("?")); } return "<" + s + ">";
}
std::string Program::typeName(const Type& t, bool full, int depth) const {
    std::string s; Type e; if (depth > 12) return "...";
    switch (t.kind) {
        case Ptr: s = typeAt(t.data, e) ? typeName(e, full, depth + 1) + "*" : "void*"; break;
        case SzArray: s = typeAt(t.data, e) ? typeName(e, full, depth + 1) + "[]" : "Array"; break;
        case Array: { const uint8_t* r = img.at(t.data + img.P, 1); s = (typeAt(img.word(t.data), e) ? typeName(e, full, depth + 1) : "?") + "[" + std::string(r && *r ? *r - 1 : 0, ',') + "]"; break; }
        case Var: case MVar: s = t.data < genericParams.size() ? genericParams[t.data] : "T"; break;
        case FnPtr: s = "delegate*"; break;
        default: { const char* b = Builtin(t.kind); if (b) { s = b; break; } int32_t c = classOf(t); if (c < 0) { s = "?"; break; }
            if (t.kind == GenericInst) { uint64_t l = img.word(t.data + img.P); s = full ? className(c, ".", l) : Plain(classes[c].name) + args(l, full, depth); } else s = full ? className(c) : Plain(classes[c].name); }
    }
    return t.byref ? s + "&" : s;
}
std::string Program::genericArgs(int32_t g) const {
    if (g < 0 || (size_t)g >= generics.size() || generics[g].count <= 0) return ""; std::string s;
    for (int i = 0; i < generics[g].count; ++i) { size_t k = (size_t)generics[g].start + i; s += (i ? ", " : "") + (k < genericParams.size() ? genericParams[k] : std::string("T")); } return "<" + s + ">";
}
std::string Program::className(int32_t c, const char* sep, uint64_t list) const {
    if (c < 0 || (size_t)c >= classes.size()) return "?"; const Class_* k = &classes[c]; std::string s = Plain(k->name) + (list ? args(list) : genericArgs(k->generic));
    for (int depth = 0; k->outer >= 0 && depth < 16; ++depth) { Type t; int32_t o = type(k->outer, t) ? classOf(t) : -1; if (o < 0) break; k = &classes[o]; s = Plain(k->name) + sep + s; }
    if (k->ns.empty()) return s; std::string n; for (char ch : k->ns) { if (ch == '.') n += sep; else n += ch; } return n + sep + s;
}
std::string Program::methodName(int32_t i, uint64_t ca, uint64_t a) const {
    if (i < 0 || (size_t)i >= methods.size()) return "?"; const Method& x = methods[i]; std::string n = x.name == ".ctor" ? "_ctor" : x.name == ".cctor" ? "_cctor" : x.name;
    return className(x.cls, "::", ca) + "::" + n + (a ? args(a) : genericArgs(x.generic));
}
std::string Program::declaration(int32_t i) const {
    const Method& x = methods[i]; const uint16_t f = x.flags; static const char* const see[] = { "", "private ", "private protected ", "internal ", "protected ", "protected internal ", "public ", "" }; std::string s = see[f & 7];
    const bool iface = x.cls >= 0 && classes[x.cls].isInterface(), ctor = x.name == ".ctor" || x.name == ".cctor"; if (iface) s.clear();
    if (f & 0x10) s += "static "; if (!iface) { if (f & 0x400) s += f & 0x100 ? "abstract " : "abstract override "; else if (f & 0x40) s += f & 0x100 ? (f & 0x20 ? "" : "virtual ") : f & 0x20 ? "sealed override " : "override "; }
    if (!ctor) { Type t; bool k = type(x.ret, t); if (k && t.byref) { t.byref = false; s += "ref "; } s += (k ? typeName(t) : "?") + " "; }
    s += (ctor && x.cls >= 0 ? Plain(classes[x.cls].name) : x.name + genericArgs(x.generic)) + "(";
    for (int k = 0; k < x.nparams; ++k) { size_t j = (size_t)x.params + k; if (k) s += ", "; if (x.params < 0 || j >= params.size()) { s += "?"; continue; }
        Type t; bool ok = type(params[j].type, t); if (ok && t.byref) { s += (t.attrs & 2) && !(t.attrs & 1) ? "out " : (t.attrs & 1) && !(t.attrs & 2) ? "in " : "ref "; t.byref = false; } s += (ok ? typeName(t) : "?") + (params[j].name.empty() ? "" : " " + params[j].name); }
    return s + ")";
}

// ---- constants
bool Program::readConstant(const Field& f, Kind& kind, int64_t& i, double& d, std::string& s) const {
    Type t; if (f.value < 0 || !type(f.valueType, t) || (uint64_t)f.value >= constantsSize) return false; kind = t.kind; const uint8_t *p = &m[constants + f.value], *end = m.data() + constants + constantsSize; const bool packed = version >= 29;
    auto raw = [&](int n) { return end - p >= n ? Image::rd(p, n) : 0; };
    auto small = [&](int64_t& v) -> bool {                                // Unity's packed number: 1, 2, 4 or 5 bytes
        uint32_t b = p[0]; int n = b < 128 || b >= 254 ? 1 : b == 240 ? 5 : b >= 192 ? 4 : 2; if (end - p < n) return false;
        v = b < 128 ? b : b == 255 ? 0xffffffffll : b == 254 ? 0xfffffffell : n == 5 ? (int64_t)Image::rd(p + 1, 4) : n == 4 ? (int64_t)((b & 63) << 24 | p[1] << 16 | p[2] << 8 | p[3]) : (int64_t)((b & 127) << 8 | p[1]); p += n; return true; };
    auto sgn = [&](int64_t v) { return v == 0xffffffffll ? (int64_t)INT32_MIN : v & 1 ? -(v >> 1) - 1 : v >> 1; };
    switch (kind) {
        case Bool: case U1: i = (int64_t)raw(1); return true; case I1: i = (int8_t)raw(1); return true; case Char: case U2: i = (int64_t)raw(2); return true; case I2: i = (int16_t)raw(2); return true;
        case U4: if (!packed) { i = (int64_t)raw(4); return true; } return small(i); case I4: if (!packed) { i = (int32_t)raw(4); return true; } if (!small(i)) return false; i = sgn(i); return true;
        case I8: case U8: i = (int64_t)raw(8); return true; case R4: { uint32_t v = (uint32_t)raw(4); float x; memcpy(&x, &v, 4); d = x; return true; } case R8: { uint64_t v = raw(8); memcpy(&d, &v, 8); return true; }
        case String: { int64_t n; if (packed) { if (!small(n)) return false; n = sgn(n); } else { n = (int32_t)raw(4); p += 4; } if (n < 0 || n > end - p) return false; s.assign((const char*)p, (size_t)n); return true; }
        default: return false;
    }
}
bool Program::integer(const Field& f, int64_t& v) const { Kind k; double d; std::string s; return readConstant(f, k, v, d, s) && k >= Bool && k <= U8; }
std::string Program::constant(const Field& f) const {
    Kind k; int64_t i = 0; double d = 0; std::string s; if (!readConstant(f, k, i, d, s)) return ""; char h[48];
    switch (k) { case String: return Quote(s, 120); case Bool: return i ? "true" : "false"; case Char: if (i >= 32 && i < 127 && i != '\'' && i != '\\') return std::string("'") + (char)i + "'"; snprintf(h, sizeof h, "'\\u%04X'", (unsigned)i); return h;
                 case R4: case R8: if (!std::isfinite(d)) return std::isnan(d) ? "NaN" : d > 0 ? "Infinity" : "-Infinity"; snprintf(h, sizeof h, k == R4 ? "%.9gf" : "%.17g", d); { float g = 0; char q[48]; for (int n = 1; n < 17; ++n) { snprintf(q, sizeof q, "%.*g", n, d); if (k == R4 ? (g = strtof(q, nullptr)) == (float)d : strtod(q, nullptr) == d) return std::string(q) + (k == R4 ? "f" : ""); } } return h;
                 case U8: return std::to_string((uint64_t)i); default: return std::to_string(i); }
}
std::string Quote(const std::string& s, size_t max) {
    std::string o = "\""; size_t n = 0; char h[8];
    for (size_t i = 0; i < s.size(); ++i) { unsigned char c = (unsigned char)s[i]; if (max && n >= max && (c & 0xc0) != 0x80) return o + "\"..."; ++n; if (c == '"' || c == '\\') { o += '\\'; o += (char)c; } else if (c == '\n') o += "\\n"; else if (c == '\r') o += "\\r"; else if (c == '\t') o += "\\t"; else if (c < 32 || c == 127) { snprintf(h, sizeof h, "\\x%02x", c); o += h; } else o += (char)c; }
    return o + "\"";
}

// ---- the globals the code loads classes, texts and methods from
static std::string Ident(const std::string& s, size_t max = 200) { std::string o; for (unsigned char c : s) { if (o.size() >= max) break; if (isalnum(c) && c < 128) o += (char)c; else if (o.empty() || o.back() != '_') o += '_'; } while (o.size() > 1 && o.back() == '_') o.pop_back(); return o; }
std::string Program::slotText(const Slot& s) const {
    switch (s.kind) {
        case SlotText: return Quote(texts[s.index]); case SlotClass: return "class " + typeName((int32_t)s.index, true); case SlotType: return "type " + typeName((int32_t)s.index, true);
        case SlotMethod: return "method " + methodName((int32_t)s.index); case SlotInstance: return "method " + methodName(specs[s.index].method, specs[s.index].cls, specs[s.index].args);
        case SlotField: case SlotFieldData: { auto& r = fieldRefs[s.index]; Type t; int32_t c = type(r.first, t) ? classOf(t) : -1; size_t f = c >= 0 ? (size_t)classes[c].fields + r.second : fields.size(); return (s.kind == SlotField ? "field " : "data of field ") + typeName(r.first, true) + "." + (f < fields.size() ? fields[f].name : "?"); }
    }
    return "";
}
std::string Program::slotName(const Slot& s) const {
    if (s.kind == SlotText) { std::string t = Ident(texts[s.index], 48); return "str_" + (t.empty() || t == "_" ? std::to_string(s.index) : t); }
    std::string t = slotText(s); for (const char* w : { "class ", "type ", "method ", "field ", "data of field " }) if (!t.compare(0, strlen(w), w)) { t = t.substr(strlen(w)); break; }
    static const char* const tail[] = { "", "_TypeInfo", "_Type", "_MethodInfo", "_FieldInfo", "", "_MethodInfo", "_FieldData" }; return Ident(t) + tail[s.kind];
}

} // namespace il2cpp
