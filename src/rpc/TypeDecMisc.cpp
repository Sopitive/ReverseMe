// rpc/TypeDecMisc.cpp -- strings, interface pointers, unions.
#include "rpc/TypeDec.h"

namespace rpcx {

TypeOut TypeDec::stringOf(uint32_t off, uint8_t fc) {
    uint32_t p = tf_ + off; TypeOut o; o.arr = true;
    bool wide = fc == FC_C_WSTRING || fc == FC_WSTRING; bool conf = fc == FC_C_CSTRING || fc == FC_C_WSTRING || fc == FC_C_BSTRING || fc == FC_C_SSTRING;
    if (fc == FC_C_BSTRING || fc == FC_BSTRING || fc == FC_C_SSTRING || fc == FC_SSTRING) { o.text = "byte"; o.attrs.push_back("string"); o.why = "byte/struct string"; return o; }
    o.text = wide ? "wchar_t" : "char"; o.attrs.push_back("string");
    if (conf) { if (m_.u8(p + 1) == FC_STRING_SIZED) { size_t l; bool ok; std::string c = corr(p + 2, l, ok); if (!c.empty()) o.attrs.push_back("size_is(" + c + ")"); } }
    else o.attrs.push_back(wa::Fmt("size_is(%u)", m_.u16(p + 2)));
    return o;
}

TypeOut TypeDec::interfacePtr(uint32_t off) {
    uint32_t p = tf_ + off; TypeOut o; uint8_t k = m_.u8(p + 1);
    if (k == FC_CONSTANT_IID) { o.text = "interface<" + m_.guid(p + 2) + ">"; return o; }
    size_t l; bool ok; std::string c = corr(p + 2, l, ok);
    o.text = "interface"; o.attrs.push_back("iid_is(" + (c.empty() ? std::string("?") : c) + ")"); return o;
}

// union arms: [case u32, type u16]* then the default u16. A type is 0 (empty), 0x80xx (basetype xx) or a relative offset from its own field.
std::string TypeDec::unionArms(uint32_t armsPos, int n, int depth, bool& bad) {
    std::string out; uint32_t q = armsPos;
    for (int i = 0; i < n + 1; ++i, q += (i <= n ? 6 : 0)) {
        bool isDef = i == n; uint32_t fld = isDef ? q : q + 4; uint16_t v = m_.u16(fld); std::string ty;
        if (isDef) { if (v == 0xFFFF) break; }
        if (v == 0) ty = "/*empty*/";
        else if ((v & 0xFF00) == 0x8000) { const char* b = BaseName(v & 0xFF); ty = b ? b : "void"; if (!b) bad = true; }
        else { TypeOut t = decode((uint32_t)((int32_t)(fld - tf_) + (int16_t)v), depth + 1); ty = t.text; bad = bad || t.bad; for (auto& a : t.attrs) ty = "[" + a + "] " + ty; }
        out += isDef ? wa::Fmt("    default: %s m%d;\n", ty.c_str(), i) : wa::Fmt("    case %d: %s m%d;\n", (int32_t)m_.u32(q), ty.c_str(), i);
    }
    return out;
}

TypeOut TypeDec::unionOf(uint32_t off, uint8_t fc, int depth) {
    uint32_t p = tf_ + off; TypeOut o; std::string name = wa::Fmt("U%X", off); o.text = "union " + name;
    if (done_.count(off) || busy_.count(off)) return o;
    busy_.insert(off); uint32_t body = 0; std::string sw; size_t l = 0; bool ok = true, bad = false;
    if (fc == FC_ENCAPSULATED_UNION) { body = p + 2; const char* b = BaseName(m_.u8(p + 1) & 0x0F); sw = b ? b : "long"; }
    else {
        const char* b = BaseName(m_.u8(p + 1) & 0x7F); sw = b ? b : "long";
        for (size_t L : { nc_ ? (size_t)6 : (size_t)4, (size_t)16 }) {                      // pick the descriptor length whose union body looks right
            uint32_t f = p + 2 + (uint32_t)L; uint32_t bd = (uint32_t)((int32_t)(f - tf_) + (int16_t)m_.u16(f)) + tf_;
            uint16_t na = m_.u16(bd + 2) & 0x0FFF; if (m_.at(bd, 4) && na < 600 && (m_.u16(bd) || na)) { body = bd; break; }
        }
        std::string c = corr(p + 2, l, ok, 0); if (!c.empty()) o.attrs.push_back("switch_is(" + c + ")");
    }
    if (!body) { busy_.erase(off); ++undecoded; o.bad = true; o.why = "union body not found"; return o; }
    int n = m_.u16(body + 2) & 0x0FFF; std::string arms = unionArms(body + 4, n, depth, bad);
    if (defs_) defs_->push_back({ name, wa::Fmt("// union, %u bytes in memory\nunion %s switch (%s) {\n", m_.u16(body), name.c_str(), sw.c_str()) + arms + "};" });
    busy_.erase(off); done_.insert(off);
    if (bad) { o.bad = true; ++undecoded; o.why = "union " + name + " has arms that are not expanded"; }
    return o;
}

} // namespace rpcx
