// rpc/TypeDec.cpp -- decode() dispatch, pointers, interface pointers, correlation descriptors.
#include "rpc/TypeDec.h"

namespace rpcx {

TypeOut TypeDec::bad(const std::string& why, uint8_t fc, uint32_t off) {
    TypeOut o; o.bad = true; ++undecoded;
    o.why = wa::Fmt("%s (FC 0x%02X at type offset 0x%X)", why.c_str(), fc, off);
    o.text = wa::Fmt("/*undecoded FC_0x%02X @T+0x%X*/ void", fc, off); return o;
}

std::string TypeDec::corr(uint32_t pos, size_t& len, bool& ok, size_t forceLen) {
    // robust (NDR 5.2+) descriptors are 6 bytes: type, operator, offset, u16 flags. Measured on shipped MIDL 8.1 output: when flag bit 0 is set,
    // a 10-byte range record (u16, low, high -- the shape of an FC_RANGE body) follows, and so does one after an absent (ff ff ff ff) descriptor.
    len = nc_ ? 6 : 4; ok = m_.at(pos, 16) != nullptr; if (!ok) return "?";
    if (forceLen) len = forceLen;
    else if (nc_ && ((m_.u16(pos + 4) & 1) || (m_.u8(pos) == 0xFF && m_.u8(pos + 1) == 0xFF))) len = 16;
    uint8_t t = m_.u8(pos), op = m_.u8(pos + 1); uint16_t v = m_.u16(pos + 2);
    std::string s;
    if (t == 0xFF && op == 0xFF) return "";                                    // no correlation (padding form)
    switch (t & 0xF0) {
        case 0x40: s = wa::Fmt("%u", ((uint32_t)op << 16) | v); op = 0; break;
        case 0x20: case 0x80: { auto it = paramStack.find(v); s = it != paramStack.end() ? it->second : wa::Fmt("stack+0x%X", v); break; }
        case 0x10: s = wa::Fmt("ptr@0x%X", v); break;
        default:   s = wa::Fmt("field@0x%X", v); break;
    }
    switch (op) { case FC_DEREFERENCE: s = "*" + s; break; case FC_DIV_2: s += "/2"; break; case FC_MULT_2: s += "*2"; break;
                  case FC_ADD_1: s += "+1"; break; case FC_SUB_1: s += "-1"; break; default: break; }
    return s;
}

TypeOut TypeDec::pointerTo(uint32_t at, int depth) {
    uint32_t p = tf_ + at; uint8_t fc = m_.u8(p), fl = m_.u8(p + 1); TypeOut o;
    if (fl & 0x08) {                                                    // simple pointer: the pointee is a basetype or a bare string code
        uint8_t c = m_.u8(p + 2); const char* b = BaseName(c);
        if (c == FC_C_CSTRING || c == FC_C_WSTRING) { o.text = c == FC_C_WSTRING ? "wchar_t*" : "char*"; o.attrs.push_back("string"); }
        else if (!b) { o.text = "void*"; o.bad = true; ++undecoded; o.why = wa::Fmt("simple pointer to FC 0x%02X at type offset 0x%X", c, at); }
        else o.text = std::string(b) + "*";
    }
    else {
        int32_t target = (int32_t)(at + 2) + s16(p + 2);
        TypeOut in = decode((uint32_t)target, depth + 1); o.text = in.text + "*"; o.attrs = in.attrs; o.bad = in.bad; o.why = in.why;
    }
    if (fc == FC_UP || fc == FC_OP) o.attrs.push_back("unique"); else if (fc == FC_FP) o.attrs.push_back("ptr");
    return o;
}

TypeOut TypeDec::decode(uint32_t off, int depth) {
    uint32_t p = tf_ + off; TypeOut o;
    if (depth > 24) return bad("nesting too deep", 0, off);
    if (!m_.at(p, 2)) return bad("type offset outside the image", 0, off);
    uint8_t fc = m_.u8(p);
    if (IsBaseFc(fc)) { o.text = BaseName(fc); return o; }
    switch (fc) {
        case FC_RP: case FC_UP: case FC_OP: case FC_FP: return pointerTo(off, depth);
        case FC_STRUCT: case FC_PSTRUCT: case FC_CSTRUCT: case FC_CPSTRUCT: case FC_CVSTRUCT: case FC_BOGUS_STRUCT: return record(off, "struct", depth);
        case FC_CARRAY: case FC_CVARRAY: case FC_SMFARRAY: case FC_LGFARRAY: case FC_SMVARRAY: case FC_LGVARRAY: case FC_BOGUS_ARRAY: return arrayOf(off, fc, depth);
        case FC_C_CSTRING: case FC_C_WSTRING: case FC_CSTRING: case FC_WSTRING: case FC_C_BSTRING: case FC_C_SSTRING: case FC_BSTRING: case FC_SSTRING: return stringOf(off, fc);
        case FC_BIND_CONTEXT: o.text = "void*"; o.attrs.push_back("context_handle"); return o;
        case FC_IP: return interfacePtr(off);
        case FC_RANGE: { const char* b = BaseName(m_.u8(p + 1) & 0x0F); o.text = b ? b : "long";
            o.attrs.push_back(wa::Fmt("range(%d,%d)", (int32_t)m_.u32(p + 2), (int32_t)m_.u32(p + 6))); return o; }
        case FC_USER_MARSHAL: o.text = wa::Fmt("wire_marshal_%u", m_.u16(p + 2)); o.attrs.push_back(wa::Fmt("user_marshal(%u)", m_.u16(p + 2))); return o;
        case FC_PIPE: { TypeOut e = decode((uint32_t)((int32_t)(off + 2) + s16(p + 2)), depth + 1); o.text = "pipe " + e.text; o.bad = e.bad; return o; }
        case FC_NON_ENCAPSULATED_UNION: case FC_ENCAPSULATED_UNION: return unionOf(off, fc, depth);
        case FC_TRANSMIT_AS: case FC_REPRESENT_AS: case FC_TRANSMIT_AS_PTR: case FC_REPRESENT_AS_PTR:
            o.text = wa::Fmt("%s_%u", (fc == FC_TRANSMIT_AS || fc == FC_TRANSMIT_AS_PTR) ? "transmit_as" : "represent_as", m_.u16(p + 2)); return o;
        case FC_SYSTEM_HANDLE: {              // 0x3c: [fc, handle type, u32 access mask] -- identified from samples (a token / event handle passed by the RPC runtime)
            static const char* k[] = { "file", "semaphore", "event", "mutex", "process", "token", "section", "reg_key", "thread", "composition", "socket", "job", "pipe" };
            uint8_t h = m_.u8(p + 1); o.text = "HANDLE"; o.attrs.push_back(wa::Fmt("system_handle(sh_%s)", h < 13 ? k[h] : "?")); return o; }
        case FC_BLKHOLE: {                  // 0xB6: [0xb6, wrapped type code, u16, low, high] then the wrapped type itself (layout read from samples)
            TypeOut in = decode(off + 12, depth + 1); uint8_t w = m_.u8(p + 1); in.why = in.why.empty() ? "FC_0xB6 wrapper (layout inferred from samples)" : in.why;
            if (w != FC_BIND_CONTEXT) in.attrs.push_back(wa::Fmt("range(%u,%u)", m_.u32(p + 4), m_.u32(p + 8)));
            return in; }
        case FC_HARD_STRUCT: return bad("hard struct (not expanded)", fc, off);
        default: return bad("unknown format character", fc, off);
    }
}

} // namespace rpcx
