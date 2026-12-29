// rpc/TypeDecArr.cpp -- arrays.
#include "rpc/TypeDec.h"

namespace rpcx {

// the element description starting at pos (a basetype, an embedded complex type or FC_POINTER)
TypeOut TypeDec::elementOf(uint32_t p, int depth) {
    TypeOut o; uint8_t b = m_.u8(p);
    if (m_.u8(p) == FC_PP) { /* skipped by the caller */ }
    if (IsBaseFc(b)) { o.text = BaseName(b); return o; }
    if (b == FC_EMBEDDED_COMPLEX) return decode((uint32_t)((int32_t)(p + 2 - tf_) + s16(p + 2)), depth + 1);
    if (b >= FC_RP && b <= FC_FP) return pointerTo(p - tf_, depth);          // an array of pointers: the pointer description is inline
    if (b == FC_POINTER) { o.text = "void*"; o.why = "array of pointers (pointee in the layout)"; return o; }
    ++undecoded; o.bad = true; o.text = "void"; o.why = wa::Fmt("array element FC 0x%02X", b); return o;
}

static uint32_t SkipLayout(const Img& m, uint32_t p);

// is there a well-formed array element at pos, followed by FC_END (optionally preceded by FC_PAD)?
static bool ElementThenEnd(const Img& m, uint32_t pos) {
    uint8_t b = m.u8(pos); uint32_t nx;
    if (IsBaseFc(b) || b == FC_POINTER) nx = pos + 1; else if (b == FC_EMBEDDED_COMPLEX || (b >= FC_RP && b <= FC_FP)) nx = pos + 4; else return false;
    return m.u8(nx) == FC_END || (m.u8(nx) == FC_PAD && m.u8(nx + 1) == FC_END);
}

bool TypeDec::pickDescs(uint32_t pos, int n, size_t* lens) {
    size_t opt[2] = { nc_ ? (size_t)6 : (size_t)4, (size_t)16 };
    for (int combo = 0; combo < (1 << n); ++combo) {
        size_t tot = 0; for (int i = 0; i < n; ++i) { lens[i] = opt[(combo >> i) & 1]; tot += lens[i]; }
        if (!nc_ && combo) break;
        if (ElementThenEnd(m_, SkipLayout(m_, pos + (uint32_t)tot))) return true;
    }
    for (int i = 0; i < n; ++i) lens[i] = opt[0];
    return false;
}

static uint32_t SkipLayout(const Img& m, uint32_t p) {            // an optional FC_PP ... FC_END block
    if (m.u8(p) != FC_PP) return p;
    p += 2;
    for (int i = 0; i < 256; ++i) {
        uint8_t b = m.u8(p);
        if (b == FC_END) return p + 1;
        if (b == FC_NO_REPEAT) p += 10; else if (b == FC_FIXED_REPEAT) p += 10 + 8u * m.u16(p + 8);
        else if (b == FC_VARIABLE_REPEAT) p += 8 + 8u * m.u16(p + 6); else return p;
    }
    return p;
}

TypeOut TypeDec::arrayOf(uint32_t off, uint8_t fc, int depth) {
    uint32_t p = tf_ + off; TypeOut o; size_t l = 0; bool ok = true;
    if (fc == FC_SMFARRAY || fc == FC_LGFARRAY) {
        unsigned total = fc == FC_SMFARRAY ? m_.u16(p + 2) : m_.u32(p + 2);
        TypeOut e = elementOf(SkipLayout(m_, p + (fc == FC_SMFARRAY ? 4 : 6)), depth); unsigned es = 0;
        uint8_t b = m_.u8(SkipLayout(m_, p + (fc == FC_SMFARRAY ? 4 : 6)));
        if (IsBaseFc(b)) es = BaseSize(b);
        o.text = es ? wa::Fmt("%s[%u]", e.text.c_str(), total / es) : wa::Fmt("%s[/*%u bytes*/]", e.text.c_str(), total);
        o.bad = e.bad; o.why = e.why; return o;
    }
    if (fc == FC_CARRAY) {
        size_t L[1]; pickDescs(p + 4, 1, L); std::string c = corr(p + 4, l, ok, L[0]); TypeOut e = elementOf(SkipLayout(m_, p + 4 + (uint32_t)l), depth);
        o.arr = true; o.text = e.text; o.attrs = e.attrs; if (!c.empty()) o.attrs.push_back("size_is(" + c + ")"); o.bad = e.bad; o.why = e.why; return o;
    }
    if (fc == FC_CVARRAY) {
        size_t L[2]; pickDescs(p + 4, 2, L); std::string c = corr(p + 4, l, ok, L[0]); size_t l2 = 0; std::string v = corr(p + 4 + (uint32_t)l, l2, ok, L[1]);
        TypeOut e = elementOf(SkipLayout(m_, p + 4 + (uint32_t)(l + l2)), depth);
        o.arr = true; o.text = e.text; o.attrs = e.attrs; if (!c.empty()) o.attrs.push_back("size_is(" + c + ")"); if (!v.empty()) o.attrs.push_back("length_is(" + v + ")");
        o.bad = e.bad; o.why = e.why; return o;
    }
    if (fc == FC_BOGUS_ARRAY) {
        size_t L[2]; pickDescs(p + 4, 2, L); std::string c = corr(p + 4, l, ok, L[0]); size_t l2 = 0; std::string v = corr(p + 4 + (uint32_t)l, l2, ok, L[1]);
        TypeOut e = elementOf(p + 4 + (uint32_t)(l + l2), depth);
        o.arr = true; o.text = e.text; o.attrs = e.attrs; if (!c.empty()) o.attrs.push_back("size_is(" + c + ")"); else if (m_.u16(p + 2)) o.text += wa::Fmt("[%u]", m_.u16(p + 2));
        if (!v.empty()) o.attrs.push_back("length_is(" + v + ")"); o.bad = e.bad; o.why = e.why; return o;
    }
    uint32_t hdr = fc == FC_SMVARRAY ? 8 : 12; std::string v = corr(p + hdr, l, ok);   // SMVARRAY / LGVARRAY: header, variance, element
    TypeOut e = elementOf(SkipLayout(m_, p + hdr + (uint32_t)l), depth); (void)v;
    o.text = e.text + wa::Fmt("[/*%u bytes, varying*/]", fc == FC_SMVARRAY ? m_.u16(p + 2) : m_.u32(p + 2)); o.bad = e.bad; o.why = e.why; return o;
}

} // namespace rpcx
