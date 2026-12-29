// rpc/TypeDecRec.cpp -- structures: header, pointer layout, member list.
#include "rpc/TypeDec.h"

namespace rpcx {

// position after a pointer layout (FC_PP ... FC_END) starting at pos; 0 if it does not parse
static uint32_t SkipPP(const Img& m, uint32_t p) {
    p += 2;
    for (int i = 0; i < 256; ++i) {
        uint8_t b = m.u8(p);
        if (b == FC_END) return p + 1;
        if (b == FC_NO_REPEAT) p += 10;
        else if (b == FC_FIXED_REPEAT) p += 10 + 8u * m.u16(p + 8);
        else if (b == FC_VARIABLE_REPEAT) p += 8 + 8u * m.u16(p + 6);
        else return 0;
    }
    return 0;
}

uint32_t TypeDec::membersStart(uint32_t p, uint8_t fc) {
    switch (fc) {
        case FC_STRUCT: return p + 4;
        case FC_PSTRUCT: return m_.u8(p + 4) == FC_PP ? SkipPP(m_, p + 4) : p + 4;
        case FC_BOGUS_STRUCT: return p + 8;
        case FC_CSTRUCT: case FC_CVSTRUCT: return p + 6;
        case FC_CPSTRUCT: return m_.u8(p + 6) == FC_PP ? SkipPP(m_, p + 6) : p + 6;
        default: return 0;
    }
}

static unsigned FixedSize(const Img& m, uint32_t p) {            // bytes occupied by an embedded type, 0 = unknown
    uint8_t fc = m.u8(p);
    if (IsBaseFc(fc)) return BaseSize(fc);
    if (fc == FC_STRUCT || fc == FC_PSTRUCT || fc == FC_BOGUS_STRUCT || fc == FC_SMFARRAY) return m.u16(p + 2);
    if (fc == FC_LGFARRAY) return m.u32(p + 2);
    return 0;
}

std::string TypeDec::members(uint32_t p, int depth, bool& bad) {
    std::string out; unsigned off = 0; bool known = true; int n = 0;
    for (int guard = 0; guard < 512; ++guard) {
        uint8_t b = m_.u8(p);
        if (b == FC_END || !m_.at(p, 1)) break;
        std::string name = wa::Fmt("m%d", n);
        if (IsBaseFc(b)) { unsigned sz = BaseSize(b); if (sz && known) off = (off + sz - 1) / sz * sz; out += wa::Fmt("    %s %s;  // +0x%X\n", BaseName(b), name.c_str(), known ? off : 0); off += sz; ++p; ++n; }
        else if (b == FC_POINTER) { off = (off + 7) / 8 * 8; out += wa::Fmt("    void* %s;  // +0x%X pointer (pointee in the layout)\n", name.c_str(), known ? off : 0); off += 8; ++p; ++n; }
        else if (b == FC_EMBEDDED_COMPLEX) {
            uint32_t tgt = (uint32_t)((int32_t)(p + 2 - tf_) + s16(p + 2)); TypeOut t = decode(tgt, depth + 1);
            unsigned sz = FixedSize(m_, tf_ + tgt); if (!sz) known = false;
            out += wa::Fmt("    %s %s;  // +0x%X\n", t.text.c_str(), name.c_str(), known ? off : 0); off += sz; if (t.bad) bad = true; p += 4; ++n;
        }
        else if (b == FC_ALIGNM2) { off = (off + 1) / 2 * 2; ++p; } else if (b == FC_ALIGNM4) { off = (off + 3) / 4 * 4; ++p; }
        else if (b == FC_ALIGNM8) { off = (off + 7) / 8 * 8; ++p; }
        else if (b >= FC_STRUCTPAD1 && b <= FC_STRUCTPAD7) { off += b - FC_STRUCTPAD1 + 1; ++p; }
        else if (b == FC_PAD) ++p;
        else { out += wa::Fmt("    /* undecoded member FC 0x%02X */\n", b); bad = true; break; }
    }
    return out;
}

TypeOut TypeDec::record(uint32_t off, const char* kw, int depth) {
    uint32_t p = tf_ + off; uint8_t fc = m_.u8(p); TypeOut o;
    std::string name = wa::Fmt("S%X", off); o.text = std::string(kw) + " " + name;
    if (done_.count(off) || busy_.count(off)) return o;
    busy_.insert(off);
    uint32_t ms = membersStart(p, fc); bool bad = false; std::string body;
    if (!ms) { bad = true; body = "    /* members not expanded */\n"; }
    else body = members(ms, depth, bad);
    static const char* kinds[] = { "simple", "pointer", "conformant", "conformant+pointer", "conformant+varying", "complex" };
    std::string hdr = wa::Fmt("// %s structure, %u bytes in memory%s\n", kinds[fc - FC_STRUCT], m_.u16(p + 2),
                              (fc == FC_CSTRUCT || fc == FC_CPSTRUCT || fc == FC_CVSTRUCT) ? "; ends in a conformant array (not expanded)" : "");
    if (defs_) defs_->push_back({ name, hdr + "struct " + name + " {\n" + body + "};" });
    busy_.erase(off); done_.insert(off);
    if (bad) { o.bad = true; o.why = "structure " + name + " has members that are not expanded"; ++undecoded; }
    return o;
}

} // namespace rpcx
