#include "PpcFields.h"
#include <cstdlib>

namespace ppc {

namespace {

enum Rec : uint8_t { REC_NONE, REC_RC, REC_DOT, REC_LK, REC_OE, REC_VRC };

struct Ent {
    const char* mn; const char* form; uint32_t mask, match; Rec rec; IC cls;
    Fld f[6]; uint8_t nf;
};

IC ClsOf(char c) {
    switch (c) { case 'L': return IC::Load; case 'S': return IC::Store; case 'B': return IC::Branch;
                 case 'F': return IC::Float; case 'V': return IC::Vector; case 'C': return IC::Cr; default: return IC::Int; }
}

struct Tables {
    std::vector<Ent> e;
    std::vector<uint16_t> bucket[64];   // entry indices per primary opcode, in table order
    Tables() {
        static const struct { const char* mn; const char* form; uint32_t mask, match; Rec rec; char cls; const char* tpl; } raw[] = {
#define Form_D "D"
#define Form_DS "DS"
#define Form_B "B"
#define Form_I "I"
#define Form_X "X"
#define Form_XL "XL"
#define Form_XFX "XFX"
#define Form_XFL "XFL"
#define Form_XS "XS"
#define Form_XO "XO"
#define Form_A "A"
#define Form_M "M"
#define Form_MD "MD"
#define Form_MDS "MDS"
#define Form_SC "SC"
#define Form_DCBZ "DCBZ"
#define Form_VX "VX"
#define Form_VC "VC"
#define Form_VA "VA"
#define Form_VX128 "VX128"
#define Form_VX128_1 "VX128_1"
#define Form_VX128_2 "VX128_2"
#define Form_VX128_3 "VX128_3"
#define Form_VX128_4 "VX128_4"
#define Form_VX128_5 "VX128_5"
#define Form_VX128_R "VX128_R"
#define Form_VX128_P "VX128_P"
#define X(id, mn, form, mask, match, rec, cls, tpl) { mn, Form_##form, mask, match, rec, cls, tpl },
#include "PpcTable.inc"
#undef X
        };
        for (auto& r : raw) {
            Ent en{}; en.mn = r.mn; en.form = r.form; en.mask = r.mask; en.match = r.match; en.rec = r.rec; en.cls = ClsOf(r.cls);
            const char* p = r.tpl;
            while (*p) {
                const char* q = p; while (*q && *q != ' ') q++;
                Fld f = FieldFromToken(p, q - p);
                if (f == F_NONE) abort();      // table/template mismatch: a build-time bug
                if (en.nf < 6) en.f[en.nf++] = f;
                p = *q ? q + 1 : q;
            }
            e.push_back(en);
        }
        for (size_t i = 0; i < e.size(); i++) bucket[e[i].match >> 26].push_back((uint16_t)i);
    }
};
const Tables& T() { static Tables t; return t; }

}  // namespace

const char* OpcName(Opc o) { return o > 0 && o < OPC__COUNT ? T().e[o - 1].mn : "?"; }
bool OpcEncoding(Opc o, uint32_t* mask, uint32_t* match) {
    if (o <= 0 || o >= OPC__COUNT) return false;
    *mask = T().e[o - 1].mask; *match = T().e[o - 1].match; return true;
}
const char* OpcForm(Opc o) { return o > 0 && o < OPC__COUNT ? T().e[o - 1].form : "?"; }

Insn Decode(uint32_t w, uint32_t addr) {
    Insn in; in.addr = addr; in.word = w;
    const Tables& t = T();
    for (uint16_t idx : t.bucket[w >> 26]) {
        const Ent& e = t.e[idx];
        if ((w & e.mask) != e.match) continue;
        in.opc = (Opc)(idx + 1); in.mnem = e.mn; in.cls = e.cls;
        switch (e.rec) {
        case REC_RC: in.rc = w & 1; break;
        case REC_DOT: in.rc = true; break;
        case REC_OE: in.rc = w & 1; in.oe = w >> 10 & 1; break;
        case REC_LK: in.lk = w & 1; break;
        case REC_VRC: in.rc = !strcmp(e.form, "VC") ? (w >> 10 & 1) : (w >> 6 & 1); break;
        default: break;
        }
        if (in.opc == OPC_bcx || in.opc == OPC_bx) in.aa = w >> 1 & 1;
        for (int i = 0; i < e.nf; i++) ExtractField(e.f[i], w, addr, in.aa, in.ops[in.nops++]);
        return in;
    }
    return in;
}

}  // namespace ppc
