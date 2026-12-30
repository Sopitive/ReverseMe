// hermes/HbcDecode.cpp -- instruction decoding (operand types come from the opcode table).
#include "hermes/HbcBundle.h"
#include <cstring>
namespace hbc {

int32_t Insn::Signed(int i) const {
    char t = Info().types[i];
    if (t == 'a') return (int8_t)v[i];
    return (int32_t)v[i];
}

bool Bundle::DecodeAt(const uint8_t* code, uint32_t size, uint32_t off, Insn& in) const {
    in = Insn(); in.off = off;
    if (off >= size) return false;
    uint8_t op = code[off];
    if (op >= kOpCount) { in.bad = true; in.op = op; in.len = 1; return true; }
    const OpInfo& oi = kOps[op]; in.op = op; uint32_t p = off + 1;
    for (int i = 0; oi.types[i]; ++i) {
        unsigned n = OperandSize(oi.types[i]);
        if (p + n > size) { in.bad = true; in.len = (uint8_t)(size - off); return true; }
        if (oi.types[i] == 'd') { memcpy(&in.dbl, code + p, 8); }
        else { uint32_t x = 0; for (unsigned k = 0; k < n; ++k) x |= (uint32_t)code[p + k] << (8 * k); in.v[i] = x; }
        p += n;
    }
    in.len = (uint8_t)(p - off);
    return true;
}

bool Bundle::Decode(const Func& f, uint32_t off, Insn& in) const { return DecodeAt(Code(f), f.size, off, in); }

} // namespace hbc
