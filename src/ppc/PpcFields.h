#pragma once
// ppc/PpcFields.h -- operand field extraction for the Xenon decoder (internal to src/ppc).
#include "Ppc.h"
#include <cstring>

namespace ppc {

enum Fld : uint8_t {
    F_NONE, F_RT, F_RA, F_RA0, F_RB, F_FRT, F_FRA, F_FRB, F_FRC, F_VD, F_VA, F_VB, F_VC,
    F_VD128, F_VA128, F_VB128, F_VC3, F_BF, F_BFA, F_CRBT, F_CRBA, F_CRBB, F_BO, F_BI, F_BH,
    F_SIMM, F_UIMM, F_L, F_L1, F_TO, F_NB, F_LEV, F_TARGET, F_SPR, F_TBR, F_FXM, F_FLM, F_FIMM,
    F_SH5, F_SH6, F_SH6X, F_MB5, F_ME5, F_MB6, F_ME6, F_MEM, F_MEMS, F_MEMX, F_VUIMM5, F_VSIMM5,
    F_SHB4, F_SH4, F_PERM8, F_V128IMM, F_V128UIMM, F_V128SIMM, F_Z2, F_VMEMX128, F_TH,
};

inline uint32_t Bits(uint32_t w, int msbA, int msbB) {   // Power numbering: bit 0 = MSB
    return (w >> (31 - msbB)) & ((1u << (msbB - msbA + 1)) - 1);
}
inline int64_t Sext(uint64_t v, int bits) { uint64_t m = 1ull << (bits - 1); return (int64_t)((v ^ m) - m); }

Fld FieldFromToken(const char* tok, size_t n);   // F_NONE if unknown (table error)

// Fill `o` from word `w` at `addr` for field `f`.  The MEM-style fields consume the base register too.
void ExtractField(Fld f, uint32_t w, uint32_t addr, bool aa, Operand& o);

}  // namespace ppc
