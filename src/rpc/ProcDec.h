#pragma once
// rpc/ProcDec.h -- decoding of procedure format strings (NDR32 interpreted /Oicf form; NDR64 header and parameters).
#include "rpc/TypeDec.h"

namespace rpcx {

struct ProcCtx {
    const Img* m = nullptr; uint32_t procFmt = 0, typeFmt = 0;          // rvas of the proc / type format strings (Format[] arrays)
    bool objectIface = false; bool newCorrHint = true;
    std::vector<TypeDef>* defs = nullptr;
    TypeDec* td = nullptr;              // one decoder per interface, so a structure is defined once
};

// Decodes the procedure at procFmt + fmtOff into p (p.opnum is left to the caller). false if the header does not parse.
bool DecodeProc32(const ProcCtx& c, uint32_t fmtOff, Proc& p);
// NDR64 twin of an NDR32 procedure: header, parameter count, attribute bits and stack offsets, compared with the NDR32 decoding.
// procRva is the NDR64 procedure format structure itself (the NDR64 offset table holds VAs of them).
void CrossCheckNdr64(const Img& m, uint32_t procRva, Proc& p);
// true if fmtOff looks like the start of an NDR32 /Oicf procedure (used to bound client-side tables)
bool LooksLikeProc32(const ProcCtx& c, uint32_t fmtOff);

} // namespace rpcx
