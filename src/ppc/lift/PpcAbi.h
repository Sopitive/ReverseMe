#pragma once
// ppc/lift/PpcAbi.h -- the Xbox 360 PowerPC ABI as the decompiler uses it, and the PPC passes that need it.
//   args: r3..r10 integer / pointer, f1..f13 float / double (separate counters), v2..v13 vector; extra args on the stack
//   result: r3 (64-bit), f1, v2.    volatile: r0, r3..r12, f0..f13, v0..v19 / v32..v63 / v64..v127, cr0/1/5/6/7, lr, ctr, xer
//   non-volatile: r14..r31, f14..f31, v20..v31 / v64.. (see the design doc), cr2..cr4.   r1 = stack, r13 = PCR/TLS.
#include "dc/Dc.h"
#include "dc/Passes.h"
#include <algorithm>

namespace ppc {
namespace lift {

// Turn every pre-resolution call statement into `dst = Call(target, args...)` (PpcCalls.cpp).
void ResolvePpcCalls(dc::Function& fn, const std::function<const dc::Summary*(uint32_t)>& sum);
// Parameters (live-in r3..r10 / f1..f13) and the return register from the final SSA form (PpcSig.cpp).
dc::Summary InferPpcSignature(dc::Function& fn);
// Reads of a non-argument register's entry value are undefined, not a parameter (PpcSig.cpp).
void UndefPpcLiveIns(dc::Function& fn);
// Reads of a register a call clobbered (the call's extra defs) are undefined (PpcSig.cpp).
void UndefPpcClobbers(dc::Function& fn);

}  // namespace lift
}  // namespace ppc
