#pragma once
// ppc/PpcConstFlow.h -- per-function forward constant propagation over the 32 GPRs (lis/addi/ori address
// formation, li, mr), joined by intersection at control-flow merges.  Used by xrefs, string/symbol
// annotation in the disassembly and jump-table recovery; the decompiler has its own SSA.
#include "PpcAnalysis.h"
#include "PpcConst.h"
#include <functional>

namespace ppc {

struct ConstFlowOpts {
    const std::vector<JumpTable>* tables = nullptr;   // known jump tables (bctr successors)
};

// Calls cb(rva, insn, state-before-insn) for every instruction of [b, e) in address order after the fixpoint.
// Unreachable instructions get an empty state.
void RunConstFlow(const Image& im, uint32_t b, uint32_t e, const ConstFlowOpts& opt,
                  const std::function<void(uint32_t, const Insn&, const ConstRegs&)>& cb);

}  // namespace ppc
