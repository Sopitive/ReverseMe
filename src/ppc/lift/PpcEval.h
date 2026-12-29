#pragma once
// ppc/lift/PpcEval.h -- a small evaluator for the pre-SSA dc IR the PowerPC lifter emits for ONE instruction (used by `ppc semtest`).
#include "dc/Ir.h"
#include <functional>
#include <map>

namespace ppc {
namespace lift {

struct EvalState {
    std::map<std::pair<int, int64_t>, uint64_t> val;           // (LocKind, idx) -> value; CR bits are 0 / 1; FPRs hold double bits
    std::map<std::pair<int, int64_t>, bool> undef;             // the IR assigned Undef: nothing to compare
    std::map<uint64_t, uint8_t> mem;                           // bytes stored so far
    std::function<uint8_t(uint64_t)> memInit;                  // bytes nobody wrote
    uint64_t stackBase = 0;                                    // StackAddr(k) = stackBase + k (the register r1 at entry)
    bool unsupported = false;                                  // an Asm / Call statement or an operator the evaluator lacks
    std::string why;
};

// Execute the statements in order (Assign / Store); Asm and Call statements set `unsupported`.
void ExecStmts(const dc::Function& fn, EvalState& st, const std::vector<dc::Stmt>& stmts);
uint64_t EvalExpr(const dc::Function& fn, EvalState& st, const dc::EP& e, bool& undef);

}  // namespace lift
}  // namespace ppc
