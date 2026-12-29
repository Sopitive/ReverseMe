#pragma once
// hermes/HbcStructInt.h -- internal: control-flow structuring of an evaluated function body.
#include "hermes/HbcEvalInt.h"

namespace hbc {

struct Structurer {
    FnCtx& c; std::vector<PLine> out; int indent = 1;
    std::vector<std::pair<int, int>> edges;                   // (source instruction, target instruction); source -1 = handler entry
    std::vector<int> loopStack;                               // instruction indexes of the loop heads being emitted
    struct Loop { int head, exit; }; std::vector<Loop> loops;

    explicit Structurer(FnCtx& ctx) : c(ctx) {}
    void Run();
private:
    void Range(int lo, int hi, int skipHead = -1);
    void Fix();                                               // drop unreferenced labels, indent the rest
    bool Closed(int lo, int hi, bool allowLo);               // no jump from outside [lo,hi) lands inside it (the first instruction too unless allowLo)
    void Line(const std::string& t, int insn, const std::vector<uint32_t>& strs = {});
    void Stmts(int i);
    std::string Goto(int from, int target);                   // "break;" / "continue;" / "goto L<off>;"
    int Off(int idx) const { return idx >= 0 && idx < (int)c.B.ins.size() ? (int)c.B.ins[idx].off : -1; }
};

} // namespace hbc
