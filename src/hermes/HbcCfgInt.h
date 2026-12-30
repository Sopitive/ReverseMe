#pragma once
// hermes/HbcCfgInt.h -- internal: decoded function body, basic blocks, register roles and liveness.
#include "hermes/HbcPseudo.h"
#include <set>

namespace hbc {

struct Body {
    const Func* f = nullptr; std::vector<Insn> ins; std::map<uint32_t, int> at;   // offset -> instruction index
    std::vector<uint32_t> leader;                                                // instruction indexes starting a block
    std::vector<int> blockOf;                                                    // instruction -> block number
    std::vector<int> blockStart, blockEnd;                                       // [start,end) instruction indexes
    std::vector<std::vector<int>> succ;                                          // block successors
    std::vector<std::vector<uint32_t>> liveAfter;                                // per instruction: bitset words of live registers after it
    uint32_t nregs = 0, words = 0;
    std::vector<std::vector<int>> backFrom;                                      // jump target instruction -> source instruction indexes (backward only)
    std::set<int> targets;                                                       // every jump / handler / switch target (instruction index)
    bool Live(int insn, uint32_t reg) const { return reg < nregs && (liveAfter[insn][reg >> 5] >> (reg & 31) & 1); }
    int Target(int i) const { auto it = at.find((uint32_t)ins[i].Target()); return it == at.end() ? -1 : it->second; }
};

// registers read / written by an instruction (calls read their callee and argument registers; frame-end arguments are
// reg(i) = frameSize - 7 - i for argument i, i = 0 being `this`; checked on 2000 real call sites)
void Roles(const Func& f, const Insn& in, std::vector<uint32_t>& rd, std::vector<uint32_t>& wr);
bool BuildBody(const Bundle& b, const Func& f, Body& out);
void ComputeLiveness(const Func& f, Body& B);
bool IsTerminator(const Insn& in);                 // Jmp, Ret, Throw (ends fall-through)
bool IsCondJump(const Insn& in);
bool IsSaveGen(const Insn& in);
bool PureDrop(const Insn& in);                    // a side-effect-free definition: dropped when its result is never read                   // SaveGenerator: an await / yield point (resume target, then fall through)
bool IsUncondJump(const Insn& in);
std::vector<int> SwitchTargets(const Bundle& b, const Func& f, const Insn& in, int32_t* minV, int32_t* defTarget);

} // namespace hbc
