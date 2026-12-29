#pragma once
// dc/SymSum.h — symbolic summary of a function: its observable effects (return value, memory
// stores, calls) as expressions of the INPUTS (entry registers, parameters, memory), per path,
// with the path conditions that reach each return. No code is executed; it is a symbolic walk of
// dc's IR, reusing the IR's own expression language (Ir.h), Subst and Simplify.
//
// This is the opposite of the concrete seeded differential check (Sem.h): instead of running the
// function on random inputs, it computes what the function does for ALL inputs, as formulas. Two
// functions are equivalent when their summaries' return/store formulas agree under the same path
// conditions -- a proof, not a sample. It is also a precise per-function semantics for a dumper.
#include "dc/Ir.h"
#include <functional>
#include <string>
#include <vector>

namespace dc {

struct Function;

struct SymPath {
    std::vector<EP> cond;                   // conjunction of boolean conditions to reach this return
    EP ret;                                 // rax value at the return (nullptr = none)
    EP retXmm;                              // xmm0 value at the return
    std::vector<std::pair<EP, EP>> stores;  // (address, value) memory writes along the path, in order
    std::vector<EP> calls;                  // call expressions performed (side effects), in order
    bool truncated = false;                 // path was cut at a loop back-edge / cap (its effects are partial)
};

struct SymSummary {
    std::vector<SymPath> paths;
    bool complete = true;                   // false if any path was cut (loop / path cap)
    std::string note;
};

// maxVisit bounds loop unrolling (a block revisited more than maxVisit times on one path ends it).
SymSummary SymSummarize(const Function& fn, int maxPaths = 256, int maxVisit = 3);
std::string FormatSymSummary(const Function& fn, const SymSummary& s);

// Rewrite a summary's live-in leaves (entry registers / stack slots / flags) to names keyed by their
// LOCATION, so two functions' summaries compare structurally-equal regardless of each function's SSA
// variable numbering. Call before SymCompare.
//
// `globalRemap`, when set, rewrites every Global rva (a data reference OR a call target) through it.
// For comparing two builds with different layouts (an original vs a recompiled DLL), pass a map that
// sends the one build's rvas to the other's canonical rvas -- derived e.g. from the linker map, whose
// symbols (sub_<origVA> / byte_<origVA>) carry the original identity -- so a call/global that moved
// still compares equal. Empty = identity (globals already canonical, the single-build case).
SymSummary Canonicalize(const Function& fn, const SymSummary& s,
                        const std::function<uint32_t(uint32_t)>& globalRemap = {});

// Structurally compare two canonicalized summaries. Returns a verdict:
//   0 equivalent, 1 divergent, 2 inconclusive (truncated loops / unmodeled asm / undef).
// Paths are matched by their canonical condition set; a matched pair must agree on return value,
// memory stores and calls. `report` explains the verdict and the first divergence; fa/fb pretty-print
// each side's expressions.
int SymCompare(const Function& fa, const SymSummary& a, const Function& fb, const SymSummary& b, std::string& report);

// Loop-robust comparison: compare the SET of distinct observable effect shapes (memory stores, calls,
// return values) across all paths, ignoring path conditions and loop-unroll structure. Two builds that
// unroll a loop a different number of times, or structure it differently, still produce the same effect
// shapes -- so this cuts through the path explosion that defeats SymCompare on looping functions, while
// a real miscompile (a wrong store value, call argument or return) still changes the set. Weaker than
// SymCompare: it ignores ordering, multiplicity and the conditions under which each effect happens.
// Returns 0 equal, 1 different, 2 inconclusive (a summary was truncated / had unmodeled effects).
int SymCompareEffects(const Function& fa, const SymSummary& a, const Function& fb, const SymSummary& b, std::string& report);

}  // namespace dc
