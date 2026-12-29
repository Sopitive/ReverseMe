#pragma once
// dc/LineMap.h -- the `func --linemap` data (printed line <-> instruction provenance); plain types, no dc dependencies.
#include <cstdint>
#include <utility>
#include <vector>

namespace dc {

// `func --linemap`: for every line of the printed C, the instructions it came from (provenance recorded while printing).
// kind: 'e' one instruction, 'm' merged (several instructions folded into the line by expression propagation), 's' synthesised
// (no instruction: a copy the out-of-SSA pass inserted, the signature), 0 = structural line (brace, declaration, label).
// spans: the part of the line each instruction computes, as [first column, end column) of the printed line (0-based, bytes),
// the outermost expression lifted from that instruction (live debugger: which piece of the line runs now). Best effort: a
// sub-expression that prints the same twice on a line takes the first match inside its parent's span.
struct LineSpan { uint32_t c0 = 0, c1 = 0; uint64_t ip = 0; };
struct LineMapLine { char kind = 0; uint64_t primary = 0; std::vector<uint64_t> insns; std::vector<LineSpan> spans; };
struct LineMap {
    std::vector<LineMapLine> lines;                         // one per output line, index 0 = line 1
    std::vector<std::pair<uint64_t, uint64_t>> ranges;      // [lo, hi) of every lifted instruction range (virtual addresses)
    uint64_t entry = 0;                                     // function entry VA
};

} // namespace dc
