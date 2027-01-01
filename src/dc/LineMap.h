#pragma once
// dc/LineMap.h -- the `func --linemap` data (printed line <-> instruction provenance); plain types, no dc dependencies.
#include <cstdint>
#include <memory>
#include <string>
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
// A printed variable and where its value is: `at` = the instructions (a stop before one of them) and the place, 'r' a
// register (n = its number), 'x' an xmm register, 's' memory at [rsp + n]. No entry: at that instruction no place holds it.
// mem: an object in the frame whose address the function takes (always in memory).
// low: the place has only that many low bytes of the value (0: all of it).
struct VarAt { uint64_t lo = 0, hi = 0; char kind = 0; int64_t n = 0; uint8_t low = 0; };
struct LineVar { std::string name, type; uint32_t size = 0; bool fl = false, param = false, mem = false; int web = -1; std::vector<VarAt> at; };
struct VarTrack;   // dc/VarLoc.h
struct LineMap {
    std::vector<LineMapLine> lines;                         // one per output line, index 0 = line 1
    std::vector<std::pair<uint64_t, uint64_t>> ranges;      // [lo, hi) of every lifted instruction range (virtual addresses)
    uint64_t entry = 0;                                     // function entry VA
    std::vector<LineVar> vars;
    std::shared_ptr<VarTrack> track;                        // between the analysis and the printing
};

} // namespace dc
