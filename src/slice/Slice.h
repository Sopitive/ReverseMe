#pragma once
// slice/Slice.h -- `slice`: the statements of a decompiled function that matter for one of them (docs: `help slice`).
#include "slice/Graph.h"
#include "dc/LineMap.h"
#include <cstdint>
#include <string>
#include <vector>

namespace slicer {

struct Request {
    bool forward = false;
    bool haveAt = false; uint64_t at = 0;      // --at: an instruction (virtual address)
    int line = 0;                              // --line: a line of the function's own text (1-based)
    std::string var;                           // --var: a printed variable; with at / line: its value there
    std::string to; bool haveTo = false; uint32_t toRva = 0;   // --to: calls of this function (toRva: when the name resolved)
};
enum class Role : uint8_t { Out, Kept, Uncertain, Context, Target };
struct OutLine { Role role = Role::Out; bool counts = false; };   // counts: a statement, condition or jump (not a brace, label, declaration)
struct Result {
    std::vector<OutLine> lines;                // one per line of the text
    std::vector<char> semi;                    // what is left out after this line needs a `;` in its place (`if ( c )` with no body left)
    size_t shown = 0, total = 0, uncertain = 0, calls = 0, loops = 0;   // calls / loops: left out
    std::vector<int> targets;                  // 1-based lines
    std::vector<std::string> inputs;           // parameters the slice reads as the caller passed them
    std::vector<std::string> notes;
};

bool Slice(const dc::PrintedFn& p, const dc::LineMap& lm, const Request& q, const EffectFn& effect, Result& r, std::string& err);
EffectFn CalleeFacts(dc::Decompiler& d);   // what the direct callees can do to memory, from their own code (SliceRun.cpp)
// The text with the rest left out, each gap as `// ... N lines`. first: the number of the text's first line in what the user sees.
std::string Render(const std::string& text, const Result& r);
std::string Json(const std::string& text, const Result& r, const dc::LineMap& lm, int offset);   // the "lines" array

} // namespace slicer
