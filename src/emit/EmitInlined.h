// EmitInlined.h -- helpers the compiler or the linker (LTCG) pasted into their callers, in the emitted source.
// decompile-all ends the first statement of such a block with a mark (dc/Emit.cpp, DecompileOptions::inlineMarks). Model::load takes the
// marks out again, so no text pass sees them, and Model::write puts a comment above the block. Comments only: the C is the same without.
#pragma once
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace emitall {

struct InlineMark {
    size_t line = 0;          // of the decompiled text (without marks)
    uint32_t helper = 0;      // the pasted function
    int conf = 0, matched = 0, len = 0;
    bool loose = false;       // no statement of its own: folded into others somewhere in the function
};
std::vector<InlineMark> TakeInlineMarks(std::string& text);
// `gen` (what became of `raw`) with a comment line above each marked block; at[i] = the line of `gen` mark i stands at (-1: loose)
std::string WithInlineNotes(const std::string& raw, const std::string& gen, const std::vector<InlineMark>& marks, const std::map<uint32_t, std::string>& names, uint64_t base);
// A helper as text that can stand in for its pasted copies: straight code with at most one `return`, at the end.
struct SharedHelper {
    bool ok = false;
    std::string name, ret;                                      // of the copy: <function>__inl
    std::string def;                                            // `RM_INL <ret> <name>(<params>)` + the body
    std::vector<std::pair<std::string, std::string>> params;    // name, type
    std::map<std::string, std::string> locals;                  // name -> type
    std::vector<std::vector<std::string>> body;                 // tokens per line, declarations and the final return left out
    std::vector<std::string> result;                            // tokens of the returned expression (empty: void); all there is when `body` is empty
    std::set<std::string> plain;                                // parameters only ever added to, passed on or read through: an integer and a byte pointer do the same
    std::set<std::string> calls;
};
SharedHelper ParseHelper(const std::string& def);
// Replaces statements of `gen` that are the helper's own, up to the names of variables of the same types, by calls. -> how many
int ShareHelper(std::string& gen, const SharedHelper& h);

std::string WithoutInlineNotes(const std::string& text);
bool IsInlineNote(const std::string& line);

std::vector<std::string> LinesOf(const std::string& t);                                                      // EmitWrite.cpp
std::vector<int> KeptLines(const std::vector<std::string>& a, const std::vector<std::string>& b);

} // namespace emitall
