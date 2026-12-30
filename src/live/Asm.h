#pragma once
// live/Asm.h -- reverseme-live's assembler: Intel-syntax lines at an address -> x86-64 bytes (asmjit + asmtk,
// third_party), the way x64dbg's and Cheat Engine's assemblers read them:
//
//   numbers      hex by default (100 = 0x100); #100 or .100 is decimal (CE / x64dbg); (float)1.5 = its 32-bit pattern
//   names        anything the resolver knows (module+offset, a label, a registered symbol) in any operand or address
//   addresses    jmp / call / jcc to an absolute target (relative encoding from the line's own address);
//                [abs] memory beyond 32 bits becomes RIP-relative ([rip+d]); [reg + name + 8] sums the constants
//   data         db 90 90 'text' ; dw ; dd ; dq ; nop N (N one-byte nops)
//   lines        newline or ';' separated; "label:" lines are handled by the caller (auto assembler)
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace liveasm {

using SymFn = std::function<bool(const std::string&, uint64_t&)>;
// Names asked before registers and numbers while assembling (an auto-assembler script's labels and allocations).
// Set it around Assemble / AssembleLine on this thread; empty = none.
void SetFirstNames(SymFn f);

struct Line { int line = 0; uint64_t addr = 0; std::vector<uint8_t> bytes; std::string text; };
struct Result {
    std::vector<uint8_t> bytes;   // every line, in order
    std::vector<Line> lines;
    std::string error;            // "" = assembled
    int errLine = -1;             // 1-based line of the error
};

// Assemble `text` at `addr`. False with r.error / r.errLine on the first line that fails.
bool Assemble(const std::string& text, uint64_t addr, const SymFn& sym, Result& r);

// One line (no label handling); the building block of Assemble and of the auto assembler.
bool AssembleLine(const std::string& line, uint64_t addr, const SymFn& sym, std::vector<uint8_t>& out, std::string& err);

} // namespace liveasm
