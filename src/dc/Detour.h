#pragma once
// Code a patch put somewhere else. A jump is written over a function's instructions; it leads to added code (in padding or in
// a section of its own), which ends with a jump back to where the function goes on. The added code is then part of the
// function: Lift follows it in place. What tells it from a tail call is the way back into the middle of the function.
#include "dc/Image.h"
#include "capstone/capstone.h"
#include <functional>

namespace dc {

// Where the jmp / ret at `at` always goes: `jmp X`, `jmp [rip+0]` with the address in the code, `mov rax, X; jmp rax`,
// `push X; ret` and the like. The instructions from `from` up to it have to follow one another. 0: not known, or an import.
uint64_t ConstTarget(csh cs, const Image& im, uint32_t from, uint32_t at);

struct Detour {
    uint32_t at = 0, to = 0, back = 0;                    // the jump, the added code, where it returns to
    bool call = false;                                    // reached by a call that the added code returns from
    std::vector<std::pair<uint32_t, uint32_t>> code;      // the added code, [begin, end)
    std::vector<uint32_t> rets;                           // call: its ret instructions
};

// Is the code at `to` added code of the function that `inside` describes (true for its addresses)?
bool FindDetour(csh cs, const Image& im, uint32_t to, const std::function<bool(uint32_t)>& inside, Detour& d);
// The same for `call to`: code without unwind data that works on the caller's own registers (and is called from nowhere else: ask)
bool FindCalledDetour(csh cs, const Image& im, uint32_t to, Detour& d);
// The function whose first instruction was replaced by a jump to `*hook`, when `rva` is in the rest of it just after that
// jump: the code that jumps there (a hook's trampoline) is how the original is still called. 0: none.
uint32_t HookedOwner(csh cs, const Image& im, uint32_t rva, uint32_t* hook);

} // namespace dc
