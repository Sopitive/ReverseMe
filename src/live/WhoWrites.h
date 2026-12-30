#pragma once
// live/WhoWrites.h -- `reverseme whowrites`: who writes (or touches) an address in a live Wine/Proton process,
// without stopping a thread. A hardware data breakpoint per thread through perf_event_open
// (PERF_TYPE_BREAKPOINT, HW_BREAKPOINT_W / RW): each hit is a kernel sample with the user registers and a
// stack copy, unwound with .pdata (through Wine's syscall frame for a write made inside Wine's Unix side or the
// kernel), symbolized, and grouped by the writing instruction. Cheat Engine's "find out what writes to this
// address", MAME's `wpset`, Dolphin's memory breakpoints -- but the game never stops, so a title watchdog
// does not fire. docs/RE-LESSONS-EMULATORS.md (gap 2).
#include <string>
#include <vector>

namespace live {
int WhoWrites(const std::vector<std::string>& args);   // args = tokens after "whowrites"
}
