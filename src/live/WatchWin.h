#pragma once
// live/WatchWin.h -- a hardware data breakpoint on every thread of a process (Windows, the debug API): `whowrites`.
// The process waits while onHit runs (its memory is as the access left it), then goes on; other exceptions are passed on.
#ifdef _WIN32
#include <csignal>
#include <cstdint>
#include <functional>
#include <set>
#include <string>

namespace livewatch {
struct Hit { int tid = 0; uint64_t t = 0, rip = 0; uint64_t regs[16] = {}; };   // t: ns; regs in liveunwind order
bool Watch(int pid, uint64_t addr, int len, bool rw, const std::set<int>& onlyTids, const volatile sig_atomic_t* stop, double durSec,
           uint64_t maxHits, const std::function<void(int threads)>& onStart, const std::function<void(const Hit&)>& onHit, std::string& err);
}
#endif
