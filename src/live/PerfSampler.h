#pragma once
// live/PerfSampler.h -- perf_event_open sampling, shared by the CLI `profile --engine perf`
// (src/LiveLinux.cpp) and the live-server's in-process profiler (src/live/Server.cpp).
//
// Opens one perf event per target thread (SW_CPU_CLOCK by default, or a HW counter), captures
// REGS_USER + STACK_USER per sample, and unwinds with liveunwind (.pdata) over the captured stack --
// NOT perf's frame-pointer callchain, which is wrong for Windows x64. perf needs no ptrace, so it
// does not conflict with a debugger already attached to the target. On-CPU only. The caller supplies
// a memory reader (process_vm_readv) for code/.pdata and a per-sample callback; it symbolizes and
// folds the frames however it likes (the CLI and the server differ only there).
#include "live/Unwind.h"
#include <csignal>
#include <cstdint>
#include <functional>
#include <set>
#include <string>
#include <vector>

namespace liveperf {

struct Options {
    int hz = 1000;
    int stackBytes = 16384;               // STACK_USER bytes captured per sample (for the unwind)
    int maxFrames = 64;
    std::string event = "cpu-clock";      // cpu-clock | cycles | instructions | cache-misses | branch-misses
    std::set<int> onlyTids;               // empty = all threads
    // Extras (RunEx). All timestamps are CLOCK_MONOTONIC ns, so they line up with /proc-side polling.
    bool switches = false;                // PERF_RECORD_SWITCH per thread: exact on-CPU intervals + preemption
    uint64_t bpAddr = 0;                  // != 0: a HW execute breakpoint here marks frames (onMark per hit)
    std::set<int> bpTids;                 // threads that get the breakpoint (empty = all)
    double tickHz = 0;                    // > 0: onTick is called about this often from the drain loop
};

bool EventKnown(const std::string& name);   // is `event` one Run accepts?

// Per-sample callback: thread id, sample time (ns, CLOCK from perf), unwound frames (innermost first).
using StackFn = std::function<void(int tid, uint64_t t_ns, const std::vector<liveunwind::Frame>& frames)>;

// Sample pid's threads until *cancel becomes true, or durSec elapses (0 = until cancel). `read` serves
// process memory for code/.pdata during the unwind (the captured stack is served internally). onStack
// fires once per non-empty unwound stack. nStacks and dropped are tallied (dropped = empty unwinds +
// ring-buffer PERF_RECORD_LOST). Returns false + err only on setup failure (no event could be opened).
// The richer entry point: everything Run does plus context switches, frame marks and a periodic tick
// (the CLI's off-CPU poller runs in onTick so it shares the drain thread and needs no locking).
struct Callbacks {
    StackFn onStack;
    std::function<void(int tid, uint64_t t_ns, bool out, bool preempt)> onSwitch;   // out=switched out; preempt=involuntary
    std::function<void(int tid, uint64_t t_ns)> onMark;                             // frame-fn breakpoint hit
    std::function<void(uint64_t now_ns)> onTick;
    std::function<void(int tid)> onNewThread;                                        // a thread got its events
};
bool RunEx(int pid, const Options& opt, const std::vector<liveunwind::ModuleRange>& mods,
           const liveunwind::ReadFn& read, const volatile sig_atomic_t* cancel, double durSec,
           const Callbacks& cb, uint64_t& nStacks, uint64_t& dropped, std::string& err);

bool Run(int pid, const Options& opt, const std::vector<liveunwind::ModuleRange>& mods,
         const liveunwind::ReadFn& read, const volatile sig_atomic_t* cancel, double durSec,
         const StackFn& onStack, uint64_t& nStacks, uint64_t& dropped, std::string& err);

}  // namespace liveperf
