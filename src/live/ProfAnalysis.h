#pragma once
// live/ProfAnalysis.h -- the "where does frame time go" analyses of `reverseme profile` (docs/PROFILE.md
// section 11): per-thread views, wait objects and their holders, wait chains (definite mutex owners + inferred
// wakers), per-frame bucketing, wineserver attribution, an A/B diff, and a compact token-budgeted report for an
// LLM agent. Engine-agnostic and I/O-light: it works on already-SYMBOLIZED samples (labels, not addresses), so
// `profile report` and `profile diff` re-run it from the files a capture wrote, and the selftest runs it on a
// canned capture with no target.
//
// Units: a sample's weight `w` is in sampling periods of the on-CPU rate (1/hz s). The off-CPU poller runs slower
// and its samples carry w = hz/offHz, so on- and off-CPU time add up in one unit. ms = w * 1000 / hz.
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace liveprof {

struct LSample {
    int tid = 0;
    uint64_t t_ns = 0;
    bool off = false;
    uint32_t w = 1;
    std::string wait, obj;                 // off-CPU: wait label + wait object ("" when unknown)
    int owner = 0;                         // Linux tid holding the waited-on object (definite), 0 = unknown,
                                           // < 0 = -(Wine thread id) of a holder never seen waiting (no Linux tid known)
    std::vector<std::string> stack;        // innermost first
};

struct ThreadInfo {
    int tid = 0;
    std::string name;
    uint64_t runNs = 0, runqNs = 0, slices = 0;   // exact, from /proc schedstat deltas over the window
    bool sched = false;
    int nice = 0;                          // effective nice as the kernel sees it (Win32 priority requests may be no-ops)
    std::string cpus;                      // allowed CPUs (Cpus_allowed_list), "" = unknown
};

struct Switch { int tid = 0; uint64_t t = 0; uint8_t kind = 0; };   // 0 = switched in, 1 = out (blocked), 2 = out (preempted)

struct Capture {
    std::string title, target, engine, event = "cpu-clock";
    int hz = 1000, offHz = 0;
    double windowSec = 0;
    uint64_t t0 = 0, t1 = 0;               // CLOCK_MONOTONIC window
    uint64_t dropped = 0;
    double wineserverCpu = -1;             // fraction of one core the wineserver used, < 0 = unknown
    std::vector<LSample> samples;
    std::map<int, ThreadInfo> threads;
    std::vector<Switch> switches;          // empty unless the perf engine recorded context switches
    std::vector<std::pair<int, uint64_t>> marks;   // frame-fn hits (tid, t)
    std::string frameFn;
    std::vector<std::string> env;          // run hygiene: "build: ...", "warn: ..." lines (Proton build, competing CPU hogs, swap)
};

struct ReportOptions {
    size_t budgetTokens = 2500;            // the compact report's size target (~4 chars per token)
    int topThreads = 12, topFuncs = 8, worstFrames = 3;
};

// The compact, token-budgeted report (stdout of `profile`, summary.txt). Sections in priority order:
// header, frames, threads, wait chains, hot wait objects, wineserver, top functions.
std::string Summary(const Capture& c, const ReportOptions& o);

// Full detail (no budget) for the on-disk files.
std::string ThreadsText(const Capture& c, int topPerThread = 10);   // threads.txt
std::string WaitsText(const Capture& c);                            // waits.txt: objects, holders, chains, wakers, wineserver
std::string FramesText(const Capture& c);                           // frames.txt ("" without frame marks)

// A/B: per function, per thread (by name), per wait, and frame-time deltas, normalized per second of wall time.
std::string Diff(const Capture& a, const Capture& b, const ReportOptions& o);

// Noise-aware A/B for `profile diff --gate`: per-key shares measured per time block (within-run error) and across
// runs when a side has several (between-run error); Welch z on the difference. Frame times likewise on per-frame ms.
// regressions = on-CPU sites / thread groups that grew significantly (a group present on one side only is a rename,
// not gated), plus frame time.
struct GateOptions { double minDelta = 1.0, zMin = 3.0, minFrameMs = 0.25, minFramePct = 2.0; int maxRows = 16; };
struct GateResult { int regressions = 0, waitGrowth = 0; bool comparable = true, frameRegressed = false; std::string text; };
GateResult Gate(const Capture& a, const Capture& b, const GateOptions& g);
GateResult Gate(const std::vector<const Capture*>& as, const std::vector<const Capture*>& bs, const GateOptions& g);   // 2+ runs per side: between-run spread counts

// Chrome / Perfetto trace (chrome://tracing, ui.perfetto.dev): per-thread on-CPU slices from context switches,
// off-CPU poll samples and frame marks as instants. Capped at maxEvents.
std::string ChromeTrace(const Capture& c, size_t maxEvents = 400000);

// Normalized thread-group name: trailing digits (and a separator before them) become "#", so victory-list-3 and
// victory-list-11 group as victory-list-#.
std::string ThreadGroup(const std::string& name);

// Persistence: the files a capture writes and `report` / `diff` read back.
bool SaveCapture(const Capture& c, const std::string& dir, std::string& err);    // samples.jsonl threads.tsv switches.bin marks.tsv capture.json
bool LoadCapture(const std::string& dir, Capture& c, std::string& err);

bool AnalysisSelfTest(std::string& report);

}  // namespace liveprof
