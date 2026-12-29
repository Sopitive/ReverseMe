#pragma once
// live/Profile.h -- the engine-agnostic core of `reverseme profile` (docs/PROFILE.md).
//
// A sampling profiler freezes each thread periodically, unwinds its stack, and folds thousands of
// such samples into a call tree weighted by sample count. This file is the part that does NOT
// touch ptrace, perf, or /proc: it takes an already-unwound sample (a list of raw instruction
// addresses, innermost first, plus the thread's run-state) and a way to name an address, and it
// produces the call tree and every output format (collapsed stacks, a top-N table, a flame SVG).
//
// Keeping it separable means it is unit-testable from a canned sample stream with a canned
// symbolizer and no live target, exactly the way dc/Sweep.cpp is separable from the probe verb.
// Engines A (ptrace sampler) and B (perf_event_open) both feed the same aggregator.
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace liveprof {

// A thread's run-state at the instant it was sampled. on-CPU = running/runnable (R); off-CPU =
// blocked (S/D) -- that sample's time was spent waiting, and `wait` names why when known.
enum class State : uint8_t { OnCpu, OffCpu };

struct Sample {
    int tid = 0;
    uint64_t t_ns = 0;                 // monotonic timestamp of the sample (0 if unused)
    State state = State::OnCpu;
    std::string wait;                  // "" on-CPU; else "futex"/"present"/"read"/"sleep"/...
    std::vector<uint64_t> pcs;         // innermost-first raw addresses (frame 0 = rip)
    // Optional rich context (docs/PROFILE.md section 7); empty unless --context was used.
    std::vector<std::pair<std::string, std::string>> ctx;   // e.g. {{"mode","Forge"},{"arg0","weapon"}}
    uint32_t w = 1;                    // weight in on-CPU sampling periods (a slower off-CPU poll carries hz/offHz)
};

// The resolution of one instruction address. The live side fills this from the same name machinery
// the `callstack` command uses (nameAt / module!name+off / sub_<rva> / Unix-library file name);
// the selftest fills it from a canned table. `func` is the function start (0 when unknown): two
// frames fold into one call-tree node iff they share a `func` (so a hot loop inside a function is
// one node), falling back to `pc` when `func` is 0.
struct FrameSym {
    uint64_t func = 0;                 // function start, or 0 if unknown
    std::string module;                // module name ("" if outside every module)
    std::string label;                 // display label, e.g. "haloreach.dll!object_update"
};
using SymFn = std::function<FrameSym(uint64_t pc)>;

// One node of the call tree. `self` = samples whose innermost frame is this node; `total` =
// samples anywhere in this node's subtree. Both are split on/off-CPU.
struct Node {
    uint64_t id = 0;                   // fold key (func start, else pc)
    std::string label;
    uint64_t selfOn = 0, selfOff = 0, totOn = 0, totOff = 0;
    std::map<uint64_t, Node> kids;     // keyed by child id, for deterministic ordering fall back to label
    std::map<uint64_t, uint64_t> pcHist;  // pc -> self-sample count (hook for a later source/line view)
};

// Flat per-function stats across every call path (what the top-N table shows). `total` counts a
// sample once per function even when the function recurses within that sample.
struct FlatStat {
    uint64_t id = 0;
    std::string label;
    uint64_t selfOn = 0, selfOff = 0, totOn = 0, totOff = 0;
};

struct Options {
    std::string title;                 // report header (module/pid, engine, hz)
    double minPercent = 0.5;           // prune nodes/rows below this % of samples in text output
    int flameWidth = 1200;             // flame SVG pixel width
};

class Profile {
public:
    explicit Profile(SymFn sym) : sym_(std::move(sym)) {}

    // Fold one sample into the tree and the flat stats. Symbolizes each address once (cached by pc).
    void add(const Sample& s);

    uint64_t samples() const { return nOn_ + nOff_; }
    uint64_t samplesOn() const { return nOn_; }
    uint64_t samplesOff() const { return nOff_; }
    const Node& root() const { return root_; }

    // Flat per-function rows, sorted by (self desc, total desc, label). For the top-N table.
    std::vector<FlatStat> flat() const;

    // Brendan-Gregg collapsed stacks: one "outermost;...;innermost count" line per distinct stack,
    // sorted for determinism. Off-CPU frames get a " (off)" suffix on the innermost frame so a
    // folded flame graph can colour them; pass withState=false for plain collapsed output.
    std::string collapsed(bool withState = true) const;

    // The top-N self/total table (text), on/off-CPU split, percentages, pruned by minPercent. When
    // there are off-CPU samples, a trailing "off-CPU waits" breakdown shows what the program waited on.
    std::string topText(const Options& o) const;

    // Off-CPU samples grouped by wait reason (futex/sleep/poll/recv/ioctl/...), count each. Empty when
    // there is no off-CPU time. This is the direct "what is the program waiting on" answer.
    const std::map<std::string, uint64_t>& waitHist() const { return waitHist_; }

    // A self-contained flame-graph SVG (on-CPU warm palette, off-CPU cool), legible in both themes.
    std::string flameSvg(const Options& o) const;

private:
    FrameSym resolve(uint64_t pc);

    SymFn sym_;
    std::map<uint64_t, FrameSym> symCache_;
    Node root_{ 0, "all", 0, 0, 0, 0, {}, {} };
    uint64_t nOn_ = 0, nOff_ = 0;
    // flat stats accumulate as samples are added
    std::map<uint64_t, FlatStat> flat_;
    // distinct collapsed stacks -> count, split by state (for collapsed() + flameSvg())
    std::map<std::string, std::pair<uint64_t, uint64_t>> stacks_;   // key -> {onCount, offCount}
    std::map<std::string, uint64_t> waitHist_;                      // off-CPU wait label -> sample count
};

// Canned-sample self-check (no live target): a golden fold plus deterministic collapsed/SVG output.
// Returns true on success; `report` gets a human-readable pass/fail line per check. docs/PROFILE.md.
bool SelfTest(std::string& report);

}  // namespace liveprof
