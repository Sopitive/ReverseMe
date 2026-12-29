# `profile` — where time goes in a live process

Status: **implemented** (engines A and B, the GUI tab, off-CPU without ptrace, per-thread views,
wait chains, frame bucketing, A/B diff and an LLM-sized report; see §9 and §11). This file is the
reference, the way `docs/PROBE.md` is for `probe`. It describes a live, whole-process profiler for
the ReverseMe Live stack: a sampling profiler that answers "where does this program spend its
time?" with a fully-symbolized, on-CPU **and** off-CPU picture — down to `sub_` granularity
inside a Wine/Proton PE, which no other Linux tool can do.

**For a game, use `--engine perf`** (§11). It never stops a thread: on-CPU stacks come from
in-kernel sampling (`perf_event_open` with a register + stack copy, unwound with our `.pdata`
walker), blocked threads are read from `/proc` while they are blocked (their stack cannot change),
context switches give exact busy/runnable time, and an optional hardware execute breakpoint marks
frames. A title watchdog that fires on suspended threads (the reason in-process samplers failed on
other GTA VI ports) never sees anything.

```
reverseme profile game_scarlett_master.exe --engine perf --hz 250 --dur 15 --frame-fn auto --out run-A
reverseme profile report run-A [--budget N] [--trace]
reverseme profile diff run-A run-B
```

History: the core (`src/live/Profile.{h,cpp}`) and engine A (ptrace timer-sampler) came first,
verified against `tests/live_target/rmtarget.exe` (a `Sleep(200)` loop reads 100% off-CPU `sleep`
with the full `NtDelayExecution ← Sleep ← rmtarget!sub_16F0 ← …` stack). Engine B
(`src/live/PerfSampler.{h,cpp}`) followed: a 3 s / 2000 Hz capture of `tests/live_target/spin.c`
caught 6002 of ~6000 samples with a correct 5-deep stack. §11 is the 2026-12-08 round that made
it a game profiler.

Target: a running Windows x64 PE under Wine/Proton (a game, or any program), the same targets
`attach` / `live-server` already drive. Offline-only reverse engineering of a process the
operator started and owns. Nothing is injected, hidden or disguised; it is ptrace + `/proc` +
(optionally) the kernel's own `perf_event_open`, exactly like the rest of the live stack.

## 1. Why sampling, not instrumentation

The live backend hooks with `int3`: every hit stops the calling thread for a round trip through
the single-threaded agent (~30–200 µs), and the hot-function guard (`docs/LIVE.md`) *disarms* a
hook that fires more than 5000×/s — i.e. it disarms exactly the functions a profiler cares about.
So "hook every function and count" is structurally wrong here.

A profiler **samples**: periodically freeze each thread, read `rip` + the integer registers,
unwind the stack, resume; aggregate thousands of these into a call tree weighted by sample count.
Overhead is bounded by the sample rate, not by how hot the code is. A function that runs a million
times a second costs the profiler nothing extra — it just shows up in more samples.

### Module detection (self-loading games)

The symbolizer builds its module list **per image base**, not by merging mappings that share a
basename. That merge (what `LiveModules` does) is catastrophic for a Wine game: Wine maps a DLL at
two disjoint addresses (e.g. kernel32.dll at both `0x45f60000` and `0x6fffffe70000`), so
`[min base, max end]` balloons to ~122 TB and swallows the whole address space — every sample then
mislabels as `kernel32.dll+<huge>`. Instead, `ProfModules` scans `/proc/<pid>/maps` and, for every
mapping that starts with a valid PE header, registers one module sized tightly by its `SizeOfImage`.
This gives correct per-instance ranges, and it **discovers PE images a game's own loader mapped
without the Wine loader** (anonymous, or a non-`.dll` name) — e.g. VIctory/GTA6, whose recompiled
code lives in `victory.exe` and `victory-image-<hash>.dll` modules the normal enumerator never saw.
Code with no PE header (JIT / translated) is left out, so it reads as an honest raw address rather
than being folded into a neighbour. Verified live against VIctory (188 threads): frames resolve to
`victory.exe!sub_...`, `victory-image-...dll!...`, `ntdll.dll!RtlQueryPerformanceCounter`, etc.

### Content auto-match (a loaded image renamed by the loader)

A loader often maps a game under a name that is **not** the one its annotation store was keyed
under. VIctory maps `game_scarlett_master.exe` as `cache-combo/.../victory-image-<blake3>.dll`, a
copy that differs only in a handful of header / patch bytes (36 of 120 MB observed) — same code,
same RVAs, so the stored names apply. But the store is keyed by the **SHA-256 of the file**
(`Names.h`), and the patched copy hashes differently, so a direct lookup finds nothing.

The profiler bridges this **by content, automatically**: a loaded image whose own store is empty,
but whose on-disk backing file has the **same size** and **≥ 98.5 % of its 64 KiB chunks identical**
to a module ReverseMe already remembers (`dllpaths.txt`) whose store holds names, is treated as that
module — its name and on-disk path drive `rmnames::For`, which hashes the known path and loads the
right store. So profiling the game names its frames with no flags. `--map LOADED=KNOWN` remains as a
manual override of the same redirect (and resolves KNOWN to its remembered on-disk path, so the
store actually loads — not just the display name). The size gate alone excludes almost everything;
the chunk ratio separates a lightly patched copy (a few differing chunks) from a same-size-but-
different binary (nearly all chunks differ). Validated on the real files: `game_scarlett_master.exe`
(store key `e95020b2…`, 33 names) vs. the loaded `victory-image-…dll` (`f60f7179…`, 0 names) differ
in 5 of 1834 chunks → matched; the game store's 33 names then resolve on the loaded image.

### Auto-find PDBs (real names for your own code)

A module's richest names (its full Rust/MSVC symbols) live in its `.pdb`. Rather than require
`--pdb MODULE=FILE`, the profiler finds it automatically: it reads the module's **CodeView RSDS**
debug record from its on-disk PE — the 16-byte **GUID**, the age, and the build-time `.pdb` path —
then looks for a matching `.pdb` **next to the module** and in each directory on `REVERSEME_PDB_PATH`
(`:`-separated), trying the embedded path, its basename, and `<module-stem>.pdb`. A candidate is
loaded **only when its PDB-info-stream GUID equals the PE's RSDS GUID**, so a sibling build's symbols
(e.g. `target/.../diag/victory.pdb` against a `release/victory.exe`) are never applied to the wrong
image — they just don't match and are skipped. `--pdb` remains an explicit override and always wins.
Validated end to end on the real files: `diag/victory.exe` embeds RSDS GUID `869a184b…4205044422e`
and `diag/victory.pdb` carries the same GUID → matched (the `.pdb` sits right next to the exe, so no
flag is needed); `release/victory.exe` has a different GUID (`2a875be8…`) → the diag `.pdb` is
correctly rejected. (`reverseme pdb <file>` now prints the PDB's GUID too.)

### The differentiator: symbolization

Linux `perf` can already sample a Wine game cheaply in-kernel. But the kernel sees a Wine PE as an
anonymous or opaque `haloreach.dll` mapping with no DWARF and no `perf-map`, so every in-game
sample symbolizes as one nameless blob. **ReverseMe has the best symbol knowledge of that PE that
exists anywhere**: the name store, `.pdata` function bounds, exports/imports, and the decompiler.
So ReverseMe turns a flat, nameless capture into a named flame graph down to `sub_<rva>`
granularity. The symbolizer is the moat; both sampling engines feed the same one.

## 2. Architecture: two engines, one core

Decision (2026-12-02): build **both** sampling engines behind one shared aggregator/symbolizer,
and capture **on-CPU and off-CPU** time from the first cut.

```
   engine A: ptrace timer-sampler  ─┐
   engine B: perf_event_open        ─┤──▶  sample stream  ──▶  Profile core  ──▶  outputs
   engine C: targeted exact (hooks) ─┘      (collapsed        (aggregate +       (top-N, flame
                                             stack + thread     symbolize)         SVG, JSONL,
                                             state + ctx)                          per-thread,
                                                                                   per-frame)
```

A **sample** is: a thread id, a timestamp, the thread's run-state at sample time
(`on-cpu` / `off-cpu`), an optional wait-reason when off-CPU, the symbolized stack
(innermost-first list of `module!name+off`), and optional rich context (section 7). The core is
engine-agnostic: it folds samples into a call tree and produces every output. Keep it in a new
`src/live/Profile.{h,cpp}` with no ptrace / no I/O of its own, so it is unit-testable from a
canned sample stream (mirrors how `dc/Sweep.cpp` is separable from the verb).

### Engine A — ptrace timer-sampler (self-contained, works today)

Reuses the existing live machinery verbatim:
- `liveunwind::Walk(regs, rip, mods, read, maxFrames)` — the Windows-x64 `RtlVirtualUnwind`
  over `.pdata`/`.xdata`, with epilog emulation, leaf fallback, and the stack-scan for Wine's
  Unix side (`src/live/Unwind.cpp`).
- The `live-server` `callstack` path (`src/live/Server.cpp:950`) already does exactly this plus
  the **Wine syscall-frame** recovery (a thread stopped in a syscall has the program's registers
  in its syscall frame near `TEB+0x2F0`; `callstack` finds them and unwinds the program's stack
  from there) and full symbolization (`nameAt`, `module!name+off`, Unix-library names from
  `t.maps()`). The sampler reuses this frame-building, not a copy of it.
- `procThreads()` / the `threads` command (`Server.cpp:1034`) — tid, name, run-state, sp, pc.
- `t.read()` + `dbg->overlay()` for the `ReadFn`; `t.modules()` → `liveunwind::ModuleRange[]`.

What is new: a sampler that does **not park** the target. The agent is a single-threaded
`poll`+`waitpid` loop; sampling must briefly `PTRACE_INTERRUPT` a thread, `GETREGS`, unwind,
and continue it — the same interrupt-around-a-patch trick `LiveLinux.cpp` already uses so
breakpoint insertion does not freeze the game. At 1 kHz across N threads this is N interrupts/ms;
the cost is the unwind (bounded by `maxFrames` and the per-module `.pdata` cache, loaded once).
Overhead scales with sample rate and thread count, not with the target's call volume. This engine
needs no new dependency and works wherever the agent already does.

**On-CPU vs off-CPU** comes free from the run-state the sampler already reads per thread:
- `/proc/<pid>/task/<tid>/stat` field 3 — `R` = on-CPU (running/runnable), `S`/`D` = off-CPU
  (sleeping / uninterruptible). A sample taken while the thread is `S`/`D` is an **off-CPU**
  sample.
- For an off-CPU sample, read `/proc/<tid>/syscall` (the syscall nr + args of a blocked thread)
  and/or the already-recovered Wine syscall frame to attribute the wait: a GPU present / fence
  wait, a `futex` (lock / condvar), a socket/file read, a timed sleep. This is what makes the
  profile *honest* for a game — a frame-bound or lock-bound program spends most wall time
  off-CPU, and a CPU-only profile would wrongly look idle.

### Engine B — perf_event_open (the low-overhead "steroids" backend)

In-kernel sampling at high frequency with ~1–5% overhead (keeps a game playable), plus PMU
counters. Two ways in, pick per build maturity:
- **`perf_event_open` directly**: one event per target thread (or per-CPU with PID filter),
  `PERF_SAMPLE_IP | PERF_SAMPLE_TID | PERF_SAMPLE_TIME | PERF_SAMPLE_CALLCHAIN`, mmap ring buffer,
  drain records. Optional `PERF_SAMPLE_READ` with a group of hardware counters
  (`PERF_COUNT_HW_CACHE_MISSES`, `BRANCH_MISSES`, `INSTRUCTIONS`, `CPU_CYCLES`) → per-function
  counter attribution, not just time.
- **shell to `perf record`** then read `perf.data` / `perf script` — simpler first, lets the
  kernel own the ring buffer; we only symbolize.

The kernel callchain gives raw IPs; **our symbolizer names them** (the kernel cannot). Where the
kernel callchain is shallow or stops at the PE boundary, fall back to `liveunwind::Walk` from the
sampled regs. Requires `kernel.perf_event_paranoid` low enough (or `CAP_PERFMON`); when denied,
the profiler says so and uses engine A. Off-CPU with perf is `sched:sched_switch` /
`sched_stat_blocked` tracepoints (later refinement); engine A's `/proc` read covers off-CPU
without tracepoint privileges.

### Engine C — targeted exact (reuses the hook infra)

Sampling finds *which* functions are hot or suspicious; instrumentation then measures a handful
**exactly**. Drop a precise counter+timer on a chosen function (the existing `hook` /
`bp … count` action already in `Server.cpp:801`): exact call count, inclusive/exclusive
nanoseconds (timestamp on enter/leave), and arg-value histograms. Guarded by the existing
hot-function disarm so a mistargeted hot function degrades gracefully instead of freezing the
game. You never choose between sampling and instrumentation — sampling guides, instrumentation
confirms.

## 3. The Profile core (aggregation + symbolize)

`src/live/Profile.{h,cpp}`:

```cpp
struct ProfStack { std::vector<uint64_t> pcs; };          // innermost-first, raw addresses
struct ProfSample {
    int tid; uint64_t t_ns;
    enum State { OnCpu, OffCpu } state;
    std::string wait;                                     // "" on-CPU; else "futex"/"present"/"read"/...
    ProfStack stack;
    // optional rich context (section 7), keyed by a small id resolved by the symbolizer
};
```

The aggregator folds samples into a call tree: each node = a frame identity (resolved symbol),
carrying `self` (samples whose innermost frame is this node) and `total` (samples anywhere in the
subtree), split by `state`. Symbolization reuses the `callstack` path's naming
(`nameAt` → `module!name+off`, `sub_<rva>` fallback, Unix-library names from the maps). Fold rule:
two frames are the same node iff the same `func` start (not the same `pc`), so a hot loop inside a
function collapses to one node; keep a per-node `pc` histogram for a later source/line view.

Determinism: sampling is inherently time-based and **not** reproducible; that is expected and
unlike `probe`. What must be stable is the *aggregation and symbolization* of a fixed sample
stream — that is what the selftest pins (canned samples in, golden collapsed-stack out).

## 4. Command line (CLI verb)

```
reverseme profile <exe|pid> [options]              # sample until --dur / Ctrl-C, then report
reverseme profile report <session-dir>             # re-run every analysis on a stored session (no target)
reverseme profile diff <session-A> <session-B>     # A/B deltas
```

Options (first cut):

```
--engine ptrace|perf|auto     sampler (auto: perf if permitted, else ptrace). default auto
--hz N                        sample frequency (default 1000)
--dur S                       sample for S seconds (default: until Ctrl-C)
--threads all|<tid,...>       which threads (default all)
--off-cpu / --no-off-cpu      capture blocked time + wait reason (default on)
--max-frames N                unwind depth cap (default 64)
--event E                     perf: what to sample on — cpu-clock (default, time), cycles,
                              instructions, cache-misses, branch-misses (a HW counter weights the
                              flame graph by where those events happen; implies --engine perf)
--stack-bytes N               perf: stack bytes captured per sample for the .pdata unwind (default 16384)
--pdb MODULE=FILE             load real function names for MODULE from a PDB (your own Rust/MSVC code;
                              takes precedence over the name store); repeatable. Usually UNNEEDED —
                              a module's PDB is auto-found (see "auto-find PDBs" below)
--map LOADED=KNOWN            force a loaded image's names from another known module's store — for a
                              game a loader maps under an internal name (e.g. VIctory maps the exe as
                              victory-image-<hash>.dll; --map that=game_scarlett_master.exe); repeatable.
                              Usually UNNEEDED — see "content auto-match" below
--off-hz N                     perf: off-CPU /proc poll rate (default 50; each off sample weighs hz/off-hz)
--no-switches                 perf: no context-switch records (exact busy/runq, per-frame busy, wakers)
--frame-fn MODULE!name|MODULE+0xRVA|0xADDR|auto
                              perf: mark frames with a HW execute breakpoint (§6, §11); auto =
                              winevulkan.dll!vkQueuePresentKHR
--frame-thread NAME|TID       perf: only that thread gets the frame breakpoint
--budget N                    size of the stdout report in tokens (default 2500)
--trace                       also write trace.json (Chrome / Perfetto)
--out DIR                     session directory (default ./reverseme-profile-<timestamp>)
--min-percent P               prune rows below P% in top.txt (default 0.5)
--context rcx,<global>,...    (not implemented) rich per-sample context (section 7)
```

Session directory (`--out`, default `./reverseme-profile-<timestamp>`):

```
    summary.txt       the compact report also printed to stdout (token-budgeted, §11)
    threads.txt       per thread: busy/runq/nice/affinity, switch totals, top leaf/site/wait/object/wait-site
    waits.txt         wait chains, hot wait objects + holders, every inferred waker edge, wineserver
    frames.txt        (with --frame-fn) frame stats, worst 20 frames, slow-frame signature, all frame times
    top.txt           self/total table, on/off-CPU split
    collapsed.txt     folded stacks ("a;b;c count"), Brendan-Gregg format (weights = on-CPU periods)
    flame.svg         flame graph (on-CPU warm palette, off-CPU cool palette; legible both themes)
    samples.jsonl     one symbolized sample per line: tid, t_ns, state, wait, obj, owner, w, thread, stack
    threads.tsv       tid, name, run_ns, runq_ns, slices (schedstat deltas), nice, cpus
    switches.bin      context switches, 16 bytes each: u32 tid, u32 kind (0 in, 1 out blocked, 2 out preempted), u64 t_ns
    marks.tsv         frame-fn hits: tid, t_ns
    capture.json      hz, off_hz, window, t0/t1, dropped, wineserver CPU, frame fn
    env.txt           run hygiene: build: tags (Wine build, cmdline, image sizes) and warn: lines
    run.json          engine counters (samples, dropped, switches, off-CPU polls / walked / reused / raced)
    trace.json        (with --trace) Chrome / Perfetto timeline
```

Exit codes mirror the live verbs. `profile report` re-renders from `samples.jsonl` with no
target and no ptrace, so a capture taken on the game machine is analyzable anywhere.

## 5. GUI: a live "Profile" tab  [done]

Primary home, since this is "for the ReverseMe Live stuff." The `live-server` carries a
`profile_*` command set (JSON, like `callstack`/`threads`):

```
profile_start  {hz, event, dur, stack_bytes, max_frames}  → {event}
profile_status                                            → {running, samples, dropped, event, prof_error}
profile_poll / profile_result  {min_percent}             → {running, samples, dropped, top, collapsed, flame_svg, prof_error}
profile_cancel                                           → stop the perf thread, keep the samples
```

`profile_poll` folds the samples collected so far (it works mid-run too, so the flame grows live)
and symbolizes them with the **shared `profsym::Resolver`** — the exact resolver the CLI uses, so a
loader-renamed game image (`victory-image-<hash>.dll`) is named from its real store identically to
`reverseme profile`. `prof_error` surfaces why the perf thread stopped early (e.g. `perf_event_open`
denied), so the panel can say so instead of showing an empty graph.

`gui/src/live/profile.rs` is the **Profile tab** (`Alt+P`, between Threads and Patches):

- **Native interactive flame graph**, built in the GUI from the server's *collapsed* (Brendan-Gregg
  folded) stacks — not the server's SVG — so it is interactive: hover a frame for its share
  (% of all samples, on/off split), **click to zoom** into its subtree, breadcrumb + *Reset zoom*.
  On-CPU frames warm, off-CPU cool, hue jittered by label; legible in both themes (tiles paint their
  own colour, near-black text).
- **Top functions** table: Self% / Self / Total% / Total / Function, sorted by self-time, weight
  coloured; **click a row to zoom the flame to that function**.
- **Controls**: Start / Stop, Hz, duration (0 = until Stop), event (cpu-clock / cycles /
  instructions / cache-misses / branch-misses), live sample + on/off-CPU + dropped counters.

The parser (`parse_collapsed`), the flame render, a zoom, the top-N render, and a full live capture
of the CPU-bound `spin.exe` (named ≥3-deep flame) are all gated in `reverseme-live --self-test`
(`live-27…30-profile-*` screenshots).

Not yet: a per-thread timeline and the per-frame histogram (needs `frame_fn`, §6).

## 6. Per-frame bucketing (games)  [done, perf engine]

For a frame loop, "where time goes" is usually "which frames spiked and why." Name the
frame-boundary function (the present/swap/flip, or any once-per-frame call) with `--frame-fn`:
the profiler brackets samples between successive hits of that function into **frame buckets**.

The boundary is **not** an int3 hook: it is a hardware execute breakpoint opened through
`perf_event_open(PERF_TYPE_BREAKPOINT, HW_BREAKPOINT_X)` on each thread (or `--frame-thread`'s),
`sample_period = 1`, so the kernel timestamps every hit without modifying code or stopping a
thread (~1-2 µs per hit for the debug exception). Hits within 0.5 ms are merged (a re-entered
thunk); if several threads hit, the busiest is the frame thread. `--frame-fn auto` uses
`winevulkan.dll!vkQueuePresentKHR` (the PE side of every vkd3d-proton / DXVK present).

Reported: frame count, avg / p50 / p90 / p99 / max, a histogram in bands (<8.3, <11.1, <16.7, <20,
<25, <33.3, <50, <100, ≥100 ms), **hitches** (frames > 2× the median), per-thread on-CPU ms per frame
(p50 / p90, exact from context switches), the **worst frames** (which threads were busier than
their median, what the frame thread blocked on, the hottest program sites), and the **slow-frame
signature**: on-CPU ms per frame by program site in frames above p90 minus frames at or below p50,
i.e. what grows in slow frames.

## 7. Rich per-sample context

Because the sampler already reads target memory for the unwind, capturing a little more per sample
is cheap and is the "rich data" the feature promises:
- the innermost frame's argument registers (`rcx/rdx/r8/r9`), formatted by the static prototype
  (the `RM.args()` machinery from `docs/INSTRUMENT.md`), so a flame node reads
  `object_update(type=weapon)` not just an address;
- named globals or struct fields the operator lists in `--context` (reuse `RM.struct`), e.g. the
  current game mode, map, or object count at each sample — so the flame graph can be *filtered* by
  a context value ("show me only frames where mode==Forge");
- the PMU counters (engine perf) attributed per node.

Context capture is opt-in and bounded; a sample with no `--context` is just the stack + state.

## 8. Safety / leaving the target clean

Same contract as the rest of the live stack (`docs/LIVE.md`): the sampler only *interrupts and
continues* threads (no `int3` left behind by engine A), engine B is read-only kernel sampling,
and the one optional hook (frame boundary / engine C) is removed and its bytes restored on stop,
Ctrl-C, exit and error. No network, no writes outside `<store>/profile/`. Attach only to a process
you started and own; this is a debugger feature, and anti-cheat software is not a target.

## 9. Implementation plan (staged)

Each stage is independently useful and testable. **[done]** marks what is implemented.

1. **[done] Profile core.** `src/live/Profile.{h,cpp}`: `ProfSample`, the aggregator, the symbolizer
   (factor the naming out of `Server.cpp`'s `callstack` so both share it), collapsed/top/flame
   emitters. Unit-testable from canned samples; `profile --selftest` pins the golden fold. Add
   to `build.sh`'s source list.
2. **[done] Engine A (ptrace sampler).** A non-parking interrupt→GETREGS→Walk→continue sampler,
   implemented as a self-contained foreground verb in `src/LiveLinux.cpp` (not the agent — it holds
   ptrace only for the sampling window, sets no int3, DETACHes clean). On-CPU/off-CPU from
   `/proc/tid/stat` (read *before* the interrupt, which would otherwise mask the run-state);
   wait-reason from `/proc/tid/syscall`; the Wine syscall-frame recovery (ported from the
   `live-server` `callstack` path) gives a blocked thread the program's stack, not ntdll's.
   `--launch <cmd>` starts the target as our descendant so it is traceable under `ptrace_scope=1`
   (Steam-started games already allow ptrace; a bare `wine foo.exe` does not). **Symbolization is
   deferred to after the sampling window** — building an `rmnames` provider costs ~1 s/module, and
   doing it inline blew whole sampling rounds; the hot loop records only raw pcs + the cheap
   (pc→func,module) the unwinder already has. Session dir: `top.txt`, `collapsed.txt`, `flame.svg`,
   `samples.jsonl`, `run.json`. Help entry in `HelpVerbsLive.cpp`; `--selftest` runs the core fold.
3. **[done] Off-CPU polish.** `/proc/<tid>/syscall` is mapped to readable wait labels — `futex`
   (lock/condvar/event), `sleep`, `poll`, `epoll`, `recv`/`send` (socket), `read`/`write` (file),
   `ioctl` (GPU/DRM fence, device), `accept`, `wait`, `pause` — and the report ends with an
   **off-CPU waits breakdown** (`waitHist()`): each wait label with its share of off-CPU samples,
   the direct "what is the program waiting on" answer. Verified: rmtarget (a `Sleep(200)` loop) reads
   `off-CPU waits: 100.0% sleep`. Still later: a dedicated off-CPU flame graph and finer labels
   (classifying the fd behind a `recv`/`ioctl`).
4. **GUI Profile tab.** [done] The `live-server` has `profile_start` /
   `profile_status` / `profile_result` / `profile_poll` / `profile_cancel` (in `handle()`, before the
   attach gate — perf needs only read access, so they accept an explicit `"pid"`). It samples the
   target **in-process** on a background thread via the shared `liveperf::Run`, reading memory through
   the server's own `t.read()` — so a target the server **launched** (its child) is profilable even
   under `ptrace_scope=1`, which the earlier subprocess design could not do. Samples fold into a
   `liveprof::Profile` symbolized with the **shared `profsym::Resolver`** (see below), so the server
   names frames exactly as the CLI does — content auto-match and auto-found PDBs included, with no
   flags over the wire; `profile_result`/`profile_poll` return `top` / `collapsed` / `flame_svg` as
   JSON (poll works mid-run, for a live-updating graph).
   **Verified** under `ptrace_scope=1`: the server launched `spin.exe`/`spin_mt.exe`, attached, and
   profiled it in-process — a named call chain through the shared resolver (direct-driver: 3986 samples,
   `RtlUserThreadStart;BaseThreadInitThunk;spin.exe!sub_1440;sub_1020;sub_1618`). The **egui Profile
   tab** (`gui/src/live/profile.rs`, §5) folds the server's collapsed stacks into an interactive flame
   graph + top-N, gated in `reverseme-live --self-test`. Note: the server-launched child must stay the
   server's own descendant for perf under `ptrace_scope=1` (the GUI's launch→attach keeps it so; the
   self-test reconnects to a fresh server before the capture so no debugger-cycle state intervenes).
   Remaining: a per-thread timeline / per-frame histogram; and the server's in-process unwinder could
   resolve more function starts (it shows `module+offset` for a toy target whose `.pdata` lookup misses
   — the game's `.pdata` resolves starts, so store names apply).

   The perf loop is factored into **`src/live/PerfSampler.{h,cpp}`** (`liveperf::Run`), shared by the
   CLI `profile --engine perf` and the live-server — one copy of the ring-buffer + bounds-checked
   record parser + `.pdata` unwind. (Fixed in passing: `profile --out DIR` was broken everywhere — the
   global `--out` output-redirect stole it; `profile` now declares `--out` as verb-owned.)

   The **symbolizer** is likewise factored into **`src/live/ProfSymbols.h`** (`profsym::Resolver`):
   content auto-match, auto-find-PDBs, and the `module!name` / `+0xRVA` / `0xADDR` labelling all live
   there, so the CLI and the live-server resolve names from one implementation. `build(aliasMap,
   pdbMap, log)` applies `--map`/`--pdb` plus both auto-features; `label(pc, func, module)` renders a
   frame. The CLI passes its `--map`/`--pdb`; the server passes none and still gets both auto-features.
5. **[done] Engine B (perf_event_open).** Direct `perf_event_open` (one SW_CPU_CLOCK event per
   thread, freq = `--hz`), a 64-page mmap ring per thread, drained in a `poll` loop. Each sample
   carries `PERF_SAMPLE_REGS_USER` + `PERF_SAMPLE_STACK_USER` (default 16 KiB); we decode the perf
   x86 regs into `liveunwind`'s layout and unwind with a `ReadFn` that serves the captured stack for
   `[rsp, rsp+dyn_size)` and `process_vm_readv` for code/`.pdata` (stable). **Not** the kernel
   frame-pointer callchain — that is wrong for Windows x64. On-CPU only; new threads are picked up by
   a periodic `/proc/<pid>/task` rescan. A **persistent `liveunwind::WalkCache`** loads each module's
   `.pdata` once for the whole capture (not per sample) — without it, every Walk re-reads each module's
   whole exception directory through `process_vm_readv`, which on a big module (a game's) saturates the
   drain so the perf rings overflow (`PERF_RECORD_LOST`); with it plus 256-page rings, an 8-thread
   4000 Hz spinner keeps ~98% of samples. Both engines pass the cache. `--engine perf` opt-in (`auto` = ptrace, for the off-CPU
   picture and because it always works). `--stack-bytes N` tunes the capture. **`--event`** picks what
   the engine samples on — `cpu-clock` (default, on-CPU time) or a HW counter (`cycles`, `instructions`,
   `cache-misses`, `branch-misses`), weighting the flame graph by where those events happen ("where the
   cache misses are"); a non-default event implies `--engine perf`. Verified: `--event instructions` on
   the spin target gave 5306 samples attributed to the hot leaf. Remaining: grouped per-sample counter
   READ (one capture annotated with several counters at once).
6. **[done] Per-frame bucketing (`--frame-fn`)** — §6, §11. Rich context (`--context`, §7) is not done.
7. **Docs + tests.** This file; `build/reverseme help profile`; `tests/profile.sh` (selftest +
   a smoke run against the live test target `rmtarget.exe` under wine); help selfcheck;
   `cli_regress`.

## 10. Non-goals (v1)

Line-level source attribution (the per-node `pc` histogram is the hook for it, later), allocation
/ heap profiling, I/O-size accounting, a differential flame graph (the text `profile diff` exists,
§11), GPU-side timing (card timelines, per-shader tables, GPU counters: a CPU sampler cannot see
them), and anything that writes to the target. Reproducibility is explicitly not promised for a sampled capture (only
the re-render of a stored `samples.jsonl` is deterministic).

## 11. The game profiler: perf engine extras, analyses, report (2026-12-08)

The target case is GTA VI (`game_scarlett_master.exe`) running inside VIctory (`victory.exe`, Rust,
with a PDB) under Proton on Linux: ~190 threads, a title watchdog that fires if threads are
suspended, and a frame-time question ("where does frame time go, and which thread blocks which").
Requirements came from our own use and from VIctory's `docs/timing-findings-ports.md` §4
(R1-R11); the CPU-side ones are implemented here, and §11.9 maps each requirement.

### 11.1 Never stop a thread

`--engine perf` collects four streams, none of which suspends the target:

| stream | source | gives |
|---|---|---|
| on-CPU stacks | `perf_event_open` cpu-clock per thread, `REGS_USER` + `STACK_USER` | `.pdata` unwind; native leaf + PE stack through Wine's syscall frame |
| off-CPU stacks + waits | `/proc/<pid>/task/<tid>/{stat,syscall}` poll at `--off-hz` | the wait, its object, the PE stack, read while the thread is blocked |
| context switches | `context_switch=1` on the same events (`PERF_RECORD_SWITCH`) | exact on-CPU intervals, blocked vs preempted time, wakers |
| frame marks | `PERF_TYPE_BREAKPOINT` / `HW_BREAKPOINT_X` on `--frame-fn` | frame boundaries, kernel timestamped |

All timestamps are `CLOCK_MONOTONIC` (`use_clockid`), so the streams line up. Off-CPU samples
weigh `hz/off-hz` on-CPU periods each, so on- and off-CPU time add up in one unit.

**Off-CPU without ptrace** (`src/live/OffCpu.{h,cpp}`, `liveoff::Poller`). A blocked thread's
registers and stack cannot change while it stays blocked, so they can be read from outside:
`/proc/<tid>/syscall` gives the syscall number, its six arguments and the user sp/pc; the Unix
stack holds Wine's `struct syscall_frame` (rip, `cs` 0x33, eflags, rsp, `ss` 0x2b, rbp, and the
callee-saved registers), found by `liveunwind::WineSyscallFrame` and then cached per thread
(the frame lives at a fixed address per thread, so later reads take 168 bytes); `liveunwind::Walk`
unwinds the PE stack from there. A thread still in the same syscall line as the last pass reuses
its stack (a parked worker costs one `/proc` read). A thread that woke during the read is
re-sampled (up to three tries); a sample that still raced keeps its PE stack only when the syscall
frame's rip/rsp are unchanged. The kernel's `wait_task_inactive` behind `/proc/<tid>/syscall`
makes the *reader* wait, never the target. Needs read access to `/proc/<tid>/syscall`
(`PTRACE_MODE_ATTACH`): Wine/Proton processes allow it; otherwise a `warn:` line says off-CPU
waits have no stacks.

**Wait classification** (`liveoff::ClassifyWait`, unit-tested):

| label | syscall | object (`obj`) |
|---|---|---|
| `ntsync` / `ntsync-all` | `ioctl(/dev/ntsync, NTSYNC_IOC_WAIT_ANY/ALL)` | `ntsync:mutex#41`, `ntsync:any[event#12,sem#13]`, with the mutex owner |
| `futex` | `futex`, `futex_waitv` | `futex:0x<address>` |
| `wineserver` | `read`/`write`/`poll` on a pipe (or a socket) from inside an NT call | — (attributed by NT call) |
| `gpu-ioctl` / `gpu-wait` | `ioctl` / `poll` on `/dev/nvidia*`, `/dev/dri/*`, `/dev/kfd` | the device |
| `sleep`, `yield`, `poll`, `epoll`, `recv`, `read`, ... | the obvious ones | — |

ntsync objects are identified through a `pidfd_getfd` duplicate of the target's fd and the
read-only `NTSYNC_IOC_{MUTEX,EVENT,SEM}_READ` ioctls. The wait arguments also carry the
**waiter's own Wine thread id** (`ntsync_wait_args.owner`), which is how Wine thread ids map back
to Linux tids, so a mutex's owner (a Wine tid) becomes a named Linux thread. A holder that was
never seen waiting has no known Linux tid; it is shown as `wine-tid N`.

**Symbols for every frame.** PE frames: the name store and exports, auto-found PDBs, and content
auto-match. VIctory's `victory-image-<hash>.dll` resolves to `game_scarlett_master.exe`'s store
with no flags, and `victory.exe` gets `release/victory.pdb`, GUID-checked. Native frames (libc,
`ntdll.so`, `winevulkan.so`, the NVIDIA driver) are named from their ELF `.symtab`/`.dynsym`
(`profsym::NativeMods` / `ElfOf`), else `lib+0xOFF`.

**Crash fixed on the way.** The perf stack reader's `aa + nn <= sp + dyn` wrapped for a garbage
pointer near 2^64 met during an unwind, so `memcpy` read from a wild address. That was the
segfault seen on the live game. It now uses an overflow-safe range check.

### 11.2 The analyses (`src/live/ProfAnalysis.{h,cpp}`, engine-agnostic)

These run on **symbolized** samples (`liveprof::Capture`), so `profile report` and `profile diff`
re-run them from the session files, and `AnalysisSelfTest` checks them on a canned capture.

- **Threads.** busy% and runq% (runnable but waiting for a CPU) come from exact `/proc/<tid>/schedstat`
  deltas over the window, falling back to switch records, then to samples. Each thread also shows
  its effective **nice** and **affinity** (`Cpus_allowed_list`, shown when it differs from the
  common set); under Wine a Win32 priority or affinity request can be a silent no-op, so this is
  what the kernel actually applies. Per thread: top on-CPU program sites, top waits, the top wait
  object, and where it waits. **Thread groups** fold `victory-list-3` / `victory-list-11` into
  `victory-list-#`.
- **Hot wait objects** (the lock view). Blocked thread-ms per object, its waiters, the call site,
  and for an ntsync mutex the **holder and what the holder was doing** at those moments (its
  nearest sample: on-CPU in X, or itself blocked on Y).
- **Wait chains.** Edges come from two sources. *owner* edges are definite: a waiter blocked on
  a mutex that thread B owns. *woken by* edges are inferred from context switches: for every
  voluntary block ≥ 200 µs, the threads on-CPU in the 300 µs before the switch-in are counted,
  and the same count is taken at three shifted control windows (3.1 / 7.3 / 11.9 ms earlier, not
  frame-periodic). An edge is reported when it covers ≥ 25% of wakes with ≥ 8 hits and
  lift = hits / control ≥ 2. Each edge shows what the blocker itself does, and the chain is
  followed one more hop. Limit: a waker that is on-CPU ~all the time cannot be told apart
  statistically (its control rate is as high as its hit rate); owner edges cover mutexes
  regardless.
- **Wineserver round trips**, by NT call (`NtCreateEvent`, `NtClose`, ...: the first
  `ntdll.dll!Nt*` frame), by thread and by program caller, plus the wineserver process's own CPU
  (its schedstat; the wineserver is found from the target's `WINEPREFIX`).
- **Frames** (`--frame-fn`, §6): percentiles, histogram bands, hitches over 2x the median, exact
  per-thread busy ms per frame, worst frames, and the slow-frame signature.
- **Top on-CPU**: leaf (self) and site (innermost program frame, skipping ntdll/kernelbase/libc/the
  driver) in core%.
- **Run hygiene** (`env.txt`). `build:` tags: the Wine/Proton build (from where `ntdll.so` is
  mapped), the target's command line (VIctory's `--set` switches), and the size of each `.exe`
  image. `warn:` lines flag another process using ≥ 50% of a core during the window, swap growth
  over 256 MB, MemAvailable under 2 GB, unreadable `/proc` syscall files, and a dropped rate
  over 10%. `diff` warns when the `build:` tags differ.

### 11.3 Output for a person or an LLM agent

stdout is **`summary.txt`**, a compact report sized to `--budget` tokens (default 2500, ~4
chars/token). Sections in priority order: header + hygiene, FRAMES, THREADS, WAIT CHAINS, HOT
WAIT OBJECTS, WINESERVER, TOP ON-CPU. When the report is over budget, the lower sections lose
lines first (each keeps at least two), then the lowest sections are dropped; every truncated
section says how many lines are in the session files. All numbers are normalized (busy % of the
window, core %, ms per frame), so they compare across runs of different length. The full data is
on disk (§4 lists the files); `--trace` adds a Chrome/Perfetto `trace.json` (frames, per-thread
on-CPU slices, off-CPU wait instants).

### 11.4 `profile diff A B`

Per thread group, per thread (by name), per on-CPU site and leaf, per wait (+object): the change in
% of the window or core%, sorted by magnitude, plus the frame stats of both runs. It warns when the
runs' `build:` tags or targets differ, and repeats each run's `warn:` lines.

**Noise check (`liveprof::Gate`, 2026-12-08).** A subtracted total cannot tell a trend from noise. No
surveyed profiler tests this (docs/PROFILER-LANDSCAPE.md); the diff now appends one.

- Each capture's window is cut into 6–30 equal time blocks, about 0.5 s each.
- Each key (on-CPU site, wait + object, thread group) is measured per block as core%. The change is tested with
  Welch's z on the block means.
- Frame time is tested on the per-frame ms.
- A row is starred when |delta| ≥ `--min-delta` (core%, default 1.0) **and** |z| ≥ `--z` (default 3).
- `--gate` makes it an exit code:
  - 1 = at least one on-CPU site or thread group grew significantly, or the mean frame time did by
    ≥ max(0.25 ms, 2%);
  - 2 = the runs used different Wine/Proton builds (`build: wine` differs; `--allow-env-diff` gates anyway);
  - 0 = otherwise.
- Waits that grew are listed but do not fail the gate.
- Blocks are long against a frame, so their means are close to independent. A burst confined to one block is
  measured but not called significant, by design.
- **Several runs per side** (`profile diff A1,A2 B1,B2`): a side's error is the larger of the within-run error
  and the spread of the run means. With one run per side the output warns. On A/A captures of the waits target,
  single runs gave false positives: the waiters really ran at 4 vs 8 core% in two identical runs. Two runs per
  side gave none.
- A thread group present on only one side, and the group whose delta mirrors it, is treated as a renamed thread:
  tagged, not gated.

### 11.5 Tests

- `reverseme profile --selftest` runs three groups.
  - The core fold.
  - The analysis on a canned capture (5 threads, 60 frames with one 50 ms frame, an
    ntsync-mutex chain, an irregular waker pattern, a wineserver caller, an unmapped holder). It
    checks the budget, frame stats, hitches, worst frame and signature, thread order, the
    definite chain, holder state, wineserver attribution, waker inference and no false edge,
    nice/affinity, the trace, a save/load round trip that gives a byte-identical summary, and
    the diff.
  - The live pieces: wait classification; Wine syscall-frame recovery from a canned stack, and
    its rejection when rip is outside every PE module; native ELF symbolization of the
    profiler's own code.
- The gate (§11.4), also in the analysis group:
  - a capture against itself has no regression;
  - a steady +50 core% on one site is a starred regression;
  - the reverse direction is not a regression;
  - the same extra time packed into one block is shown but not starred;
  - different Wine builds are not comparable.
- `tests/live_target/waits.c` is a Wine target with a known answer: a `holder` thread keeps a
  Win32 mutex ~80% of the time, two waiters block on it, a `server` thread loops
  CreateEvent/CloseHandle, and `main` "presents" through the exported `present_frame` every
  16 ms, with every 10th frame ~40 ms.

### 11.6 Verified (2026-12-08)

- `profile --selftest`: 43 checks pass (core 13, analysis 21, live pieces 9). The gates also pass:
  `cli_regress` 90/0, and `help_selfcheck` fails the same 38 pre-existing checks as the promoted
  build.
- `tests/live_target/waits.exe` under wine 11.23 with ntsync, `--engine perf --hz 250 --dur 5
  --frame-fn waits.exe!present_frame`:
  - 349 frames, p50 16.07 ms, p99 40.08 ms, 35 hitches (every 10th frame, as built).
  - Worst frames show `main` and `holder` +24 ms over their median.
  - Slow-frame signature: the burn loop +51 ms/frame.
  - holder busy 98%; waiters 92-95% off, `ntsync:mutex#17`.
  - Definite chain: `waiter -> owner holder [busy 98% in waits.exe!sub_1580]`.
  - The hot wait object shows the holder "doing: on-CPU sub_1580 96%".
  - Wineserver round trips by call: `NtCreateEvent` 48%, `NtClose` 35%, by `server`.
  - Inferred "woken by" edges: `holder` woken by the waiters that release the mutex (lift 10-15x).
  - 1.1-1.4 M context switches in 5-6 s with 0 dropped; `trace.json` loads as valid JSON.
- The live game (VIctory pid with 191 threads) before this round: auto-match resolved
  `victory-image-b99f876b74d4a77f.dll` to `game_scarlett_master.exe`, and auto-pdb loaded 22830
  functions from `release/victory.pdb` (GUID matched). Then the perf engine segfaulted, in
  ReverseMe and not the game (the overflow fixed in §11.1). The new engine has not yet been run on
  the game: the title exited (a VIctory access violation at `victory.exe+0xc79ff7`) before the
  round finished.

### 11.7 Not done / next

- **Waker inference cannot see past an always-busy waker** (§11.2). A futex-based lock (Rust std
  `Mutex`, SRW via `RtlWaitOnAddress`) has no owner field, so its holder is known only by
  inference.
- **Holder of a mutex never seen waiting:** shown as `wine-tid N`. Mapping it would need the
  thread's TEB (`ClientId` at +0x48), and finding that needs `gs` base, which only a ptrace stop
  gives.
- **Lock hold times / takes per frame (R4):** need instrumentation of the acquire/release sites,
  i.e. engine C (exact hooks), which stops threads. It is not offered on a watchdog title.
- **Kernel-side causes (R3):** `mmap_lock`, page faults by address range and DRM/TTM waits need
  kernel stacks or tracepoints. Tracefs is root-only here (`/sys/kernel/tracing` is 0700), so the
  perf engine excludes kernel samples. With access, add `exclude_kernel=0` plus
  `sched:sched_waking` for exact wakers.
- **GPU side (R5-R7)** and the rate/regression view (R2) belong to VIctory's own counters.
- **Inline-aware labels:** `src/pdb/PdbSym.h` (built for `crash` / `symbolize`) resolves the inline chain of any
  address. Labelling profile samples by their innermost inlined function would show the iterator / hashing /
  drop_glue work inside Rust submit functions that the function-level view hides.
- **Write watch without stopping a thread:** the `--frame-fn` mechanism (`PERF_TYPE_BREAKPOINT`) with
  `HW_BREAKPOINT_W` on a data address would log every writer's PE stack, which is how to find a heap corrupter.
  See docs/PROFILER-LANDSCAPE.md §4, item 4.
- **GUI:** the Profile tab still shows the server's on-CPU flame graph only. The new analyses are
  CLI-only (the server's in-process profiler uses `liveperf::Run`, which now also gets the
  overflow fix and syscall-frame recovery).

### 11.8 Command for the running game

```
reverseme profile game_scarlett_master.exe --engine perf --hz 250 --off-hz 50 --dur 15 \
    --frame-fn auto --out ~/.cache/gta-prof/$(date +%H%M%S)
```

No `--map` or `--pdb` is needed: the title image is matched by content, and `victory.exe` gets its
PDB from beside it. `--frame-fn auto` puts the frame mark on `winevulkan.dll!vkQueuePresentKHR`.
To mark VIctory's own present instead, use `--frame-fn 'victory.exe!<pdb name substring>'`; an
ambiguous substring lists its matches. Keep `--hz` at 250 or below: with ~190 threads, more
costs perf ring bandwidth and drops samples.

### 11.9 Requirements map (VIctory `docs/timing-findings-ports.md` §4)

| req | status |
|---|---|
| R1 frame decomposition, bands, wait chain from the present | frame bands, slow-vs-median composition, worst frames, per-thread ms/frame, chains: **done**. Title/gate/emulator/card split per frame: needs VIctory's own markers (a second `--frame-fn`-style mark set is the hook) |
| R2 rate view, linear fits, PMC per draw | not here (needs draw counts from VIctory); `--event instructions/cycles` gives PMC-weighted stacks |
| R3 off-CPU through Wine | futex / ntsync / wineserver (by NT call) / GPU ioctl / runnable-but-not-running / effective nice + affinity: **done**. mmap_lock, faults, DRM/TTM: need kernel access |
| R4 lock profiler | wait ms per object, waiters, holder + what it did, sites: **done** for ntsync mutexes, partial (no owner) for futex/SRW. takes / hold times: not done |
| R5-R7 card, shaders, memory traffic | out of scope for a CPU sampler |
| R8 hitch forensics | hitches over 2x median, worst frames with busier-than-usual threads and stacks, slow-frame signature: **done**. Correlation scores for periodic events: not done |
| R9 title-side visibility | title thread roles via names + title RVAs/names (content auto-match): **done**. `yield`/`sleep` waits are labeled (spin detection by count: not done) |
| R10 run hygiene | Wine build, cmdline switches, image sizes, CPU hogs, swap and memory pressure, percentiles only, no thread suspension: **done**. Refuse-to-compare: `diff --gate` refuses runs on different Wine builds (exit 2), and a noise-checked section (Welch z over time blocks) separates real changes from noise: **done** |
| R11 export + comparison | Perfetto/Chrome `trace.json`, folded stacks, `profile diff`, one-page summary: **done** |
