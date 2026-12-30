# Profilers and debuggers for Windows games under Wine/Proton: the landscape, and what ReverseMe should do next

This note surveys tools that find performance and stability bugs in a Windows x64 program, with the
emphasis on a program running under Wine/Proton on Linux. It then ranks improvements for ReverseMe
against one concrete case: **GTA VI under VIctory**. That case has five problems:

- a CPU-bound D3D12/Vulkan submit thread;
- lock waits across ~190 threads;
- mimalloc heap corruption;
- GPU faults (device lost);
- stale textures.

The research was done 2026-12-08. Section 6 lists what was built that day.

Sources are linked inline. Claims a source did not let us check are marked *unverified*.

## 1. Summary

- **Nobody else symbolizes a PE under Wine in a Linux profiler.**
  - Distro `perf` lost PE symbol reading when libbfd became opt-in (`BUILD_NONDISTRO=1`, a GPLv3 conflict)
    ([commit](https://github.molgen.mpg.de/mariux64/linux/commit/dd317df072071903031ab5f91b4823858445c4a0),
    [removal series](https://patchew.org/linux/20250122174308.350350-1-irogers@google.com/20250122174308.350350-14-irogers@google.com)).
    The 2020 attempt to read PE symbols in perf was redirected to Wine
    ([LKML](https://lkml.iu.edu/hypermail/linux/kernel/2006.0/00617.html),
    [wine-devel](https://list.winehq.org/archives/list/wine-devel@list.winehq.org/message/VK4GJ6VOW2B6XX4ERCXPCPU3E7JSTCXS)).
  - samply lists Wine support as "groundwork, in progress" ([releases](https://github.com/mstange/samply/releases)).
  - Google's Orbit had "Wine/Proton mixed-callstack profiling" and PDB parsing, but was archived on 2025-01-31
    ([README](https://github.com/google/orbit)).
  - ReverseMe's `.pdata` unwinder plus its name store and PDB reader is the only maintained tool in this space.
- **Waker stacks are where the best tools differ.**
  - Superluminal draws an arrow from the thread that unblocked a waiter to the waiter. The arrow's length is the
    scheduler delay, and clicking it shows both stacks ([docs](https://superluminal.eu/docs/documentation.html)).
  - WPA has ReadyThread / ReadyThreadStack columns
    ([MS](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/optimizing-performance-and-responsiveness-exercise-3)).
  - BCC's `offwaketime` stacks the waker on top of the blocked thread
    ([Gregg](https://www.brendangregg.com/blog/2016-02-01/linux-wakeup-offwake-profiling.html)).
  - Under Wine, all of these show futex/ntsync/wineserver frames, not the PE code that woke the waiter.
- **No profile-diff tool tests significance.** Differential flame graphs (Gregg, Pyroscope/Grafana, Sentry) and
  `pprof -diff_base` subtract shares, with no confidence interval
  ([Gregg](https://www.brendangregg.com/blog/2014-11-09/differential-flame-graphs.html),
  [Grafana](https://grafana.com/docs/learning-paths/drilldown-profiles/diff-flame-graphs/),
  [pprof](https://chromium.googlesource.com/external/github.com/google/pprof/+/fdd30d91106a19b1da33849fffab5ceb74993799/doc/)).
  One guide warns that a colourful diff graph is "supporting evidence, not proof"
  ([OneUptime](https://oneuptime.com/blog/post/2026-11-15-how-to-compare-production-and-staging-go-profiles-for-regressions/view)).
- **Emulator projects regression-test with recorded corpora.**
  - Dolphin's FIFO player records N frames of GPU commands, and fifo.ci replays them on every build. The project
    calls it its "primary way of checking graphical issues and regressions"
    ([wiki](https://github-wiki-see.page/m/dolphin-emu/dolphin/wiki/FIFO-Player-Overview), [bug 8652](https://bugs.dolphin-emu.org/issues/8652)).
  - PCSX2's GS dump runner reports only the frames that differ
    ([docs](https://pcsx2-net-www.pages.dev/docs/advanced/gsdumprunner)).
  - Xenia records GPU traces for its trace viewer ([mirror](https://mintlify.wiki/emoose/xenia/gpu/trace-viewer), *partly unverified*).
  - The CPU-side analogue for ReverseMe is a corpus of crash dumps and profiles, re-analyzed on every build.
- **llvm-symbolizer is not ground truth for PDB line numbers.** ReverseMe's new PDB symbolizer was checked against
  `llvm-symbolizer --inlines` on 1500 random addresses of victory.exe. Function names agree on 99.3–99.7%.
  Where line numbers differ, the cases checked against the source were wrong in llvm (§5).

## 2. Comparison

| tool | PE/PDB under Wine | off-CPU / waits | locks | frames | GPU | overhead / attach | notes |
|---|---|---|---|---|---|---|---|
| **ReverseMe `profile`** | **yes**: `.pdata` unwind, name store, GUID-checked PDB, content auto-match | yes: futex / ntsync (+ owner) / wineserver by NT call / GPU ioctl | ntsync mutex owner + waiters; futex/SRW owner inferred | `--frame-fn` HW breakpoint marks, bands, worst frames | GPU ioctl waits only | perf engine never stops a thread; attaches to a running game | §11 of PROFILE.md |
| Linux `perf` | no: `[unknown]` for PE code on distro builds ([libbfd opt-in](https://github.molgen.mpg.de/mariux64/linux/commit/dd317df072071903031ab5f91b4823858445c4a0)) | `--off-cpu` (BPF, root, 500 ms default threshold); `perf lock contention -b` groups by owner ([man](https://man7.org/linux/man-pages/man1/perf-lock.1.html)) | kernel / futex level | no | tracepoints | low; root for BPF | the Linux baseline |
| samply | Wine: "in progress" ([releases](https://github.com/mstange/samply/releases)) | imports simpleperf off-CPU | no | markers from files | no | low | praised: one command, Firefox Profiler UI; comparison view in development ([bug](https://bugzilla.mozilla.org/show_bug.cgi?id=2047692)) |
| Hotspot (KDAB) | no (uses perf) | on + off-CPU in one view via `sched_switch` ([v1.2](https://github.com/KDAB/hotspot/releases/tag/v1.2.0)) | via off-CPU | no | no | perf's | praised for lock contention and sync I/O views |
| magic-trace (Intel PT) | no (ELF symbols) | n/a | n/a | "last 10 ms before a trigger" | no | 2–10%; Skylake+; no VMs ([README](https://raw.githubusercontent.com/janestreet/magic-trace/master/README.md)) | every call at ~40 ns resolution ([blog](https://blog.janestreet.com/magic-trace/)) |
| Orbit (Google) | yes, but **archived 2025** ([README](https://github.com/google/orbit)) | yes | — | — | AMD driver tracepoints, Vulkan cmd buffers | dynamic instrumentation | closest prior art, now unmaintained |
| Tracy | needs source instrumentation; client detects Wine ([NEWS](https://gitmirror.hak8or.com/general/tracy/src/branch/master/NEWS)) | context switches via ETW on Windows; under Wine *unverified* | `LockableBase` wrapper, so source changes ([TracyLock](https://rust-digger.code-maven.com/src/tracy-client-sys-0.24.2/tracy/client/TracyLock.hpp)) | yes | GPU zones | low | ETW ReadyThread events get dropped ([PR 1021](https://github.com/wolfpld/tracy/pull/1021)) |
| Superluminal | Windows / consoles only | **waker arrows with both stacks** | from waits | yes | — | 8 kHz sampling | no Linux target; no session comparison documented ([docs](https://superluminal.eu/docs/documentation.html)) |
| WPA / ETW | Windows only | ReadyThread, wait analysis | via wait stacks | via markers | GPUView | — | adds overlapping wait/ready times naively ([comment](https://techcommunity.microsoft.com/blog/askperf/understanding-lock-contention-in-windows-performance-analyzer-wpa/3507387/replies/3575164)) |
| BCC offcputime / offwaketime | Linux stacks only (futex frames for Wine) | **waker + wakee stacks** | futex | no | no | BPF, root | chain graphs never left the prototype ([Gregg](https://www.brendangregg.com/blog/2016-02-05/ebpf-chaingraph-prototype.html)) |
| GPUVis + trace-cmd | n/a | `sched_switch` | — | vblank / present | amdgpu cs_ioctl, sched job, VM flush ([gamescope wiki](https://github.com/Plagman/gamescope/wiki/Tracing)) | root | SteamOS `gpu-trace` ([repo](https://github.com/TTimo/gpu-trace)) |
| MangoHud / PresentMon | n/a | PresentMon: CPUWait / GPUWait split | no | frame times, percentiles | GPUBusy | low | PresentMon 2.1 "animation error" ([releases](https://github.com/GameTechDev/PresentMon/releases)); MangoHud logs + `mangoplot` |
| DXVK / VKD3D-Proton | n/a | — | — | HUD frame times; `cs` worker stats | breadcrumbs (`VKD3D_CONFIG=breadcrumbs`), descriptor QA ([README](https://github.com/HansKristian-Work/vkd3d-proton)) | trace builds | SF6 hang found with breadcrumbs → UMR wave dumps ([themaister](https://themaister.net/blog/2023/08/)) |
| x64dbg / Cheat Engine | CE crashes on attach under Wine at times ([forum](https://forum.winehq.org/viewtopic.php?p=130941)) | — | — | — | — | stops threads | "find out what writes to this address" ([CE](https://book.hacktricks.xyz/reversing/reversing-tools-basic-methods/cheat-engine)); x64dbg conditional trace ([docs](https://help.x64dbg.com/en/latest/introduction/ConditionalTracing.html)) |
| Frida Stalker | *unverified* under Wine | — | — | — | — | ~6 s per million calls in Frida's example ([12.7](https://www.frida.re/news/2019/09/18/frida-12-7-released/)) | coverage writable as drcov for Lighthouse ([stalker-coverage](https://github.com/WorksButNotTested/stalker-coverage)) |
| rr / Windows TTD | rr under Wine only with a patch and conditions ([wine-gitlab](https://list.winehq.org/hyperkitty/list/wine-gitlab@list.winehq.org/message/G7UARQUWG2XA3T52IJU62U6PWY6ZPPVT)); TTD Windows only | — | — | — | — | heavy | TTD `Memory(lo,hi,"w")` lists every write with thread + IP ([docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/time-travel-debugging-memory-objects)) |
| PageHeap / ASan / mimalloc debug | PageHeap does not cover mimalloc; ASan runtime has failed under Wine ([bug](https://list.winehq.org/mailman3/hyperkitty/list/wine-bugs@winehq.org/thread/336LDFFPUOQTPYWW6STBJQPPVVMG3Q7M), *current status unverified*) | — | — | — | — | page-per-allocation memory cost | mimalloc secure mode guard pages, debug double-free detection, `MI_GUARDED` sampled guard pages ([security](https://microsoft.github.io/mimalloc/security.html), [modes](https://microsoft.github.io/mimalloc/modes.html)) |
| rust-minidump / Breakpad / Sentry | Breakpad `.sym` files, not raw PDB ([docs](https://docs.rs/crate/minidump-stackwalk/0.10.1)) | — | — | — | — | — | Crashpad on Proton wrote 500 MB dumps because Wine's TEB stack bounds are huge ([Sentry](https://blog.sentry.io/not-so-mini-dumps-how-we-found-missing-crashes-on-steamos)) |
| llvm-symbolizer | PDB natively on Linux since 2020 ([D84286](https://reviews.llvm.org/D84286)) | — | — | — | — | — | the user's workaround before 2026-12-08; line numbers wrong in places (§5) |

## 3. What users found, and the workflows that worked

- **Hardware debug registers to find a corrupter.** In a Proton game crash, CodeWeavers used x86 debug registers
  to find the code writing a bad value; winedbg had only shown where the crash happened
  ([blog](https://codeweavers.com/blog/aeikum/2022/6/3/debugging-wine-with-x86-hardware-debug-registers); the page
  blocked automated fetching, so this is from the search summary). This is the heap-corruption workflow for VIctory:
  the fault in `mi_page_thread_collect_to_local` is where a corrupted free list was *read*, not where it was written.
- **Breadcrumbs, then narrower and narrower GPU tools.** The Street Fighter 6 GPU hang:
  1. VKD3D breadcrumbs plus `RADV_DEBUG=syncshaders` located the failing command.
  2. Replacing shaders narrowed it further.
  3. UMR wave dumps found a root table the game never set.
  4. The PM4 trace of `vkCmdPushConstants` proved it on the CPU side.

  The author's complaints: NVIDIA checkpoints are too coarse, UMR is AMD-only, pressure-vessel gets in the way, and
  the game ran at under half speed ([themaister](https://themaister.net/blog/2023/08/)).
- **Record once, replay forever.** Dolphin bug reports ask for a three-frame FIFO log
  ([bug 12228](https://bugs.dolphin-emu.org/issues/12228)), and fifo.ci replays the stored corpus on every build.
  PCSX2's GS runner outputs only the frames that differ.
- **Differential checking found the stackwalker's bugs.** Mozilla rewrote Breakpad's stackwalker in Rust because the
  old one invented frames. A differential tool (socc-pair) compared the two outputs on real crashes
  ([Mozilla Hacks](https://hacks.mozilla.org/2022/06/everything-is-broken-shipping-rust-minidump-at-mozilla/)).
  `tests/symdiff.py` does the same for ReverseMe's PDB reader against llvm-symbolizer.
- **Sync backend changes what a wait looks like.** NTSYNC gives roughly the same frame rate as fsync; its real gain is
  correct `PulseEvent` / wait-all semantics ([CachyOS](https://discuss.cachyos.org/t/proton-cachyos-ntsync-and-fsync-comparison-update/7932)).
  A rebased NTSync caused a large performance regression ([bug 59027](https://list.winehq.org/archives/list/wine-bugs@list.winehq.org/thread/3SPFLSRTLQD7HTUU7OOTHOE3MAXZL5W6)).
- **Missing symbols are the usual failure.** Sentry notes that Wine module frames symbolize only with the exact
  matching Proton build files ([Sentry](https://blog.sentry.io/not-so-mini-dumps-how-we-found-missing-crashes-on-steamos)).
  VIctory hit the same thing with its own exe. `title-crash-1837.dmp` ran build `6B18A5D6`, and an 18:55 rebuild
  replaced `victory.{exe,pdb}` 18 minutes later. No tool can name those frames now, llvm-symbolizer included, and
  using the new PDB for them would produce wrong names (§6.1).

## 4. Ranked improvements for ReverseMe

Columns:
- **Value**: how much it helps the VIctory/GTA VI case (★★★ = changes the outcome of a hunt).
- **Effort**: S = under a day, M = a few days, L = a week or more.

| # | improvement | problem it solves | evidence | effort | value | status |
|---|---|---|---|---|---|---|
| 1 | **PDB symbolization with inline frames + file:line in `crash`**, plus a `symbolize` verb (addr2line for PE) | `reverseme crash` printed `victory.exe+0xC79FF7`, and llvm-symbolizer was the workaround. Rust release code is mostly inlined, so naming only the outer function hides the allocator / iterator / drop_glue frames where the fault is | the user's report; [D84286](https://reviews.llvm.org/D84286) | M | ★★★ (every crash, every log) | **done 2026-12-08** |
| 2 | **Symbol store** (`symstore add`, symsrv layout; `crash` / `symbolize` / `profile` look there automatically) | a rebuild overwrites `victory.{exe,pdb}`, after which dumps of the old build cannot be unwound or named (title-crash-1837) | [Sentry: exact build files needed](https://blog.sentry.io/not-so-mini-dumps-how-we-found-missing-crashes-on-steamos); Microsoft symsrv layout | S | ★★★ (stops losing crashes) | **done** (a hook in VIctory's build script is still to add) |
| 3 | **Noise-aware `profile diff` + `--gate`** (Welch z over time blocks, exit 1 on a significant regression; refuses different Wine builds) | A/B of two builds or two settings. A plain diff reports noise as change, and no surveyed tool tests significance | [Gregg](https://www.brendangregg.com/blog/2014-11-09/differential-flame-graphs.html), [Grafana](https://grafana.com/docs/learning-paths/drilldown-profiles/diff-flame-graphs/), [pprof](https://chromium.googlesource.com/external/github.com/google/pprof/+/fdd30d91106a19b1da33849fffab5ceb74993799/doc/) | S | ★★ (submit-thread tuning, regression CI) | **done** |
| 4 | **Who-wrote-this-address in the perf engine**: `perf_event_open` `HW_BREAKPOINT_W` on up to 4 addresses (the mechanism `--frame-fn` already uses), each hit logged with the PE stack and the new value, **without stopping the thread** | heap corruption (who wrote over a freed mimalloc block / free-list link); stale textures (who last wrote a descriptor or residency flag). `bp ... write` exists but stops the thread, which is too slow on a hot path | [CodeWeavers](https://codeweavers.com/blog/aeikum/2022/6/3/debugging-wine-with-x86-hardware-debug-registers), [TTD Memory](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/time-travel-debugging-memory-objects), [CE](https://book.hacktricks.xyz/reversing/reversing-tools-basic-methods/cheat-engine) | S–M | ★★★ | next |
| 5 | **Allocator-aware crash triage**: when the fault chain is in `mi_*` / `RtlpHeap*` / `free`, say "heap corruption: the writer is elsewhere"; list every thread inside the allocator at the time; decode the mimalloc page/segment around the fault address from dump memory (free list, `xthread_free`, block size); print the watchpoint command for #4 | `mi_page_thread_collect_to_local` faults are reads of a list another thread corrupted, and the crash frame is never the bug | [mimalloc security/modes](https://microsoft.github.io/mimalloc/security.html), [PageHeap](https://learn.microsoft.com/en-au/windows-hardware/drivers/debugger/example-12---using-page-heap-verification-to-find-a-bug) | M (layouts differ by mimalloc version: read them from the PDB's types) | ★★★ | next |
| 6 | **Waker stacks**: pair each wait with the PE stack of the thread that woke it (Superluminal arrows) — `sched_waking` when tracefs is readable, else the existing inference | lock waits on the submit path: who held the queue lock, and what was it doing | [Superluminal](https://superluminal.eu/docs/documentation.html), [offwaketime](https://www.brendangregg.com/blog/2016-02-01/linux-wakeup-offwake-profiling.html), [WPA ReadyThread](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/optimizing-performance-and-responsiveness-exercise-3) | M (root / tracefs; PROFILE.md §11.7) | ★★ | open |
| 7 | **Inline-aware profile labels**: attribute samples to the innermost *inlined* function (the PDB inline sites from #1) as well as to the real function | a CPU-bound Rust submit thread spends its time in inlined iterator / hashing / BTree code that is invisible at function granularity | the 4-deep inline chains measured on victory.exe (§5) | S–M | ★★ | next |
| 8 | **Crash signature + corpus re-analysis**: a stable signature (top N named frames minus allocator / std / drop_glue noise), `crash --signature`, and grouping of a dump folder by signature | dozens of dumps per day across worktrees (`~/.cache/victory-where`); which crashes are the same bug, and is a crash new in this build | fifo.ci / GS runner corpus model ([Dolphin](https://bugs.dolphin-emu.org/issues/8652), [PCSX2](https://pcsx2-net-www.pages.dev/docs/advanced/gsdumprunner)); Socorro-style signatures | S | ★★ | open |
| 9 | **GPU fault correlation in `crash`**: read VKD3D breadcrumb logs, `VK_EXT_device_fault` output and Aftermath dumps beside a dump, and show the last completed / first incomplete command next to the CPU stacks | device-lost crashes; the user already writes `crash-0405-breadcrumbs.txt` | [VKD3D README](https://github.com/HansKristian-Work/vkd3d-proton), [device_fault](https://docs.vulkan.org/features/latest/features/proposals/VK_EXT_device_fault.html), [Aftermath](https://docs.nvidia.com/nsight-aftermath/SDK/index.html) | M | ★★ | open |
| 10 | **Sync backend and esync/fsync/ntsync label** in run hygiene (`build: sync ntsync`), and refuse comparisons across backends | a wait profile under fsync and one under ntsync are not comparable | [CachyOS](https://discuss.cachyos.org/t/proton-cachyos-ntsync-and-fsync-comparison-update/7932), [bug 59027](https://list.winehq.org/archives/list/wine-bugs@list.winehq.org/thread/3SPFLSRTLQD7HTUU7OOTHOE3MAXZL5W6) | S | ★ | open |
| 11 | **"Last N ms before a hitch" ring buffer**: keep a high-rate sample ring and flush it when a frame exceeds k×median | hitch forensics with full resolution only around the hitch | [magic-trace](https://blog.janestreet.com/magic-trace/) | M | ★★ | open |
| 12 | **perf-map / Breakpad `.sym` export** from the name store + PDB | lets perf / Hotspot / samply / rust-minidump / Sentry users see ReverseMe's names | [samply](https://github.com/mstange/samply/releases), [minidump-stackwalk](https://docs.rs/crate/minidump-stackwalk/0.10.1) | S | ★ | open |
| 13 | **Coverage A−B** (drcov output, set operations): what ran only in the bad frame or the bad build | narrows "what changed" for stale textures | [Lighthouse](https://github.com/lucasg/lighthouse) | M | ★ | open |
| 14 | **Submit-stream record/replay** (Dolphin FIFO-style) | stale textures and GPU faults as replayable artifacts | [Dolphin](https://github-wiki-see.page/m/dolphin-emu/dolphin/wiki/FIFO-Player-Overview), [Xenia](https://mintlify.wiki/emoose/xenia/gpu/trace-viewer) | L | ★★ | belongs in VIctory itself (it owns the submit layer); ReverseMe can provide the CPU-side capture of its calls |

### Debugging-efficiency ideas beyond profiling

- **Heap corruption.** #4 and #5 are the pair. A workflow:
  1. `crash` names `mi_page_thread_collect_to_local`, says the writer is elsewhere, and prints the page and the bad
     list link.
  2. `profile --watch <link address>:8` (perf breakpoint, no thread stop) logs every writer's PE stack and value.
  3. The first writer that is not mimalloc is the bug.

  Also: mimalloc `MI_GUARDED` builds plus `MIMALLOC_GUARDED_MIN/MAX` to put guard pages behind a sample of block
  sizes, and `MIMALLOC_SHOW_ERRORS=1` ([env](https://microsoft.github.io/mimalloc/environment.html)).
- **Crash triage.** Done today:
  - minidump + matching PDB symbolization with inline frames;
  - a symbol store so old builds stay resolvable;
  - a PDB-validated stack scan when the module bytes are missing.

  Next: signatures (#8) and GPU breadcrumbs (#9). Wine-written dumps carry no CodeView records (checked on
  title-crash-1837: every `CvRecord` is empty), so matching depends on TimeDateStamp + SizeOfImage, which makes #2
  essential.
- **Write-watch / who-wrote-this.** #4. TTD's write query is the gold standard
  ([docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/time-travel-debugging-memory-objects)).
  Under Wine the practical version is debug registers: four slots, so pick the address from the crash (#5) or from a
  stale texture's descriptor.
- **Automated A/B regression detection.**
  - `profile diff --gate` (#3) is the CPU-side gate.
  - Corpus re-analysis (#8) is the crash-side one.
  - Together they are the fifo.ci model for a CPU-bound port: store captures and dumps per build, re-run the
    analysis, and report only what changed beyond noise.

## 5. The PDB reader against llvm-symbolizer (`tests/symdiff.py`)

1500 random `.text` addresses of victory.exe (86 MB PDB, Rust + mimalloc C), seed 7:

- **Names (whole inline chain): 99.7% identical.** Every name difference fell into one of three cases:
  - Identical-code folding: several procedures at one address, and either name is right.
  - Vtable shims (`FnOnce::call_once` around `Once::call_once_force::closure$0`). llvm drops two inline frames that
    the PDB records. One example: `Option::take` really is inlined into `call_once_force::closure$0`, not into the
    shim.
  - Addresses past a procedure's recorded end. llvm attributes those to the nearest public; ReverseMe prints `??`.
- **Line numbers: 93% identical.** Two differences were checked against the source, and llvm was wrong both times:
  - `0x9E0154`, outer frame `Ctx::site`. ReverseMe says `own_bits.rs:810`, which is
    `for (&v, &m) in &st.masks` (the inlined `HashMap::into_iter` / `iter`). llvm says `:485`, which is
    `join.ok_or(...)`.
  - `0x1FBC61`, `Atomic::store` inlined from `RAW_DX.store(0, ...)` on an integer atomic. ReverseMe says
    `atomic.rs:2884`, the integer `store`. llvm says `:761`, inside `AtomicBool::store`.

  The line-table entries that decided this are in the C13 `DEBUG_S_LINES` block of the module: `0x9E00F5 → 810`
  through `0x9E016D`. Several of llvm's remaining line differences are line `0` (no line) where the table has a
  line.

The test gates only on names (more than 2% different fails), and reports line differences without gating.

## 6. Implemented 2026-12-08

### 6.1 `crash`: PDB names, inline frames, file:line

```
$ reverseme crash title-like.dmp
In:      victory.exe+0xD4A9F0   mi_page_thread_collect_to_local
...
Call stack (2 frame(s), x64 unwind from .pdata):
  00  victory.exe+0xD4A9F0  mi_page_thread_collect_to_local  page.c:143
  01  victory.exe+0x405C47  core::ptr::drop_glue  mod.rs:823   (inlined)
                            core::ptr::drop_glue  mod.rs:823   (inlined)
                            core::ptr::drop_glue  mod.rs:823   (inlined)
                            core::ptr::drop_glue  mod.rs:823   (inlined)
                            victory_gpu::draw::State::dispatch+0x57  draw.rs:5897
  unwind data: victory.exe: .pdata from disk: .../release/victory.exe
  symbols: victory.exe: .../release/victory.pdb (GUID matched)
```

How it works:
- **Which PDB is used.** A PDB is applied only when its GUID equals the module's RSDS record. That record is taken
  from the dump's CvRecord, else from the image header in dump memory, else from the module file verified by
  TimeDateStamp + SizeOfImage.
- **Where PDBs are looked for:** the RSDS path (Wine `Z:` paths mapped), beside the module, `--modules` folders, the
  dump's folder, `REVERSEME_PDB_PATH`, and the symbol store. `--pdb [MODULE=]FILE` is tried first, and is still
  GUID-checked.
- **Caller frames** are looked up at return address −1, so the call's own line and inline chain are reported.
- **Missing module bytes.** When the bytes are not available but a verified PDB is (a dump with a CodeView record
  and no exe), the stack scan accepts qwords that land inside a PDB function.
- **A build that is gone is named as such:**

```
$ reverseme crash ~/.cache/victory-where/title-crash-1837.dmp
  symbols: victory.exe: no CodeView record: .../victory.exe has TimeDateStamp 6B18B518/SizeOfImage 20EE000,
           dump recorded 6B18A5D6/20D7000 -- a different build, not us
  ** victory.exe: the build this dump ran (6B18A5D620D7000) is not on disk any more -- the file at its
     recorded path was rebuilt. No unwind data or symbols can be trusted for it. Keep every build:
       reverseme symstore add <exe>     (after each build; crash/profile find it by TimeDateStamp+SizeOfImage)
```

That dump can no longer be named: build `6B18A5D6` exists nowhere on disk (all VIctory worktrees checked). The
names the user got earlier came from llvm-symbolizer while the PDB still matched. Applying today's PDB would print
`Vec::retain<...descriptor::host::Due...>` for that RVA, which is wrong. The same names are proven on today's build
by `tests/crash.sh` §6 (a synthetic dump faulting in `mi_page_thread_collect_to_local` and returning into
`State::dispatch`).

### 6.2 `symbolize`: addr2line for PE + PDB

```
$ reverseme symbolize victory.exe 0x9E0154
victory.exe+0x9E0154
  std::collections::hash::map::HashMap::iter  map.rs:677   (inlined)
  std::collections::hash::map::impl$33::into_iter  map.rs:2055   (inlined)
  victory_shader::emit::own_bits::Ctx::site+0x43D4  own_bits.rs:810
$ reverseme symbolize victory.exe --find State::dispatch
victory.exe+0x405BF0  len 0x9DC  victory_gpu::draw::State::dispatch
$ grep victory.exe+ run.log | reverseme symbolize victory.exe      # annotates every token in place
```

Code: `src/pdb/PdbSym.h`, `src/SymbolizeVerb.h`.

### 6.3 `symstore`

```
$ reverseme symstore add target/x86_64-pc-windows-msvc/release/victory.exe
// store ~/.cache/reverseme/symstore
  victory.exe  6B18B51820EE000  stored (reflink)
  victory.pdb  <GUID><AGE>  stored (reflink)
$ reverseme symstore list victory ; reverseme symstore prune --keep 20
```

- Layout is the Microsoft symsrv one, so WinDbg / symchk / Sentry can read the same tree.
- On btrfs the copies are reflinks: they cost nothing until the build directory is rewritten.
- `crash`, `symbolize` and `profile`'s PDB auto-find all consult the store.
- Code: `src/SymStore.h`.
- Still to do: call `symstore add` from VIctory's build script (`make win-rust`), so every build that can produce a
  dump is kept.

### 6.4 `profile diff --gate`

```
$ reverseme profile diff A1,A2 B1,B2 --gate [--min-delta 1.0] [--z 3]
...
NOISE-CHECKED CHANGES  (Welch z over 20+20 time blocks of 0.50/0.50 s; shown: |delta| >= 1.0 core%; * = |z| >= 3.0)
  *   +6.2 core% +-1.1   z= +11.0  (  31.0 ->   37.2)  site         victory.exe!victory_gpu::draw::State::dispatch
      +1.4 core% +-2.9   z=  +0.9  (   4.1 ->    5.5)  wait         ntsync ntsync:mutex#41
FRAME TIME  * mean 16.90 -> 17.60 ms (+0.70, +-0.21, z=+6.5)  p50 ...
GATE: 2 significant regressions (on-CPU sites / thread groups grew, or frame time)
```
(an illustration of the format, not a real run)

- Each capture's window is cut into 6–30 blocks (about 0.5 s each). Each key's share is measured per block, and a
  change counts when |delta| ≥ `--min-delta` **and** |Welch z| ≥ `--z`.
- Frame time is tested on the per-frame ms.
- Waits that grew are reported but not gated, since more waiting is not always worse.
- Exit codes: 1 = a regression, 2 = not comparable (different Wine builds; `--allow-env-diff` overrides).
- Self-tests:
  - A steady +50 core% is caught, and the reverse direction is not a regression.
  - The same extra time packed into one block (a burst) is not called significant.
  - Different Wine builds are refused.
- `A` and `B` may be comma-separated lists of runs. Each side's error is then the larger of the within-run error
  (time blocks) and the between-run error (the spread of the run means).
- A thread group present on only one side, and the group whose delta mirrors it, is a renamed thread. It is tagged
  and not gated.
- The plain `diff` sections are unchanged; the noise-checked section is appended to every `diff`.

**Checked on real captures** (five 5–6 s perf captures of `tests/live_target/waits.c`, identical settings, so
every comparison is A/A):
- One run per side: false positives. The waiter threads ran at 4.2 vs 8.1 core% across the whole window of two
  identical runs (z = 17). That is a real run-to-run difference, which within-run blocks cannot see. The output
  says so whenever a side has one run.
- Two runs per side (`w3,w4` vs `w4,w5`, `w2,w3` vs `w4,w5`) and `w3,w4` vs `w5`: **0 regressions**, frame-time
  z ≈ 0.

So for a decision, capture 2–3 runs per side.

### Tests

- `tests/crash.sh`, 32 checks:
  - a fixture PE + PDB built with clang `-gcodeview` and lld-link;
  - synthetic minidumps from `tests/mkdump.py`;
  - a sibling-build PDB is refused;
  - the rebuilt-exe + symbol-store recovery;
  - an exe-less dump with a CodeView record;
  - VIctory's real victory.pdb when present;
  - `symdiff.py` on 600 addresses.
- `reverseme profile --selftest`: the gate checks.
