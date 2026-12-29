# Performance notes

Dated sections, newest first. Every change listed here is output-identical: the proof for each is in
"Output identity". Measurements are wall seconds (cpu seconds where it matters) on a 32-thread Linux box
with other work running (load average ~16), `haloreach.dll` (33,550 functions) and `reach_tag_test.exe`
(102,251 functions). "Cold" = an empty cache directory (what the first run after an upgrade sees: every
cache file is keyed by the executable's mtime and size, see "Not changed").

## 2026-10-20 -- first pass over the common commands

### Where the time went

| symptom | cause | fix |
|---|---|---|
| `func` first run 3.3 s (the index is ~1 s) | the whole-module inline scan (2.3 M instructions decoded, 25 k templates matched, one thread) runs inside the first `func` and is persisted only as the filtered `.dcinl` | scan runs on a few threads; the full result is persisted (`<sha16>.i<opts>.dcisc`) and shared by `func`, `inlines`, `db --inlines` |
| `inlines` 3.3 s every run | the verb never read a cache | same `.dcisc` |
| `devirt` warm: 1.5 s wall, 31 s cpu | the rows of the sweep were never cached; a "warm" run re-analysed 33 k functions | rows persisted (`<sha16>.dcvrows`), keyed by binary, tool build, mode, facts, function list, `REVERSEME_DC_*` / `DEVIRT_*` / `SEM_*` / `TYPES_*` env; bypassed when a name hook is installed |
| `devirt` cold 116 s | (a) the callee-summary warm-up is serial: 25 s, repeated for each of the 3 sweeps (the summaries depend on the facts) = 75 s; (b) `Sweep` read its workers' pipes one after the other, so every worker stalled on a full pipe and the sweep ran at one worker's speed (14 s instead of 1.5 s); (c) `MinFrame` (Devirt.cpp) walks a phi web with no memo: one function took 9-14 s per sweep | (a) level-parallel warm-up, below; (b) `poll()` over all pipes; (c) memo that reproduces the plain walk exactly |
| `decompile-all` cold: 23 of 27 s is the warm phase | one worker settles every summary | the same level-parallel warm-up, then the old one-worker pass mops up what the plan missed (crash isolation kept) |
| `compare --corpus` cold 32 s, first `func` of a big closure 36 s | the same serial summary settle | level-parallel warm-up when the list has >= 24 functions (`compare`) / the closure has >= 1500 unsettled summaries (`func`) |
| 0.1-0.2 s on every command | the 60 MB binary is SHA-256'd (several times per run) to name the cache files | digest memo keyed by path + size + mtime + ctime + inode (`<cache>/shamemo.tsv`; ctime cannot be set, so an edited file never matches) |
| `sdk` 4-12 s on `reach_tag_test.exe` (90 % of it `std::regex`) | every string and function name is regex-searched against every marker of 19 profiles | each marker carries a literal its matches must contain (`sdk/Prefilter.h`); the regex runs only where the literal occurs |

### The level-parallel summary warm-up (`dc/WarmPlan.cpp`, `Decompiler::warmSummaries`)

A summary needs its callees' summaries first. Serially that is a depth-first walk (25 s on haloreach, 150 s+
on reach_tag_test). Handing functions to several processes in address order does not help: each process
re-derives most of the call graph below its functions (measured: 4.5x the cpu for 1.6x less wall).

The plan decodes the direct calls and tail jumps (including conditional jumps out of the function) of
everything reachable from the requested functions (breadth first, in parallel), condenses the graph into
strongly connected components and assigns levels (0 = calls nothing outside itself). All components of a level
are independent: wide levels run in forked workers pulling tasks, heaviest first, from a shared counter, and
send back the summaries they settled over a pipe; narrow levels are batched and run together (in the parent,
or, for `decompile-all`, in one isolated worker). The order only decides *who* settles a summary; the
summary of a recursive cycle depends only on the cycle (Dc.cpp), so the result is the same one a cold serial
run reaches. A call the scan did not see is still settled on demand, as before.

Limits: the critical path is the longest dependency chain. `reach_tag_test.exe` has one cycle of 1,725
functions that settles in 3,741 analyses (13 s, serial by construction); `haloreach.dll`'s longest chain is
~4 s. The cpu cost of a cold run is unchanged (the work is the same), the wall clock is not.

### Before / after

`haloreach.dll`:

| command | before | after |
|---|---|---|
| `func` (cold, no index) | 3.29 s / 3.9 cpu / 556 MB | 1.26 s / 4.4 cpu / 603 MB |
| `func` (warm) | 0.21-0.28 s | 0.15 s |
| `callers` (cold: index build) | 0.51 s / 4.6 cpu | 0.42 s / 4.5 cpu |
| `callers` (warm) | 0.18 s | 0.10 s |
| `explain` (warm) | 0.35-0.38 s | 0.28 s |
| `sql "select count(*) ..."` warm / cold (db build) | 0.10 s / 0.79 s | 0.02 s / 0.67 s |
| `sdk auto` / `db --sdk auto` | 0.72 s / 0.81 s (1.7 cpu) | 0.54 s / 0.58 s (0.85 cpu) |
| `templates` | 0.31-0.37 s | 0.21 s |
| `inlines` | 3.2-3.4 s, every run, 549 MB | cold 1.26 s (592 MB), warm 0.14 s |
| `devirt --summary` cold | 116 s / 212 cpu | 26.6 s / 182 cpu |
| `devirt --summary` warm | 1.45-1.68 s / 31-33 cpu | 0.16 s / 0.15 cpu |
| `decompile-all` (all 33,550) cold | 39.6 s / 80 cpu | 16.9 s / 79 cpu |
| `decompile-all` warm | 7.6 s / 48 cpu | 8.2 s / 46 cpu (decompilation itself: unchanged) |
| `emit` of that tree | 9.7 s, then 6.4 s | 7.6 s, then 6.7 s |
| `strings`, `findstr`, `classes` | 0.05 / 0.20 / 0.04 s | 0.05 / 0.16 / 0.04 s |

`reach_tag_test.exe`:

| command | before | after |
|---|---|---|
| `devirt --summary` cold | 306 s / 389 cpu | 72-94 s / 422-477 cpu (run to run) |
| `devirt --summary` warm | 5.8 s / 106 cpu | 0.36 s / 0.34 cpu |
| `compare --corpus --no-fetch` cold / warm | 32.5 s / 3.0 s | 19.4 s / 2.8 s |
| `func` of a function with a 12 k-summary closure, cold | 35.9 s | 21.8 s (13 s of it the 1,725-function cycle) |
| `func`, warm (40 corpus functions, each its own process) | 0.65 s each | 0.35 s each |
| `sdk members havok --json` / `sdk auto` | 4.7 s, 33 cpu / 10.2 s, 37.5 cpu | 1.8 s, 3.7 cpu / 4.2 s, 6.3 cpu |
| `inlines` | 9.5 s every run | 0.32 s warm |

`halo3.dll`: `devirt` cold 93.6 s -> 28.6 s, warm 1.60 s -> 0.17 s; `decompile-all` cold 33.4 s -> 15.4 s;
`inlines` cold 2.72 s -> 0.86 s.

Test suite wall time (tests/*.sh, same machine): cli_regress 115 -> 87 s, sql 59 -> 40, mcp 71 -> 41,
sdk 244 -> 122, inlines 64 -> 17, templates 25 -> 27 (noise), whole gate list 599 -> 354 s.

### Peak memory

System `MemAvailable` low-water mark during the run (noisy: the machine is shared) and largest single
process (`ru_maxrss`):

| run | before | after |
|---|---|---|
| `devirt` cold, haloreach | +833 MB system (+1.4 GB swap), 168 MB largest | +392 MB (+0.6 GB swap), 158 MB |
| `decompile-all` cold, haloreach | +1183 MB (+2.6 GB swap) | +665 MB (+0.4 GB swap) |
| `inlines` cold, haloreach | +430-490 MB, 549 MB | +430-545 MB, 592 MB |
| `sdk auto`, reach_tag_test | +1449 MB | +799 MB |

Forked workers share the parent's pages copy-on-write; at most 12 are alive at once. The inline scan still
holds every decoded instruction (2.3 M x ~80 bytes) -- the largest remaining single allocation.

### Output identity

Before/after byte comparison against the pre-change binary (main at b895d4c, kept at
`~/.cache/reverseme-perf/base/reverseme`; the new binary ran from a cold cache, the old from a warm one):

- `func` on 36 haloreach functions and 40 reach_tag_test corpus functions, `callers`/`callees` x20, `explain` x15,
  `inlines` (`--all`, `--json`, one function), `devirt` (`--summary`, `--json` 2 MB, `--status unknown`),
  `sql` (3 queries), `sdk auto`/`templates`/`strings`/`findstr`/`classes`: identical.
- `sdk` on both binaries (`detect --json`, `members` x4, `auto`, `classes`, `names`, `residual --rvas`): identical;
  `REVERSEME_SDK_PREFILTER_CHECK=1` also ran every marker the prefilter skipped over every string and name of both
  binaries: the filter never rejected a match.
- `decompile-all` of all 33,550 haloreach functions (`fn/*.c`, `status.jsonl` apart from `ms`), then `emit` on the
  tree (every file it writes): identical. Same for `halo3.dll` `decompile-all`; `devirt --summary` identical on
  haloreach, halo3 and reach_tag_test (cold and warm); the facts file differs only in the tool-stamp header bytes.
- `compare reach_tag_test.exe --corpus --no-fetch`: identical output (composite 93.1 vs IDA, 91.1 vs Ghidra);
  `--semantic`: identical, MISMATCH 0.
- Gates after the final build: help_selfcheck, help_paths, cli_regress (78), sql (55), mcp, sdk (98), devirt (16),
  templates, inlines (16), rpc, etw, winapp all pass.

### Cache files

New: `<sha16>.i<hash>.dcisc` (version 1, tool-stamped), `<sha16>.dcvrows` (blob format 1, keyed), `shamemo.tsv`,
and `*.dcsum.lock` (the summary file is now written under `flock`, so concurrent workers merge instead of the last
writer replacing the others'). Existing formats are untouched; the new files carry the same header (binary
sha256, tool mtime + size) and are ignored on any mismatch. `.dcinl` is now derived from the `.dcisc`.

### Not changed, and why

- **Caches are invalidated by every rebuild** (tool mtime + size in every header, as before). A hash of the
  decompiler sources would let an upgrade that does not touch `src/dc` keep its summaries, but "does not touch" has
  to include everything the lifter reads (NativeAnalyze, Image, the type DB...); not worth the risk of a stale
  summary. The first-run cost is what the changes above cut instead.
- **The 1,725-function cycle** in reach_tag_test is settled by a chaotic fixpoint in address order; running it
  Jacobi-style across workers could reach a different fixpoint.
- **Decompiling itself** (47 cpu-s for all of haloreach): `Optimize` is 36 % of it, `lift` 16 %. No single hot spot.
- **Devirt's three warm-ups**: the summaries depend on the facts in force, so each facts round recomputes them.
- Windows: the level-parallel warm-up and the digest memo are POSIX-only (`fork`, `stat` ctime); the Windows build
  keeps the serial paths. Compile-checked with the clang-cl target (Dc, SumCache, Bridge, WarmPlan, Inline, Devirt,
  EmitDecompile, Cli); the link was not run here (no Windows capstone.lib).
