# Phase 2: make findings PERSIST and make queries ONE-SHOT

The P0/P1 work (in flight) makes individual questions answerable. This phase
attacks the two things that still make an investigation slow:

1. **Nothing we learn is ever written down where the tool can use it.** Every
   session re-derives that `0x51C6C0` is the per-component send loop. Names help
   a human read output; they do not help anyone *find* the function later.
2. **Every question is a separate process launch.** An investigation is 30-80
   sequential commands, each paying startup + re-analysis, each needing a human
   or LLM in the loop to decide the next one.

Target end state: **one script, one invocation, all the context for a topic.**

---

## A. Annotations: tag functions, not just name them

### A.1 Storage

A single JSON-lines file per binary, keyed by build hash so it cannot silently
apply to the wrong build (we already have a real case: our DLL is
`82b8a3a0…`, another effort's is `8ee1a37f…`, and RVAs drift):

```
.reverseme/annotations/<sha256-prefix>.jsonl
```

One record per annotated address, append-only with last-write-wins on read, so
concurrent agents never corrupt it:

```json
{"rva":"0x51C6C0","name":"SessionParams_SendLoop_PerComponent",
 "tags":["session-params","send","per-peer","component-loop"],
 "note":"37-iter loop over [x+0x57238]; calls vt+0x10 then vt+0x20, bts comp+0x30 on success",
 "confidence":"high","evidence":"raw bytes 0x51C846","by":"jcode","ts":"..."}
```

`confidence` and `evidence` are mandatory-ish for a reason: this session
produced several confident-but-wrong claims, and an annotation store that
cannot express "I think, based on X" will accumulate lies.

### A.2 Verbs

```
rm tag <addr> <tag>...                      add tags
rm tag <addr> --name <n> --note <s> --confidence high|med|low --evidence <s>
rm untag <addr> <tag>...
rm tags [--list]                            all tags + counts
rm find --tag session-params --tag send     AND; --any for OR; ! to negate
rm show <addr>                              everything known about an address
rm export / rm import                       share a findings file between agents
```

### A.3 The payoff: tags become a `--where` predicate

Once tags exist, they compose with everything the other agents are building:

```
rm digest --where tag:send --select vcalls
rm guards --where tag:gate
```

This is the actual searchability win. `--where tag:session-params` is how you
re-enter a topic six weeks later, or how a fresh agent picks it up cold.

### A.4 Auto-tagging

Cheap, high value, and derivable with zero guessing:

```
rm autotag                    # proposes, does not apply
rm autotag --apply
```
Rules that are safe because they are structural, not semantic:
`stub:ret`, `stub:const-true` (the `0x6130` / `0x67550` cases),
`vtable-member`, `orphan:no-static-refs` (straight from `reach`'s verdicts),
`has-latch` (a `bt`/`bts` pair on the same field), `loops:0x25`,
`thunk`, `logging-only`.
Every auto tag gets `"by":"autotag"` so it is distinguishable from a human
claim and can be regenerated wholesale.

---

## B. Scripting: one invocation, everything

### B.1 `rm script <file.rms>` — batch of heterogeneous queries

Line-oriented, `#` comments, one verb per line, shared analysis state so the PE
is parsed and indexed **once**:

```
# who sends session parameters, and what gates them
digest --where tag:send --select vcalls,fields
guards 0x51C310
guards 0x51C4D0
fieldio 0x30 --size 4
vtable 0x8C1A78 12
```

`--json` emits one JSON object per line so it is machine-consumable, with
`{"cmd":..., "ok":..., "result":...}` per step and a final summary. A failing
step must not abort the rest; it reports and continues.

The big win is not syntax, it is **shared state**: today 40 commands re-analyze
the image 40 times.

### B.2 `rm repl --json` — persistent process, stdin/stdout

For an agent driving many queries where later ones depend on earlier answers.
Same command grammar, one process, analysis kept warm. This is what turns
"dispatch a command, read, think, dispatch" into a tight loop.

### B.3 `rm ask <topic>` — the one-shot context bundle

The highest-leverage verb, and the direct answer to "find ALL the info in one
shot". Given a tag or an address, assemble the standard investigation bundle:

```
rm ask --tag session-params --budget 40000
```
emits, in one pass:
- every annotated function in the topic, with names/tags/notes
- the call graph among them
- `guards` early-outs for each (the gates)
- fields touched, grouped, with writers **and** readers
- vtable slots dispatched, resolved
- referenced strings and matching Reach corpus symbols
- honest coverage/unresolved counts throughout

Budget-aware so it fits a context window. This replaces what has repeatedly
been ~50 hand-issued commands.

---

## C. Speed

Investigations are latency-bound on repeated full-image analysis.

- **C.1 Persistent analysis cache.** `.reverseme/cache/<sha>.idx`: function
  bounds, xrefs, string refs, immediates, field accesses, vtable stores. Built
  once (`rm index`), memory-mapped after. `BinaryCache.h` already exists as a
  starting point.
- **C.2 Make `--where` index-backed**, not a re-scan. With C.1 a whole-image
  trait query should be well under a second.
- **C.3 Parallelism.** `decompilegrep` already does ~40s full-binary with
  `--jobs`; the same pool should back `--where` and `script`.

---

## Ordering

1. **A.1–A.3** tags + `find` + `show`. Immediately useful, unblocks the rest.
2. **B.1** `script`. Biggest single reduction in round-trips.
3. **C.1** cache. Makes 1 and 2 fast enough to use casually.
4. **A.4** autotag, **B.3** `ask`, **B.2** `repl`.

## Non-negotiables (unchanged)

- Never silently omit. Cap => print the true total.
- `unresolved` / `unknown` are required, respected answers.
- Annotations record confidence and evidence; auto-derived facts are marked as
  such and never masquerade as verified ones.
- Keyed by build hash. Never apply annotations across builds without saying so.

---

## STATUS — 2026-08-04

- **A.1–A.3 annotations — DONE.** `tag / untag / tags / find / show`, JSONL at
  `.reverseme/annotations/<sha256-prefix>.jsonl`, keyed by build SHA256 (this DLL is
  `82b8a3a0…`, exactly the case the plan anticipated). `confidence` + `evidence` + `by` are
  first-class; an unstated confidence is called out at write time. Annotations for a
  DIFFERENT build are reported, never applied. `tags <mod> <tag>` lists the functions
  carrying a tag (three sessions assumed no such listing existed and parsed the JSONL by
  hand). Concurrent writers are safe: append-only, one write per record, last-write-wins,
  and a merge tells you whose record you extended.
- **A.3 tags as a `--where` predicate — DONE:** `digest --where tag:session-params`.
- **A.4 autotag — PARTIAL.** Structural rules only (`loops`, `dispatch-heavy`, `has-latch`,
  `orphan:no-static-refs`, `thunk`, `stub:*`), written `by=autotag` so derived facts never
  masquerade as verified ones. Orphan detection also counts vtable references (address
  appearing as a qword in data), which cut the false "orphan" rate from 55% to 20%.
  It scans the analyzer ∪ .pdata union (as `--where` does) and excludes .pdata
  CONTINUATION records, which are not functions — counting them had labelled 57% of the
  image "orphan". KNOWN GAP: `stub:ret` / `stub:const-*` still match nothing. The tiny
  stubs are chained into a preceding .pdata record AND are not in the reference set, so
  they are filtered as continuations; the reference scan evidently misses whatever points
  at them (vtable entries may be stored as 4-byte RVAs rather than 8-byte VAs). The
  counts that DO ship (`loops`, `dispatch-heavy`, `orphan:no-static-refs`) are real.
- **B.1 `script` / B.2 `repl` — DONE** (written previously, first compiled and run here).
- **B.3 `ask` — DONE.** `ask <mod> --tag <topic>` emits the annotated set, a field rollup
  with writers AND readers, calls/strings, and per-function gates, budget-aware. It
  COMPOSES the existing verbs through the same in-process dispatcher `script` uses rather
  than reimplementing their analysis, and labels each section with the exact command that
  produced it, so any line can be reproduced.
- **C.1 persistent analysis cache — DONE** (see the C.1/C.2/C.3 status section at the end).

### Store auditing (added after a correction failed to propagate)
`find` now searches `--note ~pat`, `--evidence ~pat`, `--text ~pat` (name+note+evidence+tags)
and filters `--by <who>`. This exists because one iteration established that
`session+0x5B460` is `life_cycle` and NOT `membership_state`, corrected the record it was
working on, and left EIGHT other records asserting the old terminology — three of them
load-bearing. Tags alone could not find them: the error was in prose. A store that cannot
be audited for stale wording quietly keeps contradicting itself, and the contradiction is
invisible until someone builds on the wrong record.

---
## Round 4 addendum — verbs added 2026-08-04 (see TOOLING_PLAN.md "Round 4" for detail)

New verbs, all native/offline and all `--json`-capable:

| verb | question it answers | file |
|---|---|---|
| `whyreached <mod> <rva>` | "why would control reach THIS instruction?" — MUST-hold vs MAY-hold path conditions for one address, not one function | `ReverseMe/PathAnalysis.h` |
| `callsites <mod> <fn> [--arg N=V]` | "who calls F, and with what value in argument N?" — backward-traced Win64 integer args, with `immediate` distinguished from every kind of non-constant | `ReverseMe/PathAnalysis.h` |
| `cases <mod> <fn>` | a dispatcher's `case value → arm range → callees`, with the MSVC index bias recovered and the table cross-read by two independent readers | `ReverseMe/SwitchCases.h` |

New flag: `--materialised` on `fieldwrite` / `fieldread` / `fieldio` — matches accesses
whose offset arrives in a REGISTER (`mov eax,0x30 ; mov [rdi+rax],rbx`, displacement
literally 0) and which therefore no displacement search can ever find. Inferred hits are
tagged and printed with the `mov` that produced the constant.

These exist because "this cannot be determined statically; use a live breakpoint" turned
out, repeatedly, to be a statement about the tool rather than about the binary.

---

## STATUS — C.1 / C.2 / C.3 — **DONE** (2026-08-04)

`ReverseMe/BinaryCache.h` (format + mmap reader + writer) and `ReverseMe/TraitIndex.h`
(FnTraits glue, parallel build, `rm index`). `Cli.cpp` grew one `#include`, two flags,
one dispatcher line, help text, and ~15 lines inside `digest --where`'s scan loop.

### C.1 — `.reverseme/cache/<sha16>.idx`, built once, memory-mapped thereafter
`rm index <module> [--jobs N] [--force] [--verify]`. 14,674 function records,
8.1 MB, **built in 0.39 s** (sha256 16 ms | analyze+load 94 ms | parallel scan 253 ms |
write 24 ms). Second run on an unchanged binary is a **no-op in 0.05 s** and says
`UP TO DATE`. `digest --where` also auto-builds it the first time, as a side effect of a
scan it had to run anyway.

Layout (documented in full in `BinaryCache.h`): a fixed 256-byte header, then a
`begin`-sorted array of fixed 128-byte `FnEntry` records, then an `int64` value pool,
a `uint32` string-index array, and a deduplicated string blob. Every trait set is an
`(offset,count)` span into the value pool and is stored **ascending-sorted**, so a
predicate is `std::lower_bound` straight over the mapped bytes — no parsing, no
per-entry allocation, no copy. Per function: coalesced bounds (analyzer ∪ .pdata,
continuations resolved by the same owner pass as before), displacements split
read/write/all, immediates, direct call targets, vtable slots, global RVAs,
bts/bt displacement sets, referenced strings, size, insn count, indirect-call count,
and the shape flags `autotag` uses.

**Staleness is caught two ways.** The header stamps `kExtractVersion` (bump by hand when
the extractor changes) AND the `TimeDateStamp`/`SizeOfImage` of the ReverseMe.exe that
wrote it. The second one fired for real during this session — another agent relinked the
exe mid-test and the very next query said
`rebuilding — index was written by a different ReverseMe.exe build`. Over-invalidating
costs one 0.4 s rebuild; under-invalidating costs a wrong answer nobody can see.

### C.2 — `digest --where` is index-backed
| query (whole image, 14,674 fns) | before | after |
|---|---|---|
| `--where imm:0x25 --where touches:0x57238 --list` | 1.75 s | **0.33 s** (same 10 matches) |
| `--where calls:0x51C4D0 --list` | 1.78 s | **0.32 s** (still finds `sub_18051B140`) |
| `--where reads:0x30 --list` (2230 matches) | 1.81 s | **0.33 s** |
| 3 whole-image scans, separate processes | 5.45 s | **1.11 s** |
| 3 whole-image scans, one `script` | 5.29 s | **0.93 s** |

0.33 s is the process floor (a trivial verb is 0.11 s; the rest is PE analyze + labels +
the 16 ms sha256). The scan is gone, not merely faster.

### C.3 — parallel build
`--jobs N`, default cores−2 (30 here), one capstone handle per worker, lock-free work
index, results into a pre-sized vector so output order is scan-set order regardless of
scheduling. 1.5 s serial → 0.25 s.

### The correctness rule, and how it is enforced
- **Per-range lookup, never wholesale.** `--where` still builds its scan set live and asks
  the index for each `[begin,end)`. A miss — no index, stale index, an unknown range, an
  `end` that disagrees — falls straight through to the live disassembly *of that one
  range*. A bad index can therefore only cost speed. It cannot remove a function from an
  answer.
- **Coverage is never read out of the cache.** The scanned-bytes / % / analyzer-vs-.pdata
  numbers are still computed from the live scan set, so the cache cannot change a reported
  coverage figure.
- **Every bypass is printed.** `// NOTE: analysis cache BYPASSED (<reason>) -- ran the full
  live scan, so this answer is exactly the uncached one.` Verified live for: no index,
  body-hash mismatch (flipped byte), truncation, header sha256 pointing at a different
  build, and a different tool build. All five bypassed and all five still returned the
  right answer.
- **`--verify` runs BOTH paths for every function** and compares the extracted traits
  field by field *and* the predicate verdicts. Result over the whole image:
  `14674 function(s) compared both ways — 0 trait difference(s), 0 predicate-verdict
  difference(s)` for touches / writes / reads / imm / calls / vcall / global / string /
  size / indirect, individually and combined. `rm index --verify` additionally re-scans
  every range and proves the serialised record reproduces the live scan exactly
  (`0 missing, 0 with ANY difference`). End-to-end, cached and `--no-cache` output is
  byte-identical.
- `--no-cache` / `REVERSEME_NO_CACHE=1` force the live scan; `REVERSEME_NO_AUTOINDEX=1`
  disables the write-back.

### What is NOT served from the index, and why
`fieldio` / `fieldwrite` / `fieldread` are **not** index-backed, and a function-level
prefilter for them would be a correctness bug, not an optimisation. Those verbs answer at
INSTRUCTION granularity and, after the linear pass, re-scan the **raw bytes of the whole
executable image** for the displacement encoding and recover hits that the linear decode
desynced past. `fieldio 0x57238` — the field in this plan's own examples — reports
`RECOVERED: 4 site(s) the linear decode desynced past`. The index is built from that same
linear decode, so those functions do not carry `0x57238` in their trait set; prefiltering
on the index would drop them and turn four real hits into a silent miss. That is exactly
the failure mode this plan says is the worst possible outcome.
The cacheable piece there is different in kind — an instruction-start bitmap over the exec
sections (~1 MB) would replace the whole-image re-decode that builds the overlap-rejection
extent map, without touching which bytes get searched. That is a separate change with its
own verification, deliberately not attempted here.
`guards` / `whyreached` / `cases` are per-function deep analyses, not scans; there is no
scan for an index to remove. `autotag` builds a *different* scan set (analyzer extents
uncoalesced, .pdata continuations included) so most ranges would miss; it was left alone
rather than half-wired.

---

## STATUS — decompile cache: garbage collection and rebuild-survival

Two defects in the persistent decompile cache, both found by measurement rather than by
reading the code.

### 1. Nothing ever collected dead buckets
Bucket names are `<binary>_<size>_<mtime>_g<toolstamp>`. Nothing deleted a bucket, ever.
One day of tool work left **87 stranded buckets / 75,366 files** in
`%LOCALAPPDATA%\ReverseMe\cache`, none of them reachable again.

New verb: **`cachegc [--dry-run]`**. A bucket is dead iff its stamp differs from the running
build's — exact, not heuristic, because `PeId()` always embeds the running stamp, so such a
bucket cannot be opened by any code path. The prefetch worker also collects up to 4 dead
buckets on startup (bounded, silent — it is detached and has no console; `cachegc` is the
verb that reports).

### 2. The cache went cold on EVERY rebuild — this was the real cost
The stamp was the tool exe's own size+mtime. Correct-by-construction, and far too coarse:
the 87 buckets *are* 87 rebuilds, and their typical size of 200-400 entries is the tell —
the agents doing the actual RE almost never saw a warm cache. Nearly every one of those
rebuilds touched verbs, tagging, or indexing, none of which change decompiler output.

The key is now an explicit **`kDecompFormatVersion`** (`DecompCache`, Cli.cpp). Edits to
verbs keep the cache warm; changing emitted pseudocode costs one integer bump.

> **Discipline:** if you touch `NativeDecompile`, the post-pass pipeline, or anything else
> that alters emitted text, **bump `kDecompFormatVersion`**. Serving stale text is what makes
> a "verified" fix a lie. When in doubt, bump — a cold cache costs seconds, stale text costs
> a wrong conclusion. While iterating *on* the decompiler, set `REVERSEME_CACHE_STAMP=exe`
> to restore per-build keying so you cannot outrun your own bumps.

### Verification
- `func 0x1804C7340` cold 1061 ms → warm 269 ms, output **byte-identical** (hash compared).
- Rebuild survival, proven by running a copy of the exe with a changed size+mtime:
  new keying `kept 1 live bucket / 65 files`; with `REVERSEME_CACHE_STAMP=exe` the same
  binary reports `would reclaim 1 dead bucket / 65 files` — i.e. the old scheme discarded
  every entry on each rebuild.
- `cachegc` reclaimed the 87 dead buckets / 75,366 files (75,453 filesystem entries).

---

## STATUS — `guards`: gates now report what they SUPPRESS

Added because of a real, costly misdiagnosis, and worth recording as a design lesson rather than
just a feature.

**The failure.** Investigating why CE never delivered session parameters to a peer, I ran
`func 0x18051C6C0 --raw` and then grepped the output for `vcall|bts|0x30]|0x34]`. The two calls that
mattered — `0x18053BEA0`, the actual packet transmit — did not match that pattern, and I concluded
from the filter's silence that CE had **no transport at all** for scalar parameters. That was wrong,
and it propagated into a doc, a memory entry, and source comments before the user caught it.

**`guards` already had the answer.** Its "WHAT GATES …" section is exhaustive over the decoded CFG
and printed the precise cause:

```
0x18051C789 [r12+r9+0x1750B6C] <= 0x2   (cmp dword ptr [r12 + r9 + 0x1750b6c], 2 / jle TAKEN)
```

So this was a **usage** failure, not a capability gap — which is the more useful finding, and the
reason the fix below is about framing rather than new analysis.

**What was missing.** A predicate on its own says *"a path was selected"*. The question a reader
actually has is *"selected INSTEAD OF WHAT?"*. `guards` now diffs the direct call targets reachable
from each edge of a gate and names the difference:

```
0x18051C789 [r12+r9+0x1750B6C] <= 0x2   (cmp … / jle TAKEN)
  >> when TAKEN this SKIPS 2 call(s) the other edge makes: sub_18053BEA0 sub_18053C8B0
```

One line, and it is the whole bug: the gate skips the transmit while control still falls into the
loop that marks every component CONFIRMED.

**Selective by construction.** Only gates whose edges differ in reachable calls get a line — the set
difference is empty for the rest. Measured: `0x51C6C0` 3 gates → 1 line, `0x51C310` 7 → 1,
`0x51C4D0` 7 → 4, `0x55C720` 12 → 3, `0x51EA50` 2 → 0. All exit 0.

**Implementation:** `Gate` gains `onlyTaken`/`onlyFall` (capped at 6 each, with a truncation flag);
`CallTargetsReachable()` walks the intra-function CFG forward from a block collecting direct
`call imm` targets; the two sets are diffed at gate-construction time in `GuardAnalysis.h`.

**The standing rule this encodes:** grep a decompile to *locate*, never to *conclude*. For any claim
that something is absent, use a verb that is exhaustive by construction — `guards` for
"what can suppress this", `reach`/`diffreach` for "was this stripped".

---

## STATUS — Round 5 (2026-09-22): the index becomes the graph; symbols for stripped builds; Jev

Invoke the Linux binary as `build/reverseme` (symlink). It is literally named `rm`, and
a permission checker reads `build/rm symbols …` as a delete.

### Bugs fixed
- **Tail calls were not call edges.** `ScanFnTraits` (the index) and `digestx::Analyzer`
  recorded `call imm` only. A `jmp` out of the function's range is a call for every
  purpose this tool has, and jmp-terminated wrappers are everywhere: groundhog.dll's
  HaloScript `object_create` handler reaches the whole object system through one
  (`0x282A14 -> 0x5DCAC8`), and `--where calls:`, `autotag`'s orphan rule and every
  caller walk were blind to it. Both scanners now record them; `digest --json` lists
  them separately as `tailCalls`. **`kExtractVersion` is 2** — every index rebuilds
  itself on first use (~0.3 s).
- **`digest --json` was never one document.** `// NOTE: scanned …`, the `--where` match
  list and the UE hint all printed before the JSON, so `| jq` failed on every binary.
  Narration now goes to stderr for the duration of a `--json` run.
- **FourCC annotation was gated on `withContext`**, which plain `func` never sets; a
  tag-group switch printed `0x6A707421` instead of `'jpt!'` and cost an investigation.
  Gate widened to `withContext || pretty` (the same widening line 8789 already did).

### `callers` / `callees` / `calltree` / `callpath` — native, from the index
The last four bridge-only verbs. The index has carried every direct call edge since
C.1; `CallGraph.h` loads it into forward+reverse adjacency (tail-jmp edges included)
and answers in-process. Rows show size and caller count; `[hub]` marks ≥200-caller
utilities so a tree does not descend into the assert handler. Falls through to the
Ghidra bridge only when the module is not on disk.
    callpath reach_tag_test.exe 0xAD530 0xD4B280   -> main loop -> object_new, 3 hops, 0.84 s
    callpath groundhog.dll object_create 0x5D3BBC  -> 4 hops through the tail call, BY NAME
`callpath` says plainly when no DIRECT path exists: indirect calls are not in the
graph and it points at `reach`/`vcalls`.

### `registrations` — a symbol table for a build with no symbols
Two shapes, both recovered with no per-binary configuration:
- **Code registrars** (Halo 4 engine: halo4.dll, groundhog.dll = H2A MP): one giant
  initializer does `lea r9,"desc"; lea r8,<handler>; lea rdx,"name"; call` hundreds of
  times. Any function holding `--min` such triples is a registrar.
  groundhog.dll: 709 HaloScript functions + 67 `ai_*` + 35 `cs_*`. halo4.dll: 838.
- **Data tables** (Reach: `hs_function_definition` structs in .rdata, name at +0x20,
  generic `evaluate` at +0x30, the real function at +0x38, stride 0x50). Layout is
  INFERRED: candidate name slots -> stride from their gaps -> code-pointer columns that
  hit ≥80 % of a run, bounded to the entry -> the column whose values are DISTINCT per
  entry is the handler (the shared `evaluate` thunk was being reported for everything).
  Clusters are grouped by column SIGNATURE (stride + the set of code-pointer columns),
  not adjacency: Reach's definitions are separate globals with data between them,
  indexed by a pointer array, and the globals table shares the 0x50 stride. The vote
  for the handler column is taken once per group.
  Isolated entries (neighbours whose names are not identifier-shaped never form a
  run of 4 -- reach_tag_test's `object_create` sits in such a spot) are ADOPTED by a
  known layout when every one of its code columns holds a function start.
  A handler shared by >=3 names is a stub and gets a note, never a name, so a by-name
  lookup fails loudly instead of decompiling the wrong function.
  haloreach.dll: 1929 pairs (317 adopted; the per-function column at +24, `evaluate`
  listed as [+16]). reach_tag_test.exe: 1972 (434 adopted). groundhog.dll: 858,
  halo4.dll: 838 (code registrars). After `--apply`, `func reach_tag_test.exe
  object_create` decompiles 0x678780 and `callpath groundhog.dll object_create
  0x5D3BBC` walks 4 hops by name.
`--apply` writes each name into the annotation store (by=registrations, confidence
high, evidence = the slot). After that every verb prints the name and `func`,
`callpath`, `callers` resolve it. A person's name on a record is never overwritten.

### Jev (TypeSafe System One) — `classify`, `--ask`, tools/
`src/JevClient.h` (OpenSSL / WinHTTP, keep-alive, retries 429/529/5xx only),
`src/JevClassify.h` (THE question set — edit there), `rm classify` with `--apply`,
`--ask "<yes/no>"` (rank a `--where` pool by a question; 162 fns in 2.3 s), `--addrs`.
Measured: 100 % precision on 54 domain tags written (tool build), 57 fn/s.
`tools/findfn.py` (enumerate a call ball, recognise the target: object_new rank 1 of
6008; the guided crawl was built twice and does not work — the docstring says why),
`tools/xbuild_match.py` (tool build -> shipping build counterpart: rank 1 of 8000 for a
distinctive function, top-10 for a clone family), `tests/classify_calibration.py`.
**Scores do not transfer between builds; ranks and the gap to #2 do.**

### `tagdefs` — Blam tag definitions from a tool build (Round 5, later the same day)
The single biggest demystifier found in the research pass. A Blam TOOL build links the
tag editor's complete reflection data; `tagdefs` walks it and prints every tag group's
block tree with field names, types and BYTE OFFSETS — the thing .mvar / scnr / object
work re-derived by hand with `fieldio`.
    tagdefs reach_tag_test.exe            list the 231 groups
    tagdefs reach_tag_test.exe scnr       one group's tree (obje, sbsp, … or a name)
    tagdefs … --all --json                everything, for tooling (HMS)
    tagdefs … --sizes                     the size solve + every mismatch, nothing else
    tagdefs … --fieldset 0x<rva>          one field set by address (debugging)
Layouts, all verified by hand on reach_tag_test.exe and recorded in TagDefs.h:
tag_group {name, u16 ver, u16 flags, tag, parent, _, c_block*, tag_block_definition*},
block def {name, name, u32 max, _, max-name*, field_set*}, field set {name, name,
source, _, guid[16], fields*, u32 element_size, _, sizeof-string*}, field {u32 type, _,
name*, definition*, u64}, type-name table char*[63] with index == type (found by
content, not address).
Sizes are NOT hardcoded for pointer-bearing types: tag reference, block, data, pageable
resource, api interop are SOLVED from field sets whose only unknown is that type, and
every set is re-summed against its own element size afterwards. The element size is the
CACHE layout (block=12, tag reference=16, data=20; useless_pad = 0). Runtime-defined
structs (null field list, e.g. global_structure_physics_struct 'spdf') get their size
the same way, from a parent with one unknown.
**A tag's layout is COMPOSED along the parent chain.** Every group's root field set holds
only its OWN fields (object 360, item 156, weapon 692, unit 868); the tool assembles
the tag at run time as parent-first concatenation. `tagdefs` does the same statically:
weapon = object(360) + item(156) + weapon(692) = 1208 = 0x4B8, vehicle = 1408, scenery =
368 -- the sizes the community plugins list. Groups whose root has no static list
(biped) carry their own fields as a headerless tag_field[] right after the block
definition (+0x28, first entry the "$$$ BIPED $$$" marker); those are summed and the
output says the size is computed, not stated. A segment whose own fields cannot be
found statically (equipment, projectile) prints `?`, never 0.
Result on reach_tag_test.exe: 238 groups, 1669 field sets, **1597 re-sum exactly**,
2 mismatch, 7 unsized (all `actual shader?` fields with a null definition); 31 of 34
composed layouts fully sized (biped: one runtime `ground fitting data` struct inside
the headerless array; equipment/projectile: own fields not found). Spot
checks against community plugins: scnr sandbox budget +0x38, structure bsps +0x50,
sizeof(scenario)=0x858; obje bounding radius +0xC, lightmap shadow mode +0x28,
sizeof(_object_definition)=360. Dumps: .reverseme/tagdefs/reach_tag_test.cbdd8448.{txt,json}.
Not supported: HCEEK tool.exe (Halo CE generation, different type table) and any
shipping cache build (no reflection data).

### `builddiff` — match functions across builds, port annotations (Round 5, evening)
    builddiff haloreach.dll --a <old.dll> --b <new.dll> [--changed] [--json] [--port] [--no-names]
Index-only (no decode): names recorded on both builds (tier N) -> identical string
multiset unique on both sides (S) -> identical structural hash of insns/calls/disps/small
imms/vslots/flags, unique both sides, ≥6 insns (H) -> call-graph propagation by callee
and caller position with a compatibility check (P) -> callee-TUPLE identity: two unmatched
functions calling the same already-matched functions in the same order (C) -> thunks
paired through the function they jump to (T). Everything else is added/removed; a match
whose structure differs is CHANGED; a body-size change >2x is SUSPECT and never ported.
`--port` copies A's records onto their matches in B's store (by=builddiff, evidence names
the source build and tier, confidence high->med when the function changed).

MEASURED with the `registrations` oracle (script-function names recovered from each
build's data tables — independent of the matcher; `--no-names` keeps it held out).
haloreach.dll Feb 2024 -> current: 24,550 fns, 92.5 % matched (S 1306, H 19394, P 1885,
C 90, T 36), 398 changed. Of 1,676 oracle names that all moved: first pass 85.6 % right /
4.7 % wrong / 9.8 % unmatched — and every "wrong" case involved the shared `evaluate`
stub 0x198F2C that the oracle itself assigns inconsistently. With stub entries dropped
(780 names): **705 correct, 0 wrong, 75 unmatched — 100 % precision, 90.4 % recall.**
Sep 2025 -> current: 95.6 % matched, 0 changed (same code, relocated).
`--port` current -> Sep 2025: 773 records; `func haloreach.dll object_create` resolves
on the old build. The 9.6 % unmatched are string-less mid-sized handlers whose callee
tuples are shared with siblings; reached by nothing above and left honest.

### `tools/emu.py` — Unicorn as an ORACLE (Round 5, night)
Not de-obfuscation (nothing here is obfuscated): it runs the engine's OWN code on
chosen inputs so a statically-inferred value can be checked against the binary.
    python3 tools/emu.py bins/reach_tag_test.exe --fn 0xEE0E0 --sweep 0 62 --assert-fn 0x5E820
    python3 tools/emu.py bins/reach_tag_test.exe --fn 0xEDFF0 --struct 53:0:2
Image mapped at its preferred base (pefile), stack + scratch mapped, every import slot
pointed at a stub island that returns 0 (an unstubbed import is REPORTED), direct calls
into the image run for real, the assert handler is labelled, and a run that stops (budget,
unmapped memory) says where. Needs Python <= 3.13 for a Unicorn wheel: the scratch venv
was made with `uv venv --python 3.12` + `uv pip install unicorn pefile`.
First use: `tag_field_type_size(type)` at +0xEE0E0 emulated for 0..62 confirmed every
size `tagdefs` had solved and supplied the one it could not (vertex buffer = 32); 63
correctly hit the VALID_INDEX assert. The decompile of that function also exposed the
`tag_field_definitions` table itself (+0x159E970, stride 16, size at +0); `tagdefs` now
FINDS that table by content and takes sizes from it, with the solver as a cross-check.
`tag_field_get_size(field*)` at +0xEDFF0 emulated on synthetic fields (pad def=2 -> 2,
skip def=7 -> 7, block -> 12, tag reference -> 16) matched as well.
