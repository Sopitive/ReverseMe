# Full-binary decompilation mode — plan and estimate

Drafted 2026-10-09. Target: **haloreach.dll** (MCC Steam build, 13.2 MB).
Status: plan only, nothing below is built yet.

## Why a separate mode

ReverseMe is good at *finding* things: one function, one field, one "why didn't it
fire". A full decompile is a different job. Every function has to come out, the
types have to agree across 23k functions, and the result has to compile.

The usual agent approach is "hand each function to a model, have it rewrite the
Hex-Rays output". It spends most of its tokens on work a tool can do
deterministically:
- re-reading context the agent explores again for every function;
- re-deriving struct layouts that 40 other functions already pinned;
- fixing compile errors one round-trip at a time;
- rewriting thunks, CRT/STL code and template copies by hand.

The plan moves that work into ReverseMe. Agents then only see what needs
judgement: naming, semantics, and the functions that fail verification.

## The size of the job (measured)

From `HaloSourceCorpora/haloreach_components.jsonl` (the same build family):

| insns / fn | functions | share of all instructions |
|---|---:|---:|
| < 5    |    985 |  0.1 % |
| 5–20   |  3,554 |  2.4 % |
| 20–60  |  9,386 | 17.0 % |
| 60–200 |  7,306 | 38.8 % |
| 200–600|  1,897 | 29.2 % |
| 600–2000 | 245 | 11.1 % |
| > 2000 |     12 |  1.4 % |
| **total** | **23,385** | **2,009,896 insns, 8.07 MB code** |

Median function is 46 instructions. 4,539 functions are under 20 instructions
(thunks, getters, wrappers): mechanical work.

## Output levels (pick per subsystem)

| Level | Meaning | Who verifies |
|---|---|---|
| L1 readable | named, typed pseudo-C; does not need to compile | spot review |
| L2 buildable | compiles with clang `--target=x86_64-pc-windows-msvc -fms-extensions`, links against stubs | the compiler |
| L3 equivalent | recompiled function behaves like the original on generated inputs | Unicorn differential harness (extends `tools/emu.py`) |
| L4 matching | byte-identical with the original MSVC toolchain | out of scope for this estimate (needs the exact MSVC version under wine; typically a large multiple of L3) |

The estimates below are for **L2 everywhere, L3 where the harness can drive it**.

## Estimate: agents alone vs. tool-assisted

These are assumptions, not measurements. Phase 0 replaces them with real numbers.

**A. Agent per function** (IDA/Ghidra output as input, ~4 tool turns per function,
context growing each turn, ~30 % of functions need a compile-fix round):
- ~60k input tokens and ~2k output tokens per function.
- **≈ 1.8 B input tokens** (mostly cache reads), **≈ 61 M output tokens**.
- ≈ 32 h of continuous running at 20 parallel agents. Realistically **2–4 weeks**
  of calendar time.
- The dominant hidden cost is reconciliation: agents working in parallel invent
  incompatible definitions of the same struct, and fixing that is a second
  whole-binary pass.

**B. Tool-assisted** (ReverseMe does the mechanical work, agents get batched packets):
- About 7.8k functions handled with no agent: 4.5k tiny/thunk functions, an assumed
  ~12 % library/compiler-generated code, and an assumed ~6 % near-duplicates.
- About 15.6k functions go to agents in packets of 10. Each packet is ~1.5k tokens
  of context per function. The agent returns a names/types/semantics patch, not a
  full rewrite; ReverseMe re-emits the code.
- **≈ 80 M input tokens (~23× less), ≈ 12 M output tokens (~5× less)**.
- About 2 h of agent wall time.
- The real cost moves into building the tooling: **about 4–6 weeks of
  development** (phases below), which is reusable for halo3/halo4/groundhog DLLs
  afterwards.

Break-even: the tool investment pays off on the first full binary if you would
otherwise iterate more than once. It certainly pays off across the other MCC
engine DLLs, which share most of the engine.

## Phases

### P0 — Measure (≈ 2–3 days)
- `decompile-all <module> --out dir/` (one process, all cores, reuses the index).
  Record per function: decompile success, time, junk-marker count, and the
  `compare` score against IDA from the decomp agent's harness.
- Classify every function: thunk / tiny / library / compiler-generated
  (`??__E` initializers, unwind funclets, ctor/dtor, `__security_*`) /
  duplicate cluster / real.
- Export IDA's library recognition (FLIRT names on the `.i64`) as one more
  classifier input.
- Output: the actual automatable share, which replaces the 12 %/6 % guesses above.

### P1 — Whole-program databases (≈ 1–1.5 weeks)
- **Function DB:** bottom-up over call-graph SCCs, infer each function's
  signature once (arity, int/float/pointer per argument, return kind). Callers then
  take arguments from the callee's settled signature instead of guessing per call
  site. This removes most of `...?`/`UNCERTAIN`.
- **Type DB:** unify struct layouts from field-access sets across all functions
  (`fieldio`/`digest --group-by field` already compute the raw facts). Seed it from:
  - `tagdefs` (1,597 exact Reach tag layouts out of reach_tag_test);
  - RTTI/vtable class hierarchies;
  - `registrations` HaloScript signatures.
  Every type has a single owner and gets emitted once, which removes the
  cross-agent struct-conflict problem.
- **Data model:** globals per section, typed through the type DB; string table;
  float constants; jump tables.

### P2 — Names at scale (≈ 3–5 days)
- `names import --from proj` for the Windows `mcc.proj` symport results
  (Xbox 360 `.map` → reach_tag_test: 760 functions, 262 data labels, 552 RTTI vtables).
- `builddiff --port` from reach_tag_test (asserts + names) to haloreach.dll.
  It already has 100 % precision and 90 % recall on the registrations oracle.
- Corpora: halo3, ODST and halo4 share engine code. Match by strings and structure,
  propagate along call edges, and keep confidence and evidence on every name.
- Assert and `__FILE__` strings give a source-file assignment per function. That
  decides which `.c` file each function goes in.

### P3 — Compilable emission (≈ 1–1.5 weeks)
- `emit <module> --out src/`: one `.c` per recovered source file, plus `types.h`,
  `globals.c` and `externs.h` (imports, library stubs).
- Compile per file with clang (MSVC ABI target, no wine). Most error classes get
  fixed automatically: casts, implicit decls, missing fields, `__int128`
  temporaries, SEH constructs. Only residual errors go to an agent, with a
  compact error-and-function packet.
- Track status per function in the store: `auto`, `needs-agent`, `agent-done`,
  `compiles`, `equivalent`.

### P4 — Verification (≈ 1 week)
- Structural diff: compile each recovered function to an object file and compare
  its CFG shape, call sequence and constants against the original. It is cheap and
  runs over all 23k functions.
- Differential execution: run the original and the recompiled function under
  Unicorn on generated inputs, with memory mocked from the type DB. This gives L3
  where it applies (pure and leaf-heavy code first).

### P5 — Agent work queue (≈ 3–5 days)
- `queue next --batch 10`: bottom-up order, so callee signatures and types are
  final before a caller is shown.
- `packet <fn>` is the minimal context bundle: cleaned decompile, callee
  prototypes, the structs it touches, strings, and the source-file guess. It
  replaces the 4–10 exploratory tool calls an agent makes today.
- `apply <patch.json>`: renames, retypes, comments and an optional body override.
  The tool validates the patch (it must still compile and the structural diff must
  not get worse) before accepting it.
- The patch is cheap to produce and cheap to check, which is where the 5× output
  saving comes from.

## Prerequisites / open questions

1. **The Reach Xbox 360 prototype + `.map` files are not on any mounted drive right
   now.** symport used `Downloads\Halo - Reach (Jul 7, 2011 prototype)\Halo Reach
   Tags Build\halo3_tag_test.{exe,map}`, and that folder is gone. The ported
   *results* survive in `mcc.proj`. Only the Halo 4 Oct 2011 prototype
   `.xex`/`.map` set is present (`TempStore/Halo 4 (Oct 20, 2011 prototype)`).
   Where do these live now?
2. Which haloreach.dll build is the target? There are three on disk: the current
   Steam build, Feb 2024 and Sep 2025. `builddiff --port` can carry names across,
   so it can be any of them.
3. Is L2 (buildable) the goal, or do you want L3 (behaviour-verified) for some
   subsystems? Is L4 (matching) ever in scope?
4. The decompiler-quality work running now (the `compare` harness + scorecard) is
   P0's measuring stick and a prerequisite for everything here. P1 starts once it
   has landed.
