# Hybrid: incremental, buildable takeover of a module

Rebuilding a whole DLL and seeing what fails is the wrong first step on anything but a small one. Hybrid
instead takes over a module function by function, on a COPY -- never the original file, never a module
inside a game folder: decompile one function (or more), recompile it, patch it into the copy, leave
everything else as original bytes. Repeat with more functions over time; once the whole module is
understood, graduate to a full rebuild (`emit --link`). It's the same family of technique as static binary
patching / code caving / detouring, aimed at a decompile-project's own workflow rather than a live process.

**Status: `reverseme hybrid <module> <function>... --src <file.c>` is a real, working verb** (`src/HybridVerb.h`,
help in `docs/release/HYBRID.md` / `reverseme help hybrid`). The real work (classify/plan/build/verify,
docs above) runs natively in `src/hybrid/` -- a port of the Python toolkit `tools/hybrid/rmh/` +
`tools/hybrid/takeover.py`, which stays in the tree as the tests' oracle; the binary needs no Python. Exercised end to end by `tests/hybrid.sh` -- both directly (`tools/hybrid/fixture_test.py`,
which also proves equivalence by loading the result under wine) and through the real CLI verb -- against
`tests/hybrid_target/ht.c`: a small, self-contained (`-nostdlib`) fixture with one function built for each
case (a leaf, a loop, a dense switch, an import call, a global read/write, a big multi-branch function, a
still-bigger multi-chunk one, an edited one, and a `__try/__except` one that must be refused). There is no
MCP tool yet -- see "Not built yet" below. There IS now a project/tracking layer: see "Project layout", below.

The verb's `--out` is the patched copy's path, not the generic "capture this command's stdout" `--out`/`-o`
every other verb's un-owned flags mean (`src/main.cpp`'s `ExtractOutFlag`): it is declared in the verb's own
help `options` text, which is what `rmhelp::VerbOwnsFlag` checks to leave it alone. Any new flag added to
this verb that should NOT be hijacked that way needs the same thing -- a line starting in column 0 of the
help entry's `options` field.

## Placement strategies

Tried in this order, automatically, per function:

1. **inplace** -- the recompiled function (plus any of its own trailing padding) fits where the original
   lived. Same entry address, no jmp at all.
2. **continuation** -- it doesn't fit, but its first basic block(s) do. That head stays at the original
   address and falls through into a `jmp` (an ordinary inter-section relocation, emitted by the assembler
   itself) to the rest, which lives in an appended `.rmx` section. Can chain across more than one overflow
   chunk in principle; this pass only ever emits one (see "Not built yet").
3. **hook** -- not even the first basic block fits. The entry becomes a 5-byte `jmp` straight to the whole
   recompiled body in `.rmx`; nothing of the original is kept. A function can be too small even for this
   (`span-too-small`, below `MIN_SPAN` = 5 bytes) -- that one genuinely can't be taken over by code-patching
   alone.

A function first goes through `classify.classify()`; any refusal there (`span-too-small`, `needs-eh`,
`multi-piece`, `chained-pieces`, `indirect-unwind`, `machframe`, `interior-entry`, `custom-convention`,
`primitive`) means a placement strategy is never tried for it. `classify.Facts` can also be given a
`manifest.jsonl` (an `emit` tree's) and a `bytes.json` census (an `emit --bytes none --bytes-eh all --link`
run) to add `needs-eh` / `primitive` reasons from real analysis; the fixture proof runs with neither (nothing
in it needs them).

## The pieces (`tools/hybrid/rmh/`)

| file | job |
|---|---|
| `peimg.py` | a small, exact PE32+ model: read, patch, byte-for-byte |
| `pewrite.py` | append a section, recompute the checksum, strip an Authenticode signature a patched copy can't keep |
| `pdata.py` | the x64 exception directory: `RUNTIME_FUNCTION` + `UNWIND_INFO` decode/encode |
| `coff.py` | a COFF object reader (sections, symbols, relocations) |
| `asmparse.py` | `clang -S` output (AT&T, `x86_64-pc-windows-msvc`) -> basic blocks, SEH directives kept as recoverable labels |
| `emitasm.py` | re-emit chosen chunks of parsed functions as assembly; probe real sizes by assembling |
| `chunker.py` | partition a function's blocks into spans that fit given byte budgets, proven by assembling |
| `caves.py` | decode free executable ranges in `.text` (not wired into the allocator yet -- see below) |
| `areas.py` | the two sections hybrid appends (`.rmx` code, `.rmd` data): allocate now, resolve to an RVA once a base exists |
| `classify.py` | can a function be taken over at all; every refusal carries a reason |
| `link.py` | a one-purpose linker: apply an object's relocations against RVAs this run decided |
| `unwind.py` | build `UNWIND_INFO` bytes from clang's `.seh_*` directives; chained info for a continuation/hook's extra pieces |
| `unit.py` | the per-function record: strategy, chunks, status, refusal reasons |
| `plan.py` | choose a strategy per function (classify already allowed) |
| `build.py` | relink every chunk at its final address, rebuild unwind data and the exception table, patch the image |
| `symbols.py` | names -> addresses (a module's own function list, `__chkstk`/`memcpy`-family libcalls) |
| `toolchain.py` | the clang invocation (same target flags as `emit`'s Makefile) |

`tools/hybrid/fixture_test.py` drives all of it: classify every candidate, compile the (optionally edited)
source once, probe sizes, plan, build onto a copy, then verify (byte-diff, exception-table sanity, reload).

## Why render() always emits every function, and what that costs

`emitasm.render()` takes the WHOLE shared function list and a `parts` map; any function not in `parts`
renders as one whole, unbounded chunk. That's deliberate -- `probe_sizes()`/`chunker.plan_split()` need every
function assembled together once to get real sizes -- but it means a build pass for ONE unit's final chunks
also re-emits every other function's code (ignored; harmless) and the whole shared `rest` data, which can
hold things like two different functions' switch jump tables **merged into one COFF section** by the
assembler (observed in the fixture: `ht_switch` and `ht_chain` both have a dense switch, and LLVM puts both
tables in one `.rdata`, each at its own offset). Two fixes came out of that, in `link.py` and `build.py`:

- A relocation that names a real module symbol (another function, a global, an import) resolves to **that
  symbol's actual address**, even when this throwaway per-unit compile also happens to define it locally
  (which it always does, for every OTHER candidate function). Only a genuinely local symbol -- a chunk's own
  section symbol, a synthetic block/SEH label, a jump table's local target -- falls back to this build
  pass's own placements. Without this, a call from one taken-over function to another would jump into a
  throwaway, never-placed copy instead of the real (possibly also-patched) target.
- A relocation into some OTHER function's `.rmc_*` chunk (the discarded half of a merged jump table, say) is
  recognised and skipped (`link.ForeignChunk`) rather than erroring -- those bytes are dead as far as the
  current unit's own code is concerned.

## Project layout: many functions, grouped into classes, built in one pass

Everything above takes one `--src` file and a function list, fresh, every call -- fine for one or two
functions, not for working on dozens over many sessions. `tools/hybrid/rmh/project.py` +
`tools/hybrid/project_cli.py` add a persistent project on top, with one rule enforced throughout: **a
function must belong to a class, and the class must already exist.** There is no way to add a loose function
with no class. A "class" here is just a name you choose -- a real C++ class/struct name if the function is a
method and you know it, or any name that groups them sensibly otherwise (a subsystem, a file the original
source probably had); nothing requires or checks RTTI. Each class is ONE shared, hand-editable source file,
so several functions end up in one file exactly as real source would have them, and the project tracks which
function is in which class (`classes/<name>/class.json`), not by position in the file but by C function
name -- the same way the compiler itself resolves everything (see "Why render() always emits every
function", above), so functions can be reordered, and other functions can sit alongside them in the same
file, without losing track of what goes where.

```
<project>/
  project.json         {"module": "<name>", "module_path": "<resolved, read-only, never written>"}
  rvas.txt              every function's RVA ever added, union across ALL classes (one hex value per line)
  decomp/                ONE shared `decompile-all` + `emit` tree over rvas.txt -- regenerated over the
                          WHOLE accumulated list on every `add`, so every class's functions always agree on
                          one set of globals/imports/prototypes (externs.h, prelude.h, syms.tsv); the project
                          build compiles each class's src.c with `-I <project>/decomp`
  classes/
    <name>/
      class.json         {"name": ..., "description": ..., "functions": ["Fn1", "Fn2", ...]}
      src.c               hand-editable; `#include "externs.h"` plus one function body per name in
                          class.json's list, auto-appended THE FIRST TIME only -- yours after that
```

```
reverseme hybrid project init      <project-dir> <module> [--dll <path>]  # the module, read-only throughout
reverseme hybrid project class-add <project-dir> <name> [--desc TEXT]    # must run before any `add` to it
reverseme hybrid project add       <project-dir> <class> <function> [<function> ...]
reverseme hybrid project status    <project-dir> [--json]
reverseme hybrid project build     <project-dir> --out <path> [--apply] [--json]  # every class, one output
```

`src/HybridVerb.h`'s `RunProject()` runs the native project engine (`src/hybrid/Project.h`, the port of
`project_cli.py`), same shape as the single-shot verb: `init` resolves the module via `AnnotTarget` (the same way every other verb does) before handing off;
`build --out` gets the same `UnsafeOutPath` refusal (the module itself, or a path that looks like a game
install) unless `--apply` says otherwise. `python3 -I tools/hybrid/project_cli.py ...` still works directly
(the tests compare the two), same as `takeover.py` for the single-shot verb.

`build` compiles each class's `src.c` **separately** (its own clang invocation, its own COFF symbol
numbering -- the multi-class reason `unit.py` now carries its own `.funcs`/`.rest` instead of one shared
pair `build.py` used to assume; `plan.py` stashes them when it classifies/plans a unit, and every dict in
`build.py` that used to key by `unit.fi` now keys by the unit object itself, since two different classes'
units can easily share the same `fi` and used to collide), then runs ONE combined `apply_units()` across
every class's units, so all of them land in the same `.rmx`/`.rmd`/`.rmp` and the same output file.

**Cross-class and cross-file calls just work, with no special handling needed:** a function in one class
calling a function in a DIFFERENT class (even one not in the project at all) resolves to that function's real
address regardless of which file compiled it, because `link.py`'s "a real module name always wins" rule
(above) doesn't care which Coff object a name came from. Proved on the fixture: `ht_chain` (class `logic`)
calls `ht_small` (class `math`, taken over as a HOOK in the same build) and `ht_big` (not in the project at
all) -- both calls land exactly on the real addresses, hand-decoded from the patched bytes, not trusted from
the report.

**The path to a full decompile project:** `decomp/` already IS a real `emit` tree. Once enough functions have
been added that `rvas.txt` covers most of the module, drop `--list` (`decompile-all`/`emit` the whole module)
and move on to `emit --link` / a full rebuild; each class's `src.c` is already written the way a real `emit`
tree's own files are (same prelude.h/externs.h conventions, same per-function signature style), so it slots
in as that tree's per-function overrides rather than needing a one-off converter.

**A real correctness gap this surfaced, not about the project layer:** the fixture's `ht_switch` -- a dense
`switch` the original compiler built as a jump table -- decompiles to a body ending in
`__indirect_jump(v1);` with no `return` after it (`rm_prelude.h`'s macro: `((void(*)(void))(t))()`). That
macro is a plain CALL through a function pointer, not a true tail JMP. The ORIGINAL machine code is a real
`jmp [table+rax*4]`: each case handler `ret`s directly back to `ht_switch`'s OWN CALLER, using its stack
frame, never returning to `ht_switch` itself. Recompiled through `hybrid`, the macro's CALL pushes a return
address the case handler was never written to expect, and -- confirmed by hand-decoding the patched
bytes -- execution would fall through into whatever `mov eax,[rsp+0x34]; ret` clang placed after the call,
returning a value from an uninitialised stack slot to a caller the case handler already tried to return to
directly. **classify.py does not detect this at all** -- nothing here looks for `__indirect_jump`, so a
function built on it reports `ok`/builds/passes every static check (byte-diff, exception table, unwind all
still pass, because none of them understand control-flow semantics) while being wrong to ever execute. Not
fixed: `rm_prelude.h`/`rm_prelude_msvc.h` are shared by the whole `emit`/decompile-all system (full-rebuild
trees use the same macro), so changing it is a decision beyond `hybrid`'s own scope, not made here. Until it
is: treat any function whose decompiled source contains `__indirect_jump` as unsafe to take over through
`hybrid`, regardless of what classify.py or the build says.

## Verified, this pass

Byte-diff against the original (only the spans a unit owns actually changed, nothing else), the rebuilt
`RUNTIME_FUNCTION` table is sorted and every `UNWIND_INFO` re-decodes, and a load-and-call under `wine` in a
throw-away prefix (never the game's): every unmodified function returns the identical result before and
after patching, and the deliberately edited one (`ht_edit`, `+100` changed to `+200`) returns the NEW result
-- and only on the patched copy. All three placement strategies and a real multi-chunk continuation are each
exercised by at least one fixture function (`tests/hybrid.sh` prints which).

## Also tried on a real module (haloreach.dll, a scratch copy -- never the game's own file, never loaded into
anything)

`decompile-all --list` + `emit` on a handful of small, non-EH, single-piece functions gave real decompiled C
and a real `syms.tsv`, then `hybrid` with `--syms` against a copy of haloreach.dll (sha256
`738dd2d2…`, at `~/.cache/reverseme-hybrid/hr-real/`, never the real file at
`.../haloreach/haloreach.dll`): three functions, one of each non-hook-or-not shape (`UI_PushRenderFrame`
continuation, `objects_distance_to_point` and `stop_bink_movie` hook; two with a one-line hand edit,
`objects_distance_to_point` an unmodified-lift). Checked independently of the tool's own report: the patched
file's only byte differences from the original are the three functions' own spans (exactly their original
sizes) plus the expected header fields (section count, SizeOfImage, checksum, the exception directory
repointed, the Authenticode signature directory zeroed -- `pewrite.strip_signature`); every jump/call target
was decoded by hand and lands exactly where it should (a hook's jmp at the recompiled body, a continuation's
paired `jne`/`jmp` at the right two entry points inside it, every cross-call -- to other real functions, not
a throwaway copy of them -- at that function's real address); both hand edits are visible in the disassembly
at the exact instruction they were meant to change. A fourth function, `Timer_Start` (unmodified lift),
calls two imports (`QueryPerformanceCounter`, `GetTickCount`) -- **this resolved correctly** (each call's IAT
slot RVA matches `syms.tsv`'s `__imp_*` row exactly), which corrects what this doc used to say below: a real
`emit` tree's `syms.tsv` already has import rows (`EmitWrite.cpp` writes one per import slot used anywhere in
the tree), so "no import-table reader" is a gap in the fixture's own `/MAP`-based stand-in, not in the
real path. Not done, deliberately: no dynamic test (byte-diff/exception-table/unwind only) -- these functions
read live engine state a synthetic call can't supply, and nothing here is ever loaded into a running process,
let alone the game.

**A follow-up run grew a function on purpose** (not incidental -O0-vs-O2 noise): `UI_PushRenderFrame` edited
to fold its edit through a 200-iteration loop with a real backward branch, specifically to force a much
bigger continuation chunk (30+57 bytes before -> 30+143 after) and prove the chunker/linker handle genuine
intra-chunk control flow, not just straight-line growth. Hand-verified the same way: every global reference
(4 of them, including both reads and writes of the SAME one) resolves to its real address, and the loop's
`jmp` back-edge, decoded from the raw bytes, lands exactly on the loop's own `cmp` -- not off by a byte, not
into the wrong chunk.

**A real gap this run surfaced, worth repeating before trusting `hybrid` on another real function:**
`UI_PushRenderFrame`'s ORIGINAL `.pdata` has no entry at all for it -- `classify.py`'s unwind checks
(`machframe`/`chained`/`needs-eh`/`indirect-unwind`) are keyed off `rva in view.pd`, so they silently do
nothing when there is no entry to check, rather than refusing. More importantly, **`classify.py`'s
`interior-entry` refusal is a no-op unless `Facts.interior` was populated from a real census** (an
`emit --bytes none --bytes-eh all --link` run over the whole module) -- this run never built one, so
"classify said ok" did NOT by itself rule out something jumping into the middle of this function. That was
checked by hand instead: `reverseme callers <module> <rva>` showed exactly two `call` sites (both real
callers, `RenderUIFrame` and `GetPostMatchCinematicIndex`), and `reverseme ripxref <module> <rva>` showed no
reference to any OTHER address inside the function's span -- so it is a genuine, independently-called
function, not an interior label, but that took an extra, manual step this pass. Do the same
(`callers`/`ripxref` on the target address, or build the real census) before trusting `hybrid` on a function
picked from a real module without one.

## Not built yet

- **The project layer (above) has no `edit`/`revert`/`promote`,** no per-function
  original/lifted/edited/verified/failed state beyond "which class has it", no bytes-taken-over percentage,
  no buildable flag, no SQL table, no MCP tool.
- **`__indirect_jump` (a decompiled computed tail-jump switch) is unsafe to take over -- see "Project
  layout" above.** Not refused by `classify.py`, not caught by any static check; it is a real-module,
  real-recompile correctness gap, not a project-layer one.
- **No cave reuse.** `caves.py` decodes free executable ranges, but the allocator (`plan.py`) never calls
  `Pool.take()` -- every overflow chunk goes to the newly appended `.rmx` section. Correct (never writes
  outside space this run owns), just not as compact as the design allows.
- **Nothing here reads the import directory itself** -- a function calling a `dllimport`'d API resolves its
  `__imp_NAME` through `--syms`'s `syms.tsv`, which an `emit` tree already has one row for per import slot
  used anywhere in the tree (confirmed against haloreach.dll, above). It's only a real gap with no `emit`
  tree at all: the fixture's own proof uses an `lld-link /MAP` instead (there is no `emit` tree for a
  from-scratch test module), which has no import rows, so the fixture's `ht_import` is left out of its proof
  run for that reason specifically, not because import calls don't work in general.
- **No base-relocation support.** `link.apply()` raises on an `ADDR64` (absolute 64-bit) reference needing a
  new base relocation entry; `build.py` does too, loudly, rather than silently miscompiling. Not hit by the
  fixture (`-fPIC`-style RIP-relative addressing covers everything it does).
- **One overflow chunk only.** `plan_unit()` gives the chunker a single bounded cap (the original span) and
  always lets the tail be unbounded in `.rmx`; it never further splits that tail across several caves/sections
  even when the design allows chaining more than one continuation piece.
- **No multi-piece functions, chained pieces, indirect unwind, EH, or interior entries.** `classify.py`
  refuses these outright (see its reasons); none has a placement strategy to try.
- **`interior-entry` (something jumps into the function's middle) is a no-op without a real census.**
  `classify()` only refuses it from `Facts.interior`, which nothing populates unless the caller ran
  `emit --bytes none --bytes-eh all --link` and `Facts.load_census()` over the WHOLE module first; a quick
  one-off `hybrid` run on a real module (the haloreach.dll test, above) does not do this, so "classify said
  ok" did not by itself rule that out there -- it was checked by hand instead (`callers`/`ripxref` on the
  target address). Do the same, or build the census, before trusting a real function picked this way.
