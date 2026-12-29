# Decompiler scorecard

Two scorecards, for two jobs:

- **Ground truth (absolute)**, first: dc, IDA 9.3 (Hex-Rays) and Ghidra 12.1.2 scored on the same
  yardsticks against facts that do not come from any decompiler: the PDB and the source of a corpus
  compiled here, and the machine code itself (does the decompiled C, compiled, do what the binary
  does?). This is the quality target: it can show dc beating IDA, and where.
- **Agreement with IDA and Ghidra** (the second part): `reverseme compare` scores how close
  dc's text is to IDA's and Ghidra's. 100 means "identical to IDA", so every place IDA is wrong and dc
  is right counts against dc. Keep it as the regression gate (composite 92.4 must not drop), not as the
  goal.

## Ground truth (absolute)

```
bash tools/truthbench/run.sh [--engines dc,ida,ghidra] [--corpus truthbench|reach_tag_test] [--json FILE]
                             [--seeds 8] [--jobs 10] [--force dc|ida|ghidra|eq]
```
Everything is cached under `$TRUTHBENCH_CACHE` (default `~/.cache/reverseme-truthbench/bench`) by the
binary's sha16; dc's output also by the sha16 of the reverseme binary, so a dc change re-runs only dc
(about 5 min per binary: decompile, emit, compile, run). The IDA and Ghidra exports are made once per
binary. Reports: `<cache>/report-<corpus>/{ida_wins,dc_wins,all_fail}.txt`.

### Corpus

`tools/truthbench/src/` (licences and checksums: `tools/truthbench/src/LICENSES`):

| part | source | licence |
|---|---|---|
| Lua 5.4.6 | the whole library and standard libraries (no `lua.c`/`luac.c`) | MIT |
| zlib 1.3.1 | the library (deflate, inflate, gz*, crc32, adler32, trees) | zlib |
| cJSON 1.7.18 | `cJSON.c`, `cJSON_Utils.c` (`CJSON_HIDE_SYMBOLS`: no export table) | MIT |
| `algo/*.c` | written for the benchmark: sorting and searching, list/hash/ring containers, bit tricks and bitfields, float/double math, a lexer, an expression evaluator, a bytecode VM (switch), varargs, function pointers | MIT |
| `algo/cxx_shapes.cpp` | classes with virtual calls, a visitor, templates (`FixedStack<T,N>`, `SmallMap`), exceptions (`try`/`catch`, RAII) | MIT |

`tools/truthbench/build.sh` compiles it with MSVC 14.29 under wine (`cl /Brepro /O2` and `/O1`, `/Zi
/GS /MD`, C++ `/EHsc`; `link /DEBUG:FULL /OPT:NOREF /OPT:NOICF`: every function kept, none folded).
The benchmark input is the exe with its debug directory zeroed (`strip_debugdir.py`) and the PDB in
another directory, so no engine can find or load it (IDA also gets `-Opdb:off`, Ghidra's PDB analyzers
are switched off by `TbNoPdb.java`). The builds are reproducible (`/Brepro`): O2 `f4ee9975a1318b94`,
O1 `5104970b2929fbaa`. **3,138 functions** with source (1,569 per binary: Lua 1,069, cJSON 156,
zlib 155, algo/C++ 182, driver 7); CRT start-up code is not scored.

Truth per function (`tools/truthbench/truth.py`, from `llvm-pdbutil dump` and capstone):

- the signature at the ABI: parameter count (a method's `this` and a hidden struct-return pointer
  count), each parameter's and the return's class (int / pointer / float), width and signedness,
  variadic, noreturn;
- every call in the machine code: direct calls and tail jumps with the callee and its true parameter
  count, imports by name, indirect calls with their argument count from the PDB's call-site type
  (`S_CALLSITEINFO`) and their vtable slot;
- the struct layouts reachable from the parameters and locals;
- from the source lines of the function (the PDB line table): loops, switches, gotos, line count, and
  the constants and strings that the machine code still holds (a literal folded away is not asked for).

### Engines, and making their text compile

Every engine decompiles the same function starts (the truth RVAs). A start an engine does not find on
its own is created for it (IDA: `add_func`, splitting a tail chunk; Ghidra: disassemble +
`createFunction`; dc: `decompile-all --list`), and "own function start" reports how often that was
not needed. No engine gets user annotations: IDA and Ghidra analyse the binary fresh (reach_tag_test:
a fresh IDA auto-analysis, not the working `.i64`; a copy of the analysed Ghidra project).

- **dc**: `decompile-all --list` + `emit --compile` (no `--fix`, no `--types`), each function's
  `.build/fn` unit with emit's own `prelude.h`/`externs.h`. Readable text: `fn/<RVA>.c`.
- **IDA**: `tools/truthbench/ida_export.py` (idalib): the pseudocode plus, for every object the ctree
  references, IDA's own declaration of it (the callee's prototype, the global's type, imports as
  `dllimport`), and IDA's local types (`print_decls`).
- **Ghidra**: `tools/truthbench/ghidra_export.sh` + `TbExport.java`: the C plus Ghidra's prototype or
  data type for every global and function the text names, and the data types used (`DataTypeWriter`).

`tools/truthbench/units.py` turns each export into compile units: the engine's declarations, then its
text, over a shim. The shims are meant to be the best reasonable environment for the engine's text,
not a handicap; everything they do is listed in `tools/truthbench/shim/*.h`:

- IDA: Hex-Rays' own `defs.h` from the IDA install, with its C++-only helpers (`__ROL8__`, `__CFADD__`,
  `__OFSUB__`, `qmemcpy`, `COERCE_*`, `__SETS__`) written in C (`shim/ida_c.h`, same semantics), C `bool`
  as one byte (defs.h makes it an `int`), IDA's type annotations (`__hex`, `__offset(...)`, ...) dropped,
  the Windows/UCRT type names IDA's prototypes use (`shim/win_types.h`), `DWORD1..3`, `NtCurrentTeb()`,
  inline forms for helpers IDA prints for an inlined pattern (`fabs`, `strcmp`, byte swaps).
- Ghidra: its type names (`undefined8`, `ulonglong`, `code`, ...), every p-code pseudo-operator
  (`CONCATxy`, `SUBxy`, `ZEXT`, `SEXT`, `CARRY`, `SCARRY`, `SBORROW`, generated by `gen_ghidra_ops.py`,
  bitwise as p-code is), `v._N_M_` partial accesses, `NAN()`, the TLS pointer, declarations for
  `in_*`/`unaff_*`/`extraout_*` registers and for labels printed with an address suffix, and a label
  printed with other characters than its symbol name (`->` as `_>`).
- Both: the exported type header is made acceptable to clang (C++ names made identifiers, tagless
  structs typedef'd, any definition clang rejects dropped and listed in `types*.dropped.txt`); C is
  tried first, C++ (with the MSVC/UCRT headers) when C fails.
- All three: clang `x86_64-pc-windows-msvc -O2 -fms-extensions`, and C's pre-clang-16 leniency
  (int/pointer conversions and implicit declarations are warnings) for every engine alike.

### Correctness: does the C do what the binary does?

`tools/truthbench/correct.py` compiles each unit and runs it beside the original function in Unicorn,
using `tools/emit/equiv.py`'s world unchanged: same seeded arguments, arena, `.bss` and TEB for both;
calls are stubs that record the target and the arguments the callee's machine code reads
(`machfacts.py`); compared: the call sequence and arguments, every byte written outside the stack, the
return value. 8 seeds per function. On truthbench the widths come from the PDB (an `int` return that
differs only above bit 31 is equivalent: the ABI leaves those bits undefined). On reach_tag_test, which
has no PDB, they come from dc's summaries, and upper-half differences of returns and arguments count as
equivalent for every engine, so nobody is scored on a width only dc asserts. An import called by its
plain name reaches the import's stub, as `call [__imp_X]` would. `uncheckable` (every seed faulted on
both sides or timed out, in the typed world and in the random one) counts as not equivalent in "of all" and is left out of the other two rows.

#### The structure-aware arena (2026-10-13)

The random arena (cells that are mostly pointers into 4 MiB of noise) cannot run a function that walks a linked
structure: the GC lists, the `CallInfo` chain, hash chains and tagged values fault or loop on both sides, so
those functions were `uncheckable` and counted as not equivalent for every engine. `tools/truthbench/arena.py`
now builds a plausible object graph behind every parameter that points at a struct (or at pointers to structs):

- the types come from the PDB (`truth.py --argtypes`: a descriptor per ABI parameter and a table of every struct
  reachable from them, with field offsets, pointee types, arrays, unions, function pointers). reach_tag_test has no PDB:
  `dctypes.py` builds the same file from dc's inferred types (`reverseme types <module> dump`), so there the world is
  only as good as dc's inference (the same world for all engines);
- a struct is allocated zeroed, scalar fields get seeded small values (0..8 mostly: counts, tags, flags), pointer
  fields point at further objects of the pointee type, `char *` at a NUL-terminated string, other scalars at a short
  array, `T **` at a few pointers, function pointers at a recording stub (a call through it is a call like any other),
  arrays get a few elements (tables of pointers all slots), unions fill the first member, small structs are laid out
  as `T[4]` (a `TValue *` is an array);
- lists end: a field of the container's own type (`next`, `child`) starts a chain of 2-4 nodes ending in NULL (one
  seed in four closes the ring on the head); `prev`/`parent`-named fields point back at the node that led there;
  other cycles of the type graph (`lua_State` <-> `global_State`) close on the object already on the path; depth and
  object count are bounded by a budget that shrinks with depth so the first fields cannot starve the later ones;
- the planted bytes are an overlay on the lazily generated arena pages (`equiv.World.planner`), computed from
  (seed, function) alone, so the original code and every engine's C run in the identical world, byte for byte;
- a function with no struct-pointer parameter sees the unchanged old world (verified: 470 truthbench functions, all
  engines, identical rows); a function that is still `uncheckable` in the typed world is run again in the old random
  world (row `world: "random"`), so the typed world can only add checkable functions, never remove one;
- `--no-arena` (run.sh) reproduces the old world, rows cached apart (`eq_<engine>.arena.jsonl` vs `eq_<engine>.jsonl`).

Determinism: every seed is a function of (seed number, RVA, side) (string-seeded `random.Random`, no hash-order
dependence); `run.sh --determinism` runs 80 functions per engine and binary through the harness twice in fresh
worker pools and fails if any row differs (measured 2026-10-13: 0 of 80 differ, all engines, truthbench O2/O1 and
reach_tag_test). `bench.py --diff A.json B.json` (also `run.sh --diff A B`) prints per-metric deltas and the
functions whose equivalence or compile verdict flipped, between two `--json` runs. The worklists
(`ida_wins.txt`, `dc_wins.txt`, `all_fail.txt`) carry, per function and metric, the reason (for equivalence: the
class and the first differing seed / byte / call), the truth signature, and the full text of both engines (every
engine in `all_fail.txt`). New metric `vcall_slot`: share of the truth's indirect calls through `[reg + slot]`
whose slot offset (a `+ 16`, or a `->field` at that offset) is in a printed indirect call; it only sees slots
printed inline (`v7(a)` after `v7 = *(p + 16)` is not followed).

### Text metrics (`tools/truthbench/metrics.py`)

The same parser for every engine (the text, never an engine's syntax tree); averages are over the
functions where the metric applies (n in the tables), counts are per function over the functions all
engines have.

| metric | truth it is checked against |
|---|---|
| param count exact, void/non-void exact | ABI signature from the PDB |
| return class+width, param class / class+width / signedness | int vs pointer vs float, byte width, signed (`_DWORD`/`undefinedN` say nothing about sign and count as wrong there) |
| callee recall / precision | the machine code's direct calls, tail jumps and imports (compiler helpers such as `__security_check_cookie` ignored); an engine name resolves through its own declarations |
| call arg count (direct) | printed argument count at each call of a corpus function vs the callee's true parameter count (variadic callees skipped) |
| indirect call arg count | the PDB call-site types of the function's indirect calls, matched as a multiset |
| field accesses share, accessed offsets are real fields | `p->f`/`s.f` vs `*(T *)(p + n)`; offsets of raw accesses and of `field_18`-style names checked against the layouts |
| source constants / strings present | literals of the function's source that the machine code still holds |
| loop / switch present iff source | the function's own source lines |
| lines / source lines, gotos, labels, casts, raw derefs, declared variables, max nesting, `while(1)`/`for(;;)`, lines | lower is better (except the ratio, near 1) |

A blind pairwise readability judgement by a model was not run: no `ANTHROPIC_API_KEY` is configured.

### Results: truthbench (2026-10-12, branch `truthbench` from main c1c3ac9)

3,138 functions (MSVC 14.29 `/O2` + `/O1`). `*` = best; n = functions the metric applies to.

| metric | dc | IDA 9.3 | Ghidra 12.1.2 |
|---|---|---|---|
| compiles | **100.0%** | 98.1% | 98.4% |
| **equivalent (of all)** | **86.1%** | 75.5% | 71.8% |
| equivalent (of compiled, checkable) | **90.2%** (2994) | 81.0% (2923) | 77.2% (2917) |
| equivalent, on the 2,845 all three compile | **91.1%** | 81.3% | 77.7% |
| own function start at the truth entry | **100.0%** | 89.8% | 82.2% |
| param count exact | **98.1%** | 95.7% | 77.3% |
| void / non-void exact | 67.8% | 72.5% | **89.7%** |
| return class+width (n 2062) | **45.4%** | 22.2% | 39.0% |
| return signedness, int returns (n 1454) | **51.6%** | 6.0% | 21.0% |
| param class int/ptr/float (n 3098) | 22.7% | **59.0%** | 55.0% |
| param class+width | 21.3% | **57.4%** | 53.3% |
| param signedness, int params | **77.9%** | 70.6% | 63.8% |
| callee recall / precision | **100.0% / 98.9%** | 99.3% / 97.6% | 95.4% / 97.0% |
| call arg count, direct (n 2140) | **99.3%** | 92.0% | 82.3% |
| indirect call arg count (n 155) | 65.5% | 31.8% | **76.9%** |
| field accesses `p->f` share | 0.5% | **2.3%** | 1.9% |
| accessed offsets are real fields | 93.0% | **94.5%** | 70.3% |
| source constants / strings present | **99.5% / 96.3%** | 97.9% / 92.7% | 95.5% / 81.8% |
| loop / switch present iff source | 93.4% / **96.3%** | **93.5%** / 95.5% | 92.2% / 93.9% |
| lines / source lines | 2.30 | 2.24 | 2.89 |
| gotos / labels per fn | 0.89 / 0.57 | 0.67 / 0.38 | **0.59 / 0.34** |
| casts per fn | 15.56 | **10.08** | 13.32 |
| raw `*(T *)(p + n)` per fn | 10.26 | 6.69 | **5.92** |
| declared variables per fn | 5.04 | 5.41 | **3.66** |
| max nesting per fn | 1.49 | **1.23** | 1.82 |
| `while(1)` / `for(;;)` per fn | 0.24 | 0.09 | **0.08** |
| lines per fn | 28.90 | 27.65 | **27.38** |

By optimisation level the equivalence is flat: dc 85.9% (O2) / 86.4% (O1), IDA 75.5 / 75.4, Ghidra
72.5 / 71.0.

Why functions are not equivalent: dc 144 uncheckable (every seed faults on both sides: mostly Lua
functions that need a real `lua_State`; IDA 144, Ghidra 169), then call arguments (r8 61, rdx 58,
r9 8), call count 39, return 37, call target 21, memory 18, xmm0 17. IDA: fault in the rebuilt code
139, call arguments (r8 133, rdx 90), no compile 61, return 42. Ghidra: fault 111, return 111, call
arguments 169, call target 80.

Shim-only compile failures (the text would compile with type information the engine has but did not
export): IDA 24 (the C++ functions that throw: `std::out_of_range` and the other exception classes IDA
names from RTTI are not among its local types; `_JBTYPE`), Ghidra 2. The rest are the engines' own text:
IDA calls with fewer arguments than its own prototype, `try`, vector/int conversions; Ghidra `double`
cast to a pointer, arithmetic on `undefined1[16]`.

### Results: reach_tag_test (342 functions, no source)

The `compare` corpus, `tools/corpus/reach_tag_test.txt`. No PDB, so only correctness and the counts
(widths from dc's summaries, upper-half differences soft for everyone; machine facts for the corpus and
its callees to depth 3). IDA: a fresh auto-analysis; Ghidra: a copy of the analysed reference project.

| metric | dc | IDA 9.3 | Ghidra 12.1.2 |
|---|---|---|---|
| compiles | **100.0%** | 89.2% | 87.7% |
| **equivalent (of all)** | **82.7%** | 59.9% | 48.5% |
| equivalent (of compiled, checkable) | **91.9%** (308) | 74.3% (276) | 61.5% (270) |
| equivalent, on the 252 all three compile | **94.0%** | 76.2% | 62.7% |
| gotos / labels per fn | 3.12 / 2.11 | 3.22 / 1.60 | **2.32 / 1.35** |
| casts per fn | 108.19 | 58.69 | **57.43** |
| raw `*(T *)(p + n)` per fn | 63.77 | **29.89** | 30.05 |
| declared variables per fn | 35.60 | 37.54 | **9.38** |
| max nesting per fn | 3.30 | **2.94** | 3.58 |
| `while(1)` / `for(;;)` per fn | 0.69 | 0.26 | **0.09** |
| lines per fn | 163.25 | 169.40 | **161.36** |

dc's failures: 34 uncheckable, 7 rdx, 5 return, 3 memory. IDA: 37 no compile (about 10 of them the
shim's: MSVC's `__m128` is a union with `.m128_f32` members, clang's is a vector), 28 uncheckable, 25
rdx (e.g. 0x10CEF0 calls `sub_1400EE120(0x73636E72)` and drops the `edx` it was passed). Ghidra: 42 no
compile, 31 return, 25 uncheckable.

### After the `dcright` round (2026-10-12, branch `dcright`)

Same corpora, the pinned builds (O2 `f4ee9975a1318b94`, O1 `5104970b2929fbaa`), re-measured with two harness fixes
that apply to every engine (a C string followed by a padding NUL was compared as a wide string, so literal
arguments of 2-6 characters looked different; the reach_tag_test comparison read the plain summaries instead
of the compilable-mode ones). The IDA and Ghidra columns were recomputed with the fixed harness, so they are
not the numbers of the tables above. "before" = dc of main c4e5f79, re-measured with the fixed harness.

| truthbench (3,138) | dc before | **dc after** | IDA 9.3 | Ghidra |
|---|---|---|---|---|
| compiles | 100.0% | **100.0%** | 98.1% | 98.4% |
| equivalent (of all) | 88.2% | **92.1%** | 76.8% | 72.8% |
| equivalent (of compiled, checkable) | 92.5% | **96.5%** | 82.4% | 78.4% |
| equivalent, all three compile | 92.5% | **97.0%** | 82.8% | 78.8% |
| functions where IDA is equivalent and dc is not (`ida_wins`, metric equivalent) | 61 | **26** | | |
| void / non-void exact | 77.3% | 77.5% | 72.5% | 89.7% |
| return class+width | 48.4% | 49.5% | 22.2% | 39.0% |
| param signedness | 78.0% | 80.2% | 70.6% | 63.8% |
| casts / fn, gotos / fn, lines / fn | 15.61, 0.889, 28.74 | 15.62, 0.889, 28.79 | 10.08, 0.67, 27.65 | 13.32, 0.59, 27.38 |

| reach_tag_test (342) | dc before | **dc after** | IDA 9.3 | Ghidra |
|---|---|---|---|---|
| compiles | 100.0% | **100.0%** | 89.2% | 87.7% |
| equivalent (of all) | 85.4% | **86.5%** | 61.4% | 53.5% |
| equivalent (of compiled, checkable) | 94.8% | **96.1%** | 76.1% | 67.8% |
| casts / gotos / lines per fn | 109.6, 3.11, 162.9 | 109.7, 3.11, 162.4 | 58.7, 3.22, 169.4 | 57.4, 2.32, 161.4 |

Why dc is not equivalent (truthbench, both binaries): before `uncheckable 143, call-count 52, ret 37,
call-target 23, call-arg-r8 21, call-arg-rdx 20, mem 19, fault-rebuilt 18, xmm0 17, call-arg-r9 5`; after
`uncheckable 143, call-count 25, ret 18, mem 14, fault-rebuilt 13, call-arg-r8 8, xmm0 6, call-target 4,
call-arg-rdx 4`. reach_tag_test: before `uncheckable 34, ret 5, mem 3, fault-rebuilt 2, call-arg-r9/rcx/stack5 1,
call-target 1, xmm0 1, call-count 1`; after `uncheckable 34, ret 5, mem 3, call-arg-r9 1, call-arg-rcx 1,
fault-rebuilt 1, call-target 1`. Gates: haloreach equivalence sets 19/19, 15/15, sample500 456/470 (main: 457/470);
`compare` composite 92.4; semantic 0 MISMATCH. What changed: docs/DECOMPILER.md, "Fixed: where the C does not
behave like the binary". Fix themes 4 (argument width), 5 (signedness) and 10 (float returns) of the list below
are done; `void / non-void` (theme 3) moved 77.3% -> 77.5%. (The "all three compile" and `ida_wins` "before" cells are
the first report's approximation.)

`uncheckable` (143 = 4.6% of truthbench, 34 of reach_tag_test): the functions walk GC lists, the `CallInfo`
chain, hash chains or a doubly linked list through pointers the harness fills with random arena values, so both
sides fault. Not a dc problem; an arena built from the PDB's struct layouts would make many checkable: done in
the `tbarena` round below (143 -> 53).

### After the `dcread` round (2026-10-13, branch `dcread`, on main 2a1bb2c)

Readability round: typed pointers without `--types`, one-character string literals, address-taken analysis
for void returns. Same pinned binaries and harness as the section above; "before" = main 2a1bb2c (the
"after" column of the dcright round), "after" = main + dcread.

| truthbench (3,138) | dc before | **dc after** | IDA 9.3 | Ghidra |
|---|---|---|---|---|
| compiles | 100.0% | **100.0%** | 98.1% | 98.4% |
| equivalent (of all) | 92.1% | **92.0%** | 76.8% | 72.8% |
| equivalent (of compiled, checkable) | 96.5% | **96.4%** | 82.4% | 78.4% |
| param class (int / ptr / float) | 22.7% | **89.5%** | 59.0% | 55.0% |
| param class+width | 21.3% | **88.8%** | 57.4% | 53.3% |
| return class+width | 49.5% | **57.2%** | 22.2% | 39.0% |
| void / non-void exact | 77.5% | 77.7% | 72.5% | 89.7% |
| source strings present | 96.3% | **99.7%** | 92.7% | 81.8% |
| casts / fn | 15.62 | **12.80** | 10.08 | 13.32 |
| raw `*(T *)(p + n)` / fn | 10.26 | **6.18** | 6.69 | 5.92 |
| accessed offsets are real fields | 93.0% | 92.1% | 94.5% | 70.3% |
| gotos / fn, `while(1)` / fn | 0.889, 0.24 | 0.89, 0.24 | 0.67, 0.09 | 0.59, 0.08 |

| reach_tag_test (342) | dc before | **dc after** | IDA 9.3 | Ghidra |
|---|---|---|---|---|
| compiles | 100.0% | **100.0%** | 89.2% | 87.7% |
| equivalent (of all) | 86.5% | **86.3%** | 61.4% | 53.5% |
| equivalent (of compiled, checkable) | 96.1% | **95.8%** | 76.1% | 67.8% |
| casts / fn | 109.7 | **105.4** | 58.7 | 57.4 |
| raw `*(T *)(p + n)` / fn | 63.8 | **55.7** | 29.9 | 30.1 |

Correctness moved by -0.1 (truthbench) and -0.2 points (reach_tag_test), inside the 0.3 budget. Gates on the
merged branch: `compare` composite vs IDA 92.3 (92.4 before: call-arg agree 90.1%, ret kind 82.5%), semantic
corpus 335 ok / 0 MISMATCH / 7 uncheckable, sets 22/22 (64 seeds), 13/13 (32), haloreach 11/11, haloreach
emit-compile 33,515 / 33,515 with and without `--types`, printer_checks 22/22, equivalence sample 456/470
(main 457/470), cli_regress 74/74, sql 33/33, emit_msvc 0 failures, usertypes 0 failures, help_selfcheck green.
Param class went from 22.7% to 89.5% (IDA 59.0%); casts fell by 18% on truthbench but IDA still has 10.08 per
function: the rest are integer-width casts (`(int)`, `(__int64)`, `(unsigned __int64)`, `(char)`), mostly call
results of imports whose return width dc does not know (a CRT/Win32 prototype table is the next step) and
`(__int64)"literal"` arguments to callees whose parameter is only forwarded to such imports. Void/non-void is
still 77.7%: most remaining misses (measured on the O2 binary before the alignment fix: 118 escaped, 109 without
a direct caller, 87 whose result flows through a tail call) are functions whose address appears in data or that
have no direct caller (callers' reads are unknown, so the result is kept). Gotos and `while(1)` were not touched.


### After the `dcstruct` round (2026-10-13, branch `dcstruct`, on main 0c86909 = 0.2.5)

Structuring round (`src/dc/StructAst.cpp`, `StructRefine.cpp`; DECOMPILER.md "Fixed: structuring"). Same pinned
binaries and harness; "before" = 0.2.5 re-measured today with the same `tools/truthbench/run.sh --engines dc`
(gotos 0.80 and `while(1)` 0.24 here; the table of the round above printed 0.89 / 0.24), "after" = this branch.
IDA and Ghidra columns are the cached exports of the sections above.

| truthbench (3,138) | dc before | **dc after** | IDA 9.3 | Ghidra |
|---|---|---|---|---|
| compiles | 100.0% | **100.0%** | 98.1% | 98.4% |
| equivalent (of all) | 92.0% | **91.9%** | 75.5% | 71.8% |
| loop present iff source loop | 93.4% | **93.4%** | 93.5% | 92.2% |
| switch present iff source switch | 96.2% | **96.5%** | 95.5% | 93.9% |
| gotos / fn | 0.80 | **0.30** | 0.67 | 0.59 |
| labels / fn | 0.50 | **0.17** | 0.38 | 0.34 |
| `while(1)` / `for(;;)` / fn | 0.24 | **0.13** | 0.09 | 0.08 |
| lines / fn | 28.61 | **28.30** | 27.65 | 27.38 |
| max nesting / fn | 1.47 | **1.41** | 1.23 | 1.82 |
| casts / fn | 12.78 | 13.10 | 10.08 | 13.32 |
| raw `*(T *)(p + n)` / fn | 6.17 | 6.38 | 6.69 | 5.92 |
| functions where IDA is clearly better: gotos / `while(1)` / switch | 130 / 68 / 24 | **19 / 17 / 21** | | |
| functions where dc is clearly better: gotos / `while(1)` | 73 / 5 | **199 / 8** | | |

Per binary (decompile-all text, `fn/<RVA>.c`): O2 gotos 1,632 -> 555 in 315 -> 116 functions, `while (1)` 435 -> 210
(275 -> 145 functions); O1 gotos 1,163 -> 390 (231 -> 76 functions), `while (1)` 316 -> 183.

| reach_tag_test (342) | dc before | **dc after** | IDA 9.3 | Ghidra |
|---|---|---|---|---|
| compiles | 100.0% | **100.0%** | 89.2% | 87.7% |
| equivalent (of all) | 86.3% | **86.3%** | 59.9% | 48.5% |
| gotos / fn | 3.11 | **1.18** | 3.22 | 2.32 |
| labels / fn | 2.11 | **0.85** | 1.60 | 1.35 |
| `while(1)` / `for(;;)` / fn | 0.69 | **0.31** | 0.26 | 0.09 |
| casts / fn | 105.4 | 110.55 | 58.69 | 57.43 |
| lines / fn | 162.4 | **162.46** | 169.40 | 161.36 |

`compare reach_tag_test.exe --corpus --no-fetch`: composite vs IDA 92.3 -> **93.4**, vs Ghidra 89.6 -> **91.3**
(gotos/fn 3.12 -> 1.17, switch recovered vs IDA 97.1% -> 100%; everything else unchanged). On all of haloreach.dll
(33,550 functions) gotos 24,367 -> 7,340, `while (1)` 6,689 -> 2,878, lines/fn 50.7 -> 50.4.

What cost something: casts and raw derefs grow by 2-5% because a duplicated block (a short jump-only block or
return tail copied instead of a `goto`) is printed twice; the `dccast` round removes casts independently. The
equivalence number moved by -0.1 on truthbench (4 functions turned equivalent -> `fault-rebuilt`, 3 turned equivalent)
and 0.0 on reach_tag_test. The 4 are the benchmark driver's two `main`-style functions in each build: the loop `i % 10` over `"truthbench"` is
printed with a 32-bit `mul` high half as the 64-bit `__umulh(0xCCCCCCCD, v6)` (always 0 for a 32-bit `v6`), so the
index into the 11-byte literal runs to 511 and clang -O2 uses that undefined read to drop the loop exit once the loop
is a `do { } while` (before: `while (1)` + `continue`, where it did not). Not a structuring error (the semantic gates agree
with the machine, IR and AST); the one-line fix belongs to the printer (`EmitExpr.cpp`, `Op::UMulHi` of size 4 must print
`(unsigned)(((unsigned __int64)a * b) >> 32)`), reported to the `dccast` round. Still IDA-better: `inflate`/`inflateBack`/`getobjname`
(shared tails inside switch cases and zlib's state machine), 21 switches IDA recovers from compare chains.

### After the `tbarena` round (2026-10-13, branch `tbarena`, merged with main e20d5f3 = dcstruct)

The equivalence harness now runs in the structure-aware arena (method above). Same pinned binaries (O2
`f4ee9975a1318b94`, O1 `5104970b2929fbaa`; reach_tag_test `cbdd8448a87a433b`) and the same engine texts (IDA and Ghidra
exports unchanged, dc = this branch: main + the `__umulh` printer fix below). "random arena" = the same run with
`--no-arena`, "typed arena" = the default now. Only the equivalence rows differ; no text metric moved except
the new `vcall_slot`.

| truthbench (3,138) | dc random | **dc typed** | IDA random | **IDA typed** | Ghidra random | **Ghidra typed** |
|---|---|---|---|---|---|---|
| `uncheckable` functions | 144 | **53** | 144 | **53** | 169 | **78** |
| equivalent (of all) | 92.4% | **95.3%** | 75.5% | **78.9%** | 71.8% | **75.2%** |
| equivalent (of compiled, checkable) | 96.8% | **96.9%** | 81.0% | **82.1%** | 77.2% | **78.4%** |
| equivalent, all three compile | 97.2% | **97.3%** | 81.3% | **82.5%** | 77.7% | **78.9%** |
| indirect call slot (`vcall_slot`, n=85) | | 91.8% | | 60.5% | | 23.5% |

| reach_tag_test (342; types = dc's inference) | dc random | **dc typed** | IDA random | **IDA typed** | Ghidra random | **Ghidra typed** |
|---|---|---|---|---|---|---|
| `uncheckable` functions | 34 | **26** | 28 | **22** | 25 | **20** |
| equivalent (of all) | 86.3% | **88.3%** | 61.4% | **62.9%** | 53.5% | **54.4%** |
| equivalent (of compiled, checkable) | 95.8% | 95.6% | 76.1% | 76.2% | 67.8% | 67.6% |

How many became checkable: truthbench 91 of 144 (dc; 63%), 91 of 144 (IDA), 91 of 169 (Ghidra); of those 88 / 81 / 85
are equivalent, 3 / 10 / 6 are not (real differences the random world could not reach). reach_tag_test: 8 of 34 (dc),
6 of 28, 5 of 25. What is left (53 on truthbench): functions whose pointers come from callee results (`lua_tolstring`,
`luaS_new`: the stubs return random words, not objects), counts read from `.bss`, loops bounded by an `lua_Integer`
argument (timeouts), and `char *` / `int *` buffers (`str_reverse`, `swap_bytes`, `tb_kth_smallest`) which keep the
old random arguments.

Harness regression check (dc, functions checkable in the random arena: 2,994): 2,948 same class, 27 same verdict with another
class (`~ret-unused` <-> `eq` and the like), 11 not equivalent -> equivalent, 8 equivalent -> not (below). IDA 2,933
checkable: 2,798 same class, 23 same verdict other class, 69 not -> equivalent, 43 equivalent -> not; Ghidra 2,918: 2,764 /
58 / 59 / 37. The 470 functions without a struct-pointer parameter are identical under both worlds (2 IDA rows differed
only because the cached IDA rows were older than the harness fixes of the `dcright` round; recomputed they agree). The
flips come from functions whose first seeds now reach code the random world never ran (a different path, a different
class); the sign of the net change is positive for every engine.

The 8 functions where dc was equivalent in the random world and is not in the typed one are the arena finding real
defects: `utf8esc`, `build_tree` (O2, O1), `parse_value`, `gen_codes` (memory contents differ), `start_capture`
(call count), `reinsert` (fault in the rebuilt code), `luaO_rawarith` (a float argument). Two earlier uncheckable ones
turned out wrong too: `tb_list_total_weight` (dc prints the loop but drops the `double` accumulator: void return, the
sum is never returned) and `traverseephemeron`/`traversethread` (fault in the rebuilt code). These are for the
decompiler agents; `all_fail.txt` has both texts and the first differing seed.

Printer fix found by the `dcstruct` agent, made here (`src/dc/EmitExpr.cpp`): a 32-bit multiply-high
(`Op::UMulHi` / `SMulHi` of size 4) printed as the 64-bit `__umulh(0xCCCCCCCD, v)` (always 0). It now prints
`(unsigned)(((unsigned __int64)(unsigned)a * (unsigned)b) >> 32)` (signed: `(int)(((__int64)(int)a * (int)b) >> 32)`);
`tools/emit/printer_checks.py` has a `nosrc:TEXT` check and `tools/corpus/truthbench_printer.txt` a case (0x29DE0 of the O2
build). Gates on this branch: help_selfcheck, cli_regress 74/74, sql 33/33, `compare` composite vs IDA 93.4 / vs Ghidra
91.3 (main's dcstruct numbers; this branch changes no scored text).

Left open: callee results that are objects (stubs return random words), `char *` and scalar-pointer parameters in the
typed world, a model-judged readability mode (skipped on purpose), and the bits of `vcall_slot` that need data flow
(`v7 = *(p + 16); v7(a)`). Not re-run here: the haloreach 500-function equivalence sample (needs the haloreach build tree;
that path has no struct types, `World.planner` is None there and the arena pages are generated by the same code).

### After the `dcbugs` round (2026-10-14, branch `dcbugs`, from main 3425972 = 0.2.6)

Same pinned binaries as `tbarena`, typed arena, dc only. The harness changed in this round (below), so the "before" column is
0.2.6's dc **re-run under the new harness** (`eng_dc.5a6de...` rows), not the number in the table above; IDA and Ghidra were not re-run
(the harness fixes favour them too: the noreturn and budget rules apply to every engine, so their rows would move up as well).

| | before (0.2.6 dc, new harness) | after |
|---|---|---|
| truthbench equivalent (of all, 3,138) | 96.7% (3,035) | **97.3% (3,052)** |
| truthbench equivalent (of compiled) | 98.2% | 98.9% |
| reach_tag_test equivalent (of all, 342) | 89.8% (307) | **90.6% (310)** |
| void / non-void exact (truthbench) | 80.6% | 80.7% |
| return class+width (n 2,062) | 59.3% | 60.0% |
| casts / gotos / declared variables per fn | 11.17 / 0.30 / 4.79 | 11.18 / 0.30 / 4.79 (noise) |
| haloreach equivalence sample (500) | 456 (0.2.6), 454 (0.2.3) | **458** |

Non-equivalent classes, truthbench (both binaries), before -> after: `xmm0` 7 -> 0, `ret` 8 -> 4, `call-arg-stack5` 2 -> 0,
`fault-rebuilt` 8 -> 6, `call-arg-rdx` 3 -> 2, `call-arg-xmm2` 2 -> 1; unchanged: `uncheckable` 53, `mem` 10, `call-arg-r8-upper` 4,
`call-arg-r9` 2, `ret-upper` 2, `noreturn` 1, `call-count` 1. (Under the old harness 0.2.6 had `call-count` 26 and `call-arg-r8` 5-9:
those were harness errors, below.) reach_tag_test: `mem` 1 -> 0, `ret` 5 -> 4.

**Harness errors fixed (`tools/emit/equiv.py`, `machfacts.py`).** (1) A run that exhausts Unicorn's 4M-instruction budget was compared
like a finished run (adler32_z, crc32_z, internshrstr: now `timeout`). (2) A callee that never returns on the machine (`luaL_argerror` ->
`luaL_error` -> `lua_error` -> `longjmp`; PDB `noreturn` only knows `l_noret`) returned from its stub in the original, which went on and
called more; dc drops the code after such a call, correctly. `machfacts.py` now computes `noret` (no path reaches `ret`; a call to a noret function ends the path:
29 functions in the O2 build) and the stub stops the run: 30+ `call-count`/`ret`/`mem` rows became `eq`. (3) Jump-table guesses: the
blocks after an indirect `jmp` that a direct branch also reaches are not table targets, and what guessed targets read is not counted
as an argument (49 functions had a phantom `r8`/`xmm2` live-in, 5 callers failed on it).

**Defects fixed in dc** (details and the instruction in `docs/DECOMPILER.md`, "Fixed: float results ..."): the float result of a call
through a pointer (`tb_simpson`: `call rsi; movaps xmm7, xmm0` printed as a void call, `0.0 + 0.0`), a double parameter handed back by
`movaps xmm0, xmm1` (`cJSON_SetNumberHelper` returned `float`), a double accumulator in a function no one calls (`tb_list_total_weight`),
a float read of an int-typed frame scalar (`loadNumber`: `*(double *)&v1`), `_mm_set_ss` of a double (`luaO_rawarith`), libm imports
declared `__int64` (`l_hashfloat`'s `frexp`), `&buf[8]` where the cookie was (`utf8esc`), the va_start pointer folded one slot back
(`tb_sum_ints`), and a wide string literal printed as `" "` (haloreach 0x2FD1A0). Regressions: `tools/corpus/truthbench_printer.txt` (6 new
checks, `printer_checks.py src:TEXT`) and `haloreach_printer.txt`.

**The 53 `uncheckable` truthbench functions**: every one has only `fault-both` or `timeout` seeds (none has a `fault-rebuilt`), so none is a dc
fault the harness could see: they need a real `lua_State` / stack, callee-returned objects (stubs return random words), `char *`
buffers (`str_reverse`, `str_upper`) or loops bounded by a large integer (`g_write`, `statlist`). Harness limits.

**Left open on truthbench** (33 non-equivalent besides the 53 uncheckable): harness limits - `build_tree` (O2/O1) and `gen_bitlen` consumers read `next_code[len]` with
a random `Len` > 15, outside the array, so the stack layout shows; `utf8esc` (the stub returns n > 8 for an 8-byte buffer), `reinsert`
/ `traverse*` (a random `lsizenode` byte makes `1 << lsizenode` undefined), `parse_number`/`parse_value`/`packint`/`finishgencycle` (differences
in leftover xmm0 / uninitialised bytes the stub leaves); `luaB_collectgarbage` (variadic `lua_gc`: the original passes a stale r9);
dc: `computesizes`, `tb_int_to_roman`, `build_bl_tree` (a rax accumulator in a function no one calls reads as a leftover; the rule that
would catch it, "constant put in rax before the first branch", gained 1 and cost 2 on the void/value metric and was dropped), `luaO_rawarith` O1
(a `__m128` parameter, passed by clang by address, comes from `xorps` negation reading the whole register).

**decompile-all CPU** (haloreach.dll, 33,550 functions, `--jobs 16`, fresh store; the machine otherwise idle):

| build | user s | sys s | wall s |
|---|---|---|---|
| 0.2.5 (0c86909) | 479 | 14 | 140 |
| 0.2.6 (3425972) | 577 | 14 | 195 |
| 0.2.6 + scan once, memoized decoder, flat table (output identical, 33,550 `fn/*.c` same sha1) | **97** | 9 | 55 |
| this branch | 100 | 12 | 63 |

Cause: the whole-module "is the result read" scan (`RetUse.cpp`) was built lazily and separately by each of the 17 workers (the warm one and 16
decompile ones), and 0.2.6 made it heavier (a `flow()` walk per rax write, `b4e081b`). Per-pass profile of this branch (thread CPU, `REVERSEME_DC_PROF`,
exclusive; 1 process = 1 scan): optimize 16.5 s (201,591 calls), lift 10.1, emit switch+dupret 4.9, cookie/undef/narrow 2.9,
retuse scan 5.2 (discover 2.9, flow-defs 1.6, flow-sites 0.4), outofssa+cfg 2.5, ssa 2.2, print 2.1, threadflags+slots 1.9, vars 1.8,
refine 0.75, structure 0.4, signature 0.6; total 53 s of the 100 s (the rest is the summary cache, image/analysis load and I/O).
On reach_tag_test.exe the same scan went from 45 s to 13 s per process.

**Rebuild feedback (0.2.6, "equivalence down 0.2.3 -> 0.2.6")**: with our harness the five named functions (0x84490, 0x6BB70, 0x1B6EF4, 0x1726D0, 0xAF4C0)
are equivalent in both the 0.2.3 build and this one, and the 500-function sample is 454 (0.2.3) / 456 (0.2.6) / 458 (this branch), so we do not reproduce the drop. What changed in the text:
parameters narrower than int print as `int` (0x84490: `__int16 a1, char a3` -> `int a1, int a3`; the callee reads `cx`, `r8b`, `r9b`; deliberate since
the dccast round - callers need no casts, but a harness that compares full 32-bit argument registers sees `mov r9b, 1` (upper bits kept) against `r9d = 1`);
pointer parameters print as `void *`/`_QWORD *` (0x6BB70, 0xAF4C0); 0x1B6EF4 returns `void *` instead of `__int64`. 0x873C10 / 0x879140: the sign / zero extension is the
implicit conversion of an `int`/`unsigned` argument to the callee's `__int64` parameter (`externs.h`: `sub_180794276(void *, void *, __int64)`), so no cast is printed and the
rebuilt call is `movsxd` / `mov r8d, r8d`; both are `eq` in `equiv.py` and `--listed-only`. 0x4331C (`return *a1;` as `movzx`) and 0x873950 / 0xA7510 are `eq` too.
A text-level check for a cast misses these; a check on the compiled call would not.

### Where dc already beats IDA, and where IDA beats dc (truthbench, functions)

A function counts for a metric when one engine is clearly better on it (a boolean that differs, a share
0.5 apart, a count 2 apart). Worklists, one entry per function with every metric and a side-by-side of
both texts: `<cache>/report-truthbench/{dc_wins,ida_wins,all_fail}.txt` (1,414 / 2,272 / 306 functions);
`report-reach_tag_test/` (119 / 264 / 55).

| metric | dc better | IDA better | examples where dc is better | examples where IDA is better |
|---|---:|---:|---|---|
| equivalent | **395** | 61 | aux_rawset, auxsetstr, getupvalref, lua_arith (IDA: lost argument registers, stale memory) | f_call, lua_checkstack, luaL_checkoption, luaB_collectgarbage |
| compiles | **61** | 0 | exp2reg, changedline, luaG_getfuncline, luaD_throw | |
| call arg count | **144** | 9 | gettable, getupvalref, lua_callk, lua_closeslot (IDA: `sub_1400013B0()` for a 2-argument callee) | resume, cJSON_ParseWithLengthOpts, parse_array |
| param count | **105** | 28 | gettable, getupvalref, lua_compare, lua_copy | resume, read_number, time, difftime |
| return class+width | **777** | 298 | auxgetstr, finishrawget, lua_absindex, lua_dump | aux_upvalue, getupvalref, lua_getupvalue |
| indirect call args | **59** | 4 | luaD_rawrunprotected, dumpConstants, dumpDebug | updatewindow, tb_cxx_run |
| strings / constants | **38 / 13** | 13 / 1 | checkcontrol, luaL_newmetatable, luaopen_base; genstep, luaS_hash | findfield, warnfcont, luaB_print (`"\n"`, `"."` printed as `&unk_...`) |
| switch present | **47** | 24 | luaL_tolstring, luaK_finish, dumpConstants | dumpFunction, check_readonly, funcargs, luaY_parser |
| callee recall / precision | **25 / 20** | 0 / 0 | internal_malloc/free/realloc; cJSON_Add*ToObject | |
| param class+width | 34 | **1,301** | | aux_upvalue, index2value, lua_getmetatable (dc: `__int64 a1` for `lua_State *L`) |
| void / non-void | 6 | **155** | | luaL_addlstring, luaL_addstring, luaL_unref, freeexp (dc: `__int64` for a void function) |
| casts | 229 | **1,615** | | aux_rawset, aux_upvalue, finishrawget, index2stack |
| gotos / `while(1)` | 73 / 5 | **130 / 68** | lua_settable, luaL_traceback | luaK_infix (75 gotos vs 21), getobjname, dumpDebug, llex |

### Fix themes for dc, by how many functions they would move

1. **Pointer parameters printed as `__int64`** (param class 22.7% vs IDA 59.0%): 1,301 functions where
   IDA types the parameters better; it also drives most of the cast excess below.
2. **Casts** (15.6 per function vs 10.1; reach_tag_test 108 vs 59): 1,615 functions with at least two
   more than IDA; typed pointer parameters and locals remove most of them.
3. **`__int64` return on void functions**: 1,011 functions get void/non-void wrong (IDA 862, Ghidra 323);
   155 where IDA is right. The rax a callee left behind is not a return value.
4. **Call-argument width from the callee's narrow use**: f_call passes `*(_WORD *)(a2 + 8)` where the
   machine does `mov r8d, [rdx+8]`; gethexa passes `*(_BYTE *)a1` for `mov edx, [rcx]`. Most of dc's 127
   `call-arg-r8/rdx/r9` failures; 24 of the 61 functions IDA gets equivalent and dc does not.
5. **Unsigned-by-default 64-bit values and constants**: `(__int64)(*(_QWORD *)(a1 + 0x28) - ...) >> 4`
   shifts logically where the machine does `sar` (lua_checkstack: a call-count mismatch);
   `v1 + 0x8000000000000001` makes a signed compare unsigned (luaE_setdebt: memory mismatch). Behind
   most of the 39 call-count, 37 return and 18 memory failures.
6. **Gotos and `while(1)`**: 539 functions with a goto (IDA 421), 504 with `while(1)`/`for(;;)` (IDA 216);
   130 / 68 functions where IDA is clearly better (luaK_infix 75 gotos vs 21, dumpDebug 8 `while(1)` vs 0).
7. **Short string literals printed as `&unk_...`** (`"\n"`, `"."`): 35 functions miss a source string;
   13 where IDA shows it.
8. **Switch recovery**: 24 functions where IDA finds the source's switch and dc does not (dumpFunction,
   funcargs, luaY_parser, test_then_block).
9. **Field accesses**: 0.5% of struct accesses as `p->f` (IDA 2.3%, without PDB both are low); dc's type
   DB (`--types`) is not used by this benchmark yet and is the obvious next measurement.
10. **Float returns and arguments** (`xmm0` 17, `call-arg-xmm1/2` 5; numarith, luaV_modf, loadNumber).

### Limits

- The harness does not model callee side effects beyond an out-parameter fill; `uncheckable` (≈4.6% of
  truthbench for every engine) hides functions whose inputs need real data structures.
- IDA is used out of the box, one function at a time (no interactive prototype propagation, no
  `decompile_many` pass first); a second pass with refreshed callee types might help it.
- Virtual calls are checked by argument count only (the slot is recorded in the truth, not yet scored).
- reach_tag_test widths come from dc's summaries (upper halves forgiven for all engines).
- No model-based readability judgement (no API key configured).

### After the `dccast` round (2026-10-13, branch `dccast`, on main 0c86909)

Import prototype table, narrow call results, frame structs, narrowing casts, pointer parameters from callers, void
for functions nobody visible reads (DECOMPILER.md, "imports, call-result widths and frame structs"). Same pinned
binaries and harness; "before" = main 0c86909 (the table above, re-measured here), "after" = this branch.

| truthbench (3,138) | dc before | **dc after** | IDA 9.3 | Ghidra |
|---|---|---|---|---|
| compiles | 100.0% | **100.0%** | 98.1% | 98.4% |
| equivalent (of all) | 92.0% (O2 1421, O1 1466) | **92.1%** (O2 1422, O1 1468) | 75.5% | 71.8% |
| param count exact | 97.4% | **98.5%** | 95.7% | 77.3% |
| param class (int / ptr / float) | 89.5% | **95.6%** | 59.0% | 55.0% |
| param class+width | 88.8% | **94.8%** | 57.4% | 53.3% |
| return class+width | 57.2% | **59.3%** | 22.2% | 39.0% |
| return signedness (int) | 55.0% | **57.0%** | 6.0% | 21.0% |
| void / non-void exact | 77.7% | **80.6%** | 72.5% | 89.7% |
| call arg count (direct) | 99.3% | **99.4%** | 92.0% | 82.3% |
| casts / fn | 12.80 | **10.87** | 10.08 | 13.32 |
| raw `*(T *)(p + n)` / fn | 6.18 | **5.68** | 6.69 | 5.92 |
| gotos / fn, `while(1)` / fn | 0.89, 0.24 | 0.88, 0.24 | 0.67, 0.09 | 0.59, 0.08 |

| reach_tag_test (342) | dc before | **dc after** | IDA 9.3 | Ghidra |
|---|---|---|---|---|
| compiles | 100.0% | **100.0%** | 89.2% | 87.7% |
| equivalent (of all) | 86.3% | **86.3%** | 59.9% | 48.5% |
| casts / fn | 105.4 | **85.8** | 58.7 | 57.4 |
| raw `*(T *)(p + n)` / fn | 55.7 | **47.4** | 29.9 | 30.1 |

Which change moved the cast count (truthbench O2 binary, total casts counted with the benchmark's own pattern; 22,811
before): call-result variables and import prototypes -851, stack-argument candidates no longer fusing locals -215,
frame structs -791, narrowing casts on stores / returns / masks -833, pointer parameters from callers -490,
widened arguments of prototyped callees -150 (the figures are cumulative steps, measured one after the other).
Per theme:

1. **Import prototypes.** A call such as `getc(a1)` now has its argument and an `int` result (the lost argument of
   `fwrite`/`getc` calls came from the guessed arity); variables holding 4-byte call results are `int` instead of
   `__int64` with `(int)v` at every use (`(int)` casts on O2: 2,133 -> 1,156 in dc against IDA's 509; the remaining ones
   are results of user functions dc declares 8 bytes wide because their callers are unknown). Pointer arguments of table imports print without `(__int64)`. The table is checked by construction
   against the imports the two binaries use (78 names, every one prototyped from the MS headers); the truth file
   has no per-import argument count, so the check is the 99.4% direct-call argument count and the equivalence run.
2. **Casts.** Top sources found in the 30 functions with the largest excess over IDA (0x40830, 0xA040, 0x44550, 0x1B270,
   0x14470 ...): 4-byte results in `__int64` variables, `(__int64)"literal"` and `(__int64)&unk_` arguments to
   callees whose parameter dc did not know to be a pointer, stack blobs (`*(_DWORD *)&v19`, `*(_DWORD *)((char *)&v19 + 4)`),
   `(char)`/`(__int16)`/`(unsigned __int8)` on stored values and masked operands, and `(unsigned __int64)(unsigned int)`
   double casts on widened arguments. All five are fixed; what is left (excess over IDA on O2: 908 `_BYTE *`, 716 `void *`, 647 `int`
   casts; total 19,459 against IDA's 18,019, 22,811 before) is pointer-typed locals and results of callees of unknown width.
3. **Void.** 80.6% (IDA 72.5%, Ghidra 89.7%). On O2, of the 341 functions the PDB says are void and dc printed non-void,
   52 are now void; 17 more truth-non-void functions turned void (a deliberate result that no visible caller reads,
   and wrongly judged pass-throughs). Functions reached only through a table or without a caller keep a result they
   compute themselves (a `lea rax` / `mov rax, [..]` that reaches `ret`: 31 truth-void and 36 truth-non-void functions
   end that way; no separating feature found). Readable output keeps IDA's non-void for these:
   `REVERSEME_DC_READABLE_VOID=1` prints the compilable-mode result in readable output; it moves the `compare`
   composite 92.3 -> 91.9 (ret kind agreement with IDA 82.7% -> 74.0%), so it is off by default.

Gates on the branch (build run with its own cache): `compare reach_tag_test.exe --corpus --no-fetch` composite vs IDA
92.3 (main 92.3; vs Ghidra 89.6, unchanged; call-arg agree 90.1 -> 90.2, const recall 81.5 -> 81.2 on the Ghidra side
71.4 -> 70.9); semantic corpus 335 ok / 0 MISMATCH / 7 uncheckable, sets 22/22 (64 seeds), 13/13 (32), haloreach 11/11;
haloreach emit-compile 33,515 / 33,515 without and with `--types`; printer_checks 22/22; equivalence sample 456 / 470
(main 456 / 470; one function fixed, 0x22F424, one failing in its place, 0x2FD1A0, a `ret-upper` difference),
`haloreach_equiv.txt` / `_eqreg.txt` clean; help_selfcheck, cli_regress 74/74, sql 33/33, emit_msvc 0 failures, usertypes 0
failures (expected outputs of 0x1381C, 0x53B88, 0x26DBFC updated: int-sized call results, frame struct, no narrowing casts).
Semantic-gate changes the branch needed: the emulator models an import's `int` result as 32 bits (a call or `jmp [IAT]`),
as the lifted IR does, and a stack-argument candidate load wider than its slot stays a memory read.

Left open: pointer-typed locals (most remaining `(T *)` / `(void *)` casts), the width of results of functions with
unknown callers, library-signature names do not feed the prototype table, and gotos / `while(1)`.


### Where dc already beats IDA, and where IDA beats dc (truthbench, functions)

A function counts for a metric when one engine is clearly better on it (a boolean that differs, a share
0.5 apart, a count 2 apart). Worklists, one entry per function with every metric and a side-by-side of
both texts: `<cache>/report-truthbench/{dc_wins,ida_wins,all_fail}.txt` (1,414 / 2,272 / 306 functions);
`report-reach_tag_test/` (119 / 264 / 55).

| metric | dc better | IDA better | examples where dc is better | examples where IDA is better |
|---|---:|---:|---|---|
| equivalent | **395** | 61 | aux_rawset, auxsetstr, getupvalref, lua_arith (IDA: lost argument registers, stale memory) | f_call, lua_checkstack, luaL_checkoption, luaB_collectgarbage |
| compiles | **61** | 0 | exp2reg, changedline, luaG_getfuncline, luaD_throw | |
| call arg count | **144** | 9 | gettable, getupvalref, lua_callk, lua_closeslot (IDA: `sub_1400013B0()` for a 2-argument callee) | resume, cJSON_ParseWithLengthOpts, parse_array |
| param count | **105** | 28 | gettable, getupvalref, lua_compare, lua_copy | resume, read_number, time, difftime |
| return class+width | **777** | 298 | auxgetstr, finishrawget, lua_absindex, lua_dump | aux_upvalue, getupvalref, lua_getupvalue |
| indirect call args | **59** | 4 | luaD_rawrunprotected, dumpConstants, dumpDebug | updatewindow, tb_cxx_run |
| strings / constants | **38 / 13** | 13 / 1 | checkcontrol, luaL_newmetatable, luaopen_base; genstep, luaS_hash | findfield, warnfcont, luaB_print (`"\n"`, `"."` printed as `&unk_...`) |
| switch present | **47** | 24 | luaL_tolstring, luaK_finish, dumpConstants | dumpFunction, check_readonly, funcargs, luaY_parser |
| callee recall / precision | **25 / 20** | 0 / 0 | internal_malloc/free/realloc; cJSON_Add*ToObject | |
| param class+width | 34 | **1,301** | | aux_upvalue, index2value, lua_getmetatable (dc: `__int64 a1` for `lua_State *L`) |
| void / non-void | 6 | **155** | | luaL_addlstring, luaL_addstring, luaL_unref, freeexp (dc: `__int64` for a void function) |
| casts | 229 | **1,615** | | aux_rawset, aux_upvalue, finishrawget, index2stack |
| gotos / `while(1)` | 73 / 5 | **130 / 68** | lua_settable, luaL_traceback | luaK_infix (75 gotos vs 21), getobjname, dumpDebug, llex |

### Fix themes for dc, by how many functions they would move

1. **Pointer parameters printed as `__int64`** (param class 22.7% vs IDA 59.0%): 1,301 functions where
   IDA types the parameters better; it also drives most of the cast excess below.
2. **Casts** (15.6 per function vs 10.1; reach_tag_test 108 vs 59): 1,615 functions with at least two
   more than IDA; typed pointer parameters and locals remove most of them.
3. **`__int64` return on void functions**: 1,011 functions get void/non-void wrong (IDA 862, Ghidra 323);
   155 where IDA is right. The rax a callee left behind is not a return value.
4. **Call-argument width from the callee's narrow use**: f_call passes `*(_WORD *)(a2 + 8)` where the
   machine does `mov r8d, [rdx+8]`; gethexa passes `*(_BYTE *)a1` for `mov edx, [rcx]`. Most of dc's 127
   `call-arg-r8/rdx/r9` failures; 24 of the 61 functions IDA gets equivalent and dc does not.
5. **Unsigned-by-default 64-bit values and constants**: `(__int64)(*(_QWORD *)(a1 + 0x28) - ...) >> 4`
   shifts logically where the machine does `sar` (lua_checkstack: a call-count mismatch);
   `v1 + 0x8000000000000001` makes a signed compare unsigned (luaE_setdebt: memory mismatch). Behind
   most of the 39 call-count, 37 return and 18 memory failures.
6. **Gotos and `while(1)`**: 539 functions with a goto (IDA 421), 504 with `while(1)`/`for(;;)` (IDA 216);
   130 / 68 functions where IDA is clearly better (luaK_infix 75 gotos vs 21, dumpDebug 8 `while(1)` vs 0).
7. **Short string literals printed as `&unk_...`** (`"\n"`, `"."`): 35 functions miss a source string;
   13 where IDA shows it.
8. **Switch recovery**: 24 functions where IDA finds the source's switch and dc does not (dumpFunction,
   funcargs, luaY_parser, test_then_block).
9. **Field accesses**: 0.5% of struct accesses as `p->f` (IDA 2.3%, without PDB both are low); dc's type
   DB (`--types`) is not used by this benchmark yet and is the obvious next measurement.
10. **Float returns and arguments** (`xmm0` 17, `call-arg-xmm1/2` 5; numarith, luaV_modf, loadNumber).

### Limits

- The harness does not model callee side effects beyond an out-parameter fill; `uncheckable` (≈4.6% of
  truthbench for every engine) hides functions whose inputs need real data structures.
- IDA is used out of the box, one function at a time (no interactive prototype propagation, no
  `decompile_many` pass first); a second pass with refreshed callee types might help it.
- Virtual calls are checked by argument count only (the slot is recorded in the truth, not yet scored).
- reach_tag_test widths come from dc's summaries (upper halves forgiven for all engines).
- No model-based readability judgement (no API key configured).

### After the `dcread2` round (2026-10-14, branch `dcread2`, on main 3425972 = 0.2.6)

Pointer locals, narrow variables, frame arrays, pointer returns, library names, readable void, switch recovery (DECOMPILER.md,
"Fixed: pointer locals, narrow variables, frame arrays and library names"). Same pinned binaries and harness (typed arena);
"before" = main 3425972 built and measured here, "after" = this branch. IDA and Ghidra are the columns of the `dccast` table.

| truthbench (3,138) | dc before | **dc after** | IDA 9.3 | Ghidra |
|---|---|---|---|---|
| compiles | 100.0% | **100.0%** | 98.1% | 98.4% |
| equivalent (of all) | 95.4% | **95.5%** (+5 fixed, 1 lost: `parse_number` O1, `mem`) | 78.9% | 75.2% |
| param class+width | 94.8% | 94.8% | 57.4% | 53.3% |
| return class+width | 59.3% | **70.6%** | 22.2% | 39.0% |
| void / non-void exact | 80.6% | 80.6% | 72.5% | 89.7% |
| indirect call slot | 91.8% | 91.8% | 60.5% | 23.5% |
| casts / fn | 11.17 | **9.59** | 10.08 | 13.32 |
| raw `*(T *)(p + n)` / fn | 5.84 | **5.04** | 6.69 | 5.92 |
| field accesses `p->f` share | 15.5% | 16.5% | 2.3% | |
| switch present iff source switch | 96.5% | **96.6%** | | |
| gotos / fn, `while(1)` / fn | 0.30, 0.13 | 0.30, 0.12 | 0.67, 0.09 | 0.59, 0.08 |

| reach_tag_test (342) | dc before | **dc after** | IDA 9.3 | Ghidra |
|---|---|---|---|---|
| equivalent (of all) | 88.3% | **88.3%** | 62.9% | 54.4% |
| casts / fn | 90.57 | **78.04** | 58.7 | 57.4 |
| raw `*(T *)(p + n)` / fn | 49.21 | **38.88** | 29.9 | 30.1 |
| gotos / fn | 1.15 | 1.14 | | |

Where the casts went (truthbench O2 binary, the benchmark's own cast pattern on dc's text, steps measured one after the other;
19,931 before, IDA 18,019): narrow variables and 64-bit literals -1,107, pointer returns and `void *` definitions retyped as scalar
pointers -395, string literals to `_BYTE *` -88, `p + k` element steps and lea-style address uses no longer forcing `void *` -855, typed
frame addresses -246, frame arrays -242, then +33 for the byte-offset callee of indirect calls (the slot metric reads it); **17,047
after** (-14.5%). By kind: integer casts 6,048 -> 4,917 (IDA 4,388), pointer-deref casts 10,845 -> 9,304 (IDA 12,154), other
pointer casts 3,038 -> 2,826 (IDA 1,477). Per function dc has fewer casts than IDA in 757 functions and more in 504 (O2); the excess left is in a few
large functions (`luaV_execute`, `inflate`) and in `(T *)&off_X` arguments (reach_tag_test: 1,577).

Three examples:

```
sub_140026010 (luaM_growvector caller)
before  __int64 v1; __int64 v6;                       after  _DWORD *v1; int v6;
        v1 = a1[11];                                         v1 = (_DWORD *)a1[11];
        v6 = *(int *)(v1 + 8);                               v6 = v1[2];
        v7 = v6 + v6 * 2;                                    v7 = v6 + v6 * 2LL;
        *(_DWORD *)(v1 + 8) = (int)v6 + 1;                   v1[2] = v6 + 1;

sub_140003800 (frame region passed to a _QWORD * parameter)
before  _BYTE v6[144];                                after  _QWORD v6[18];
        if ( sub_140011360(a1, v1, (_QWORD *)v6) == 0 )      if ( sub_140011360(a1, v1, v6) == 0 )

sub_140049110 (callee sub_14004A470 returns a pointer on every path that returns an address)
before  v1 = (_QWORD *)sub_14004A470(a1, a2, 0);      after  v1 = sub_14004A470(a1, a2, 0);   /* void *__fastcall sub_14004A470 */
```

Readable void (`REVERSEME_DC_READABLE_VOID`), measured on the truthbench O2 binary against the PDB: of the 154 functions the whole
compilable analysis turns void in readable output, 145 are void in the source (94%); by the module scan's class, "every direct
caller ignores the result" 111 of 112 flips (99%), "the address escapes" 21 of 24, "nothing calls it" 19 of 24. Voidness right in
readable output: 63.4% default, 70.1% with class `a`. `compare reach_tag_test.exe --corpus` vs IDA: 93.1 default, 92.9 with `a`
(ret kind agreement 82.7% -> 77.2%), 92.8 with `=1`; vs Ghidra 91.1 / 91.6 / 91.8 (ret kind 47.4% -> 60.2%, Ghidra marks them void too). The
gate is 93.0 and the rest of the round already costs 0.3 (below), so class `a` is opt-in; compilable output (what the truthbench
void row scores) is unchanged.

Gates on the branch (every gate on the final commit, fresh scratch roots): `compare reach_tag_test.exe --corpus --no-fetch` composite
vs IDA **93.1** (main 93.4; vs Ghidra 91.1, main 91.3). What moved: const recall 81.2% -> 77.6% (weight 8: -0.3) -- byte offsets become
element indices (`a1[11]` for `*(_QWORD *)(a1 + 0x58)`, `v6[2]`, `p + 3`), which is the cast reduction itself; call-arg agree 90.2%
and callee recall 92.9% unchanged; ret kind 82.7% unchanged. Semantic (IR and AST interpreter): the 335-function corpus 0 MISMATCH
(7 uncheckable, as before), sets 22/22 (64 seeds), 13/13 (32), 35/35 (64), haloreach 11/11; a 500-function random sample of
reach_tag_test (seed 11): 496 ok, 1 MISMATCH (`0x1161980`, the same on main), 3 uncheckable. Truthbench both corpora: 100% compile,
equivalent +0.13 points. haloreach: emit-compile 33,515 / 33,515 without and with `--types`; `printer_checks.py` 35/35 (33 + two
units that did not compile before the fix: an unaligned frame-array address is `char *`), the truthbench set 6/6; equivalence sample
456 / 470 (main 456), `haloreach_equiv.txt` 19/19, `_eqreg.txt` 15/15; decompile-all CPU on haloreach: cold full runs vary with the load of the
machine (main 631 and 569 s user, this branch 591 to 629 s); alternating runs on a 3,000-function sample: 213.1 / 213.6 s against main's
216.4 / 214.7 s, no growth.
help_selfcheck, cli_regress 74/74, sql 33/33, emit_msvc 0 failures (the MSVC thread-local rewrite learned `dword_X * 8LL`), mcp, usertypes 0
failures (no expected output changed).

Harness findings: `accessed offsets are real fields` 92.0% -> 88.1% and `source constants` -0.1 are share artefacts, not worse text: the
aligned accesses became `p[n]` (not counted) and the unaligned ones stay in the denominator. Machines under load turn the 120 s
per-function timeout of decompile-all into false failures (13-16 of reach_tag_test's 342 functions at a load average of 50): a
timed-out function drops out of the table. `parse_number` O1 (`eq` -> `mem`) is the stack-layout noise of the equivalence harness:
a pointer difference between a frame buffer and a stub-filled `endptr` changes by 8 when clang lays the frame out differently.

Left open: the `(T *)&off_X` / `(void *)&unk_X` arguments (the emit layer's integer model for `&obj`), caller evidence for pointer
results (tried: 142 functions worse, 84 better), shared tails inside switch cases as `if (A || (S, B))`, case fallthrough and the
`for (;;) switch (state)` form of `inflate` / `luaV_execute`, a `sigs` set that names the static CRT's str*/mem* (none of the
two Halo binaries has them), and a real inter-procedural object typing for the `_QWORD *aN` loads (`v22 = (_QWORD *)a1[8]`: 381).


### After the `dcright3` round (2026-10-14, branch `dcright3`, on main 38ec600 = 0.2.7, merged with main 9416c1a)

Equivalence beyond the 500-function sample (haloreach.dll, `--types` trees, 16 seeds, `tools/emit/equiv.py`; "before" = 0.2.7
built here, same harness): 4,000 random functions (seed 101) and a held-out 3,000 (seed 202, disjoint), a 2,000-function float
sample (1,500 with a float/double/`__m128` in the signature, 500 with many float locals), then the 500 sample and the two regression lists.

| haloreach.dll | 0.2.7, old harness | 0.2.7, new harness | **dcright3** |
|---|---|---|---|
| 4,000 sample, equivalent / checkable (3,745) | 3,554 (94.9%) | 3,639 (97.2%) | **3,671 (98.0%)** |
| held-out 3,000, equivalent / checkable (2,815) | | 2,712 (96.3%) | **2,734 (97.1%)** (22 fixed, 0 lost) |
| float sample 2,000, equivalent / checkable (1,792) | | 1,620 (90.4%) | **1,644 (91.7%)** |
| 500 sample (470 judged) | 458 | | **463** |
| `haloreach_equiv.txt` / `_eqreg.txt` (`--listed-only`) | 19/19, 15/15 | | 19/19, 15/15 |
| `emit --compile`, plain and `--types` | 33,515 / 33,515 | | 33,515 / 33,515 |
| decompile-all CPU (user s, 16 jobs, load ~50) | 103 and 107 | | 103 and 107 |

Most of the first jump (94.9 -> 97.2) is the harness, not dc: leftover registers, stack out-parameters, ordinals, partial-width
returns, a wild-write leak between runs (DECOMPILER.md, "Fixed: equivalence on a 4,000-function sample"); dc itself is +32 functions
on the 4,000 and +22 on the held-out 3,000 (+0.8 points each), 0 regressions on the held-out sample.

Failure classes on the 4,000 (functions), new harness, 0.2.7 -> dcright3: `mem` 24 -> 14, `ret` 17 -> 15, `fault-rebuilt` 11 -> 4,
`xmm0` 8 -> 7, `call-arg-rdx` 6 -> 3, `call-count` 6 -> 2, `call-target` 4 -> 3, `call-arg-xmm*` 13 -> 10 (the integer and stack call-arg classes 20 -> 16), uncheckable 251 -> 251
(7% of the sample: every seed faults or times out on both sides; nothing to judge). What is left is listed in DECOMPILER.md.
Old-harness classes of the 0.2.7 tree on the same 4,000 (before the harness fixes): `ret` 54, `call-arg-rdx` 27, `mem` 27, `call-target` 12,
`ret-upper` 11, `fault-rebuilt` 11, `call-arg-xmm0` 7, `call-count` 7.

Three before/after examples (pseudo-C of the same function):
```
0x8DCD4  a1->field_33BD0 = a1->field_33BD0 + -(unsigned int)a2;        (zero-extends: machine: neg eax; cdqe)
         a1->field_33BD0 = a1->field_33BD0 + (int)-(unsigned int)a2;
0x1C3E70 v5 = (v3 + v4 & ~v3) - v4 + v2;                               (not r8: the upper half flips too)
         v5 = (v3 + v4 & ~(unsigned __int64)v3) - v4 + v2;
0x5878   int v42; v42 = sub_18091A180(2.0f);  ... / v42                (logf: an int local divided the result by 0)
         float v42; ...
```

`--strict-regs` (full 64-bit argument registers at calls), 4,000 sample: of 3,671 equivalent functions 257 (7.0%) differ only in
register bits no callee reads (44 above bit 31 only, 213 in bits 8-31: `mov cl, 1`, `mov r9b, 1`), 211 only in a leftover `xmm0`.
This is the rebuild workspace's `argument_width` / `missing_argument` class; C cannot write only the low byte of an argument
register, so dc does not try (DECOMPILER.md).

Truthbench (typed arena, harness facts of `dcbugs`; 0.2.7 rebuilt here as "before"): equivalent (of all) 97.4% (3,057) -> **97.5%**
(`call-arg-r8-upper` 4 -> 2), compile 100%, casts/fn 9.60 -> 9.56, void/non-void exact 80.7% -> 80.7%, return class+width 71.2% -> 71.2%,
param class+width 94.8% -> 94.8%, gotos/fn 0.30 -> 0.30; reach_tag_test (342) equivalent 90.4% -> 90.4%, casts/fn 78.14 -> 77.73.
Item 4 (`computesizes`, `tb_int_to_roman`: an accumulator kept in `eax` through a loop that reads it; `build_bl_tree` is already
`int`) was analysed, not changed (no rule that separates a count from a leftover cursor without the void/non-void metric paying).

Gates on the final commit (fresh scratch roots): `compare reach_tag_test.exe --corpus --no-fetch` composite vs IDA **93.1** (Ghidra 91.1);
`--semantic` 335 ok, 0 MISMATCH (7 uncheckable, as before); sets 22/22 (64 seeds), 13/13 (32), 35/35 (64), `haloreach_semantic.txt` 11/11;
`printer_checks.py` 49/49 (13 new entries); help_selfcheck, help_paths, cli_regress 78/78, sql 55/55, resources 64/64, mcp, emit_msvc
0 failures (also `RM_TEST_TYPES=1`), usertypes 0 failures.


### The Unicorn-based numbers have a measured false-equivalence rate (2026-10-20, branch `nativediff`)

Every equivalence number in this file runs the compiled C and the original in Unicorn on a sample (470-500 functions for the
haloreach gate, 4,000 rows for the larger runs). Real native execution of all 4,532 pure leaf functions of haloreach.dll and
2,193 functions that only call such functions (the original and the rebuilt DLL side by side in a Wine host, identical random
arguments and memory; docs/EMIT.md, DECOMPILER.md "Fixed: what real native execution finds") found 22 wrong leaf functions
(0.5%) and 84 wrong callers (3.8%) in the build the published numbers were measured on: the 4,000-row sample contained 7 of the
51 functions the host flagged, and `equiv.py` called 20 of the 51 `eq` when asked about them
(15 of those are loops clang deleted, 3 are original-only faults it skips by design). Run on the flagged functions it separates 23
of the 26 genuinely wrong ones (`ret` 14, `mem` 8, `ret-upper` 4 ...); the sample is the weak part, not the harness. After the fixes:
2 leaf (the original reads an uninitialised stack slot) and 65 caller differences (39 through that pair, most of the rest
image-pointer tables and one scalar-SSE lane model). Truthbench on this build (typed arena, `TRUTHBENCH_CACHE` seeded from gate026,
same harness for both): equivalent (of all) 96.5% (3,028 of 3,138) against 96.4% for the main binary of the same day;
reach_tag_test 89.8% against 89.8%. Gates: composite 93.1; `--semantic` 335 ok, 0 MISMATCH; sets 22/22, 13/13, 35/35, 11/11;
haloreach emit-compile 33,515 / 33,515 plain and `--types`; `printer_checks.py` 59/59; equivalence sample 462/469 checkable
(gate >= 458), `haloreach_equiv` 19/19, `_eqreg` 15/15.

## Agreement with IDA and Ghidra (regression gate)

Everything below is the agreement scorecard of `reverseme compare`: how close dc's text is to IDA's and
Ghidra's. It stays the regression gate for dc changes (composite **92.4** vs IDA must not drop), but it
is not the quality target: it rewards matching IDA where IDA is wrong (for example the 144 truthbench
functions where dc's call argument counts are right and IDA's are not).

### The benchmark

- **Binary:** `reach_tag_test.exe` (sha256 prefix `cbdd8448a87a433b`).
- **Corpus:** `tools/corpus/reach_tag_test.txt`, 342 functions:
  - 300 sampled by size with seed 1624 (`<64`: 30, `64-256`: 75, `256-1K`: 90, `1K-4K`: 75, `4K+`: 30);
  - plus about 4 hand-picked hard cases each for switch, nested loops, float/SSE, vtable/indirect
    calls, tail calls, `__try` SEH, C++ EH, large stack frames, struct-heavy, string-heavy and
    bit manipulation code.

  See `tools/corpus/README` for how it was chosen.
- **References:** `<dir>/cbdd8448a87a433b.{ida,ghidra}.jsonl`. They come from `tools/ref_ida.sh`
  (IDA 9.3 / Hex-Rays, from the existing `.i64`) and `tools/ref_ghidra.sh` (Ghidra 12.1.2,
  full-analysis project, `mode: analyzed`; built once with `tools/ref_ghidra.sh --exe <exe> --analyze`, 17 min).
- **Reference lookup order:** `$REVERSEME_REF_DIR`, then `<store>/.reverseme/ref`, then
  `<store>/.refcache`.

  When a reference is missing, `compare` runs the exporter to make it. Pass `--no-fetch` to
  turn that off.

```
reverseme compare reach_tag_test.exe --corpus --no-fetch [--jobs 16] [--engine legacy|dc|both] [--ref ida|ghidra|both] [--worst 25] [--json --per-fn] [--annotate] [--arity-check]
reverseme compare reach_tag_test.exe+0x678780 [--side-by-side] [--show ours|ida|ghidra|all]
```

## Metrics

Each metric is computed per function and then averaged. All are text-level, so any engine is
scored the same way. The reference's facts (call sites with argument counts, strings, constants,
control counts) come from the Hex-Rays and Ghidra syntax trees, not from regex on their text.

| metric | meaning | weight in composite |
|---|---|---|
| callee recall / precision | direct call targets we show vs the reference's call sites (F1) | 25 |
| call-arg agree | per call site, our argument count equals the reference's (`(...)` counts as a miss) | 20 |
| string recall | string literals the reference shows that we show | 8 |
| const recall | numeric constants the reference shows (ignoring 0/±1) that we show outside comments | 8 |
| param count ok | signature parameter count matches | 8 |
| ret kind ok | return kind (void / int-or-pointer / float) matches | 4 |
| structure | 1/(1 + gotos beyond the reference); halved if the reference has a switch and we have none, ×0.75 if a loop is missing | 12 |
| junk | `UNCERTAIN`, `...?`, `uninit`, raw register names, `(...)` placeholders, plus comments (a trailing comment on a declaration line is not counted) | 10 |
| line ratio | our non-empty code lines ÷ the reference's (full credit up to 1.25×) | 5 |

**Calibration.** Scoring one reference tool's text against the other gives the ceiling a "real"
decompiler reaches on this yardstick: IDA vs Ghidra refs **89.7**, Ghidra vs IDA refs **89.0**.
They disagree mostly on return kind, which is about 50% because Ghidra prints `void` for many
value-returning functions. Use the `vs ida` column as the primary yardstick.

## Baseline: legacy engine (2026-10-09, branch `decomp` @ the fast-forward to main)

| metric | legacy vs ida | legacy vs ghidra | ghidra vs ida (ceiling) |
|---|---|---|---|
| composite (0-100) | **55.4** | 56.0 | 89.0 |
| callee recall | 80.6% | 91.3% | 83.8% |
| callee precision | 90.4% | 95.1% | 92.3% |
| call-arg agree | **12.0%** | 12.0% | 86.5% |
| string recall | 96.9% | 97.5% | 97.8% |
| const recall | 56.8% | 49.3% | 83.7% |
| param count ok | 75.7% | 76.6% | 95.0% |
| ret kind ok | 82.2% | 52.6% | 51.8% |
| switch recovered | 60.0% | 69.0% | 77.1% |
| loop recovered | 97.6% | 97.6% | 99.4% |
| gotos / fn | **20.96** (ref 3.22) | 20.96 (ref 2.32) | 2.32 |
| junk / fn | **70.1** | 70.1 | 0.0 |
| comments / fn | **79.0** | 79.0 | 0.7 |
| line ratio | 1.51 | 1.46 | 1.11 |

Composite by category, legacy vs IDA:

| category | n | composite |
|---|---|---|
| size<64 | 30 | 68.1 |
| size64-256 | 75 | 59.5 |
| size256-1K | 90 | 54.2 |
| size1K-4K | 75 | 50.7 |
| size4K+ | 30 | 48.4 |
| bit_manip | 4 | 81.6 |
| struct_heavy | 4 | 69.5 |
| seh_try | 2 | 61.7 |
| tail_call | 5 | 59.2 |
| large_stack | 5 | 54.3 |
| seh_cxx_eh | 2 | 53.8 |
| switch | 4 | 51.5 |
| loops_nested | 4 | 47.6 |
| indirect_vtable | 4 | 43.8 |
| float_sse | 4 | 43.3 |
| string_fmt | 4 | 41.1 |

**Correctness baseline.** `func --verify` (tiling audit) passes on 339 of 342 corpus functions.
`0xE6D40`, `0x4A6DB0` and `0xD4890` already failed before any decompiler change.
`tests/truth.py` needs Windows paths and binaries that are not on this machine, so it can't run
here.

Runtime: the legacy engine decompiles the whole corpus in about 36 s on one thread.

## Legacy engine after the 2026-10-09 pass (branch `legacy`)

| metric | legacy vs ida | legacy vs ghidra | baseline vs ida |
|---|---|---|---|
| composite (0-100) | **82.2** | 82.0 | 55.4 |
| callee recall / precision | 85.4% / 93.6% | 96.2% / 97.4% | 80.6% / 90.4% |
| call-arg agree | 85.7% | 85.4% | 12.0% |
| string / const recall | 96.9% / 56.0% | 97.5% / 47.6% | 96.9% / 56.8% |
| param count ok | 88.0% | 88.3% | 75.7% |
| ret kind ok | 84.8% | 48.5% | 82.2% |
| gotos / fn | 15.05 (ref 3.22) | 15.05 (ref 2.32) | 20.96 |
| junk / comments per fn | 2.2 / 2.3 | 2.2 / 2.3 | 70.1 / 79.0 |
| line ratio | 1.01 | 0.97 | 1.51 |

What changed (all behind the same `func` / `compare` paths; `--annotate` restores the audit
comments): `src/CalleeArity.h` recovers each function's parameters and return kind from its
own code (path-sensitive read-before-write, recursive call summaries, tail calls, stack args,
variadic and noreturn detection); call sites take their arity from the callee; tail jumps
print as `return callee(args);`; returns come from the reaching definitions of rax;
`src/DecompFinish.h` places call arguments, strips clutter, forward-substitutes single-use
temporaries and removes the cheap gotos. `func --verify` still passes 339/342 (same three).

Still open on the legacy engine: gotos (15 vs 3: real structuring belongs to `src/dc`), const
recall (IDA prints struct offsets as array indices), switch recovery (60%), about 230 `return;`
in non-void functions where a reaching def of rax has no emitted line, and argument values for
slots whose setup the caller-side walk-back could not see (they come from the per-web namer).

## Biggest gaps at baseline, ranked by composite points lost (vs IDA)

1. **Call arguments are not in the call expression** (about 17.6 points lost). Arg agreement is
   12%. Calls print as `sub_X(...)` with a trailing `/* args: p1=p1, ...? [arity UNCERTAIN ...] */`
   comment. Arity is guessed from register setup inside the block, so any earlier call
   "clobbers" the evidence. The callee's own recovered parameters are never consulted.
   Example: `0x678780` prints `sub_140527AE0(...)` where IDA has `sub_140527AE0(*result)`.
2. **Gotos and flat structure** (about 8–10 points). 21 gotos per function vs 3 in IDA.
   `BuildRegionTree` is a stub (flat), so most conditionals become `if (c) goto loc_X;`.
   Examples: `0x3D1F20`, `0x122E3D0`.
3. **Comment and marker clutter** (about 9 points). 79 comments and 70 junk markers per function:
   `/* args: ... */`, `/* -> 0x... */`, `// (uninit-in-scope vars ...)`, `ret@+0x2D, yields lVar2`,
   `(...)`, `UNCERTAIN`.
4. **Temporaries and copy chains instead of expressions** (line ratio 1.5×; drives const recall
   down to 57%). The text-only pipeline has no value-flow analysis, so it prints chains like
   `lVar1 = (p2 + 0x50); lVar1 += 0x10;`. Offsets also get folded into names (`field_0x38`).
   Example: `0x1546300` is a 3-instruction tail-call thunk that IDA prints as
   `return sub_1400AA6B0(a2 + 96);`. We print `goto loc_1400AA6B0;`, and the callee is lost from
   the call metrics.
5. **Tail calls rendered as `goto loc_<other function>`** (callee recall 81%). It hits every
   function that ends in a `jmp` to another function (5 tail_call cases, plus many in the size
   buckets).
6. **Parameter and return recovery** (about 3.5 points). Param count is right 76% of the time,
   return kind 82%. Returns of `rax` after a test become "uninit" variables. Example: `0x678780`
   ends with `return iVar2; /* yields lVar2 */`.
7. **Switches** (60% recovered vs IDA's 100% on its own refs). Jump-table recovery runs as a text
   post-pass and misses byte-index tables and some bound patterns. Examples are the 4 `switch`
   corpus entries.
8. **Float/SSE and indirect calls** are the weakest categories (43–44). XMM values print as raw
   registers, and vtable calls print as `(*lVar15)(...)` with comment-only arguments.

## Engine plan

The legacy pipeline is text-in, text-out: one 14k-line `Decompile()` lifts each instruction
straight to a string, and regex post-passes rewrite those strings. Gaps 1, 2, 4 and 6 all need
real value flow (SSA def-use), which that design cannot add incrementally. A full-binary decompile
(`docs/FULL_DECOMP_PLAN.md`) also needs a reusable IR for bottom-up signature inference and a type
DB.

So the new engine lives in `src/dc/`:

- IR built from capstone;
- SSA over registers, flags and stack slots;
- expression propagation and dead-code elimination;
- callee summaries for arity and returns;
- dominator-based structuring;
- Hex-Rays-style C emission.

It sits behind `--engine dc` until it beats the legacy engine on this scorecard, and then becomes
the default.

## IR engine (`--engine dc`, 2026-10-09, branch `dc`)

| metric | dc vs ida | legacy vs ida | ghidra vs ida (ceiling) | dc vs ghidra |
|---|---|---|---|---|
| composite (0-100) | **91.3** | 55.4 | 89.0 | 89.5 |
| callee recall | 90.1% | 80.6% | 83.8% | 96.2% |
| callee precision | 96.4% | 90.4% | 92.3% | 97.6% |
| call-arg agree | **89.3%** | 12.0% | 86.5% | 87.7% |
| string recall | 98.4% | 96.9% | 97.8% | 98.5% |
| const recall | 83.7% | 56.8% | 83.7% | 74.6% |
| param count ok | 90.9% | 75.7% | 95.0% | 91.5% |
| ret kind ok | 82.7% | 82.2% | 51.8% | 48.8% |
| switch recovered | 97.1% | 60.0% | 77.1% | 100% |
| loop recovered | 100% | 97.6% | 99.4% | 100% |
| gotos / fn | **3.89** (ref 3.22) | 20.96 | 2.32 | 3.89 (ref 2.32) |
| junk / fn | 0.00 | 70.1 | 0.0 | 0.00 |
| comments / fn | 0.00 | 79.0 | 0.7 | 0.00 |
| line ratio | 1.06 | 1.51 | 1.11 | 1.00 |

Every category improves (lowest: float_sse 73, indirect_vtable 79, string_fmt 85; struct_heavy 100,
bit_manip 99.6). The corpus decompiles in about 12 s including every transitive callee summary
(legacy: 36 s). A 1-in-25 sample of all 66k functions (2,644) decompiles in 17.5 s with no failure,
no `[dc]` self-check marker, no unresolved flag/asm marker.

Caveats when reading the numbers:
- Part of the callee-recall gain (+3 points) comes from printing indirect calls Hex-Rays style,
  `(*(void (__fastcall **)(...))(p + 8))(...)`: the scorer counts IDA's `void (` as a call named
  `void`, so matching the style matches that artifact. The style is kept because it also shows the
  call's inferred prototype.
- `ret kind` and `param count` are scored against IDA's prototypes, which carry library type
  knowledge (`std::ios_base::~ios_base` is `void`); the dc engine infers both from code only.

**Correctness checks.** `func --engine dc --verify` (lifter tiling audit: every decoded instruction
is in exactly one block, blocks tile their byte ranges, nothing unsupported) passes on 342/342 corpus
functions (98,338 instructions, 0 unsupported). The emitter self-checks every function: a live
block that is not in the structured AST, or a goto whose label was lost, is printed as a
`// [dc] ... (decompiler bug)` line instead of being dropped silently. The corpus and the 2,644-function
sample print none. An instruction the lifter does not model prints as `__asm { ... }`.

### Architecture (`src/dc/`)

| file | role |
|---|---|
| `Image.h` | PE32+ model: sections, .pdata with CHAININFO fragments folded onto their owner, IAT, exports, string probes |
| `Ir.h/.cpp` | IR: immutable expression trees (`EP`), statements (assign/store/call/phi/asm), terminators, functions |
| `Lift.h/.cpp` | capstone decode along control flow inside the owner's extent, jump tables (incl. byte maps, late base registers), tail calls, noreturn calls; lifts x64 + SSE to IR with a tracked stack pointer |
| `Thread.cpp` | pre-SSA threading of flag-only branch blocks; return-block duplication (post-SSA) |
| `Slots.cpp` | frame accesses -> stack-slot variables unless the address escapes (regions bounded by the /GS cookie and register save slots; va_start home area) |
| `Ssa.cpp`, `Dom.cpp` | dominators / post-dominators, semi-pruned SSA over registers, xmm, flags, slots |
| `Simplify.cpp` | flags -> comparisons, width algebra, constant folding |
| `Opt.cpp` | expression propagation (memory-safe), mark-and-sweep DCE, trivial phis, flag phis -> bool phis |
| `Calls.cpp` | MS x64 convention: call arity from callee summaries (or local evidence), args, return values, variadics, the function's own signature |
| `Cleanup.cpp` | /GS cookie and callee-saved spills removed; partial-register merges narrowed to `char`/`__int16`/`int` |
| `SwitchTree.cpp` | sparse switches rebuilt from compare trees (interval sets), bound checks folded into switches |
| `OutSsa.cpp` | critical-edge splitting, Sreedhar-I phi copies, interference-based coalescing into variables |
| `Cfg.cpp`, `StructAst.cpp`, `StructRefine.cpp` | short-circuit `&&`/`||`, loops/if/switch structuring with post-dominator and region joins, while/do-while/for-less loop conditions, compare chains -> switch |
| `EmitVars.cpp`, `EmitExpr.cpp`, `Emit.cpp` | names (a1.., v1.., name provider), types, Hex-Rays-style C |
| `Dc.h/.cpp`, `Bridge.h/.cpp` | driver and the summary cache; CLI entry points |

**Callee summaries (the seed of whole-program signature inference).** `Decompiler::summary(rva)`
returns a function's parameter slots and kinds, return kind, noreturn flag, clobbered registers and
variadic flag. Callers take call arity and return value from it, and the lifter takes noreturn and
the clobber set from it, so a callee that leaves `rcx` alone keeps the caller's `rcx` alive across
the call. Summaries are computed bottom-up on demand along the whole call chain (on a 1 GiB stack
thread). A recursive function first sees a provisional summary and is re-analysed once if its
result differs. A whole-binary driver can call `summary()` in SCC post-order and `setSummary()` to
inject known prototypes before decompiling.

## dc correctness pass (2026-10-09, branch `fixdc`)

The text metrics above cannot see semantic errors (the BENCHMARK found 4 wrong functions out of 6
at composite 91.3). This pass added a semantic gate (DECOMPILER.md, "Semantic gate") and fixed what
it and the BENCHMARK found. Text metrics did not regress:

| metric | dc vs ida (before) | dc vs ida (after) | dc vs ghidra (after) |
|---|---|---|---|
| composite (0-100) | 91.3 | **91.7** | 89.9 |
| callee recall / precision | 90.1% / 96.4% | 90.0% / 96.4% | 96.2% / 97.6% |
| call-arg agree | 89.3% | 89.9% | 88.3% |
| string / const recall | 98.4% / 83.7% | 98.4% / 84.3% | 98.5% / 74.6% |
| param count ok | 90.9% | 93.3% | 93.9% |
| ret kind ok | 82.7% | 82.7% | 48.8% |
| switch / loop recovered | 97.1% / 100% | 97.1% / 100% | 100% / 100% |
| gotos / fn | 3.89 | **3.12** (ref 3.22) | 3.12 (ref 2.32) |
| junk / comments per fn | 0 / 0 | 0 / 0 | 0 / 0 |
| line ratio | 1.06 | 1.04 | 0.98 |

`func --verify`: 342/342 clean, no `[dc] ... (decompiler bug)` line on the corpus or on a 1-in-25
sample of the whole binary (2,655 functions).

**Semantic gate** (`compare reach_tag_test.exe --corpus --semantic --jobs 16`, 8 seeds, 25 s):

| set | ok | mismatch | uncheckable |
|---|---|---|---|
| corpus (342), first run of the gate | 311 | 6 | 25 |
| corpus (342), after the fixes | 335 | **0** | 7 |
| whole-binary sample 1 (every 97th function, 685), first run | 652 | 15 | 8 |
| sample 1, after the fixes | 674 | **0** | 11 |
| sample 2 (disjoint, 684) | 679 | **0** | 5 |
| regression set `tools/corpus/reach_tag_test_semantic.txt` (17), 64 seeds | 17 | 0 | 0 |

Uncheckable means no seed could be compared (machine timeouts on seeded loop counts, seeded values
used as non-canonical pointers, `_mm_cmpltps`). 315 of the 335 corpus `ok`s compared all 8 seeds.

**Does the gate have teeth?** Each fixed bug was re-introduced behind an environment switch and
the corpus re-run at 32 seeds (fixed build: 0 mismatches):

| re-introduced bug | corpus functions that MISMATCH |
|---|---|
| frame-address facts first-predecessor-wins (BENCHMARK R1) | 13 |
| flags read the operand the instruction already overwrote | 31 |
| propagation may reorder calls | 20 |

The regression set catches all three at 64 seeds (+0x4DB8D0 and +0xBDE250, +0xBEDEA0, +0x206880).

## C output compiles (2026-10-09, branch `dcprint`)

Method: `func <module> <rva>` per function, wrapped with a Hex-Rays `defs.h`-style prelude
(`_BYTE`..`_OWORD`, `BYTE1`, `COERCE_*`, `__ROL4__`.., `<immintrin.h>`) plus one declaration per
name clang reports undeclared (data globals by prefix, `xmmword_` as `_OWORD`, `unk_` as a byte;
callees `__int64 f()`), then `clang -fsyntax-only -std=gnu89 -fms-extensions -target
x86_64-pc-windows-msvc`. "Prototyped callees" declares each callee `__int64 f(__int64, ...)` with the
arity of its call sites instead. "Crude" is the first measurement: a 3-line prelude without
`_OWORD`, intrinsics or Hex-Rays helpers and `extern char X[];` for every global, so its residue is
declarations, not the printer. Functions that compile:

| set | before (main 2edd31a) | after | after, `--compilable` |
|---|---|---|---|
| haloreach.dll 1-in-100 sample (335), K&R callees | 215 (64.2%) | **334 (99.7%)** | |
| haloreach.dll second 1-in-100 sample (336) | | 335 (99.7%) | |
| haloreach.dll sample, crude | 144 (43.0%) | 197 (58.8%) | |
| reach_tag_test corpus (342), K&R callees | 68 (19.9%) | **342 (100%)** | |
| reach_tag_test corpus, prototyped callees | 48 (14.0%) | 107 (31.3%) | **342 (100%)** |
| haloreach sample, prototyped callees | | | 333 (99.4%) |
| reach_tag_test 1-in-97 whole-binary sample (684) | | 683 (99.9%) | |
| reach_tag_test corpus, crude | 50 (14.6%) | | |

Error messages by class, before -> after (K&R callees):

| class | haloreach sample | reach_tag_test corpus |
|---|---|---|
| syntax (`expected expression`, from C++ names with `::`, quotes, `?`) | 2 -> 0 | 5067 -> 0 |
| SSE / vector types (`.m128_f32`, mnemonic intrinsics, `_OWORD` = vector) | 551 -> 0 | 1835 -> 0 |
| pointer <-> int conversions, invalid operands | 220 -> 0 | 887 -> 0 |
| global shape (provider-named global indexed) | 0 -> 0 | 11 -> 0 |
| other (`return free(p)` of a void import; `FID_conflict:sprintf_s(...)` parsed as a label; `&v37 - v44` pointer difference) | 4 -> 1 | 2 -> 0 |

The one haloreach residue is a function the name provider calls `free`, which clashes with the CRT
declaration (emit layer). Crude residue on haloreach (138 functions): `_OWORD` undeclared, no
intrinsic declarations, `extern char X[]` globals used as scalars.

Text metrics: composite vs IDA 91.7 -> **92.4** (callee recall 90.0 -> 93.0%, precision 96.4 ->
98.2%: the real intrinsic names match the references' call sites; float_sse category 73.0 -> 83.8),
const recall 84.3 -> 84.0 (`_MM_SHUFFLE(2, 2, 2, 2)` instead of 170). Semantic gate unchanged:
corpus 335 ok / 0 mismatch / 7 uncheckable, regression set 17/17 at 64 seeds; `func --verify`
342/342.

## Inlined functions (2026-10-20, branch `inlinedet`)

Design, numbers and limits: DECOMPILER.md, "Inlined functions". Gate results of the branch (fresh scratch roots; the readable `func`
comments are the only change to default output, and `compare`, `decompile-all` and `emit` do not print them):

- composite 93.1 (main 93.1); `--semantic` corpus 335 ok / 0 MISMATCH / 7 uncheckable; sets 22/22 (64 seeds), devirt 13/13 (32), structure 35/35 (64),
  haloreach 11/11.
- haloreach.dll `decompile-all`: byte-identical `fn/*.c` to main (a85c703) for all 33,515 functions, 79 s user on main vs 72 s here; truthbench O2 and O1
  trees byte-identical too (so equivalence cannot move); `emit --compile` 33,515 / 33,515 plain and `--types`; printer_checks 49/49;
  equivalence 500-sample 463 / 469 checkable.
- ground truth (truthbench PDB `S_INLINESITE`): /O2 2,299 sites of 604 inlinees, median 9 instructions; detector conf >= 1: 74.5% correct, 26.9%
  of the 1,774 sites with an out-of-line inlinee found; conf 2: 80.0% / 15.6%; /O1 conf >= 1: 68.0% / 34.1%.
- collapse (`--collapse-inlines`, off): 30 regions in haloreach.dll, 11 in halo3.dll, semantic gate 0 MISMATCH; under 1% of the sites.

## Type import parity with Hex-Rays (2026-10-20, branch `typemap`)

What an imported database (`import --from ida`) does to the decompile, measured against Hex-Rays' own pseudocode for the same
database (idalib, a copy). Tools: `tools/typemap/bench_parity.py` (the table below), `make_mapped_db.py` (a scratch copy of
halo3.dll's database with the user's `c_bitstream` mapping: nested `s_bitstream_stack_entry` by value and as `[4]`, `const void *`,
`bool`, `Class::method` names, prototypes with names), `find_bitstream_users.py` (87 functions that hand their first argument to
the writers). The user's real database holds 22,801 functions, 19,034 names (300 user-named functions, 2,143 user-named data, 16,240
non-user data labels), 388 structs (36 unions, 41 `::` names, 143 nested struct members, 64 array members, 10 bitfields), 183
typedefs, 49 enums, 69 user prototypes (61 with parameter names, 14 with `const`, 13 `void`, 28 `__usercall`) + 701 inferred
ones, 378 typed globals, 79,945 comments (2,542 kept); it does **not** hold the `c_bitstream` mapping of the 0x75508 example (it
was saved before it), so the example is reproduced on the scratch copy.

| halo3.dll, 300 functions (87 user-mapped, 69 CRT user prototypes, rest IDA-inferred prototypes) | `->` | raw `*(T *)(p + n)` | casts | named locals | sig text == IDA |
|---|---|---|---|---|---|
| ours before import | 0 | 4,354 | 6,215 | 0 / 3,673 | 6 |
| ours after import | 2,568 | 3,902 | 6,300 | 251 / 3,671 | 105 |
| Hex-Rays | 2,632 | 3,341 | 5,239 | 337 / 4,234 | 300 |

| the 92 functions with a person-set prototype | `->` | raw | casts | named locals | sig == IDA | ret | param types | param names |
|---|---|---|---|---|---|---|---|---|
| before | 0 | 1,320 | 1,607 | 0 / 1,508 | 0 | 81 | 0 | 0 |
| after | 2,386 | 612 | 927 | 188 / 1,508 | 84 | 89 | 81 | 81 |
| Hex-Rays | 2,381 | 573 | 847 | 198 / 1,627 | 92 | | | |

reach_tag_test.exe (its own database: 686 user prototypes, 454 structs; 87 of the prototypes belong to functions Hex-Rays decompiles
with a body): signature text equal to IDA's 82 / 87 (name 85, return 85, parameter types 80, names 80); `->` 3 vs 6, raw 7 vs 10.

What moved it (all print-only, `src/dc/EmitSig.cpp`): the prototype's spelling and parameter names; `void` returns (liveness drops the
result nobody reads, `if (c) return; REST` -> `if (!c) { REST }`); locals named after the member they are loaded from (the first one
wins, later ones stay `vN`: Hex-Rays does the same, checked on 0x75E78 where `accumulator_bit_count` is 66 loads and one name) and
`result`; the signedness of a member / callee parameter; `+=` / `++` on members; `*((_DWORD *)p + 2)` through a user `void *`;
`(__int64)p` into an integer parameter; PtrParams' pointer guess stays on next to user types (raw derefs 4,627 -> 3,585 on the first
300); an untyped parameter handed to a user-typed callee takes its type; `__noreturn`, variadic `__cdecl`, `_onexit` -> `onexit`.
Left: the remaining signature gaps are dc's own type inference (IDA refines `__int64` returns and `int` parameters of functions whose
prototype it inferred itself), hex-versus-decimal constants (`+ 13` vs `+ 0xD`), `0x40u`, the `// ecx` register comments, and Hex-Rays
folding single-use temporaries (`v7`) into the store.

`--propagate-types` (derived argument types for callees nobody typed): 39 arguments in 39 functions on the 843-prototype halo3.dll
store (4 passes, 3,513 decompiles, 25 s once, stored); it changes 24 of the 300 functions above (casts 6,300 -> 6,274) and 495 of
the 23,277 functions of the compilable tree (2.1 %).

halo3.dll as a whole (MSVC 14.16.27050 LTCG, Rich header: 1,563 `Utc LTCG C++` objects; CRT objects from 14.29 and 14.31 as well):
`decompile-all --jobs 16` 23,277 functions, 0 failures, 30 s (27.7 s warm); `emit --compile` 23,238 / 23,241 before this branch, 23,241 /
23,241 after (three dc bugs: `case 1:` twice from an if chain testing the same value, a 2-byte load in a float context typed `__m128`,
xmm-lane bits passed to a pointer parameter; `tools/corpus/halo3_printer.txt`); with the 843 prototypes and 387 structs imported:
92.6 % -> 100 % after the pointer-guess / scalar-parameter rules (also with `--propagate-types`). 251 RTTI classes; `sigs` match 64
functions with the 14.16 sets (60 msvcrt, 3 libvcruntime, 1 msvcprt) and 30 with 14.29; names without an import: 3 exports + 64
signatures = 0.3 % of the functions, 2,246 (9.6 %) with the IDA names.

Gates (haloreach / reach_tag_test, no user types): composite 93.1 (main 93.1), semantic corpus 335 ok / 0 MISMATCH, sets 22/22,
13/13, 35/35, 11/11, haloreach emit-compile 33,515 / 33,515 plain and `--types`, printer checks 49/49 (+4/4 halo3), decompile-all
byte-identical to main a85c703 on haloreach.dll (33,550 functions) and on halo3.dll except the three fixed functions; truthbench
truthbench both corpora identical to main (96.4 % / 89.8 % equivalent, casts per function 9.55 / 77.68, raw derefs 5.05 / 38.99).

## Devirtualisation: levels, class-hierarchy analysis, module facts (2026-10-20, branch `devirt`)

Design, numbers and limits: DECOMPILER.md "Devirtualisation levels", release/DEVIRT.md. Default output is main's (`decompile-all` of haloreach.dll and
reach_tag_test.exe differ only by the new `/* devirt: sole implementation ... */` / `/* may be: ... */` comments: 2 and 735 files, 0 beyond the
comments). Gate results (default flags, scratch roots):

- composite 93.1 (main 93.1); `--semantic` corpus 335 ok / 0 MISMATCH / 7 uncheckable; sets 22/22 (64 seeds), devirt 13/13 (32), structure 35/35 (64),
  haloreach 11/11; at `--devirt=cha` the corpus is 334 ok / 0 MISMATCH / 8 uncheckable (the extra one holds a closed-world rewrite).
- haloreach.dll `emit --compile` 33,515 / 33,515; `help_selfcheck`, `cli_regress` 78/78, `sql` 55/55 (schema 6), `mcp`, `emit_msvc`, `devirt` (16, MSVC-built ground truth) pass.
- indirect call sites resolved (exact + sole + candidates, `--devirt=cha`): haloreach.dll 38 of 8,751 (main 12), halo3.dll 234 of 7,378 (main 20),
  reach_tag_test.exe 1,158 of 19,047 (main 20); class-family claims re-derived independently: 1,048 of 1,065 agree, 0 disagree (reach_tag_test.exe), 203 of 207 (halo3.dll).

## History

| date | engine | composite vs ida | arg agree | gotos/fn | junk/fn | notes |
|---|---|---|---|---|---|---|
| 2026-10-09 | legacy | 55.4 | 12.0% | 20.96 | 70.1 | baseline |
| 2026-10-09 | legacy after #1 | 69.6 | 81.1% | 20.96 | 46.3 | call args in the parens; arity from the callee's own code (CalleeArity.h) |
| 2026-10-09 | legacy after #2 | 75.5 | 81.1% | 20.96 | 2.4 | audit comments behind `--annotate`; unmodeled SIMD as `__op(...)` intrinsics |
| 2026-10-09 | legacy after #3 | 76.9 | 83.5% | 20.93 | 2.4 | tail calls as `return callee(args);` (callee recall 80.6% -> 84.0%) |
| 2026-10-09 | legacy after #4 | 79.1 | 85.7% | 20.90 | 2.3 | returns from reaching defs; param count 88.0% and ret kind 84.8% from CalleeArity summaries |
| 2026-10-09 | legacy after #5 | 79.7 | 85.7% | 20.90 | 2.2 | single-use temps folded into their use, dead temps dropped, `V = a; V += c` merged (line ratio 1.51 -> 1.06) |
| 2026-10-09 | legacy after #6a | 81.9 | 85.7% | 15.63 | 2.2 | goto->return inlining, unreachable-after-return removal, `if (c) goto L; S; L:` -> `if (!c) { S }` |
| 2026-10-09 | legacy after #6b | 82.2 | 85.7% | 15.05 | 2.2 | if/else diamonds from `if (c) goto A; S1; goto B; A: S2; B:` |
| 2026-10-09 | dc (first full pipeline) | 87.2 | 82.4% | 4.75 | 0.00 | IR engine: SSA + callee summaries + structuring + C emission; 342/342 `--verify`; corpus in 4.2 s |
| 2026-10-09 | dc | 90.6 | 89.1% | 5.18 | 0.00 | unbounded bottom-up summaries, recursion fixpoint, flag threading, compare-tree switches, region joins; structural self-check clean on all 342 |
| 2026-10-09 | dc | 91.3 | 89.3% | 3.89 | 0.00 | return duplication, loop-tail inversion, narrowing before signatures; self-check clean |
| 2026-10-09 | dc (fixdc) | 91.3 | 89.3% | 3.90 | 0.00 | lifter: frame-register facts meet over predecessors (stack-buffer pointer walks, BENCHMARK R1); flags snapshot operands the instruction overwrote; `y = x + c; if (x != K)` -> `if (y != K + c)` (const recall 83.7 -> 84.0) |
| 2026-10-09 | dc (fixdc) | 91.3 | 89.3% | 3.90 | 0.00 | semantic gate `func --check` (Unicorn vs IR interpreter); propagation keeps call order; /GS cookie in rax is Undef, not `return 0` |
| 2026-10-09 | dc (fixdc) | 91.6 | 89.9% | 3.91 | 0.00 | gate finds: callee-saved spills are not stack args, CRT float import summaries, `xor al,al; ret` through phis returns char (param count 90.9 -> 93.0); gate: 315 ok / 0 mismatch |
| 2026-10-09 | dc (fixdc) | 91.7 | 89.9% | 3.13 | 0.00 | simplification never drops a call; jump-table bound found through `movsxd` (phantom cases gone, gotos 3.91 -> 3.13); gate 336 ok / 0 mismatch |
| 2026-10-09 | dc (fixdc) | 91.7 | 89.9% | 3.12 | 0.00 | BENCHMARK R5: zero-extend casts unsigned, `x \| -1`, constant phis, float stack params, bit tests (const recall 84.0 -> 84.3) |
| 2026-10-09 | dc (fixdc) | 91.7 | 89.9% | 3.12 | 0.00 | gate on a 685-fn whole-binary sample: dropped return-register calls kept, noreturn import thunks, switch-bound fold only folds a range check; `.bss` seeded; `compare --semantic`; fabsf idiom; R7 record strings (func only); R8 summary cache (+0x697520 12.9 s -> 0.75 s warm, identical text) |
| 2026-10-09 | dc (dcprint) | 92.4 | 89.9% | 3.12 | 0.00 | C output compiles (clang, defs.h prelude + externs): corpus 19.9% -> 100%, haloreach 1-in-100 64.2% -> 99.7%; real `<immintrin.h>` intrinsics with vector domains (float_sse 73.0 -> 83.8), `(__int64)` for pointers in integer contexts, C identifiers, CRT prototypes, float bits; `func --compilable` |
| 2026-10-09 | dc (dcfix2) | 92.4 | 89.9% | 3.12 | 0.00 | whole-binary emit findings: calls past 16 args, deterministic SCC fixpoint for recursive summaries (cold = warm text), lane-only xmm params are float, VEX 4-operand forms / vbroadcast / movlps / 256-bit low-half model (unmapped `_mm_` 578 -> 0), shift + adc/sbb carry, cpuid outputs, `(void)`; haloreach.dll raw compile 33,391 -> 33,568/33,568 (emit fixes 877 -> 0); gate 335 ok / 0 mismatch, regression 17/17, verify 342/342 |
| 2026-10-09 | dc --types (dctypes) | 92.4 | 89.9% | 3.12 | 0.00 | opt-in type DB in the printer: struct-pointer params/returns/locals, `p->field`, `&p->field`, cast-cost local typing; haloreach.dll raw-offset derefs 344k -> 181k, 33,568/33,568 still compile; `(__int64)` 66k -> 82k (compilable), 21k -> 51k (readable); scorer counts `field_XX` as its offset (const recall 84.0 -> 83.9); gate 335 ok / 0 mismatch, regression 17/17, verify 342/342, IR byte-identical with/without `--types` |
| 2026-10-10 | dc (stubfix) | 92.4 | 90.1% | 3.13 | 0.00 | C that means what the IR means: W-bit compares (`!= 0xFFFF`), buffers not cut at the frame pointer, rax/xmm0 kept across callees that never write them, escaped stack params, import-thunk arity, chunk-aware function model; recompiled stubs MSVC 70 -> 12, clang 254 -> 101; gate 335 ok / 0 mismatch |
| 2026-10-11 | dc (regfix) | 92.4 | 90.1% | 3.12 | 0.00 | rebuild blockers: CFG dispatch stub calls rax (iterators keep r9), LTCG dead arguments / clobbered and garbage entry registers / the cookie are Undef (printed `0`), shr/sar signedness, unaligned `_mm_loadu`/`_UOWORD`, run-time `_alloca`, `va_start`, equality facts, lost compare-tree remainder; haloreach.dll uninitialised-read functions 5,303 -> 11, still 33,550/33,550 compile; param count 93.6 -> 93.9%, ret kind 81.0 -> 81.3%; gate 335 ok / 0 mismatch, regression 19/19, devirt 13/13, haloreach set 11/11 (main: 3 mismatch); MSVC /O1 reloc-identical 4,383 -> 4,396, median 0.793 -> 0.797 |
| 2026-10-11 | dc (argfix) | 92.4 | 90.1% | 3.12 | 0.00 | compiled-C vs machine equivalence harness (tools/emit/equiv.py + machfacts.py oracle): haloreach.dll 500-fn sample 90.2% -> 96.2% equivalent, regression set 19/19; `unread` -> 0 audited sound (0 of 433 register slots read by the callee); return width = written width (movzx returns `int`), unsigned widening of 4-byte call results, tail jumps keep a non-writing callee's rax, vcall `this` / tail-thunk forwarding, float bits for integer params, packed sign masks keep all lanes, exact NaN compares / float literals / double digits (compilable), clang prelude maxss/sqrtss; emit leaves out __chkstk and delay-load thunks, unique names vs types, Makefile with -msse4.2 -mpopcnt; ret kind 81.3 -> 82.5%; gate 335 ok / 0 mismatch, 19/19, 13/13, 11/11; uninit 11 -> 11; printer 22/22; MSVC /O1 reloc-identical 4,396 -> 4,459 |
| 2026-10-14 | dc (dcread2) | 93.1 | 90.2% | 1.14 | 0.00 | narrow variables for extended values, pointer returns from mixed evidence, frame arrays and typed frame addresses, `p + k` element steps, 167 more import prototypes: casts/fn 11.17 -> 9.59 (reach_tag_test 90.6 -> 78.0), return class+width 59.3% -> 70.6%, const recall 81.2% -> 77.6% (byte offsets became indices; composite -0.3 against main 93.4) |
| 2026-10-14 | dc (dcright3) | 93.1 | 90.2% | 1.14 | 0.00 | haloreach equivalence 4,000-sample 97.2% -> 98.0% (held-out 3,000: 96.3% -> 97.1%): narrow-parameter casts, unsigned neg/not widening, 64-bit bitwise/shift/not trees, signed global reads, float spill webs and float stack parameters, calls kept out of conditional operands, xgetbv, negative 64-bit import literals, UCRT thunk prototypes; truthbench 97.4% -> 97.5% |
| 2026-10-20 | dc (inlinedet) | 93.1 | 90.2% | 1.14 | 0.00 | `inlines` verb, `inline_sites` table, MCP tool and `// inlined:` comments in readable `func` (conf 2 only); opt-in `--collapse-inlines`; decompile output otherwise byte-identical to main (haloreach 33,515 fn/*.c, truthbench O1/O2); PDB-scored precision 74.5% / recall 26.9% (conf >= 1, /O2) |
| 2026-10-20 | dc (typemap) | 93.1 | 90.2% | 1.14 | 0.00 | imported prototypes print as the database spells them, Hex-Rays local names, `void` returns, `p->m += 4`, `*((T *)p + n)`, `--propagate-types`; halo3.dll 300-function parity table above; halo3.dll emit 23,241 / 23,241; no change without user types |
| 2026-10-20 | dc (nativediff) | 93.1 | 90.2% | 1.17 | 0.00 | native differential on the whole module (not a sample): float bits through an integer slot, 64-bit `1LL << n` / `(zext & 1) - 1` / `not`, byte masks against widened operands, sign-extended unsigned sums, hardware shift-count masks, frame addresses as a result, image-relative globals, tables printed as strings; 22 -> 2 wrong leaf functions of 4,532, 84 -> 65 of 2,193 callers; the CFG dispatch stub stays bytes (hybrid start-up) |
| 2026-10-20 | dc (devirt) | 93.1 | 90.2% | 1.14 | 0.00 | `devirt` verb, `vcall_sites` table, MCP tool, `--devirt=local` or `cha`: class-hierarchy analysis over RTTI, constructor/factory summaries, module-wide vtable facts, constant cells; default output unchanged except comments; reach_tag_test.exe resolved sites 20 -> 1,158 of 19,047 at cha |
