# Decompiler

ReverseMe has two decompiler engines. `func` uses **dc** unless told otherwise.
Scores, metrics and history are in [DECOMP_SCORECARD.md](DECOMP_SCORECARD.md).

| | dc (default) | legacy |
|---|---|---|
| Composite vs IDA (342-fn corpus) | **92.4** | 82.2 |
| Composite vs Ghidra | 90.0 | 82.0 |
| Call arguments agree with IDA | 90.1% | 85.7% |
| Gotos per function (IDA 3.22, Ghidra 2.32) | 3.13 | 15.05 |
| Semantic gate (machine code vs dc IR, corpus) | 335 ok, **0 mismatch**, 7 uncheckable | n/a |
| Switches recovered | 97.1% | 60% |
| Compiles with clang (defs.h prelude + externs; corpus / all of haloreach.dll, no fix pass) | **100% / 100%** | n/a |
| Code | `src/dc/` (one file per concept) | `src/NativeDecompile.cpp`, `CalleeArity.h`, `DecompFinish.h` |

For calibration, Ghidra itself scores 89.0 against IDA.

## Choosing an engine

```
reverseme func <module> <fn>                    # dc
reverseme func <module> <fn> --verify           # dc lift audit
reverseme func <module> <fn> --check            # dc semantic check against the machine code (see below)
reverseme func <module> <fn> --ir               # dc SSA IR
reverseme func <module> <fn> --engine legacy    # legacy pseudo-C
reverseme func <module> <fn> --raw              # legacy annotated disassembly (implies legacy)
reverseme compare <module> --corpus --engine both
```

Any legacy-only flag (`--raw`, `--asm`, `--annotate`, `--from/--to`, `--around`, `--full`,
`--bytes`) selects legacy automatically. Other verbs that embed decompiled text (`explain`,
`script`, `digest`) still use legacy.

## dc pipeline

1. **Lift** capstone output into IR blocks (`Lift.cpp`). `--verify` checks every decoded
   instruction lands in exactly one block.
2. **Stack slots → variables** for slots whose address never escapes.
3. **SSA**, flags threaded into boolean conditions before SSA so they never leak into output.
4. **Devirtualisation** (`Devirt.cpp`): a `call [vt+k]` whose vtable is known in the function becomes
   a direct call (see "Fixed: vtable calls" below); class-hierarchy analysis, constructor summaries and
   module-wide facts resolve more under `--devirt=cha` (see "Devirtualisation levels" below).
   **Calls** resolved against **callee summaries**: parameter slots and kinds, return kind,
   noreturn, actually-clobbered registers, variadic. Summaries are computed bottom-up along
   the call chain on demand (1 GiB stack thread) as a Tarjan SCC search: a recursive cycle is
   settled, once its root finishes, by resetting its members to a provisional summary and
   re-analysing them in address order until nothing changes (a member is redone when a member it
   calls changed; budget 8 analyses per member). The result depends only on the cycle, never on
   the entry point, decompile order or cache state.
5. **Optimise**: expression propagation, mark-and-sweep DCE, constant folding.
6. **Signature** inference, partial-register narrowing.
7. **Switches** from jump tables and compare trees.
8. **Out of SSA → structure** (`if`/`else`, `while`, `do`, `for`, `switch`, `break`/`continue`,
   return duplication; "Fixed: structuring" below).
9. **Emit C** in Hex-Rays style, names from the name provider (`rmnames`, see NAMES.md).

### Guarantees

- A block the structurer fails to place, or a goto whose label was lost, prints as
  `// [dc] ... (decompiler bug)`. It never disappears silently.
- An instruction the lifter doesn't model prints as `__asm { ... }`.
- The corpus (342 functions, 98,338 instructions) and a 1-in-25 sample of all 66k
  reach_tag_test functions produce neither.

### Semantic gate: does the C compute what the machine code computes?

The scorecard metrics are text-level: they cannot see a decompile that reads well and is wrong
(the BENCHMARK found 4 such errors in 6 hand-checked functions while the composite said 91.3).
The gate runs each function two ways on the same inputs and compares what they do:

- **machine**: the original bytes under Unicorn (`src/dc/SemEmu.cpp`);
- **dc**: dc's final IR, after out-of-SSA and CFG preparation, i.e. the form the C text is printed
  from, run by an IR interpreter (`src/dc/SemInterp.cpp`) that gives every operator its C meaning;
  and, since `dcstruct`, the **structured AST** the printer walks (`if`/`else`, loops, `break`/`continue`,
  `switch`, `goto` with its label) run by the same interpreter, so a wrong loop rewrite, a dropped copy or a
  lost label is a MISMATCH (printed as `structure: ...`). `REVERSEME_SEM_NOAST=1` runs the IR only.

The inputs are a seeded world that is a pure function of (seed, address), so neither side needs the
other's state: registers at entry are typical machine words (small ints, 0, -1, pointers into a
4 MiB heap arena or into the image, small floats); every byte nobody wrote is the image byte
(inside the PE, except `.bss`) or a seeded cell; `gs:` reads a seeded TEB page; `rsp` holds a magic
return address. Calls are never executed: both sides record the call (target, every argument dc
passes, compared against the registers / stack slots at the machine `call`) and "return" a seeded
value, with the registers the callee's summary says it clobbers set to seeded garbage. Compared per
seed: outcome (return / noreturn halt), return value (per dc's signature), the call sequence with
arguments, and every byte written outside the frame.

```
reverseme func <module> <fn>... --check [--seeds N] [--check-verbose]
reverseme compare <module> --corpus [file] | <rva>... --semantic [--seeds N] [--jobs N] [--verbose]
reverseme compare reach_tag_test.exe --corpus tools/corpus/reach_tag_test_semantic.txt --semantic --seeds 64 --jobs 8   # regression set
```

A function is `ok` when all compared seeds agree, `MISMATCH` when any differs (printed with the
first difference: which call, which argument, which bytes), `uncheckable` when no seed could be
compared. Seeds are drawn until N compare (at most 4N). A seed is skipped, not failed, when either
side faults (a seeded value used as a non-canonical pointer), times out (200k instructions or
statements, 400 calls), hits an operator the interpreter does not model, or when the dc side
compares or computes a NaN: dc prints `comiss; jbe` as `a <= b` like Hex-Rays does, which is
`!(a > b)` only for ordered values, and NaN payloads differ between the emulator and the host.

Requirements: libunicorn 2 at run time (`dlopen`; nothing is linked or vendored). Lookup order:
`$REVERSEME_UNICORN` (path to `libunicorn.so.2`), the system library, then
`tools/.uvenv/lib/python3*/site-packages/unicorn/lib/libunicorn.so.2` in a folder above the program (never the
current folder or `REVERSEME_ROOT`: code is not loaded from a folder somebody may have sent), created by
`python3 -m venv tools/.uvenv && tools/.uvenv/bin/pip install unicorn`.

Limits, by design: summaries are trusted (the stubs follow dc's own callee summaries, so a wrong
callee signature shows only where it changes this function's dataflow); callees' memory effects
are not modelled; the printer is not checked (the gate interprets IR, so a wrong cast in the text,
e.g. `(__int16)` for a zero-extend, is invisible to it).

Results (2026-10-09, 8 seeds): corpus 335 ok, 0 mismatch, 7 uncheckable; two disjoint 1-in-97
samples of the whole binary (685 + 684 functions) 674 + 679 ok, 0 mismatch. Re-introducing fixed
bugs as mutants makes it fail (corpus, 32 seeds): the frame-fact join bug 13 functions, the flags
read-after-write bug 31, removing the call-order guard 20.

Debugging a mismatch: `REVERSEME_SEM_TRACE=1` prints the machine trace, every dc branch/switch
decision and seed markers; `REVERSEME_DC_DUMP=<rva hex>` prints the IR after every analysis stage.

### Callee summary cache

Summaries are persisted in `<cache>/<sha16>.dcsum` next to the analysis index
(`REVERSEME_CACHE_DIR` or the store's `cache/`). The header carries the binary's sha256 and the
identity of the tool build (mtime and size of the running executable, as the index cache does);
any mismatch and the file is ignored and rewritten. After each top-level decompile the settled
summaries are merged with the file as it is now, written to a per-process temp file and
`rename()`d over it, so parallel processes never read a torn file. `REVERSEME_DC_NOCACHE=1`
bypasses it; a `REVERSEME_DC_DEPTH` bound disables it. `unit_set_enterable_by_player` (+0x697520,
which pulls in the whole HaloScript family) takes 12.9 s cold and 0.75 s warm; a warm corpus run
(cache filled by a reverse-order run) prints byte-identical text to a cold one in 2.5 s.

### Whole-binary hooks

`Decompiler::summary(rva)` and `setSummary(rva, s)` let a whole-binary driver compute
summaries in call-graph order and inject known prototypes. This is the entry point for
the full-binary decompile plan ([FULL_DECOMP_PLAN.md](FULL_DECOMP_PLAN.md)).

### Data records

In `func` output a read-only global whose leading fields point at read-only strings prints with
them, e.g. `assert_handle_slim_constant(&off_14161D228 /* "player_mapping_get_input_user(player_index)==NONE", "players.cpp:1260" */)`.
Detection is data-driven (pointer -> pointer -> string); a path field shows as `file:line` when an
int field follows it. The compare scorer runs with auto names and without these comments.

### C that compiles (branch `dcprint`)

`func` output is valid C for clang `-std=gnu89 -fms-extensions -target x86_64-pc-windows-msvc`
once the reader supplies declarations (the emit layer's job, see "Contract" below). Compile rate,
measured by wrapping each function with a defs.h-style prelude plus one extern per undeclared
name: 99.7% of a 1-in-100 haloreach.dll sample (was 64.2%), 100% of the reach_tag_test corpus
(was 19.9%), 99.9% of a 1-in-97 reach_tag_test sample (DECOMP_SCORECARD.md, "C output compiles").
What the printer does:

- **SSE.** The lifter names packed operations `_mm_<mnemonic>` (the IR and the semantic gate key
  on those). The printer maps them to the real `<immintrin.h>` intrinsics (`addps` -> `_mm_add_ps`,
  `psrlq xmm, 3` -> `_mm_srli_epi64`, `cvtdq2ps` -> `_mm_cvtepi32_ps`, ~150 forms). Every operand
  and result has a domain (`__m128`, `__m128d`, `__m128i`); a value of another domain goes through
  `_mm_castsi128_ps` and friends, a scalar through `_mm_set_ss` / `_mm_cvtsi32_si128`, a 16-byte
  load is `*(__m128 *)p`. Vector variables are typed by what defines them. Lane 0 reads
  `_mm_cvtss_f32(v)` / `_mm_cvtsd_f64(v)`; an xmm variable that is only ever read through lane 0
  is just a `float`. Folds: `(float)(int)x` (movd + cvtdq2ps), `-x` (xorps with a -0.0 mask),
  `_mm_set1_ps(s)` (shufps s, s, 0). No `_mm_<mnemonic>` is left unmapped on haloreach.dll;
  a 256-bit AVX operation is printed as two 128-bit ones, one per half.
- **Pointers in integer contexts.** dc's values are integers, but `&g`, `"str"`, `&v3`, a stack
  array and a function name are C pointers. Where C needs an integer (assignment to a variable, a
  store, a return, bitwise/multiplicative operands, the integer parameters of an indirect call's
  printed prototype or of a recursive call) they get `(__int64)`. Pointer arithmetic goes through a
  byte pointer (`(char *)&v5 + v2`), so C never scales an offset by the pointee size.
- **Float bits.** An integer operation on a float value uses its bits (`COERCE_UNSIGNED_INT(x)`,
  `_mm_cvtsi128_si32(v)`); a float parameter (callee summary) reads a load as `*(float *)p`; a global
  read as a float is `flt_`/`dbl_` (or `*(float *)&name` for a provider name).
- **Known prototypes.** `memset`/`memcpy`/`str*`/`wcs*`/`free`/`malloc`, `_Interlocked*`,
  `__stos*`, `__movs*` cast their pointer arguments the way Hex-Rays does
  (`memset((void *)(a1 + 0x10), 0, 0x20)`) and their pointer results to `__int64`.
- **Identifiers.** Names from the name provider become C identifiers: `c_bitstream::read_integer'::`47'::x_info`
  -> `c_bitstream__read_integer__47__x_info`; quotes, backticks and the `?` uncertainty mark go.
- An undefined value is an uninitialised local, as in Hex-Rays.

`func --compilable` additionally casts pointer arguments of direct calls to `(__int64)` (5.5k casts
on the corpus). Use it when every callee is prototyped from dc's summaries (`__int64 f(__int64, ...)`),
e.g. one translation unit holding many decompiled functions. The default output assumes K&R
externs (`__int64 f();`) for callees and stays readable: `sub_X(&v5, "name")`.

**Contract for the declarations** (what the measurement assumed): Hex-Rays `defs.h` types and
helpers (`_BYTE`.. `_QWORD`, `_OWORD` = `unsigned __int128`, `_UNKNOWN` = a byte, `bool`, `BYTE1`,
`__PAIR64__`, `COERCE_*`, `__ROL4__`.., `__isunordered`), `<immintrin.h>`, data globals by prefix
(`byte_/word_/dword_/qword_` the matching `_BYTE`..`_QWORD`, `xmmword_` `_OWORD`, `flt_` float,
`dbl_` double, `unk_` `_UNKNOWN`), provider-named globals any type (dc only takes their address or
indexes them through a cast), callees `__int64 f()` (or prototyped plus `--compilable`). A global
both indexed (`dword_X[i]`) and accessed whole must be declared as an array by the emit layer and
is then not assignable: the remaining global-shape errors are the emit layer's.

### Struct types from the type DB (`--types`, branch `dctypes`)
`func … --types`, `decompile-all … --types`, `emit … --types` and `compare … --types` load the
whole-program type DB ([TYPES.md](TYPES.md), cached facts + ~1 s solve) and the C printer
(`src/dc/EmitTypes.cpp`) uses it. **Only printing changes**: the IR is built before the DB is
consulted (`func --ir` with and without `--types` is byte-identical on the 342-function corpus), so
the semantic gate is unaffected. Opt-in for now.

- **Parameters / returns**: a struct pointer when the DB signature says so (`Decompiler::typedParam`,
  `typedRet`: K_PTR, pointee type, delta 0, dc's own param is 8 bytes and the counts agree). One rule
  serves the callee's prototype, every caller's argument conversion (`--compilable`) and emit's
  `protoFor`. Non-struct pointers stay `__int64` at function boundaries (as `void *` they cost
  98.3k casts vs 91.6k on haloreach: the DB also calls some counts pointers).
- **Locals**: each 8-byte integer web picks `__int64`, the pointer type most of its definitions
  have (`T *` from a typed param/call/pointer field/the TLS block, `_DWORD *` from `&p->field`,
  `char *` from arithmetic), or `void *`, whichever prints the fewest casts: a pointer stored in an
  integer needs `(__int64)`, an integer use of a pointer needs one too, a struct base gains
  `p->field`, a miss costs a `(char *)`. A few rounds settle copy chains.
- **Fields**: `*(T *)(p + k)` → `p->field_K` / `p->name` / `p->arr[i]` only when `types.h` *declares* a
  field at k (`Db::declFieldAt`: overlapping fields are comments there) with exactly the access's
  width and kind (float/double, pointer, `_BYTE`..`_QWORD`); a signed read is `(int)p->field`.
  Everything else keeps the cast form through `(char *)p + k`. `p + k` → `&p->field`; a byte-blob
  field decays (`*(_OWORD *)a1->field_10`).
- **Tables** (2026-11-20): registration code fills a table of records entry by entry at constant
  offsets, and the solver unified that into one flat struct (Reach's variant-command table: 50 × 0x40
  bytes printed as a 0xC80-byte struct of 449 fields) while the code that uses it indexes it
  (`a1 + (i << 6)`). `DbBuild` `foldTable`: a type with an observed stride S ≥ 8 whose fields repeat
  every S bytes (per entry offset the dominant width covers ≥ 80 % of the entries and appears in ≥ 2
  of them; ≥ 2 fields; ≥ 90 % of all accesses fit the entry; no field crosses an entry) becomes ONE
  entry of S bytes (`Type::tableCount` = entries seen; `types show` / `list` / `stats` report it).
  Byte / dword / qword strides alone are buffers or objects a loop walks, not tables (haloreach: 1,122
  folds without the ≥ 8 bytes / ≥ 2 fields rule, 579 of them 1-byte "entries"; 70 with it). The printer
  (`CPrinter::tableIndex` / `tableEntry`) prints `base + i*S + k` as `base[i].field`, a constant
  `base + k` past the first entry as `base[k / S].field`, the addresses as `&base[i]` (an entry
  pointer: locals copied from it get the entry type), and a local the function returns under a
  typed return takes that type:
  ```c
  v1 = &a1[(int)a3];                                   // VariantCommand_SerializeToStream
  if ( (*(_BYTE *)&v1->field_10 & 2) == 0 )
    return ((__int64 (__fastcall *)(__int64, __int64, __int64))v1->field_20)((__int64)a2, a4, a5);
  v1[1].field_8 = "pong";                              // SessionDiscovery_RegisterBroadcastMessages
  ```
- **Conversions**: assignments, stores into pointer fields, returns and typed arguments go through
  `convTo` (no cast for the same type, `0`, or `void *` either way); a typed pointer in an integer
  context gets `(__int64)` (`intExpr`, also under `-`, `~`, int→float, widenings and global-array
  indexes); `p == 0` stays uncast.

Before / after (haloreach.dll, readable `func`):
```c
float __fastcall sub_1800012D0(float a1, __int64 a2, __int64 a3)              // before
  v1 = a1 * *(float *)a2 + *(float *)a3 + 0.0;
  *(float *)(a3 + 4) = v1 * *(float *)(a2 + 0xC) + a1 * *(float *)(a2 + 0x10) + 0.0;
float __fastcall sub_1800012D0(float a1, t_g_91FA58 *a2, t_12D0_a3 *a3)      // --types
  v1 = a1 * a2->field_0 + a3->field_0 + 0.0;
  a3->field_4 = v1 * a2->field_C + a1 * a2->field_10 + 0.0;

  *(_DWORD *)(a1 + 0xA0) = *(_DWORD *)(a2 + 0xA0);                            // sub_18067D960 before
  a1->field_A0 = a2->field_A0;                                                 // --types
  *(_OWORD *)(a1 + 0x10) = *(_OWORD *)(a2 + 0x10);
  *(_OWORD *)a1->field_10 = *(_OWORD *)a2->field_10;

  v1 = *(_QWORD *)(__readgsqword(0x58) + dword_180C17B18 * 8);                 // Player_SetUnit before
  v3 = *(_QWORD *)(*(_QWORD *)(v1 + 0x18) + 0x50);
  v1 = *(t_tls **)(__readgsqword(0x58) + dword_180C17B18 * 8);                 // --types
  v3 = v1->field_18->field_50;
```
Measured on the whole of haloreach.dll and the gates: EMIT.md "Results with `--types`".

### User-supplied types (`types <m> import`, branch `usertypes`)
When the build has user types (TYPES.md section 8) the printer uses them with or without
`--types` (`--no-user-types` turns them off) through the same hooks (`src/dc/EmitUser*.cpp`):
exact members print by name through nested structs, arrays and anonymous unions, other accesses
on a typed pointer are casts of the member or stay raw, `base + i*sizeof(T)` is `base[i]`, the
TLS block is `tls`. Still print-only: `func --ir` is identical with and without them. With no user
types imported every verb's output is byte-identical to before (checked on the 342-function
corpus, with and without `--types`, and a whole-binary haloreach.dll decompile-all + emit).

**Imported prototypes (2026-10, branch `typemap`, `src/dc/EmitSig.cpp`).** Readable output of a build whose prototypes came from an
IDA / Ghidra import prints the database's signature (return type, `__fastcall` / `__cdecl`, `Class::method`, parameter types with
`const`, parameter names that the body uses), drops the result of a declared-`void` function (`UserVoidFix`, run after out-of-SSA:
backward liveness over the webs, then `FoldTailReturn` in StructRefine), names locals after the member they are loaded from
(first variable wins, later ones stay `vN`; `result` for the returned one; `--no-name-locals`), writes `p->m += 4`, `*((_DWORD *)p + 2)`
through a user `void *`, `(__int64)p` for a struct pointer into an integer parameter, and takes the signedness of a declared scalar a
local meets. The pointer-parameter guess (PtrParams, `lite`) now stays on next to user types, except for a parameter / return the
user gave a scalar type (`userScalarArg`). Compilable output keeps C identifiers and its own names. `--propagate-types` adds the derived
argument types of untyped callees (`Bridge.cpp` `PropagateTypes`, `<sha16>.flow.json`).

## Fixed correctness gaps (2026-10-09, branch `fixdc`)

Each was found by the BENCHMARK or by the semantic gate; the gate now guards all of them
(`tools/corpus/reach_tag_test_semantic.txt`).

- **Pointer walks over stack buffers** (BENCHMARK R1): the lifter's "this register holds a frame
  address" facts were first-predecessor-wins at joins, so `lea rdi,[rbp+30h] ... add rdi,8` was
  frozen at its first slot. Facts are now the meet over all predecessors (re-lifting to a fixpoint).
- **Flags read the overwritten operand**: `sub rcx, r14; jne` tested the new rcx. Operands that the
  instruction already redefined are snapshotted before it.
- **Calls reordered** by expression propagation (`(f(a2)==0) - (f(a1)==0)` for code that calls
  `f(a1)` first) and **calls dropped** by algebra (`Low1((f() & ~0xFF) | 1) -> 1`), by narrowing,
  by the merge-return rewrites and by discarding a return register the call had been propagated into.
- **Phantom switch cases** (bound check behind `movsxd` missed; the table was read into the next
  one) and a **real condition folded into a switch default** (`(rbx != f(a3)) || bound`).
- **Arity**: callee-saved spills into outgoing stack-argument slots taken as arguments (a vcall with
  15 args instead of 2).
- **BENCHMARK R5**: float import returns not assigned (`sqrtf` and friends now have float summaries),
  zero-extends printed as signed casts, `x | -1` and known-zero phis, float stack parameters typed
  `int`, shift-then-mask bit tests, `xor al,al / mov al,1; ret` returning `v & -256`, the /GS cookie
  left in rax returned as a fabricated `0`, `jmp [__imp__CxxThrowException]` thunks not noreturn.

## Fixed printer issues (2026-10-09, branch `dcfix2`)

Found by compiling all 33,568 haloreach.dll functions (`decompile-all` + `emit`, EMIT.md). Raw dc
output compiling without the emit fix pass: 33,391 -> 33,568 (99.5% -> 100%); after the fix pass
33,511 -> 33,568; fix-pass rewrites needed 877 -> 0. Cold and warm runs print identical text.

- **Arity.** Calls take up to 24 arguments (the lifter reads as many outgoing stack slots as the
  callee's summary has parameters; 12 for an unknown callee). Recursive cycles are settled by the
  deterministic SCC fixpoint above (cold vs warm cache was 51 vs 56 failing functions; now identical
  text). `ldexp/frexp/modf/_hypot/_copysign/setjmp` have real import summaries; a known integer import
  never gets a guessed xmm argument (0x780158 passed a `movsd`-copied string constant to `_wcsnicmp`).
- **Float parameters.** An xmm parameter read only through its low lane (`Low4`/`Low8`, or
  `shufps(v, v, 0)`, printed `_mm_set1_ps(v)`) is `float`/`double`, so callers pass a scalar;
  a genuine `__m128` parameter gets `_mm_set_ss(x)` for a scalar; a float variable assigned a vector
  takes its low lane; a 16-byte web assigned a vector is a vector (not `__int128`).
- **SSE/AVX forms.** VEX 4-operand forms drop the old destination (`vshufps`, `vblendps`, `vdpps` were
  printed with it as an extra first argument, and the semantic interpreter misread them);
  `vbroadcastss/sd`, `movlps/movhps/movlpd/movhpd` (loads and stores) are modelled. 256-bit
  operations run on the 128-bit model where that is exact (lane-wise arithmetic and in-lane
  shuffles, broadcasts, `vinsertf128`, `vextractf128 …, 0`, `vperm2f128` low-half selections); what
  needs a high half (32-byte stores, `vperm2f128 …, 1`, `vmaskmovps`) is `__asm { … }` with opaque
  outputs. `vzeroupper` is a no-op on this model.
- **Flags.** `shr/shl` carry (`shr r9b, 1; sbb r9b, r9b`) and `adc`/`sbb` carry chains fold to
  conditions; no `__flags`/`__cc` left. `cpuid` outputs are `__cpuid_eax(leaf, sub)` .. `__cpuid_edx`.
- **Float bits.** An integer computed into xmm0 returns `COERCE_FLOAT(x)`; `movd xmm, r` used as an
  integer prints the integer.
- **Prototypes.** Zero-parameter functions print `(void)`, so zero-argument calls are checked.
- A printer precedence variable was read uninitialised in the `-x` lane fold (`-(v6)` vs `-v6`
  between runs); it was the only text difference between cold and warm runs.

## Fixed: vtable calls with a locally known vtable (2026-10-09, branch `vcalls`)

BENCHMARK R15 / §6 item 4. `c_http_post_stream::unit_test` (0xBDE250) constructs the object on its
stack (`v24 = &c_http_post_stream::vftable`) and later calls slot 5 through it. Before:

```
  (*(void (__fastcall **)(__int64, __int64))(v24 + 0x28))((__int64)&v24, v4);
```
After (2 arguments -> 1, now the callee's summary; IDA has 1):
```
  sub_140BDDBE0(&v24) /* c_http_post_stream::vf5 */;
```
`Devirt.cpp` runs on SSA before `ResolveCalls`, so the call gets the callee's summary (arity, float
parameters, return kind, clobbers) like any direct call. The vtable is a constant read-only address
reaching the call through SSA, or the value of the nearest store to the object's vtable cell on
every path back from the load. The walk gives up at the entry, at an `__asm` or a side-effecting
intrinsic, at a direct call that receives the object (a constructor or destructor rewrites the
vtable), at a stored value that isn't a constant, and at a store that may overlap the cell: for a
frame object, a store through a pointer that may reach below its lowest frame root; for a heap or
argument object, a store through any other pointer (the semantic gate's seeded world can alias
two incoming pointers; that rule was found by a gate MISMATCH at 0x1140F10). A virtual call on
the object in between doesn't stop it: C++ fixes a live object's dynamic type. `call [rip+X]` is
devirtualised only when X is a slot of an RTTI vtable (the compiler's own devirtualisation, e.g.
`c_bink_allocation::vf1` at 0x220390); import cells and the CFG guard dispatch keep their form. The
`/* Class::vfN */` comment is printed in `func` output when the callee has no name of its own (not in
the compare scorer, which runs with auto names). `REVERSEME_DC_DEVIRT_TRACE=1` logs each rewrite.

Counts: reach_tag_test 342-function corpus 0 sites (no corpus function constructs and calls an
object locally; its callees' summaries account for the sites the trace shows), 13-function devirt
regression set `tools/corpus/reach_tag_test_devirt.txt` 13/13 ok at 32 seeds; haloreach.dll 12
sites in 33,568 functions, all still compile (`emit --compile` 100%). The index's call graph
uses the same idea, with a looser alias rule, for its `vcall` edges (USAGE.md, "who calls").
## Devirtualisation levels: class-hierarchy analysis and module facts (2026-10-20, branch `devirt`)

Operator view: `docs/release/DEVIRT.md`; verb `devirt`, SQL table `vcall_sites`, MCP tool `devirt`. Why: the pass above resolved 12
call sites of haloreach.dll (33,550 functions, 8,751 indirect calls) and 20 of reach_tag_test.exe (19,047). Everything else needs
knowledge no single function holds.

**Two levels.** `--devirt=local` (default) is the pass above byte for byte: `decompile-all` output of haloreach.dll and
reach_tag_test.exe equals main's except for the new comments. `--devirt=cha` adds closed-world techniques that also *rewrite*.
Both levels annotate (the comment never changes the code; `compare`'s scored text has none):

```
  return (*(__int64 (__fastcall **)(double, __int64))(v2 + 0x28))(...) /* devirt: sole implementation c_assert_handler_instance__handle_slim_assert_constant of c_assert_handler_instance::vf5 (closed world; --devirt=cha rewrites) */;
  return c_assert_handler_instance__handle_slim_assert_constant(a1, v2) /* devirt: c_assert_handler_instance::vf5, sole implementation, closed world */;   // --devirt=cha
```

**Class-hierarchy analysis** (`ClassHier.cpp`, reads only `dc::Image`): every x64 RTTI Complete Object Locator is found by one scan
(vtable[-1] -> COL -> TypeDescriptor + ClassHierarchyDescriptor -> base array). A method held only by subobject-0 vtables of one
lineage receives a `C *`, C = the deepest class every holder derives from (non-virtually, at offset 0). C may have no vtable of its
own: MSVC emits none for an abstract class without a constructor, and a class without a vtable has no record, so descendants are
found through their full ancestor lists, not through direct-base links (the `class` verb's `derived` list misses everything under such
a class; `tools/devirt/check_cha.py` found this in its cross-check). For `call [[this]+8k]` in such a method the candidates are slot k
of C and of every class with C as a non-virtual base (at C's subobject: a secondary vtable at mdisp); pure-virtual stubs
(`jmp [__imp__purecall]`) are dropped. One implementation = `sole`, 2 to 16 = `candidates`, a virtual base or a missing slot = no
answer. Premises (stated wherever it prints): every class derived from C has RTTI in this module; a method in C's vtables is only
called on C-lineage objects (a linker-folded method shared with an unrelated class is excluded when its vtable share is over 64
or the lineages differ).

**Constructor and factory summaries.** `Summary` gained `ctorVt` (every return path leaves this vtable at `[param0]`) and `retVt`
(every return path returns a pointer to an object holding this vtable), computed at the end of `Devirtualize` with the same
backward walk (`ReachingVt`). The walk now treats a direct call as a store when the callee's summary says so, so
`p = alloc(); ctor(p); p->vf3()` resolves. Summaries are exact statements about the callee's code but are used only at level `cha`
(the semantic gate cannot model the callee's store, because it fakes calls).

**Module facts** (`VtFacts.cpp`, `<sha16>.dcvtf`): a sweep of every function records (a) what each direct call passes in
rcx/rdx/r8/r9 (vtable proven, else the static class), (b) stores into globals (vtable constants, pointers, function addresses),
(c) constructor calls on `&global`. Folded: parameter k of F has vtable V / class C iff all its call sites agree and F is not
address-taken (data qwords, `lea`, the CFG function table) or exported; global G holds a pointer to an object of vtable V (never
when G's address is taken with `lea`); G is an object whose constructor leaves V; G is a function pointer written only with one
constant. Facts feed the next sweep (an F whose parameter class is known passes it on), `REVERSEME_DEVIRT_ROUNDS` (default 3)
sweeps; the facts kept are the input of the last one, so rows and decompiler agree. Cold builds: reach_tag_test.exe 5 min,
haloreach.dll 2.5 min, halo3.dll 1.6 min on 28 cores (workers inherit the summaries a parent pass settled first; without that each
worker re-derived the whole closure, 17x the CPU); warm: 1.4 to 5.5 s.

**Constant cells and tables.** `call [X]` with X constant read-only data holding a function (an exact target), X a writable global
written only with one constant function, `call [T + i*8]` over a table T (the run of entries as candidates, never rewritten: the
bound of i is not proven). The CFG check/dispatch cells (IMAGE_LOAD_CONFIG GuardCF*FunctionPointer) are the loader's: never read as
constants. `call rdx` after `mov rdx, [__guard_dispatch_icall_fptr]` is looked through to the value in `rax` (level `cha` only: at
`local` such a call still "devirtualises" to the `jmp rax` stub, as before).

**What was not done, and why.** Receivers loaded from a field (`this->m_x->vf()`: 7,429 of reach_tag_test.exe's 19,047 sites, 43%)
need field types; the RTTI model has none and an assignment search would be unsound. Phi receivers (objects of different origins),
call results of unsummarised callees and pointers in globals written from many places stay unknown. Binaries compiled without RTTI
(haloreach.dll has 6 RTTI classes; halo3.dll 251; reach_tag_test.exe 2,383) get only the proofs that do not need a hierarchy
(local vtable, constructor/factory summaries, caller-agree, globals, constant cells). `--devirt=cha` rewrites are not covered by
`compare --semantic`: the gate's random memory violates their premise, so such a function is reported `uncheckable` (never
`MISMATCH`).

**Where the rewrite happens.** Only in the analysis that is printed or reported (`analyze(..., top)`); the analyses that compute
callee summaries decide and record but leave the calls indirect, so closed-world rewrites add no recursion edges and summaries
stay what the default level computes (plus `ctorVt` / `retVt`). A trap found on the way: the summary-file mode word carried the
facts hash and went negative, which `enableSummaryCache` reads as "unset", so every summary lookup re-read the file (a 40-minute
sweep); the word is now kept non-negative and the hash is computed once.

## Fixed stub bodies (2026-10-10, branch `stubfix`)

Recompiling the emitted C (BYTECMP.md) showed functions whose rebuilt code was a 1–5 instruction
stub of a 20–950 instruction original. Most were C that does not mean what the IR means, which the
semantic gate (it interprets IR) cannot see; `clang -Wtautological-constant-out-of-range-compare
-Wuninitialized` over the emitted tree finds them. Stubs (rebuilt < 0.3x stock instructions, stock
>= 20): MSVC 70 -> 12, clang 254 -> 101. Buckets over the 70 MSVC stubs, with fixes:

| bucket | stubs | example | fix |
|---|---|---|---|
| narrow unsigned compare vs a negative constant: `*(_WORD *)p != -1` is always true in C | 33 (759 fns had one) | `sub_18002BC04` -> `return 1` | compares print both sides in one W-bit interpretation: `!= 0xFFFF`, `(int)a1 == -1` for a 4-byte value in a 64-bit web, casts only where the C type is not exactly W bits |
| buffer cut into two C objects: a callee fills `&v40` past its end into `v41` (`v41[4] = 0; f(v40); if (!v41[4]) return`) | 9 | `sub_1806B534C`, `sub_180733EA4` | `lea rbp, [rsp+X]` (never read as a register) is not a taken address; an escaped region ends at the next object passed to a call, not at any address taken inside the function |
| LTCG callers read rax/xmm0 a callee never writes (`mov rax,[rbx+D0h]; call leaf; mulss xmm4,[rax]`) | part of clang's 85 with uninitialised reads | `ComputeInterpolatedScreenPosition` | clobber masks no longer force rax; a callee that writes neither rax nor xmm0 leaves them (lifter copies the old value back; the emulator models it) |
| switch through a second image-base register (`lea rcx,base` before a loop) | 2 | `sub_1808E9530` (949 insns, was `__indirect_jump`) | the jump-table matcher accepts any register an image-base `lea` set |
| escaped stack parameter not counted (`lea rdx,[rsp+1C0h]` of the 5th param) | 1+ | `sub_1808C7D50` (caller's 5th-argument stores dead) | an escaped slot >= 0x28 is a parameter and prints as `aN` |
| pure import thunk summarised as 0 parameters | 1 | `sub_180549EC0` (vsscanf lost 6 args) | a thunk forwarding its own registers takes the import's summary/arity, else is unknown (prototype unprototyped) |
| return kind: leftover eax outvoted the float | 1 | `sub_1804CE260` | with no write in the returning block, the later definition through phis decides |
| return kind: a scratch float outvoted flags in eax | ~10 | `sub_180903270` (Havok closest points; its callers' loop never ended) | direct callers that read rax in the straight code after the call, none reading xmm0 there, decide (RetUse.h `onlyIntAtOnce`) |
| a float loaded for a virtual call passed as the leftover integer register | ~75 | `sub_18087CEA0`, `sub_1805BBA70` | a register set since the previous call that nothing else reads is that call's argument, also through a merge of two paths |
| `mul rdx`: the low half computed from the high half | 1 (+1 in webrtc's sizes) | `sub_18010B500` (network library: `realloc` of 0 bytes) | the operand is copied before rdx is written (`Lift.cpp`) |
| an unsigned range check on `p - q - 8` printed signed | 3 | `sub_180012780` (network library) | a difference with a pointer prints `(__int64)(..)`, so it is signed in C: `(unsigned __int64)` (`CmpExact`) |
| a constant put into a vector lane cut to 8 bits | 2 | `sub_180917F50`, `sub_180918810` (Intel's `sinf4` / `cosf4`, large angles) | only an immediate is a byte; a value keeps its width (`sseCall`) |
| a parameter and its own stack slot printed as one variable while the slot was reused | 3+ | `sub_18024BE50` (its loop over the input ended after one round: `a3 = 0; n = f(&a3); a3 -= n`) | one name only while no path can read them apart, else the slot is a local of its own (`HomeSlotIsParam`, `EmitVars.cpp`; test `tests/home_slot.sh`) |
| a variadic function with four named parameters taken as five fixed ones | 1 | `sub_180102920` (network library: its callers passed 5 of 24 and 34 values) | the fifth slot's address escapes and callers pass more: `...` starts there (`Calls.cpp`; test `tests/variadic.sh`) |
| calls cut to 16 arguments | 4 | `sub_1800F7A40`, `sub_180103920` (network library) | up to 64, counted from the stack slots the call site writes (`outSlots`, `Lift.cpp`) |
| a float passed to an imported C++ function as an integer | 2 | `sub_180167050` (network library: `out << float`) | the types come from the mangled name (`MangledProto.cpp`); an import taking a float is declared with real parameters |
| a float passed through a `double` (C converts it) | ~20 | `sub_180622450`, `sub_1808C4A90` | the argument's width is the width of the values that reach it |
| a jump table with unused entries lost some of its cases | 1 | `sub_1802D6F48` | a table entry that lies between valid ones does not end the table (`Lift.cpp`; test `tests/switch_gap.sh`) |
| a `float` parameter declared `double`, so C converted the value | 20 | `sub_1802329C0` | double only where something uses all eight bytes as one (`DoubleEvidence`, `Calls.cpp`; test `tests/float_width.sh`) |
| a float or vector result dropped, the callers used what was left in xmm0 | 3 | `sub_180546138`, `sub_180917F40` | callers that read xmm0 right after the call decide (`fltAtOnce`, `RetUse.h`); the prologue's `mov rax, rsp` is no result |
| the float result of a virtual call replaced by 0 | 1 | `sub_180476580` | `mov al, dil` after the call keeps the upper bytes of rax: that is no read of the call's integer result |
| a function with three parameters and a fourth it only hands on taken as variadic | 1 | `sub_180269570` (the partition step of a sort: its compare function was never set) | an argument register is only a leftover where no call can have run before (test `tests/variadic.sh`) |
| xmm0 untouched on one path read as `return a1;` of a float function | ~40 | `sub_1803AFE48` | nothing else reads the incoming xmm0 and no caller reads the result: `void` (`ReturnsUntouchedXmm0`) |
| vector constant printed as an integer (`_mm_set_ss(0x3F000000)` = 1056964608.0f) | cascade | `sub_180184B68` | 16-byte constants print their bits: `_mm_set1_ps(0.5)` |
| `*(_DWORD *)p << 0x20` (undefined), `x * 0x10` wrapping at 32 bits | clang | `sub_180680060` | 8-byte arithmetic on narrower C operands casts: `(unsigned __int64)x << 0x20` |
| legitimate: the compiler folds what dc spelled out (empty constructors inlined, vectorised xor-select) | 8 | `InitializeFiveScriptActionRecords`, `sub_18080A470` | none needed |

Left (MSVC): `sub_180251AAC`/`sub_180251B00` return a whole `__m128` that dc narrows to its low
float; `sub_180446C34` passes a register the machine code relies on across a call on some paths;
`sub_1804E9ED4` mixes an int leftover with a float return. The clang-only remainder is mostly
returning an undefined register on some path (`return v3;` with v3 never set, 1,944 sites; Hex-Rays
prints the same; `regfix` makes these `return 0`) and clang lowering switches to tables.

## Fixed: rebuild blockers (2026-10-11, branch `regfix`)

A haloreach.dll linked from the emitted tree crashed in static-init code. The findings, reproduced
through the emit pipeline and fixed in dc. The worklist is every function clang flags with
`-Wuninitialized -Wsometimes-uninitialized` (`tools/emit/uninit_worklist.py`, EMIT.md): **5,303 -> 11**
of 33,550 (11,363 -> 16 warnings; the crash report counted 5,847 on its own tree).

| root cause (functions on main) | example | fix |
|---|---|---|
| A. call-clobbered register read after the call (2,911) | `sub_1800DC574(a1, v11, …)` with rdx stale: LTCG does not load an argument the callee never reads; `return v29;` with rax left by a void callee; `v12 & -256 \| 1` | callee summaries mark positional gaps `unread` (persisted); a caller passes Undef for an unread slot it left unset (a value passed straight through stays). Every other read of a clobbered register is an explicit Undef defined after the call |
| B. entry value of a non-argument register (1,519) | `v2 = v1 & -256 \| 1` (`mov al, 1` over rax); `return v9;` on a path that never set rax | rax, r10, r11, the callee-saved registers and xmm4-15 at entry are Undef (after the /GS and spill cleanup) |
| C. never-written frame slot (927) | `sub_180879030(…, 0x10, v1, 0, …)` (hkClass ctor, stack arg 5 unset) | same `unread` rule for stack slots; a local or home slot read before any write is Undef |
| E. argument register that is no parameter of its kind (347) | float function returning xmm0 when slot 1 is an integer; variadic `*(_QWORD *)v10 = v1` (r8 spill) | after the signature, such live-ins are Undef; variadic functions print `va_list v; va_start(v, aN);` and lose the home spills; a home slot reused as a local with stack parameters read directly is not variadic |
| D. the /GS cookie left in rax (202) | `return v43;` | every leftover `__cookie` read is Undef; `__cookie` only for `xor reg, rsp/rbp` (`__security_init_cookie` xors a local's address: real code) |
| item 1: tail calls / calls through the CFG dispatch stub | `return ((T)v1)();` in `_guard_dispatch_icall` (`jmp rax`); `_Init_thread_wait` called the stub, losing its target | a call or jump to the stub (directly, through `__guard_dispatch_icall_fptr`, or a register loaded from it) calls the function in rax |
| item 2: iterators lose r9 | `eh_vector_constructor_iterator(a1, a2, a3)` | follows from item 1: the ctor is called through rax = r9, so the summary has 4 parameters |
| item 3: shift signedness | `*(_DWORD *)p << 0xC >> 0xC` (stock `sar`), `v7 >> 0x3F` (stock `shr`) | `shr`/`sar` (and div/rem) print their left operand in the instruction's signedness: `(int)(… << 0xC) >> 0xC`, `(unsigned __int64)v7 >> 0x3F`; `x >>= n` only when the type agrees |
| item 4: unaligned vector accesses | `*(__m128 *)a2` for `movups` (clang emits movaps) | movups/movupd/movdqu/lddqu and VEX forms (not vmovaps/vmovdqa) tag the 16-byte access: `_mm_loadu_*`/`_mm_storeu_*`, `*(_UOWORD *)p` (8-byte aligned in both preludes) |
| item 5: __chkstk / cookie | 38 functions with `call __chkstk; sub rsp, rax` of a run-time size lost the allocation; the block aliased frame locals | lifted as `(__int64)_alloca(n)`: rsp-relative addresses at or above the block's start (first `lea r, [rsp+X]` after it) go through that variable, the outgoing area moves 16 MiB down in frame offsets. Constant-size probes stay invisible and the cookie store/check stay dropped: MSVC `/GS` and its own `__chkstk` re-insert both for the frames the C declares, and nothing reads them |
| G/H. found on the way | `return v1;` after `test rax, rax; jne`; default arm reading the `sub edx, 1` remainder of an absorbed compare-tree block (a real dropped definition); `[rsp]` at entry | equality facts from branches (`v == c` in blocks only reached that way); a compare-tree block is absorbed only when its values serve its own test; `_ReturnAddress()` |

Undef prints as a defined `0` / `0.0` / `_mm_setzero_*()`; `undef & ~0xFF` folds in the text only (the
IR keeps it). The semantic gate treats any value computed from an Undef as "any value": returns,
call arguments (`SemCall::aUndef`) and stores it taints are not compared. Gate bites found on the way:
treating clobbers as Undef exposed a callee voted `int` whose xmm0 a caller stored (0xB81D80, the
float vote now prefers the register set on every path and ignores rax used as a scratch pointer
right before `ret`); the haloreach set below fails on main for 0x2A89D0, 0x66A920, 0x862210.

Recursive cycles start their summaries with an empty clobber mask (least fixpoint): starting from
"all" kept r10/r11 clobbered across a self-recursive callee that never writes them (0x4F542C).

Regression sets: `tools/corpus/haloreach_semantic.txt` (11 gate-checkable, 32 seeds),
`tools/corpus/reach_tag_test_semantic.txt` (+0xB81D80, 0x8FE60), and for the printer
`tools/corpus/haloreach_printer.txt` with `tools/emit/printer_checks.py` (compile the emitted unit
with clang -O2, inspect the object: shift kind and count, aligned moves through non-frame pointers,
dynamic allocation, symbol references, uninitialised reads). main's tree fails 18 of its 20
original checks; this branch passes 21/21.

Left (11 functions): 8 escaped frame scalars read before written (`and [rsp+50h], rbx` with rbx a
known 0 that also feeds a loop phi, so it isn't propagated; two by-value passes of an unset local),
one 25+-parameter function whose stack parameters past slot 24 aren't parameters (0x1939F8), two
`-Wsometimes-uninitialized` paths clang cannot prove infeasible (0x798C70, 0x79EDD0).

## Fixed: arguments, widths and tail calls (2026-10-11, branch `argfix`)

An external equivalence test of the rebuilt haloreach.dll (each emitted function run beside the original
on 200 inputs) found 48.3% equivalent. Its harness is not here,
so this branch built its own (EMIT.md, "Equivalence gate"): `tools/emit/equiv.py` compiles each emitted
function with clang, loads the object next to the original image in Unicorn and runs both on seeded
inputs; `tools/emit/machfacts.py` computes machine-level argument liveness and return widths as an oracle
independent of dc; `tools/emit/argaudit.py` checks dc's callee summaries against it.
On a fixed 500-function sample: **90.2% -> 96.2%** of checkable functions equivalent (EMIT.md has the table).

| report item | finding | fix |
|---|---|---|
| 1. "missing/wrong call arguments" regressed (`unread` -> 0) | the rule is sound: of the 394 (main) / 433 (argfix) register slots passed as `0` for an unread parameter, the machine-level oracle finds **0** that the callee reads (`REVERSEME_DC_UNREAD_LOG=<file>` logs each such argument as `caller callee slot`; 3 checked by hand against the callee's code) (no summary marks a parameter unread that its code reads; with "an indirect call reads rcx..r9" as an upper bound, 13 could be). The regression is most likely the external harness comparing argument registers the callee never reads (an explicit `0` where 0.2.0 left the leftover value). Real missing arguments were elsewhere: | a virtual call on the object in rcx passes it (`mov rax, [rcx]; call [rax+78h]` printed `(*(...))()` with no `this` when rcx was the caller's own incoming value); an indirect tail jump (a thunk, `mov r10, [rcx]; jmp [r10+180h]`) forwards the argument registers the function itself reads (was `()`); widened integer arguments of K&R-declared imports are cast (`strncpy(a1, a2, (unsigned __int64)a3)`: C passed 32 bits, `mov r8d, r8d` was lost) |
| 2. args read from lost registers / an arg the original doesn't use / lost tail-call returns | a tail jump to a callee that never writes rax returned `0` (`sub_180877670(0); return 0;` where the machine returns the vcall's rax); a float result passed in an integer parameter's register was value-converted (`f(..., (int)g())` for `movss [rsp+30h], xmm0; mov edx, [rsp+30h]`: -2.5f became -2); `maxss`/`sqrtss` printed as `fmaxf`/`sqrtf`, which the clang prelude mapped to libm semantics (NaN, errno: a call to `sqrtf`); delay-load `__tailMerge_X` and its per-import stubs take the IAT slot in rax (0x793061) | tail calls copy rax/xmm0 back like calls when the callee's clobber mask lacks them (the gate models it); a float argument to an integer parameter is `COERCE_UNSIGNED_INT(x)`; the clang prelude's `fmaxf/fminf/fmax/fmin/sqrtf/sqrt` are the SSE instructions (as the MSVC prelude already had); emit leaves the delay-load thunks out (EMIT.md) |
| 4. upper register bits differ | (a) `movzx eax, ax; ret` was summarised as a 2-byte return and printed `__int16`, so callers sign-extended a zero-extended value (0x6C3EB8); (b) a 4-byte callee result assigned to an 8-byte variable was sign-extended by C (`v2 = f()` with `int f()`; also through a pointer cast, `(t_tls *)f()`); (c) a 4-byte typed field widened (`return a1->field_148` of an `int` field) | (a) the return width is the written width: a ZExt/SExt to >= 4 bytes returns 4 (`int`, value `(unsigned __int16)x`), except a narrow callee's result passed on (`return f();` stays a tail call); a non-negative int constant (`return 0`) is a 32-bit write and an unknown callee's rax is 8 bytes; (b) `v = (unsigned int)f(...)`; (c) `(unsigned int)a1->field_148` |
| 4 (cont.). bool/char returns | 102 of the 470 checkable sample functions differ from the original only in rax bits the original never wrote (`mov al, 1` over leftovers, a callee's `al` passed on, the /GS cookie or the entry rax on a path that sets nothing): no C can reproduce those bits; the harness counts them as equivalent (`~ret-upper-undef`, `~ret-undef`) | none needed; returns still print `char`/`bool` where the machine writes only `al` |
| 5. signed vs unsigned | beyond the shift fix: (a)-(c) above; `comiss; jb/jbe` is also taken for NaN, C's `<`/`<=` is not; a packed sign-mask `xorps`/`andps` negated (abs'd) only lane 0 (`_mm_shuffle_ps(_mm_set_ss(-x), ...)` lost lanes 1-3, 0x8DAF40); a double constant printed with 9 digits (`6.36598737e-313` was another denormal); float constants in float arithmetic were double literals (`(float)a2 + 0.49000001` computed in double) | compilable output prints `!(a >= b)` / `!(a > b)` for those compares and float constants as `1.5f` (readable `func` output keeps the Hex-Rays forms); a packed mask stays `_mm_xor_ps` and only its lane-0 reads fold to `-x` / `fabsf(x)` (`NarrowSignMasks`, also inside InferSignature so a float parameter stays `float`); double constants print the shortest exact digits, inf/NaN as `COERCE_DOUBLE(bits)`. `tools/emit/signcmp.py` lists functions whose recompiled code uses the other signedness form (movsx/movzx, sar/shr, idiv/div, jl/jb, setcc, cmovcc) than the stock code |
| 8. tail calls | of the 52 sample functions whose stock code tail-jumps, the clang rebuild tail-jumps in 46 (main: 45): the rest return a wider type than the callee (`return (unsigned int)f()`), rely on a callee that leaves rax alone (`f(0); return v6;`: no C form), or pass the address of a local (clang will not tail-call then; MSVC LTCG did) | the return-width rules above keep `return f(...)` with matching types (0x83D050); `printer_checks.py` has a `tail` check |

Gates: composite 92.4 (unchanged; call-arg agree 90.1%, ret kind 81.3 -> 82.5%), corpus semantic 0 mismatch,
regression sets 19/19, 13/13, 11/11. The semantic gate's machine side now uses a callee summary for an
indirect call only where dc knows the target (devirtualised, or the CFG stub's rax): it used the
summary of whatever function the seeded pointer reached, which dc cannot know (0xD4890).

Remaining (equivalence sample, 18 of 470): 7 `mem` (string-literal addresses stored or subtracted -- a
rebuild has its own copy --, an uninitialised frame read), 6 call-argument differences (a frame slot
read before any write: `mov rdx, [rsp+20h]` of the outgoing area, an LTCG second result in xmm0 after an
`int` call, 0x5B068), 2 `ret` (a void callee's rax returned on one path), 1 `ret-upper` (bool-like
returns over 64-bit leftovers), rax as an input register (delay-load thunks; left out of the tree).
Float compares with NaN print exactly only in compilable output.

## Fixed: the 0.2.3 equivalence drop, void returns, widened arguments (2026-10-12, branch `eqreg`)

The external equivalence test fell from 48.3% (0.2.1) to 45.1% (0.2.3): "arguments the rebuilt code uses
but the original does not" 1,590 -> 3,529, "original faults but the rebuilt one does not" 213 -> 2,492.

**Root cause: not the prototypes.** `tools/emit/protoaudit.py` counts, per printed prototype, register
parameters the machine never reads (machfacts livein) that the body still uses: 2,627 (fa0b4e5 = 0.2.1,
`--types`), 2,647 (main = 0.2.3), 2,589 / 2,609 without types -- flat. The prototypes of the five named
OpenSSL functions are byte-identical between 0.2.1 and 0.2.3. What changed is one line of `externs.h`:
0.2.1 declared the stack probe (`void __fastcall _alloca_probe(void);  /* 0x18086C2D0 */`), 0.2.3 only
says `/* not emitted: 0x18086C2D0 -- __chkstk ... */`. A harness that maps the original's call targets
through the `/* 0xVA */` comments no longer stubs `call 0x18086C2D0`; the probe runs natively, reads
`gs:[10h]` (StackLimit) of the harness TEB and faults. 2,643 functions call it (every frame in the
/Gs0 OpenSSL/Havok range 0x79B2D0..0x86C2B7, `mov eax, N; call __chkstk; sub rsp, rax`): the original
faults first, the rebuilt one (no probe for small frames) runs on and reads its arguments -- both
reported classes. `equiv.py --listed-only` reproduces it: on the fixed 500 sample, main loses 35 of 470
checkable functions to "original faults" (all five named functions among them); on 2,000 `--types`
functions, 128. 0x96864 is not in that range and is equivalent in both trees; its six parameters are
all read (rcx, edx, xmm2, xmm3, two stack slots). `--perturb-unread` (other values in every argument
register the original never reads) changes no result on 0.2.1, main or this branch.

| item | fix |
|---|---|
| `__chkstk` missing from `externs.h` | a left-out function keeps a prototype with its address (`void __fastcall sub_18086C2D0(void);  /* 0x18086C2D0 */`) |
| 0x873C10 `movsxd r8, r8d; jmp`, 0x879140 `mov r8d, r8d; jmp` | compilable output spells a widened argument out for every callee, not only K&R imports: `f(a1, a2, (__int64)a3)` / `(unsigned __int64)a3` (a C environment with other declarations keeps the extension) |
| 0x6756F0 `maxss` printed `fmaxf` | compilable output prints `minss`/`maxss` exactly: `a > b ? a : b` (operands without side effects; NaN and +-0 give b, as the instruction does) else `_mm_cvtss_f32(_mm_max_ss(_mm_set_ss(a), _mm_set_ss(b)))` (`_sd` for doubles). Readable output keeps `fmaxf` |
| 0x8724D0 returns | `mov eax, 0FFFFFFFFh` beside int-valued paths (`movsx eax, cx`, a tail jump to an `int` callee) is an int -1: the function returns `int` and `return sub_180878FE0(...)` stays a tail call (was `__int64`, `return 0xFFFFFFFF`, `return (unsigned int)f(...)`). Only-constant functions keep the 64-bit 0xFFFFFFFF |
| `func` on `__chkstk` | prints a comment block (the emit reason: a stack probe, size in rax, preserves every register, the CRT provides it) and the prototype, no body |
| 0x873950, 0xA7510 | not reproducible here: equivalent in both trees (the vcall result passed to the tail callee, `_time64`/`rand` results xor'ed); probably the external harness's own declarations of `_time64`/`rand` |
| return widths / `void` | below |
| tail jumps (0x79B2D0..0x86C2B7) | already `return callee(args)` in 509 of 512 functions with a direct or `[rip]` tail jump and in all 22 with a `jmp [reg+disp]` table slot; the 3 others returned the probe size (`return 0x20`), now `void` |

**Void returns (compilable output only).** `dc/RetUse.cpp` scans the whole module once: every direct call
site is followed (jumps, both arms of a jcc) until rax / xmm0 is rewritten; a read is a use, `ret` or a
tail jump on the way hands the value to the caller's own callers (an edge in a fixpoint). Addresses that
escape (8-byte pointers in data, 4-byte RVAs at any offset outside .pdata, rip-relative and immediate
references in code, exports, the entry point) count as read, as does any function no direct call or
tail jump reaches. A rax/xmm0 write that reaches `ret` unread on some path is a deliberate result
(`mov eax, 1; ret`, `mov rax, rcx; ret`): it stays, since the source returned it (MSVC: 134 exact
functions lost when those became void). Everything else -- the probe size left in rax, a callee's
result passed on, a temporary in rax or xmm0 -- is a leftover: no caller reads it, the prototype is
`void`. When callers read rax but never xmm0, rax is the result (0x1A3CC). Readable output keeps the
written return (Hex-Rays agreement: "ret kind" fell 82.5% -> 67.0% when it applied everywhere); since
summaries differ by mode, `Decompiler::syncMode` keeps them apart (`<sha16>.dcsum` / `<sha16>.c.dcsum`,
the in-memory set is dropped on a mode change). That also fixed decompile-all `--types`: its workers
built the types DB in readable mode and then printed with those summaries (main: 33,513 / 33,515
compile; now 33,515). 5,483 of 33,515 functions print `void` (617 on main). `REVERSEME_DC_NO_RETUSE=1`
turns the rule off; `REVERSEME_DC_TRACE=1` prints each function's caller-use facts.

Measured (`--types` trees, EMIT.md "Equivalence gate"): fixed 500 sample 452 -> **454** / 470; with
`--listed-only` 420 / 435 -> 454 / 470; 2,000 functions (`--sample 2000 --seed 2`) 1,795 -> **1,799** /
1,900, `--listed-only` 1,687 / 1,772 -> 1,799 / 1,900; 400 callers of newly void functions 327 -> 333 /
363 (no caller got worse: a void callee whose result a caller reads would show there). MSVC
(BYTECMP.md): identical outside relocation fields 4,459 -> 4,522.

Left: 0x12FF58 (self-recursive) now types its second parameter `__int64` (rdx, valid at its self tail
jump) instead of `double` (xmm1, the entry value): a void callee changed which register is meaningful
there; one caller (0x12F980) differs in the 2,000 sample. A function reached only through an address
the scan cannot see (computed, or another module's table) keeps its written return.

## Fixed: where the C does not behave like the binary (2026-10-12, branch `dcright`)

Found with the ground-truth benchmark (DECOMP_SCORECARD.md, "Ground truth"): the failures of `all_fail.txt` /
`ida_wins.txt`, one instruction at a time (`first differing call` of the original and the rebuilt run).
Measured on the same pinned truthbench builds (3,138 functions) with the harness fixes below; "of all" =
equivalent functions / all functions, `uncheckable` counts as not equivalent.

| | before | after |
|---|---|---|
| truthbench equivalent (of all) | 88.2% | **92.1%** |
| truthbench equivalent (of compiled, checkable) | 92.5% | **96.5%** |
| reach_tag_test equivalent (of all) | 85.4% | **86.5%** |
| compiles (both corpora, haloreach `emit --compile` with and without `--types`) | 100% | 100% (33,515 / 33,515) |
| why not equivalent, truthbench | uncheckable 143, call-count 52, ret 37, call-target 23, call-arg-r8 21, call-arg-rdx 20, mem 19, fault-rebuilt 18, xmm0 17, call-arg-r9 5 | uncheckable 143, call-count 25, ret 18, mem 14, fault-rebuilt 13, call-arg-r8 8, xmm0 6, call-target 4, call-arg-rdx 4 |

(Under the unfixed harness the first report had call-arg-r8 61, rdx 58, call-count 39, ret 39: about half of
the "wrong argument" class was the harness, see the last list.)

1. **Call arguments read narrower than the machine loads them** (`ParamInfo::cw`, Calls.cpp / Cleanup.cpp /
   Emit.cpp). A parameter's width was the widest use inside the callee, so `luaX_save(ls, int c)`, which stores
   `dl`, became `char a2`, and every caller printed `f(a1, *(_BYTE *)a1)` for `mov edx, [rcx]`; the rebuilt
   caller passed the truncated value. `size` keeps what the callee reads (summaries, the equivalence oracle);
   the C parameter and the argument are at least an int (`cw()`), and an incoming argument register is never
   narrowed below an int in the body (`(__int16)a1` over `int a1` for `movsx rax, cx`). A byte merged into a
   stale register (`sete r8b`, `mov dl, 1`) is still passed as the byte.
   `f_call`: `sub_140011BC0(a1, *(_QWORD *)a2, *(_WORD *)(a2 + 8))` -> `*(_DWORD *)(a2 + 8)` (`mov r8d, [rdx+8]`).
2. **Signedness of 64-bit values and shifts** (EmitExpr.cpp `CmpExact`). A 64-bit sum or difference was
   assumed signed whatever its operands; `*(_QWORD *)p - *(_QWORD *)q` is unsigned in C. A `sar` / `idiv` is now
   known to print a signed result and `shr` / `div` an unsigned one, a hex literal above INT64_MAX makes a sum
   unsigned. `lua_checkstack`: `(__int64)(*(_QWORD *)(a1 + 0x28) - *(_QWORD *)(a1 + 0x10) >> 4) <= a2` (logical
   shift) -> `(__int64)(A - B) >> 4 <= a2` (`sar rax, 4`); `luaE_setdebt`: `v1 + 0x8000000000000001`
   compared unsigned -> `(__int64)(v1 + 0x8000000000000001)`.
3. **`cqo; idiv`** through a variable also read by the remainder printed `__PAIR64__(v1, a2) / a3`
   (`FoldSignConcat`, Opt.cpp): now `a2 / a3` (`luaV_idiv`).
4. **Float returns** (Calls.cpp `PhiValueSize`, return vote). A double loaded on one path and computed on
   another was merged through a phi whose register-sized (16 byte) incoming value gave the whole return no
   width, so `lua_tonumberx`, `luaL_checknumber`, `luaL_optnumber`, `numarith` returned `float`
   (`xmm0` mismatches and every caller's `xmm1` argument). A path where both `rax` and `xmm0` are set (a
   leftover `seta al`) no longer outvotes a path where only `xmm0` is (`luaV_modf`).
5. **Calls that never return, called with code after them** (Lift.cpp). `luaL_error` ends `call lua_error; ret`:
   the compiler did not know `lua_error` never returns, and the machine returns its rax. dc cut the block
   after any call to a function it had inferred noreturn, so `luaL_error` was `void` and its callers printed
   `luaL_error(...); return 0;` (`luaB_setmetatable`, `check_capture`, ...: with the float returns, `ret` 37 -> 18). The cut
   now needs the call to be followed by an `int3` / the end of the function / no `ret` within 16
   straight-line instructions; a never-returning function whose rax some caller reads returns `int`.
6. **Evaluation order of arguments** (Opt.cpp `SiblingsFree`). `os_rename`'s two `luaL_checklstring` calls were
   inlined into `rename(f(L, 1), f(L, 2))`; C leaves the order unspecified and MSVC / clang for Windows go
   right to left. A call or load is only inlined where no sibling operand holds a call
   (`v1 = f(L, 1); rename(v1, f(L, 2))`).

Harness fixes (tools/emit/equiv.py, tools/truthbench/run.sh; they change the other engines' numbers too, see
the scorecard): a C string followed by one padding NUL (`"Sl\0\0"`, `"__name\0\0"`) was compared as a wide
string, so every literal argument of 2-6 characters followed by an aligned NUL looked different
(`call-arg-rdx/r8` of `luaL_error`, `luaL_newmetatable`, `lua_setfield` ...); the reach_tag_test comparison read
the plain summaries instead of the compilable-mode ones the units were emitted with (19 spurious `ret`).

Regression: `tools/corpus/reach_tag_test_semantic.txt` gains 0xDD6000 (float return), 0x58F870 (merged
argument), 0x267CA0 (parameters / signed shifts); `tests/usertypes/expected/{5092C,26DBFC}.c` changed on purpose
(int parameter, no redundant `(int)` casts before `>> 1`). Text metrics (truthbench, dc): casts/fn 15.61 ->
15.62, gotos 0.889 -> 0.889, lines 28.74 -> 28.79, void/non-void 77.3% -> 77.5%, param count 97.6% -> 97.4%.

Open: `uncheckable` 143 (4.6%): functions that walk the Lua GC lists, the CallInfo chain or a hash
chain, whose random arena pointers fault on both sides; the benchmark's typed arena (DECOMP_SCORECARD.md, "tbarena
round": objects built from the PDB struct layouts) made 91 of them checkable (143 -> 53 for dc), and exposed 8 functions
that were only equivalent in the random world. `call-count` 25 (loops whose trip count depends on the callee's seeded results), `ret` 18
(garbage rax of the original), `mem` 14 and `fault-rebuilt` 13 are not yet classified one by one.

## Fixed: pointers, strings and address-taken functions (2026-10-13, branch `dcread`)

dc's IR types nothing, so every parameter printed as `__int64 aN` and every dereference carried a cast
(truthbench: param class 22.7% against IDA's 59.0%, 15.6 casts per function against 10.1). The printer now
types pointers without `--types` (scalars only; structs are still the type DB's):

- **Pointer parameters** (`src/dc/PtrParams.cpp`, `ParamInfo::ptr`): a parameter is a pointer when the function
  addresses memory through it (`*(T *)(a1 + k)`, `a1 + i * s`), passes it to a pointer parameter of a direct callee,
  or copies it (copy, phi, `a1 + k`) into such a value. The element type is the scalar (`_BYTE`..`_QWORD`, `float`,
  `double`) when EVERY memory access through it reads that scalar (2026-11-20, `.dcsum` format 71; before, the
  matches only had to outnumber the mismatches two to one), else `void *` (converts to and from any pointer, so
  calls between differently-typed functions need no cast; `_UNKNOWN *`, a byte pointer, in emitted C). One base
  read at several widths is a struct: as `_DWORD *` it printed `a1[406]`, `*((_WORD *)a1 + 801)`,
  `*((_QWORD *)a1 + 201)` side by side (three index scales for one object); as `void *` every access prints at its
  byte offset, `*(_WORD *)(a1 + 0x642)`. Locals follow the same rule (`EmitTypes.cpp` `mixedFor`). Stepped
  pointers (`a1 += 8`) and pointers used in other arithmetic stay `void *`. `a1[2]`, `*a3`, `a1[i]` replace
  `*(_QWORD *)(a1 + 0x10)` where the element matches.
- **Pointer returns** (`Summary::retPtr`, `Function::retPtr`): every non-zero return is an address, a pointer
  variable or the result of a pointer-returning call.
- **Pointer locals**: the existing type-DB local solver runs over an empty DB, so locals copied from pointers,
  passed to pointer parameters or dereferenced at one width get `T *` when that prints fewer casts; an 8-byte
  load assigned to one prints `*(T **)addr`. String literals and frame addresses convert to `void *` without a cast.
- The summaries carry the flags (`.dcsum` format 3); `emit`'s prototypes for undecompiled callees follow the same
  rule. Printing only: the IR and the semantic gate never see it. `REVERSEME_DC_NOPTR=1` turns it off; user types
  (`types import`) switch it off for the function so their expected outputs are unchanged.
- **One-character strings** (`"\n"`, `"."`) print as literals when the data is NUL-terminated printable text.
- **Return-use analysis** (`RetUse.cpp`): only 4-aligned data words count as the address of a function (misaligned
  hits in strings and tables kept void functions "address-taken").

Measured (truthbench, main 2a1bb2c -> this branch; tables in DECOMP_SCORECARD.md): param class 22.7% -> 89.5%,
casts per function 15.62 -> 12.80, raw derefs 10.26 -> 6.18, source strings 96.3% -> 99.7%, return class+width
49.5% -> 57.2%, equivalent 92.1% -> 92.0%; reach_tag_test casts 109.7 -> 105.4, equivalent 86.5% -> 86.3%.

Example (`aux_upvalue`-style `sub_140001000`, lua):

```
before  __int64 __fastcall sub_140001000(__int64 a1, int a2, __int64 a3, int a4)
          sub_140030780(a1, v1, a3, *(_QWORD *)(a1 + 0x10) - 0x10);
          *(_BYTE *)(v1 + 0xA) = *(_BYTE *)(v1 + 0xA) & -64;
          *(_QWORD *)(a1 + 0x10) = v2 - ((__int64)a4 << 4);
after   __int64 __fastcall sub_140001000(_QWORD *a1, int a2, void *a3, int a4)
          sub_140030780(a1, v1, a3, (void *)(a1[2] - 0x10));
          v1[10] = v1[10] & -64;          /* v1 is a _BYTE * loaded from a pointer field */
          a1[2] = v2 - ((__int64)a4 << 4);
```

Left (the `dccast` round took the import table, forwarded pointers and void inference for uncalled functions):
see the gaps below and the section above.

## Fixed: imports, call-result widths and frame structs (2026-10-13, branch `dccast`)

The cast excess against IDA (12.8 per function against 10.1) was integer-width casts on call results of imports whose
width dc did not know, pointer arguments cast to `__int64`, and `*(_DWORD *)&v[28]` on stack blobs. What changed:

- **C++ imports** (`src/dc/MangledProto.cpp`): parameter classes and result width from the MSVC-mangled name; constructors are left to
  the call site (one with a virtual base takes an argument its name does not tell). Test: `tests/cpp_imports.sh`.
- **Import prototype table** (`src/dc/ImportProtos.cpp`, a compact text table, about 450 lines: UCRT/msvcrt strings,
  stdio, conversion, ctype, math, memory; kernel32, user32, ntdll basics; vcruntime and the decorated msvcp140 `new`,
  `_Xlength_error`, ...). Per name: return class and width (`i u l z h k c b p s w f d v`), parameter classes, `!`
  never returns, `.` variadic. `ImportSummary`/`ImportArity` (Calls.cpp) fall back to it after the hand-written float
  entries, so a call to `getc` is `int getc(FILE *)` (one argument, a 4-byte result) instead of `__int64 getc()` with
  an argument sometimes lost; `IsNoReturnImport` (Lift.cpp) reads the `!` entries. `PtrParams.cpp` treats a pointer
  parameter of an import as evidence that the argument is a pointer (and a pointer result as a pointer return).
  The printer passes pointer arguments of a table import as they are (`fwrite("\n", 1, 1, f)`, no `(__int64)`), integer
  arguments without the register-width cast, and `emit` declares an import whose result is narrower than the register
  with its C type (`int getc();`). The semantic gate's emulator models an import's int result as 32 bits (a call or
  `jmp [IAT]`), as the lifted IR does. Nothing is looked up for statically linked CRT functions: they keep the
  summary their own body gives (a `sigs` name does not feed the table; see the gaps).
- **Variables over narrow call results** (`NarrowVars`, Cleanup.cpp): a variable assigned a call whose result is
  narrower than the variable is no longer pinned to 64 bits, so `v1 = getc(a1); if (v1 == 0xEF)` replaces
  `__int64 v1; v1 = (unsigned int)getc(a1); if ((int)v1 == 0xEF)`. This was the largest single `(int)` source.
- **Return width from the readers** (`RetUse.cpp`, `U_W8`/`U_R`): when callers exist and every one of them reads at most
  `eax` the result is an `int` (return class+width 57.2% -> 60.2%). Functions with unknown callers keep the width of the body.
- **Void without a visible caller**: an escaped or uncalled function is read as returning what it itself computes (a
  write to rax that reaches `ret`, including `sete al`) and is void when it only hands on a callee's leftover result
  that nobody else reads (`call g; add rsp, 28h; ret`, or a tail jump); exported functions and the entry point keep the old
  rule. Void/non-void exact 77.7% -> 80.6% on truthbench. `REVERSEME_DC_READABLE_VOID=1` applies the rule (and the
  int-sized results) to readable output too; it is off by default because it costs 0.4 points of `compare` composite
  (the 8.7 points of "ret kind" agreement with IDA, which keeps these results `__int64`).
- **Pointer parameters from callers** (`ArgPtrEvidence`): a direct call that puts `lea rdx, [rip+X]` or `[rsp+X]` in an
  argument register makes that parameter a pointer (`void *`) of the callee, so `sub_140004180(a1, "calling '%s'...")`
  needs no `(__int64)"..."`. A parameter the callee never reads is left alone (its prototype stays `__int64`).
- **Frame structs** (`planFrameRecords`, EmitVars.cpp): an escaped stack region whose direct accesses are whole,
  aligned, non-overlapping fields prints as `struct { _QWORD m0; _QWORD m8; _DWORD m18; } v12;` with `v12.m8`, `&v12.m0`;
  gaps are `_BYTE bN[n]`. Any arithmetic on the region's address, an overlapping access or an address inside a field keeps
  the byte array. A signed read of a member keeps its signedness (`(int)v.m0`). Off with `--types` (the type DB owns it).
  The stack-argument candidate loads (`[rsp+20h+8k]`, read by every call whatever its arity) no longer fuse int locals
  of the frame into a blob (Slots.cpp): they are dropped when they overlap an access that starts elsewhere.
- **Narrowing casts**: a store, assignment or return into an N-byte object does not print `(char)`/`(__int16)`/
  `(unsigned __int8)` of the value; `(char)v & 0x40` prints `v & 0x40` (mask inside the width); arguments of prototyped
  callees keep only the operand's own cast (`(unsigned int)a2`, not `(unsigned __int64)(unsigned int)a2`); `Low` of an
  unread argument prints `0`; negative literals in signed compares print as decimals (`a3 >= -1001000`).

Measured (truthbench, main 0c86909 -> this branch; the tables are in DECOMP_SCORECARD.md): casts per function 12.80 ->
10.85 (IDA 10.08), param class 89.5% -> 95.6%, return class+width 57.2% -> 60.2%, void/non-void 77.7% -> 80.6%, raw
derefs 6.18 -> 5.68, equivalent 92.0% -> 92.1%; reach_tag_test casts 105.4 -> 85.8, raw derefs 55.7 -> 47.4,
equivalent 86.3% -> 86.3%. Gates: see the scorecard.

Example (`sub_140006120`, lua `skipBOM`/`skipcomment`):

```
before  int __fastcall sub_140006120(__int64 a1, _DWORD *a2)       /* __int64 v1, v3; int v2 */
          v1 = getc();                                  /* the argument was lost */
          if ( (int)v1 == 0xEF && (int)getc(a1) == 0xBB && (int)getc(a1) == 0xBF )
          while ( (int)v3 != -1 && (int)v3 != 0xA );
after   int __fastcall sub_140006120(void *a1, _DWORD *a2)         /* int v1, v2 */
          v1 = getc(a1);
          if ( v1 == 0xEF && getc(a1) == 0xBB && getc(a1) == 0xBF )
          while ( v2 != -1 && v2 != 0xA );
```

and a frame struct (`sub_140014470`, the dump state): `*(_QWORD *)&v12[8] = a3; ... (*(...)&v12[8])(*(_QWORD *)v12, ...)`
became `v12.m8 = a3; ... v12.m0 ...`; and the string argument of `sub_140006330`: `fwrite((__int64)"\t", 1, 1, ...)`
became `fwrite("\t", 1, 1, ...)`, with `*(_QWORD *)v4` read as `v4.m0`.

## Fixed: structuring, fewer gotos and `while (1)` (2026-10-13, branch `dcstruct`)

Where the structurer used to fall back on `goto` or `while (1)`, measured on the truthbench (3,138 functions
with source, both builds) and the 342-function corpus; the same code on all of haloreach.dll (33,550
functions): gotos 24,367 -> 7,340 (0.73 -> 0.22 per function), `while (1)` 6,689 -> 2,878.

| change (`StructAst.cpp`, `StructRefine.cpp`, `Struct.h`, `Cfg.cpp`) | what it removes |
|---|---|
| A branch with no join of its own ends its arms at the join it inherited (`seqS` keeps a stop list) | `if (a) { if (b) {..} else { J } } else goto J`: the inner branch used to lay out `J` inside the first arm |
| A post-dominating join that is a return stub gives way to the nearer merge of the two arms | the early-return arm that bypasses the merge no longer pulls the merge into the other arm |
| Reaching a block a second time copies it when it is a short block that only jumps on (<= 3 statements), also at loop exits and exit-to-join (`smallJmp`) | `goto LABEL_1` to a 1-line `v = 0` block |
| Small return blocks are copied up to 3 statements; exits of a loop that print alike (same statements per variable, same value) become one exit and a `break` (`sameExit`) | a loop with two `return v` exits |
| The loop exit that other paths also reach is the loop's follow; exits only the loop reaches are laid out inside it before their `break` | `goto` from inside a loop to the join after the enclosing `if` |
| `continue` inside a `switch` stays a `continue` | a goto to the loop header from a `default:` |
| `while (1) { B; if (c) break; S; }` with `S` only pure copies (the loop-carried phi copies) becomes `do { B; S } while (!c)`: `S` also runs once on the way out, so it must set nothing live after the loop (liveness over the web variables) and nothing the condition reads (a read of the old `d` after `t = d + K; d = t` is rewritten to `t - K`) | `while (1) { ..; if (c) { v1 = v2; continue; } break; }` |
| `while (1) { v = e; if (c) break; S }` becomes `while ((v = e) ...) S` when `v` is the only read of its web in `c` and evaluated whatever the other operands are | `while (1) { v = *p; if (v == 0) break; ...}`, strcmp-style loops |
| Loop tail `if (c) { X; continue; } J` -> `if (!c) J; X` | `if (v2 != 6) { v1 = v2; continue; } return 0;` |
| `for ( init; cond; step )` (also `for ( init; ; step )`) when the statement before the loop sets the counter, the last statement of the body steps it and nothing continues | counted loops |
| `if (x == a) .. else if (x != b) { default } else ..` chains are switches too (`x != c` is a case with the arms swapped) | switch recovered 97.1% -> 100% on the corpus |

Before / after (truthbench O2, `sub_140007950`): a goto into the other arm of an `if` whose condition fell
through to the same tail:

```
before   if ( a4[4] == a4[5] ) {                           after   if ( a4[4] == a4[5] ) {
           v1 = *a4;                                                 v1 = *a4;
           if ( (v1 == 5 || v1 == 6) && f(a1, a4) != 0 )             if ( (v1 == 5 || v1 == 6) && f(a1, a4) != 0 )
             return g(a1, a3, a4, ...);                                return g(a1, a3, a4, ...);
         LABEL_1:                                                  }
           if ( a5 != 0 ) { ... }                                  if ( a5 != 0 ) { ... }
           return h(a1, a2, a3, a4, a6);                           return h(a1, a2, a3, a4, a6);
         }
         goto LABEL_1;
```

`sub_140045280` (bit reverse): `while (1) { ..; if ((int)a2 > 0) { a1 = v2; continue; } break; }` ->
`do { ..; a1 = v2; } while ((int)a2 > 0);`. `sub_14000ED30` (a `strcmp`-style compare inside a REPL loop):
`while (1) { v2 = v1 + 1; if (a[v1] != "cont\n"[v2 - 1]) break; if (v2 != 6) { v1 = v2; continue; } return 0; }` ->
`while ( a[v1] == "cont\n"[(v2 = v1 + 1) - 1] ) { if ( v2 == 6 ) return 0; v1 = v2; }`.
`luaK_infix` (`sub_14000A040`): 75 gotos -> 18 (IDA 21); `dumpDebug` (`sub_140013870`): 8 `while (1)` -> 0.

Regression sets: `tools/corpus/reach_tag_test_structure.txt` (the 35 corpus functions whose goto / `while (1)` count fell
most, `--semantic --seeds 64`), `tools/corpus/haloreach_printer.txt` (+8 checks: `nogoto`, `nowhile1`, `dowhile`,
text checks on the emitted unit; `printer_checks.py` learned them). The AST interpreter of the semantic gate
runs all 3,138 truthbench functions, the corpus and 5,591 haloreach functions with 0 `structure:` mismatches
(the 22 + 6 + 20 IR-level MISMATCH the same sets show are not from the structure and are unchanged).
`REVERSEME_DC_SHAPES=1` prints the shape of every `while (1)` left, `REVERSEME_DC_NOFOR=1` prints counted loops
as `while`. What is left: loops with two exits where the second exit runs code of its own (`v = 0; break;`),
shared tails inside switch cases (`matchbracketclass`: the cases that fall into one `if` after the switch while
`default` bypasses it), zlib's `inflate` state machine and Lua's `luaV_execute`/`luaK_posfix` (inlined, 40 to 90
gotos each), and fallthrough between case bodies.

## Fixed: float results, harness blind spots and the decompile-all CPU (2026-10-14, branch `dcbugs`)

The ground-truth benchmark (`docs/DECOMP_SCORECARD.md`) listed concrete functions whose C did not behave like the binary.
Each was traced to the instruction dc mistranslated (or to the harness) and fixed in the pass, not per function.

**dc fixes**
- *The float result of a guessed callee* (`Calls.cpp`, `ResolveCalls`): `call rsi` through a function pointer with no summary was
  always an `rax` result (`void`/`__int64`), so `f(a) + f(b)` printed `0.0 + 0.0` (`tb_simpson`). When the caller reads xmm0 after
  the call and never rax (the return registers at `ret` do not count), the call returns a float of the width the copies of xmm0 are used with.
- *A copied double parameter handed back* (`movaps xmm0, xmm1; ret`) returned `float` (`cJSON_SetNumberHelper`): the width comes
  from how the source register is used (`Low8`).
- *A double accumulator in a function nobody calls* (`tb_list_total_weight`): rax (a list cursor) won the return vote and the
  `double` sum was dropped. A loop-carried FP accumulator (`addsd xmm0, ...` in a phi cycle that reaches `ret`) is the result when rax is a leftover.
- *Unknown-caller functions that return a call's result* (`cJSON_New_Item`, `_vfprintf_l`): `call [import]` whose
  prototype returns a value, or `call reg` whose rax the code read as a pointer (`test rax, rax`), and that reaches `ret`, counts as a deliberate result (`RetUse.cpp`).
- *A float read of an int-typed frame scalar* (`loadNumber`: the callee fills `&v1`, `movsd xmm0, [rsp+..]` returns it) converted
  the integer numerically; it now reads through the address (`*(double *)&v1`).
- *`_mm_set_ss(v4)` for a double* in an xmm argument (`luaO_rawarith`): `_mm_set_sd`.
- *libm imports were declared `__int64 frexp();`* in externs.h, so the call read rax: `emit` declares them `double`/`float` (`l_hashfloat`).
- *`&buf[8]` where the /GS cookie was* (`utf8esc`): the end pointer of a buffer printed as a separate variable (`&v10 - n`); it prints
  `(char *)&v9 + 8` now.
- *va_start pointer folded one slot back* (`lea rdx,[rsp+10h]; add rdx,-8`, `tb_sum_ints`): the spills were dead stores and the
  arguments were lost; the folded address belongs to the `va_list` variable (`v - 8`).
- *A UTF-16 string whose first character is ASCII* (`L" %02d:%02d:%02d"`) printed as the one-character string `" "` since the one-character
  string rule of 0.2.6 (`Image::asciiAt`): haloreach 0x2FD1A0 (the new `ret-upper`).

**Harness blind spots found on the way (tools/emit/equiv.py, machfacts.py, truthbench/correct.py)**
- A run that hit the 4M-instruction budget was compared as if it had returned (`adler32_z`, `crc32_z`, `internshrstr`): now a timeout.
- A call to a function that never returns on the machine (`luaL_error` -> `lua_error` -> `longjmp`) returned from the stub in the original
  and went on, so dc (which drops the code after a noreturn call, correctly) failed with call-count / ret / mem on 30+ functions:
  `machfacts.py` computes `noret` (no path reaches `ret`, a call to such a function ends the path) and the stub stops the run.
- Jump-table guesses invented argument reads (`luaK_dischargevars` "reads r8"): orphan blocks that a direct branch reaches are not table
  targets, and what a guessed target reads is not counted as an argument.
- `_localtime64_s` / `_gmtime64_s` results are 32 bits.
- `correct.py` details now carry the return registers, call counts and the argument registers of the failing seed (`dbg` of the first mismatch).

**decompile-all CPU (0.2.6: +20% over 0.2.5)**
`REVERSEME_DC_PROF=<dir>` writes a per-pass CPU profile per process (`src/dc/Prof.h`, exclusive of nested passes;
`tools/emit/dcprof.py` adds the files). It showed the module-wide return-use scan (`RetUse.cpp`: decode every instruction, then a
`flow()` walk per rax write, per call site and per indirect call) taking 30-45 s on a large binary, and **every one of the 17 worker
processes repeating it** (each fork builds its own copy lazily). Fixes, none of which changes the output (the 33,550 `fn/*.c` of
haloreach hash identically before and after): the scan runs once in the parent before the workers fork (`PrimeReturnUse`, copy-on-write),
the decoder memoizes each instruction (the module scan and every walk decoded the same ones again), and `flow()` uses a flat generation-cleared
table instead of a hash map per walk. Per-pass profile of the new build is in the scorecard.

## Fixed: pointer locals, narrow variables, frame arrays and library names (2026-10-14, branch `dcread2`)

After `dccast` the cast excess over IDA was integer casts of 64-bit variables that hold 32-bit values (`(int)v5` 716 times on
truthbench O2), pointer-typed locals that stayed `__int64`, and `_BYTE v[144]` frame blobs passed to `_QWORD *` parameters.
The pass-by-pass numbers are in DECOMP_SCORECARD.md ("After the `dcread2` round").

- **Narrow variables** (`src/dc/NarrowExt.cpp`, `NarrowExtVars`, after the last `NarrowVars`): a phi web whose every definition is
  `SExt(x)` (or every one `ZExt(x)`) of a value of at most 4 bytes, a constant that survives that extension, an `Undef` or a copy of
  such a web becomes a 1/2/4-byte variable; its full-width reads become `SExt(v)` / `ZExt(v)`. Exactly value-preserving (the IR gate
  sees the same function). `movsxd rax, [rcx+8]; lea rdx, [rax+rax*2]; ... mov eax, ...` is `int v6` instead of `__int64 v6` with
  `(int)v6` at every narrow read. The printer already widened such operands by C's promotions; two rules made that cheap: a small
  literal beside a widened int is a 64-bit literal (`v6 + v6 * 2LL`, as Hex-Rays writes it) instead of `(__int64)v6 + (__int64)v6 * 2`,
  and `x + -c` of a widened operand subtracts `cLL` (it used to subtract in 32 bits). The cast that remains is always `(__int64)`: a
  zero-extended narrow operand is widened *signed* (its value fits, and `CmpExact` then reads the whole expression as signed, so a
  division stays `idiv`: `incstep` in the truthbench lost its equivalence when the widening was `(unsigned __int64)`). `REVERSEME_DC_NX=-1`
  turns the pass off, `N` narrows when reads of the low half times N are at least the full-width reads (default 1000).
- **Pointer returns from mixed evidence** (`PtrParams.cpp`): a function returns a pointer when some returned value is an address (a
  pointer variable, a global, a pointer-returning call, a pointer plus an offset, an index-scaled sum of a pointer) and none is an
  integer; an 8-byte load, an unknown call's result and an unproven parameter are neutral (a C function has one return type, so one
  proven return types the others). Call results count as definitions of the variable that holds them, and the walk is memoised per
  variable. `void *` returns: return class+width 59.3% -> 70.6% on truthbench.
- **Scalar element types for locals defined by `void *` results**: a local whose definitions are `void *` values (pointer-returning
  calls) may take `_QWORD *` / `_DWORD *` ... when its accesses make that print fewer casts (`v1[2]` instead of `*(_QWORD *)(v1 + 8)`).
- **`p + k` as an element step** (`CPrinter::elemStep`): `p + k` on a `T *` with k a multiple of the element size prints `p + k/size` and
  stays a `T *`, never `(char *)p + k`; such address uses no longer make a parameter `void *` (they cost a cast only when k is not a
  multiple of the element size). Indirect calls keep the byte offset of their callee (`(*(T (__fastcall **)(..))((char *)a1 + 8))`:
  the slot is the byte offset; the benchmark's slot metric reads it, and an element form `a1[1]` lost 53 points of it).
- **Frame addresses are typed pointers**: `&v.m8` of a frame struct member, `&v` of a scalar and `v` / `&v[k]` of an array have the C
  type of what they point at, so a callee parameter of the same element size needs no cast (`(_QWORD *)&v56.m0` -> `&v56.m0`).
- **Frame arrays** (`planFrameRecords`): a region that stays an array (no struct) takes the element type its accesses and the pointer
  parameters of the callees it is passed to agree on: `_QWORD v6[18]; f(a1, v1, v6)` instead of `_BYTE v6[144]; f(a1, v1, (_QWORD *)v6)`,
  `v6[2]` for the access, `&v6[2]` for the address; an address off the aligned start is `(char *)v6 + k`.
  `REVERSEME_DC_NOFRAMEARR=1` keeps `_BYTE` arrays.
- **Same-size integer pointers** convert without a cast whatever their signedness (`_DWORD *` / `int *`; clang: `-Wpointer-sign`, a
  warning), different sizes still need one (an error). A narrow string literal passed to a `_BYTE *` needs no cast.
- **Library functions the signature sets name** (`sigs`): `Decompiler::analyze` looks the function's name up in the import prototype
  table; when the parameter count agrees, the table's pointer classes (`p`, `s`, `w`) and pointer result become the function's own
  (`atexit(void *a1)`, `_onexit`). The table grew by 167 entries: Winsock by name and by ordinal (`WS2_32.dll_Ord111`), `_mbs*`,
  ole32, fibers, SList, bcrypt, winmm, the C++ stream members the two Halo binaries import and the CRT start-up internals the sets
  name (`__report_gsfailure`, `_Init_thread_header`, ...): the table now covers every import call site of reach_tag_test.exe (4,292) and
  haloreach.dll (2,689) (86.5% / 82.0% before). Finding: `sigs` names 146 functions of reach_tag_test.exe and 51 of haloreach.dll, all
  CRT start-up code and C++ runtime internals; none of the str*/mem*/malloc family (both link them from the UCRT DLL), so the effect on
  the scores is nil. The hook is there for binaries that link the CRT statically.
- **Readable void** (`REVERSEME_DC_READABLE_VOID`): decided per rule, measured on the truthbench (truth: the PDB) and with `compare`.
  Of the 1,569 O2 functions, readable output turns 112 void when every direct caller ignores the result (class `a` of the module scan;
  `RetUseInfo::why` now says `a` / `x` / `u`): 111 of them are void in the source, and voidness right in readable output goes from
  63.4% to 70.1%. The other two classes are weaker: results of functions whose address escapes (`x`) 21 of 24 void, functions nothing
  calls (`u`) 19 of 24. But IDA keeps these results `__int64`: `ret kind` agreement 82.7% -> 77.2%, composite vs IDA -0.2 (the whole
  compilable-mode analysis, `=1`: -0.3), against a gate of 93.0 with 93.1 before the rule. So class `a` is opt-in
  (`REVERSEME_DC_READABLE_VOID=a`; the scan costs 45 s on reach_tag_test.exe once, then `<cache>/<sha16>.dcvoid` holds the list) and the
  default stays off; compilable output (decompile-all, emit) is unchanged, void wherever no caller reads rax.
- **Switch recovery**: of the 21 functions the benchmark lists as "IDA has a switch, dc has none", 11 were the opposite error (dc
  printed a switch the source does not have, and IDA agreed with the source): `luaV_shiftl` was a 127-label switch over two range
  tests. A compare tree is now a switch only when it has two equality tests or at most 16 labels, no non-default arm has more than 12
  labels, and a ladder of bit tests (`op & 0x10`, `op & 0x40`) with more than 24 labels is not one. Switch present iff source switch
  on O2: dc 82 true / 35 false positives / 26 misses (IDA 70 / 28 / 38); O1: 75 / 9 / 33 (IDA 40 / 4 / 68). Byte and word switches
  over an unsigned index print unsigned case labels (`case 0x80`, not `case -128`).
- **Gotos and `while (1)`**: dc has 552 gotos on the O2 binary against IDA's 1,216 and is at or below IDA's count in every function of
  the benchmark but 24; the largest excesses are `getobjname` (12 against 3; `findsetreg` inlined, a shared tail inside the cases of
  a switch inside a loop), `llex` (8 / 4), `tb_lex_next` (3 / 0), `luaV_concat`, `hash_grow`. Left open: shared tails inside switch cases
  (`if (A) { L: X } else { S; if (B) goto L; }` could be `if (A || (S, B)) { X }` as Hex-Rays writes it with comma expressions), case
  fallthrough, and the `for (;;) switch (state)` form of `inflate` (43 gotos, 17 `while (1)`) and `luaV_execute`.

Tried and left out: caller evidence for pointer results (`call f; mov eax, [rax+8]` in any caller marks `f` as returning a pointer,
`RetUse.cpp`): right, but 142 functions printed worse against 84 better (+73 casts), because a variable that mixes such results with
integers (a Lua reader's `v2`) then needs casts at its other definitions; bare `&unk_X` for `void *` parameters (the emit layer turns
every `&obj` into `(__int64)&obj`, so a bare one is an int-to-pointer error); `((T (__fastcall *)(..))a1[1])(..)` for table calls (the slot metric).

## Fixed: equivalence on a 4,000-function sample, harness blind spots, strict registers (2026-10-14, branch `dcright3`)

The 500-function sample judges 470 functions; this round ran the equivalence harness (EMIT.md, "Equivalence gate") on
**4,000 random haloreach functions** (`--sample`-style draw, seed 101, `--types` tree) and a held-out **3,000** (seed 202, none of the
first), classified every failure by hand (`hdbg`-style single-seed replays: first diverging call, register, byte) and fixed the roots.
Numbers are in DECOMP_SCORECARD.md ("After the `dcright3` round"). Two kinds of cause:

**Harness blind spots** (`tools/emit/equiv.py`; they change the judgement of the unchanged 0.2.7 tree too: 94.9% -> 97.2% on the 4,000):
- a register that still holds what the previous stub clobbered, or the caller's leftover (an argument register the function never reads),
  passed on to a callee that reads it, is no value either side computes (`sub_180054214(a2, 0)` against the machine's stale `rdx`);
- out-parameters passed on the stack (the 8th/9th argument of a long call) are filled like register ones, and two out-parameters
  closer than 8 bytes (two ints of one frame struct) are filled with their own widths;
- a wild write (a random table index past the image) into the object region leaked into the next run (the second run of the same
  seed read what the first wrote): undone after each run;
- imports by ordinal (`WS2_32_dll_Ord14` = `ntohl`) and libm functions called by name (`asinf`) reach the import's stub; imports whose
  prototype (`ImportProtos.cpp`) returns an int-sized value return a zero-extended rax (`WaitForSingleObjectEx`);
- a path that writes only `al`/`ax` (`xor al, al`, `setb al`) leaves the entry rax above it: `~ret-upper-undef` also per path, not
  only when every path does; the CFG dispatch nop (`jmp rax`) is transparent.

**dc fixes** (each a printer/lift/optimizer root cause, with an entry in `tools/corpus/haloreach_printer.txt`):
| root | example | before -> after |
|---|---|---|
| a parameter narrower than `int` printed `int`, and a narrow read of it (`movsx eax, word [rsp+50h]`) lost its cast | 0xB7A00 | `(__int16)field + a5` -> `... + (__int16)a5` |
| `neg`/`not` of an unsigned 32-bit value then `cdqe`/`movsxd`: the sum was zero-extended | 0x8DCD4 | `x + -(unsigned int)a2` -> `x + (int)-(unsigned int)a2` |
| `not r8` / `neg` of a zero-extended 32-bit mask flips the upper half; a 64-bit `(v2 & 0xFFFF0000) << 16` was computed on an unsigned int; `1 << n` with a 64-bit shift | 0x1C3E70, 0x102C84, 0x37565C | `& ~v3` -> `& ~(unsigned __int64)v3`; `(v2 & -65536) << 0x10` -> `(__int64)(v2 & -65536) << 0x10`; `1 << (unsigned __int8)v10` -> `1LL << ...` |
| `bts/btr/bt ax, bx` take the bit number mod 16 | 0x5C980 | `1 << (__int16)a2` -> `1 << (a2 & 0xF)` |
| a signed read of a global declared `_DWORD` (`movsxd rax, [dword]`, `cmp dword, 0; cmovge`) was unsigned: `>= 0` always true | 0xD92F8, 0x28E138 | `(unsigned __int64)dword_X` -> `(unsigned __int64)(int)dword_X` |
| a frame slot reloaded by `mulss` (a spill the optimiser kept) was an `int` variable: the float bits were converted numerically (`int v42 = logf(2.0f)`, a 4x4 matrix product through `int` locals) | 0x25CEDC, 0x5878 | `int v6; ... v11 * v6` -> `float v6` |
| a stack slot passed in a float argument register (`movss xmm1, [rsp+0E8h]; call powf`) is a float parameter | 0xA7700 | `int a12` -> `float a12` |
| a `cmov` over a call's result: the call ran either way, the C `v1 == 0 ? f() : v1` ran it on one path | 0x1EABE8, 0x6B8C2C | calls kept as statements (`Opt.cpp`: no call is inlined into a conditional operand) |
| `rep stosd` of a float's bits passed the float numerically | 0x179020 | `__stosd(p, v4, n)` -> `__stosd(p, COERCE_UNSIGNED_INT(v4), n)` |
| low byte of `x << 32` (the `xgetbv` value in `__isa_available_init`): `(char)hi << 0x20` | 0x94E0 (3 functions) | `(char)_xgetbv_hi(0) << 0x20 \| (char)_xgetbv_lo(0)) & 6` -> `_xgetbv_lo(0) & 6` (the shift leaves nothing in a byte) |
| `CreateIoCompletionPort(-1, ...)` passed `ecx = 0xFFFFFFFF`; a negative 64-bit literal to an import is `-1LL` | 0x3E2C (32 sites) | `-1` -> `-1LL` |
| import thunks (`jmp [IAT]`) of five UCRT start-up imports printed `return imp();` | 0x789360 | `ImportProtos.cpp`: `_initialize_onexit_table`, `_initialize_narrow_environment`, `_seh_filter_dll`, `__std_type_info_destroy_list`, `BCryptGenRandom` |

Items 1 (xgetbv), 2 (float call results typed `int`), 3 (bare `-1`) and 4 (thunk arguments) of the rebuild-link workaround list
(`emit --link`, EMIT.md) are fixed at the root; the emit option stays harmless.

**`--strict-regs`** (`equiv.py`): also compares the FULL 64-bit `rcx rdx r8 r9` the callee reads at every call (the view of a harness that
does not know which bytes a callee reads), plus the `xmm0` left by a function dc gives no float result; reported apart from the default.
On the 4,000: of 3,671 equivalent functions, 257 (7.0%) differ only in argument-register bits no callee reads (44 only above bit 31,
213 in bits 8-31, from `mov cl, 1` / `mov r9b, 1` / `mov dx, ax` over a leftover) and 211 only in a leftover `xmm0`. This is the rebuild
workspace's `argument_width` / `missing_argument` class: nothing observable differs. C cannot express "write the low byte only"
(a cast does not keep the register's old upper bits; only the stale register value itself would), so dc does not print it; the
0.2.6 change (parameters at least `int`) is not the cause: the five example functions are equivalent in the default view, and in the
strict view 0x84490 / 0x1B6EF4 / 0x1726D0 differ for exactly this reason (`mov r9b, 1; jmp`, `mov cl, 1; call`).

Still open (all measured, none a dc defect we could fix at the root): a parameter slot that is both an integer and a float live-in
(`mov r9` passed through and `movaps xmm6, xmm3` of one function: 0x4E5C28); an `xmm0` a callee leaves after an integer call and the
caller stores (0x1A52A8, "A value an LTCG callee leaves in a second register"); `bsf`/`bsr` of zero (undefined result); a function that
returns what its last void callee left in rax (0x327D14); `computesizes` / `tb_int_to_roman` return an accumulator that lives in
`eax` through the loop and is read by the loop itself (`cmovbe r11d, eax`, `out[n++]`): the existing "deliberate result" scan
(`RetUse.cpp`) calls a def that is read on the way a consumption; a discriminator needs the value's role (address versus count),
which the instruction stream does not carry (a rule "read only by non-address instructions" would catch `computesizes` but not
`tb_int_to_roman`, whose count is an index; not applied or measured here). `build_bl_tree` is already `int` (its `mov eax, edx` reaches `ret` unread).

## Inlined functions (2026-10-20, branch `inlinedet`)

An optimising compiler pastes the body of a small function into its callers. The decompiled text then repeats the same dozen
lines where the source said `packet->write_integer(v, 4); packet->write_bool(&flag);`. `reverseme inlines <module>` finds those
regions without a PDB, `func` marks the confident ones, and an opt-in mode lifts the cleanest ones back to a call
(`src/dc/Inline.cpp`; analysis only, the IR and the default C text do not change).

### Ground truth

An MSVC build with `/Zi` keeps `S_INLINESITE` records in the PDB: for every inlined call, the inlinee and the instruction ranges its
body occupies in the caller. `tools/inlines/gt.py` decodes them for the truthbench corpus (lua + zlib + cJSON + algorithms, 1,695 functions,
the same objects as the byte-comparison corpus):

| build | functions | inline sites | distinct inlinees | functions with a site | insns/site (p25 / median / p75 / p90 / max) | sites with an out-of-line copy of the inlinee |
|---|---|---|---|---|---|---|
| MSVC 14.29 /O2 | 1,695 | 2,299 | 604 | 686 | 5 / 9 / 16 / 28 / 650 | 2,221 (97%) |
| MSVC 14.29 /O1 | 1,695 | 1,049 | 382 | 449 | 4 / 6 / 10 / 17 / 85 | 972 (93%) |

In /O2, 121,555 of the 337,613 code bytes lie inside some inline site (nested sites counted once per level). A site is 1-3
instructions in 307 cases, 4-8 in 750, 9-20 in 839, 21-60 in 343, over 60 in 60. 56% of the sites with 9 or more instructions are split into
several ranges: the optimiser interleaves the inlined body with the caller's code.

### The detector

1. **Shapes.** Every function is decoded (capstone) into a stream of operation shapes: opcode, operand kinds and widths, field
   displacements, call targets and globals; registers are not part of a shape, immediates only their presence.
2. **Templates.** Every function of 5 to 80 instructions (frame set-up, `ret`s and callee-saved spills stripped; a tail `jmp` out of the
   function counts as a call) is a template. With `--clones` a second source: regions repeated 3 to 400 times across the module as the same
   run of memory accesses and calls (an inlined function nobody kept out of line has no template function, its copies are the template).
3. **Strict match.** Anchored on the template's two rarest instruction pairs; extended in both directions with a bijective register map and a
   stack-slot map, up to 8 foreign instructions between two matched ones, branch targets checked against the placed instructions.
4. **Event match.** Anchored on the template's rarest memory access or call; its memory accesses (field, array, global) and calls must repeat in
   order (6 events of slack), then the relaxed shapes (`add`~`sub`, `cmp`~`test`, any `jcc`, operand kinds only) are aligned by LCS. A template
   that repeats all its events in order needs 60% of its instructions to align, one that repeats most of them 70%, else 80%. This is what
   survives constant folding and common sub-expression elimination.
5. **Resolution.** A region that is 75% or more of a whole other function is a clone of it, not an inlined body. Where several templates fit one
   region, the one that fits best owns the instructions (a family differing in a constant: the member whose constants agree); a template that
   mostly re-uses owned instructions is the bigger body around the real inlinee and is dropped. A function template beats a repeated region.
6. **Confidence.** 2: every field access and call of the template is repeated and at least half the instructions have identical shapes.
   1: at least 70% of the accesses and calls. 0: less, or nothing in the module uses the template (no direct call, no code taking its address:
   a script callback in a data table or a twin of its neighbour; a linker that keeps dead functions, like the truthbench link flags, leaves
   such copies, `--any-template` turns the rule off).

### Numbers

Scored against the PDB records (`tools/inlines/run.sh O2`; correct = overlaps a true site of the same function by half and names the
same inlinee; recall counts true sites of 5 or more instructions whose inlinee exists out of line, `--any-template`):

| build | confidence | detected | correct | recall of the 1,774 (O2) / 671 (O1) / 1,545 (LTCG) |
|---|---|---|---|---|
| /O2 | 0, 1, 2 | 792 | 66.9% | 30.3% |
| /O2 | 1, 2 | 609 | 76.7% | 26.3% |
| /O2 | 2 | 340 | 82.9% | 15.4% |
| /O1 | 0, 1, 2 | 420 | 60.2% | 38.6% |
| /O1 | 1, 2 | 310 | 72.6% | 33.8% |
| /O1 | 2 | 171 | 79.5% | 19.2% |
| LTCG | 0, 1, 2 | 384 | 77.9% | 20.5% |
| LTCG | 1, 2 | 258 | 91.9% | 16.3% |
| LTCG | 2 | 111 | 94.6% | 6.9% |

LTCG is link-time code (`/GL` + `/LTCG /OPT:REF`: `tools/truthbench/build.sh --opt LTCG`, `tools/inlines/run.sh LTCG`), where the linker inlines across
source files and drops functions nothing calls any more: 3,789 true sites have 5 or more instructions, so for most of them there is no function left to name.

A match in which one of the helper's constants has another value is confidence 0 (2026-12-30): over the three builds 18 of 78 such matches were right.
On haloreach.dll that took `sub_180058EC8` (a 6-instruction thread-local read) from 453 copies to 90; the others read another offset of the same block.
The price is a copy whose constant the optimiser folded (`pick(b) * 5` with `return 4` inside).

`callers` and `callees` list confidence 1 as `[inlined?]` and 2 as `[inlined]`. A function with no caller left is searched for without the rule that a
template needs one. Tried and dropped: accepting a match that makes up 75% or more of its function when the function has code of its own around it
(17 more sites in `/O2`, 3 of them correct).

Recall by size, /O2 all confidences: 5-8 instructions 25%, 9-20 35%, 21-60 30%, over 60 12%. What is missed was rewritten beyond recognition (constants
folded into the caller's immediates, values shared with the surrounding code, branches threaded) or is too short to tell from its neighbours.
Repeated regions (`--clones`) overlap a true site 45% of the time in /O2 and 20% in /O1: they are leads (macros and idioms repeat too), not facts.

Hand check of 40 sites on the game binaries (haloreach.dll and halo3.dll, `tools/inlines/sample.py`): conf 2 about 65% real (vector helpers,
pool accessors, `if (a(x)) return b(x->f)` wrappers, struct copies; the misses are twin functions that share a preamble or a cleanup tail),
conf 1 about 45%. The PDB-scored precision is higher because the truthbench sources hold fewer look-alike siblings than a game engine.

| module | functions | instructions | templates + repeated regions | sites conf 2 / conf 1 | scan |
|---|---|---|---|---|---|
| truthbench O2 | 1,848 | 91,526 | 1,204 + | 81 / 100 | 0.2 s |
| halo3.dll | 23,277 | 1,800,862 | 14,955 + 2,257 | 991 / 2,055 | 2.1 s |
| haloreach.dll | 33,550 | 2,350,538 | 22,074 + 3,010 | 1,363 / 2,342 | 3.0 s |
| reach_tag_test.exe | 102,251 | 5,291,076 | 55,463 + 8,327 | 7,566 / 7,055 | 8.1 s |

`c_network_message_election_refuse::encode` (halo3.dll 0x75508) holds the one-bit write twice-over: the end of the function is `sub_180016EF8`
(a `write_bool(const bool *)` that is also passed around as a callback) inlined with its `&packet->flag` argument: found, conf 1, 13 of 14
instructions. The 4-bit `write_integer` fast path above it has no function of its own anywhere in the module (every caller inlines it, 222 of
them call its slow path `sub_1801111E0`); it shows only as a low-confidence repeated region, because the compiler schedules each copy a little
differently. Merging the variants of one skeleton into a consensus template is the open step.

### Reading the output

`reverseme inlines mylib.dll 0x75508`:

```
sub_180075508 +0x75561..0x75597  inlines sub_180016EF8 (13 of 14 insns, 3 skipped; rcx<-rbx | rax->rcx)
```

13 of the template's 14 instructions are in the region, 3 other instructions are interleaved in it; `rcx<-rbx` the template's input register is
`rbx` here, `rax->rcx` its result went to `rcx`. `func` puts `// inlined: sub_180016EF8 (13 of 14 insns; rcx<-rbx | rax->rcx)` above the first
statement lifted from the region (or at the top of the body when the statements were folded into others); conf 2 only,
`REVERSEME_DC_NO_INLINES=1` hides them, `compare`, `decompile-all` and `emit` never print them (the scan does not run for them; the readable
`emit` tree does carry them). The first `func` on a module runs the scan and stores it next to the summaries (`<sha16>.dcinl`).
`reverseme db <m> --inlines` loads every site into the `inline_sites` table (joinable with `functions` and `xrefs`); the MCP server has an
`inlines` tool.

### Collapse (opt-in)

`--collapse-inlines` (`func`, `compare`; `REVERSEME_DC_COLLAPSE_INLINES=1`) lifts a region as a call of its template. A region qualifies when it is
one straight run of instructions, every template instruction matched with the same operand shapes **and the same immediates, displacements and
globals**, the template reads only its argument registers (no stack, no branch), and no register the region writes other than the result is read
afterwards (a depth-first liveness scan over the caller's code, flags included; an indirect jump, an unresolved branch or a 600-instruction
walk counts as live). The lifter then emits `call template(args)` with the caller registers the template's inputs were bound to, restores the
rax/xmm0 the region did not write, and writes the result to the register that held it. The semantic checker runs the callee's IR in place on the
caller's memory and call log (the machine run has the body inline, so a counted call would always mismatch), so `--semantic` proves the rewrite.

Two checker findings shaped the conditions: a sibling with a different constant (`mov edx, 0x408` against `0x5b0`) looks identical by shape, and an
`xmm0` written by a whole-vector copy and read by a later call is no scalar result. With both excluded:

| module | collapsible regions | semantic gate (64 seeds) | lines / casts of those functions |
|---|---|---|---|
| haloreach.dll | 30 in 30 functions | 30 ok / 0 MISMATCH | 2,794 -> 2,724 / 1,595 -> 1,437 |
| halo3.dll | 11 in 11 functions | 11 ok / 0 MISMATCH | 694 -> 656 / 290 -> 243 |
| reach_tag_test.exe | 15 functions | 15 ok / 0 MISMATCH (tests/inlines.sh, 32 seeds) | |

Under 1% of the detected sites qualify (of the 159 haloreach.dll regions that reach the liveness test, 30 qualify, 63 leave a vector register live and 37 a
temporary the surrounding code reuses, which is what an optimiser does with a pasted body). It stays off by default: it cannot move a metric
and the cases where it applies are struct copies and pool accessors that already read well. Removing the nested-memory merge in the checker
turns 0xCE928 from ok into a 5-seed MISMATCH, so the gate does look at the callee.

### Idioms without a template

The decompiler already names the inlined library expansions that have a clean form: `rep movs/stos` as `memcpy` / `memset` / `__movs*` / `__stos*`,
`lock` ops as `_Interlocked*`, `bswap`, `popcnt`, `lzcnt`, `fabs`, the `/GS` cookie epilogue (removed), `min`/`max` as conditionals. A scan of
haloreach.dll for what is left found little to name: 6 `cdq; xor; sub` absolute values, 27 `bsf`, 4 `rol`/`ror`, 305 `lock or` (a memory barrier);
no change was made.

### Limits

Heuristic: conf 2 is wrong about one time in three on game code. It finds an inlined function only when another copy of it (or another
inlined copy) exists in the module, and only the part of the body the optimiser left recognisable. It does not name the C++ method or its
arguments; it names the template function and the registers. Twin functions with a shared block are the main false positive. The scan reads
decoded instructions only; it does not use the type DB, and `--types` output carries the same comments.

## Fixed: what real native execution finds (2026-10-20, branch `nativediff`)

The Unicorn harness (`tools/emit/equiv.py`) runs the compiled C in an emulator with stubbed callees; this round ran it on the CPU. The
original `haloreach.dll` and the rebuilt one (`emit --link`, clang -O2, lld-link) are mapped side by side in a Wine host
(`tests/emit_bytes_fn.c`, docs/EMIT.md "Native differential test of the C half"); every pure leaf function of the module (4,532, 12
trials each, six buffer shapes, PE-header trials) and every function that only calls other pure functions of the module (2,193, real
end-to-end: the rebuilt side runs the C of the callees) is called in both with identical arguments and memory.

| | before (`bytes` tip, same host and lists) | after |
|---|---|---|
| leaf functions, wrong | **22** of 4,532 (`RET` 16, `BUF` 5, `FAULT-REB` 1) | **2** (`BUF` 2: the original reads an uninitialised stack slot) |
| leaf functions, only the original faults / loops | 23 (14 + 9) | 21 (12 + 9) |
| non-leaf functions, wrong | **84** of 2,193 (`BUF` 51, `RET` 26, `FAULT-REB` 4, `HANG-REB` 1, `CRASH` 2) | **65** (`BUF` 45, `RET` 18, `FAULT-REB` 1, `CRASH` 1: 39 of them call the two bit-reader functions that read an uninitialised slot, most of the 18 `RET` read tables of image pointers, whose 32-bit halves differ with the layout) |

(The first run of the old host on all 4,532 flagged 146 functions, 3.2%: 111 were harness faults. The result width came from the
prototype, so a `bool` returned in `al` compared 64 garbage bits; now it comes from a dataflow over the machine code. Huge loop
counts, unaligned `movaps`, uninitialised stack (now scrubbed with two patterns and skipped when the original depends on it), aliased
arguments, wild indexes into process memory (now 16 MB of unmapped space each side) and pointer-valued results (compared as
"an address of each image") were the other sources.)

Root causes in dc and the printer, each with a regression in `tools/corpus/haloreach_printer.txt`:

```
0x86908  int sub(int a1)  movl ecx -> slot; cvttss2si slot       return (unsigned __int16)(int)a1;
                                                                 return (unsigned __int16)(int)COERCE_FLOAT(a1);        (the integer's BITS are the float)
0x868C4  cvtdq2ps, result returned in eax                        return (float)(int)(__int16)a1;
                                                                 return _mm_cvtsi128_si32(_mm_castps_si128(_mm_cvtepi32_ps(...)));
0x5385C  bts / btr on a 64-bit word                              v2 = v1 & ~(1 << a2);          v2 = v1 & ~(1LL << (a2 & 0x3F));
0x3A22C  test r9b, 0x80 against a widened operand                v5 = (v1 & -128) == 0 ? ...    (tested bits 7..63)  ->  (v1 & 128)
0x3E0700 cltq of an add of two _DWORD loads                      (__int64)(a1[889] + a1[888])   (unsigned: zero-extended)  ->  (__int64)(int)(...)
0xDD10C  bit reader: x >> (64 - n), n = 0                        v2 >> 0x40 - (char)a2          (clang: undefined, any value)  ->  ... & 0x3F)
0x64F3C0 a leftover rax (frame address) after a void function    __int64 f(...) { ...; return (__int64)&v23; }  ->  void f(...)
0x229C9C (zext(~x >> 7) & 1) - 1 in 64 bits                      ((unsigned int)~(a2 >> 7) & 1) - 1   (0xFFFFFFFF)  ->  (__int64)(... & 1) - 1
```

and in the non-leaf set: `&__ImageBase + idx*4 + 0xB38430` (image-relative addressing; correct only while the rebuilt image keeps the original
layout) is now the global `dword_180B38430[idx]` (3,674 sites in 94 files), and an indexed table whose first bytes read as a
string (`"\t" + v3 * 4`, a binary search that read the wrong data and looped) is no longer printed as a literal in compilable text.
Shift counts of variable shifts print with the hardware mask (`& 0x3F` / `& 0x1F`) in compilable text only: C leaves a larger count
undefined and clang used that.

Not translation bugs (listed so they are not chased again): the two bit-reader functions (`0xDD10C`, `0xDD274`) read a stack slot the
original never wrote when the buffer is exhausted (`movl 0x10(%rsp), %edx`, the caller's home slot); a countdown loop with no body is
deleted by clang (`0x38036C`, 8 functions: the original spins for up to 2^64 iterations); a load nobody uses is not made (`0x54D8A0`: the
original faults on the bad pointer first); `idiv` by zero; `movaps` on an unaligned pointer; copies between overlapping arguments. Open in dc:
scalar SSE writes (`movss xmm, xmm`, `addss` ...) are modelled as zeroing the upper lanes, the hardware keeps them (`0x1808788A0`: a
quaternion matrix whose fourth lane is +0.0 in the original and -0.0 in the C; the callers inherit it); `0x180671FD0` (one wide
index expression) faults in the C only.

Why Unicorn missed them: run on the 51 functions the old host flagged, `equiv.py` (16 seeds) says `ret` 14, `mem` 8, `ret-upper` 4,
`~ret-upper-undef` 2, `uncheckable` 3 and `eq` 20: of the 26 wrong translations it separates 23; the three it does not are
`0x1808DFA90` (`&local` returned in a void function: soft class), `0x180283314` (a float matrix product) and `0x64EC10` (every seed
faults); of the 16 loops clang deleted or the original spins in, 15 are `eq` (call budget, and a seed where only the original faults is
skipped by design). The reason the published equivalence numbers hid this is the sample: the 4,000-row sample (and the 470-function
gate sample) contained 7 of the 51 functions the old host flagged. A percentage measured on a sample carries a false-equivalence rate that the native
test makes visible: before this round 22 of 4,532 leaf functions (0.5%) and 84 of 2,193 functions with callees (3.8%) behaved differently
natively, none of which the published sample numbers could show.

Flags (docs/EMIT.md): the emitted Makefile, `compile_flags.txt`, the compile check, `equiv.py` and `printer_checks.py` now compile with
`-fwrapv -fno-strict-aliasing -fno-delete-null-pointer-checks`. Measured on the 4,532 leaf functions: `-fwrapv`, `-fno-strict-aliasing`
change no function (text size identical), `-fno-delete-null-pointer-checks` +9 KB of .text (0.08%) and two fewer functions where only
the original faults; `-ftrivial-auto-var-init=zero` is worse (+400 KB, 9 new `FAULT-REB`: with `-fno-builtin` the zeroing becomes
a call to memset); `-fno-vectorize -fno-slp-vectorize` changes nothing the test sees (-140 KB); `-O1` and `-Os` give the same wrong
set as `-O2` (text -6% and -21%). `-fno-builtin` already stops clang from turning a copy loop into a call to the function it compiles.

## Fixed: deleter-call arguments and reused frame slots (2026-11-14, readable output)

Reported on libwebrtc's `PeerConnectionFactory::CreatePeerConnection` (simplenetworklibrary 0x180172ACC):

- *A register that only reaches the call target counted as an argument.* `mov r8, [rcx]; mov edx, 1; call [r8]` printed as
  `(v12, 1, v13)` with `v13` the vtable. `ResolveCalls` now leaves out slots 1-3 whose variable is read nowhere but in
  the call's own target expression.
- *A register set on only one path counted as an argument.* After `if (p) p = new T(.., a1->f10)` the deleter vcall printed
  `(v3, 1, v2)`: r8 was staged for the constructor on one path and clobbered by operator new on the other. In
  `ClassifyCallArgs`, a phi with a stale (clobbered) input is stale: a real argument is set on every path to its call.
  A value kept in a volatile register across a call is *not* stale by itself: LTCG gives in-module callees custom
  conventions (haloreach 0x180065CE0 keeps r9 across `sub_180058EEC` and reads it after), so the callee's clobber summary
  decides, as before.
- *`v19 = a2;`*: MSVC homes rdx in a slot it then reuses for each `new` temporary; the slot's address is taken later
  (`&v19`), so it stayed in memory and SSA dead-code elimination never saw the store. `DropDeadFrameStores` (Cleanup.cpp)
  drops a frame store that every path overwrites before a read, before an address that can reach it is taken, and
  before any call in an EH state whose cleanup funclets read it (`EhFrameReads`, EhObjects.cpp: FH3 unwind map + IP-to-state
  map; the funclets' `[rdx+X]` / `mov rbp, rdx; [rbp+X]` operands). That last rule keeps the `new` temporaries
  (`operator delete([establisher+30h])` if the constructor throws) and drops only `v19 = a2` and a `v21[3] = 0` that
  state 1 never unwinds. Functions with SEH scope tables, try/catch, a frame-register establisher or FH4 data keep
  every store. `REVERSEME_DC_NO_DEAD_FRAME_STORES=1` turns it off.

All three are **readable output only** (`func`, the GUI; `VoidUnreadReturns()` off). Compilable output keeps the wider
argument guess (an ignored extra argument is free on x64, a missing one crashes) and every store until the rebuilds are
checked with them: haloreach `decompile-all` output is byte-identical with and without the change. Readable A/B on
simplenetworklibrary (17,938 functions): 1,211 change; samples checked against the asm (dropped vtable-register
arguments, phi-stale r8/r9, `mov [rsp+50h], rcx` immediately overwritten by `mov [rsp+50h], rdx`). Two bugs the A/B
caught before landing: a call passing `&slot` in its own arguments, and calls inside a returned expression
(`return f(a1, &buf)`), were not counted as reads.

## Fixed: results callers read, low parts merged into undefined values (2026-11-20)

Found by the piece-by-piece recompile loop (`tools/edit_model/localfix.py`) on Reach.

- **A result a direct caller reads is never voided.** FMOD's `MemPool::alloc` (`sub_140F067A0`) went `void` because one of its
  return paths hands back a value dc cannot see through (`undefIntPath`). Its callers' `p = alloc(..); *a1 = p; if (!p) return
  0x1199;` then read an undefined rax, which prints as 0: `*a1 = 0; if ( 0 == 0 ) return 0x1199;`. MSVC compiled that to
  different code, and behavecmp found it returning 0x1199 where the original returns 0. RetUse now records `directRead`
  (a direct caller's own code reads rax after the call -- no unknown callers, no deliberate-return seeding); the
  undefined-path rule and the imported-`void` rule (`UserVoidFix`, for the function itself and at its call sites) both
  yield to it. `func` already printed `void *` (readable mode does not void unread results).
- **`(undef & ~0xFF) | x` prints as the low part.** The fold of an undefined upper part (`UndefHigh`) now also looks through
  `Low` / `ZExt` around the undefined value: `0 & 0xFFFFFF00 | (unsigned __int8)f()` printed for
  `Low4(undef) & 0xFFFFFF00`. Readable output prints `(unsigned __int8)f()`. Compilable output prints
  `__rm_m8_32((unsigned __int8)f())` (the preludes: `__rm_m<low bits>_<width>`, force-inlined, writing the low part of an
  uninitialised variable). MSVC then emits the original's shape, a byte store and a whole-width read of the same slot
  (`vs_cast_140671340`: a 4-byte value passed by value whose upper bytes the source never set).
- Gates: `compare --corpus --semantic` unchanged (the same 2 MISMATCH before and after, 0x8E0320 and 0x10BE040); the
  Reach 1-in-40 A/B rebuild (`~/work-bc1fd469/gate73r`) compares each text against its own tree.

## Known gaps (dc)

- Library names (`sigs`, the user's) give a function the import table's pointer classes only when the table lists its name and the
  parameter count agrees; the two Halo binaries link the CRT dynamically, so `sigs` names only start-up and runtime internals there.
  4-byte results of functions whose callers are unknown (library entry points) stay 8 bytes. The 1,577 `(_QWORD *)&off_X` and 369 `(void *)&unk_X` arguments of reach_tag_test.exe stay (the emit layer turns every `&obj`
  into `(__int64)&obj`, so a bare one is an int-to-pointer error for a `void *` or `_QWORD *` parameter).
- No struct field names: fields print as `*(T *)(a1 + 0x10)`. Needs the type DB.
- `for` headers only for counted loops whose counter is set right before the loop and stepped by the last statement
  (`for ( init; cond; step )`); bottom-tested loops stay `do { } while`.
- Packed SSE reads as real `<immintrin.h>` intrinsics; lane extraction is verbose
  (`_mm_cvtss_f32(_mm_shuffle_ps(v, v, _MM_SHUFFLE(2, 2, 2, 2)))` where Hex-Rays prints
  `v.m128_f32[2]`, which clang rejects).
- Pointers assigned to integer variables read `v5 = (__int64)v67;` when the variable also holds integers (a register reused for both).
- vtable calls whose vtable is not known stay Hex-Rays casts (`(*(void (__fastcall **)(...))(p+8))(...)`): 94% of reach_tag_test.exe's
  indirect calls even at `--devirt=cha` (field receivers need field types; see "Devirtualisation levels").
- Float comparisons are printed with C's ordered semantics in readable output (like Hex-Rays); they
  differ from the machine branch only for NaN. Compilable output (`--compilable`, decompile-all) prints
  `comiss; jb/jbe` exactly as `!(a >= b)` / `!(a > b)`; `je`/`jne` without a parity check stay `==`/`!=`.
- A value an LTCG callee leaves in a second register (xmm0 after an `int` call, read by the caller)
  is not a result in dc: the read is Undef (0x5B068).
- Functions that take an input in rax (delay-load `__tailMerge_X`) are not expressible in C; emit
  leaves them out (EMIT.md).
- A callee's partial-register argument whose upper bytes come from a value of this function (not an
  undefined one, which `regfix` folds) still reads `v7 & -256 | 1` when its summary says the parameter is
  8 bytes wide; a bool return over a meaningful rax still prints `return v & -256`.
- Undefined values (a non-argument register at entry, a clobbered register, a dead argument) print as
  `0`, which costs an instruction where the stock code left garbage (MSVC rebuild: 14 functions lose
  reloc-masked identity, 27 gain it, BYTECMP.md); a constant known on one branch is not propagated into
  uses when the same value also feeds a phi.
- A few goto outliers: two jump tables sharing case bodies (`0xFEF170`), sparse compare-tree
  switches through a shared block (`0x8E0320`). Still open after `stubfix`: the arms are
  shared between two switches, so one of them must reach them by `goto` (0xFEF170 has 15, Hex-Rays
  also prints gotos there); 0x8E0320 has 2. Unchanged from main.
- The in-memory summary map isn't thread-safe, so dc runs single-threaded in a process
  (`compare --semantic --jobs` forks workers instead). The corpus takes about 18 s cold, 2.5 s with
  a warm summary cache.
- 256-bit AVX code is right but long: each `ymm` operation is a pair of 128-bit ones (`_mm_add_ps` twice), so a compiler
  makes SSE code of it, not the original's AVX. `func --check` and `behavecmp` cannot run AVX (the emulator has none) and
  report such a function as not checkable.
- One global prints under several names by access size (`dword_X` / `qword_X`); the emit layer merges them.

## Measuring a change

```
reverseme compare reach_tag_test.exe --corpus --no-fetch               # dc vs IDA + Ghidra
reverseme compare reach_tag_test.exe --corpus --no-fetch --worst 20    # where to look next
reverseme compare reach_tag_test.exe+0x678780 --side-by-side           # ours | Hex-Rays | Ghidra
reverseme compare reach_tag_test.exe --corpus --semantic --jobs 16      # must stay at 0 MISMATCH
reverseme compare reach_tag_test.exe --corpus tools/corpus/reach_tag_test_semantic.txt --semantic --seeds 64 --jobs 8
reverseme compare reach_tag_test.exe --corpus tools/corpus/reach_tag_test_structure.txt --semantic --seeds 64 --jobs 8   # structuring set
```

Add a row to the History table in DECOMP_SCORECARD.md for every change that moves a number.

## Expression provenance and line spans (2026-11-14)

Every `Expr` node records the instruction it was lifted from (`Expr::ip`; set by `SetLiftIp` around each `liftInsn`, and a
node built later by an optimisation takes its first operand's). It is never part of equality (`ExprEq`, `keyOf`), so no
pass changes; plain `func` output was byte-identical on 120 sampled haloreach functions. In line-map mode the printer
finds each tagged sub-expression of a statement inside the printed line (searched within its parent's span, leftmost
unclaimed match) and records `LineMapLine::spans` = (first column, end column, instruction), the outermost one per
instruction; the statement's own instruction gets the whole statement. `func --linemap` prints them as `"sp"`.
reverseme-live uses them to show which piece of a C line runs (docs/release/LIVE_APP.md).

## C++ try / catch (`src/dc/TryCatch.cpp`)

MSVC turns a `catch` block into a function of its own (a funclet) that the EH runtime calls with the parent's frame in `rdx`; it
returns the address at which the parent goes on, or does not return (`throw;`). The try block itself leaves no instruction: only the
EH tables (`FuncInfo`, version 3) say which calls are in it.

With `--compilable` / `decompile-all` output:

* The catch blocks are lifted as part of their function. Each try block gets one opaque branch at its start, "an exception came";
  the structurer turns it into `try { } catch (...) { }`. Frame slots written in a try block and read outside it stay in memory.
* `catch (class ns::type &)` is printed for a typed catch. The runtime matches classes by name, so `emit` declares an empty class of
  that name. `catch (T &__rm_exc)` with `__rm_exception()` stands for the object where the block uses it; a thrown pointer or number is
  caught by value (`__rm_exception_value()`).
* A few statements the try block and its catch blocks all end with (`v = 0;`) are printed in each of them. Cold code of the try block
  that the compiler moved behind the function's `ret` (a guarded static's initialisation) is put back into it.
* A call that cannot throw (a leaf, `memmove`, `free`, a lock) may stand on either side of the edge of a try block. This is used only
  where the tables say the module was built with `/EHs`. A try block with no other call is left out, with a comment.
* The finished tree is checked against the tables, call by call (`CheckTries`). Where they disagree the function is printed without its
  try blocks and says `its try/catch is not in this C (why)`: it then behaves the same only while nothing throws.

`emit` leaves the merged catch blocks out (`a catch block: part of the C of sub_X`), and gives the file `/EHs` or `/EHa` as the tables say.
Not handled: version 4 tables (`__CxxFrameHandler4`), SEH `__try`, a class caught by value. `behavecmp` runs no exceptions, so it does
not test the catch blocks. `REVERSEME_DC_NO_TRY=1` turns the recovery off; `tests/try_catch.sh` is the regression test.
