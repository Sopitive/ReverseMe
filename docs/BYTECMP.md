# Recompiled vs stock: MSVC and clang baselines (haloreach.dll)

How close does dc's emitted C come to the stock machine code once it is compiled again?
Two compilers separate "different compiler" from "different code": clang shows the codegen
gap plus the source gap; MSVC (the original vendor, under wine) mostly leaves the source gap.

Tree: `.reverseme/emit/haloreach` from `decompile-all` + `emit --fix` (33,568 functions, the 57
listed failing in `compile.jsonl` excluded). Stock: MCC `haloreach/haloreach.dll`. Metric tool:
`tools/emit/bytecmp.py` (one COFF section per function, name -> VA from the `/* 0x18... */`
comment, sizes from `reverseme funcs`, capstone mnemonic sequences, difflib ratio).

## Registers only (2026-11-13)

Each row of `rows.json` also carries `regs_only`: the recompiled function has the same instructions as the stock one, operand
for operand, once every register name is reduced to its size class (`r8` / `r9` swapped by the register allocator), branch and
call targets are masked (an encoding that grows a REX prefix moves the code after it) and RIP-relative displacements are masked
(the relocation patches them). Stack offsets, immediates and memory shapes stay exact, so a different frame layout is *not*
registers-only. Byte-exact rows (`exact_reloc`) are `regs_only` too. The GUI's Recompile tab counts byte-exact + registers-only +
user-verified functions as a stable recompile (docs/GUI.md "Recompile"). Halo Wars round trip (11,390 functions compared):
6,362 byte-exact, 136 more registers-only; about 800 others have the same mnemonic sequence but different offsets or constants.

## MSVC 14.16 (2026-10-14, branch `msvc16`, release 0.2.7 tree)

**Obtained.** `tools/msvc/get_toolset.sh` = mstorsjo/msvc-wine `vsdownload.py --major 15` (Microsoft's
VS 2017 channel, `aka.ms/vs/15/release/channel`, manifest 15.9.83; 40 packages, 314 MB downloaded,
942 MB unpacked; every payload's sha256 is checked against the manifest by the script, and a second
check of the 39 downloaded files against the manifest found 39 of 39 equal). Installed under `~/tools/msvc/14.16` (bin/x64 = HostX64/x64, include, lib/x64; 274 MB);
the existing `sdk` is reused (the 15.9 SDK package, 10.0.19041, is 1.7 GB and only the UCRT/um headers
are needed). The newest 15.9 servicing build is **cl 19.16.27054** / link 14.16.27054 (the stock
build is 27050, same minor branch). `RM_MSVC_VER=14.16` selects it in `tools/msvc/cl_wine.sh` (the
user's `~/tools/msvc/cl.sh` takes the same variable; default stays 14.29); `build.py --msvc-ver`.
A hello-world and a `/GL` + `/LTCG` toy program compile, link and run under wine.

14.16 differences: (1) no C11: `/std:c11` is ignored and the msvc prelude's `#error` fires, so every
region builds as C++ (`--lang cpp`; the flags map's `lang=c` is 14.28+ only); (2) it rejects
`3.40282347e+38f` (FLT_MAX printed `%.9g`, 191 functions, C2177), so the msvc target spells it
`3.4028234663852886e+38f`; (3) `C4716` ("must return a value", tail-call stubs) is an error, `build.py`
passes `/wd4716`; (4) `bytecmp.py` and `ltcgcmp.py` skip the `RM_GS(...)`/`RM_PROBE(...)` lines that
0.2.7 emits above a signature (without it 5,661 functions were not matched at all).

Tree: `emit --target msvc --flags-map tools/msvc/haloreach_regions.csv`, all files C++ with regions
(`build.py --lang cpp --file-flags --flags "/O1 /Gy /Oi /fp:fast /GF /GS"`), 33,493 functions compared;
both toolsets built the same tree the same day (each build takes 30-40 s on 24 jobs):

| | 14.29 | 14.16 |
|---|---:|---:|
| byte-identical | 2,467 | 2,482 |
| identical outside relocation fields | 5,369 | **5,588** |
| mnemonic similarity, median / mean | 0.807 / 0.792 | **0.819 / 0.804** |
| insn-weighted similarity | 0.702 | **0.710** |
| sim = 1.0 (mnemonics) | 6,320 (18.9 %) | 6,675 (19.9 %) |
| stock 20-60 / 60-200 / 200+ insns, median | 0.800 / 0.769 / 0.686 | 0.814 / 0.776 / 0.693 |
| total code bytes rebuilt / stock | 1.05x | 1.04x |
| engine (27,335 fns): reloc-masked, median | 3,440, 0.800 | **3,653, 0.814** |
| library range 0x792F90..0x91CFF4 (6,158 fns): reloc-masked, median | 1,929, 0.864 | 1,935, 0.867 |

14.16 gains 233 reloc-masked matches and loses 14 (24 exact gained, 9 lost); 9,686 functions change code
between the toolsets (6,248 closer to stock, 3,196 further). So the gain is real but smaller than the
~6 % exact estimate: **+0.4 % exact, +4.1 % reloc-masked, +0.012 median**, all in the engine part. The
flag sweep (`calib.sh`, every 6th file, 13 flag sets) ranks the sets the same under both toolsets
(`/O1 ... /Ob1` best, then `/O1`; `/O2` sets 0.62-0.66) and 14.16 is ahead in every one (e.g. `/O1 /fp:fast`:
910 vs 879 reloc-masked of 6,486, insn-weighted 0.681 vs 0.675).

Adding `/Ob1` to the base flags (the sweep's best), same tree: 14.29 5,516 reloc-masked, median 0.812,
insn-weighted 0.709; 14.16 **5,730**, median **0.824**, insn-weighted **0.716** (exact unchanged at
2,467 / 2,482; library range 2,039 / 2,044 reloc-masked, median 0.890 / 0.893). It is the better default
for this tree under either toolset; the table above keeps the `/O1 ... /GS` flags of the earlier sections.

**Library region as C or C++.** With 14.29 the OpenSSL range built as C (`/TC /std:c11`, the flags map's
`lang=c`) or as C++ gives identical results (635 exact, 1,929 reloc-masked, median 0.864, byte for byte
the same total size): it is plain C, no overloads or mangled names. With 14.16 only C++ is possible
(see above): 635 exact, 1,935 reloc-masked, median 0.867. The rebuild workspace's observation that this
range matches only with a newer compiler build (19.31) in C mode is therefore about the compiler
build, which this machine does not have (the OpenSSL objects are 14.31), not about the language.

**`/GL` + `/LTCG` is feasible with 14.16.** All 437 files with `/GL` (same flags) compile in 64 s; the
`link /DLL /NOENTRY /NODEFAULTLIB /FORCE:UNRESOLVED /FORCE:MULTIPLE /LTCG /OPT:NOREF /OPT:NOICF /MAP`
link ("Generating code") takes **65 s** (14.29 did not finish in 50 min), `ltcgcmp.py` on the map:

| | no `/GL` (above) | `/GL` + `/LTCG` |
|---|---:|---:|
| functions compared (common) | 32,362 | 32,362 |
| mnemonic similarity, median | 0.824 | 0.769 |
| insn-weighted | 0.712 | 0.623 |
| same size as stock | 7,655 | 4,357 |

(A 73-file subset: 14 s, 0.821 -> 0.763.) As predicted, a second LTCG pass is worse (3,471 functions closer, 20,380
further): dc's source already holds the inlining the stock link did. `ltcgcmp.py` now writes
`<dll>.rows.json` to join with `bytecmp.py`'s rows.

## `emit --target msvc` and region flags (2026-10-12, branch `msvcemit`)

The tree now comes from `emit --target msvc` (docs/EMIT.md, "MSVC target"): MSVC compiles it as
written, prep.py is not involved. Same tree as `argfix`, MSVC 14.29 `/O1 /Gy /Oi /fp:fast /GF /GS`:

| | prep.py (C11) | msvc C11 | msvc C++ | msvc C++ + regions | msvc C11 + regions |
|---|---:|---:|---:|---:|---:|
| functions dropped | 23 | 0 (20 left out by emit) | 0 (20) | 0 (20) | 0 (20) |
| byte-identical | 2,242 | 2,242 | 2,273 | **2,370** | 2,339 |
| identical outside relocation fields | 4,459 | 4,459 | 4,487 | **5,156** | 5,129 |
| mnemonic similarity, median | 0.800 | 0.800 | 0.800 | **0.806** | 0.806 |
| insn-weighted similarity | 0.687 | 0.687 | 0.687 | **0.693** | 0.693 |

"Regions" = `build.py --file-flags`: each file's `FILE_FLAGS` from the Makefile, i.e.
`tools/msvc/haloreach_regions.csv` (`/Ot` for FMOD, OpenSSL and Havok; `/Ot /Gs0` for
0x79B2D0..0x86C2B7, where every framed function opens with a `__chkstk` probe). It answers the
"per-region flags are not wired into build.py" item below: +697 reloc-masked matches, mostly small
functions (stock < 20 insns: median 0.933 -> 0.970).

## After `stubfix` (2026-10-10)

dc fixes for stub bodies (DECOMPILER.md, "Fixed stub bodies") and the chunk-aware function model
(33,550 functions; all compile with clang before any fix pass, 26 dropped under MSVC). Stub =
rebuilt < 0.3x the stock instruction count, stock >= 20 instructions.

| | clang before | clang after | MSVC /O1 before | MSVC /O1 after |
|---|---|---|---|---|
| stubs | 254 | **101** | 70 | **12** |
| byte-identical | 765 | 783 | 2,161 | 2,213 |
| identical outside relocation fields | 1,771 | 1,803 | 4,280 | 4,385 |
| mnemonic similarity, median | 0.585 | 0.600 | 0.778 | 0.793 |
| insn-weighted similarity | 0.438 | 0.462 | 0.666 | 0.680 |
| 200+ insns, median | 0.365 | 0.399 | 0.650 | 0.664 |

The tree also has no `-Wtautological-constant-out-of-range-compare` left (759 functions before).
Of the 12 MSVC stubs left, 8 are the compiler folding what dc spelled out (inlined empty
constructors, vectorised selects); the rest are listed in DECOMPILER.md.

## After `regfix` (2026-10-11)

Undefined values became a defined `0`, unaligned accesses `_mm_loadu_*`/`_UOWORD`, shifts carry
their signedness, run-time allocations `_alloca` (DECOMPILER.md, "Fixed: rebuild blockers"). MSVC
14.29 `/O1 /Gy /Oi /fp:fast /GF /GS`, both trees built the same way here:

| | main (stubfix) | regfix |
|---|---:|---:|
| functions dropped by build.py | 26 | 23 |
| byte-identical | 2,213 | 2,212 |
| identical outside relocation fields | 4,383 | **4,396** (14 lost to an explicit `0` argument or return, 27 gained) |
| mnemonic similarity, median | 0.793 | **0.797** |
| insn-weighted similarity | 0.680 | **0.682** |
| 200+ insns, median | 0.664 | 0.667 |
| stubs | 12 | 12 |

## After `argfix` (2026-10-11)

Return widths from the written register (a `movzx eax, ax` return is `int`, a narrow callee's result
passed on keeps its width, `return 0` is a 32-bit write), unsigned widening of 4-byte call results,
float literals and exact NaN compares in compilable output, packed sign masks kept vector, vcall `this`,
tail-thunk argument forwarding (DECOMPILER.md, "Fixed: arguments, widths and tail calls"). MSVC 14.29
`/O1 /Gy /Oi /fp:fast /GF /GS`, both trees without `--types`, compared on the 33,487 functions both
have (emit now leaves out 35 non-C functions):

| | main (regfix) | argfix |
|---|---:|---:|
| functions dropped by build.py | 23 | 23 |
| byte-identical | 2,212 | **2,242** |
| identical outside relocation fields | 4,396 | **4,459** (70 gained, 7 lost) |
| mnemonic similarity, median | 0.797 | **0.800** |
| insn-weighted similarity | 0.682 | **0.687** |
| 200+ insns, median | 0.667 | 0.675 |
| stubs | 12 | 12 |

The 7 lost are mostly an `int` return where MSVC `/O1` now picks another encoding than the stock code
(`or eax, -1` for `mov eax, 0FFFFFFFFh`) or a `(unsigned int)` widening that costs a `mov eax, eax`.

## After `eqreg` (2026-10-12)

Compilable output returns `void` where no caller reads a leftover rax/xmm0 (a deliberate `mov eax, 1;
ret` stays), spells out widened call arguments (`(__int64)a3`), prints `maxss`/`minss` as `a > b ? a :
b`, and an int -1 beside int paths keeps an `int` return (DECOMPILER.md, "Fixed: the 0.2.3 equivalence
drop"). Same flags and procedure as above, trees without `--types`, 33,491 functions compared (main:
33,487):

| | main (0.2.3) | eqreg |
|---|---:|---:|
| functions dropped by build.py | 23 | 23 |
| byte-identical | 2,242 | **2,261** (20 gained, 1 lost) |
| identical outside relocation fields | 4,459 | **4,522** (73 gained, 10 lost) |
| mnemonic similarity, median | 0.800 | 0.800 |
| insn-weighted similarity | 0.687 | **0.690** |
| 200+ insns, median | 0.675 | 0.676 |
| stubs | 12 | 12 |

Applying `void` to every unread result (deliberate ones too) lost 134 and gained 88 functions outside
relocation fields: the source returned `this`, `1` or a parameter that no caller reads. The 10 lost now:
5 an explicit widening cast on an argument of a `%d`-style formatter (MSVC then widens where the stock
code did not), 4 `void` where the deliberate-write test misses a result (a `return 0` whose
`xor eax, eax` also feeds a store), 1 `int` for `mov eax, 0FFFFFFFFh` (MSVC `/O1` emits `or eax, -1`).

## Results (same 33,482 functions for both compilers)

| | clang 23 `-O2 -msse4.2` | MSVC 14.29 `/O1 /fp:fast` (chosen) | MSVC 14.29 `/O2 /Ob1 /fp:fast` |
|---|---|---|---|
| byte-identical | 765 | **2,161** | 1,717 |
| identical outside relocation fields | 1,771 | **4,280** | 3,687 |
| code bytes rebuilt / stock | 1.13x | **1.02x** | 1.09x |
| per-function size ratio median (p10–p90) | 1.00 (0.78–1.60) | 1.00 (0.84–1.19) | 1.04 |
| mnemonic similarity, median | 0.585 | **0.778** | 0.739 |
| insn-weighted similarity | 0.438 | **0.666** | 0.635 |
| stock < 20 insns (11.1k fns) | 0.769 | **0.900** | 0.857 |
| 20–60 (11.7k) | 0.604 | **0.784** | 0.741 |
| 60–200 (8.3k) | 0.485 | **0.732** | 0.697 |
| 200+ (2.4k) | 0.365 | **0.650** | 0.614 |
| fns where MSVC beats clang / loses | | 25,100 / 4,050 | |

"Identical outside relocation fields" zeroes the 4-byte fields the object's relocations patch
(call/jmp/rip-relative targets) in both copies; plain byte-identity can only hold for functions
without any relocation. The clang column was re-run with the current `bytecmp.py` (earlier quoted
775 / 0.588 / 0.451 used a slightly different `reverseme funcs` size table).

**Reading:** about 60 % of the clang gap was the compiler. What remains under MSVC (median
0.78, weighted 0.67) is mostly source shape (below), plus toolset version and LTCG.

### By origin (Rich header: game = 2,393 `Utc1900_LTCG_CPP` objects, MSVC 14.16.27050; 494 plain C
objects by 14.31.31104 = the OpenSSL range)

| region (median / weighted) | clang | MSVC /O1 | MSVC /O2 /Ob1 |
|---|---|---|---|
| game < 0x180579A20 (22.1k fns, C++ LTCG 14.16) | 0.581 / 0.451 | **0.787 / 0.698** | 0.728 / 0.640 |
| FMOD 0x180579A20– (2.2k) | 0.560 / 0.367 | 0.746 / 0.582 | **0.788 / 0.622** |
| 0x180680000– (2.8k) | 0.532 / 0.418 | **0.750 / 0.661** | 0.707 / 0.614 |
| OpenSSL 0x180790000– (3.2k, C, 14.31, no LTCG) | 0.600 / 0.460 | 0.737 / 0.608 | **0.780 / 0.640** |
| Havok etc. 0x180870000– (3.1k) | 0.675 / 0.434 | 0.819 / 0.607 | **0.860 / 0.636** |

The game code wants size-optimised codegen, the separately built libraries want `/O2`. Picking
per region (game /O1, rest /O2 /Ob1) gives 2,252 identical, 4,458 modulo relocations, median
0.783, weighted 0.670.

## Flags and calibration

Fixed: `/TC /std:c11 /Zc:preprocessor /W0 /Gy /Oi /GF`. Calibration set = every 6th src file
(73 files, 6,881 functions), compared on the size buckets above (`tools/msvc/calib.sh`):

| set | identical (reloc-masked) | weighted | <20 | 20–60 | 60–200 | 200+ |
|---|---|---|---|---|---|---|
| /O2 /GS- | 755 | 0.610 | 0.850 | 0.700 | 0.667 | 0.583 |
| /O2 /GS | 759 | 0.613 | 0.850 | 0.701 | 0.676 | 0.583 |
| /O2 /GS /Oy- , /favor:INTEL64 | 759 | 0.613 | identical to /O2 /GS | | | |
| /O2 /GS /fp:fast | 762 | 0.617 | 0.850 | 0.707 | 0.680 | 0.597 |
| /O2 /GS /arch:AVX | 721 | 0.556 | 0.833 | 0.681 | 0.632 | 0.514 |
| /O2 /GS /Ob1 | 805 | 0.631 | 0.875 | 0.724 | 0.698 | 0.610 |
| /O2 /GS /Ob0 | 803 | 0.615 | 0.871 | 0.721 | 0.688 | 0.577 |
| /O1 /GS | 911 | 0.652 | 0.917 | 0.780 | 0.727 | 0.616 |
| /O1 /GS /Ob1 | 923 | 0.654 | 0.923 | 0.783 | 0.729 | 0.615 |
| /O1 /GS /Ob0 | 922 | 0.637 | 0.919 | 0.778 | 0.722 | 0.589 |
| **/O1 /GS /fp:fast** | 916 | **0.657** | 0.917 | 0.784 | 0.732 | **0.632** |

Chosen: **`/O1 /Gy /Oi /fp:fast /GF /GS`**. Notes: `/GS` matches the stock (3,655 `xor rax,rsp`
cookie prologues; dc drops the cookie code so the effect is small). The stock has no CFG
dispatch in game code (26 `__guard_dispatch_icall` calls total), no `/Qspectre` (8 `lfence`),
and AVX only in dispatched paths (`/arch:AVX` hurts). Inlining is the biggest lever after
`/O1`: dc's source already contains what the stock inlined, so any further inlining by the
rebuild is a divergence (`/Ob1` > `/Ob2`). `/O1` (favour size: no re-unrolling of loops dc
already shows unrolled, fewer alignment pads) fits the game code;
that is evidence, not proof, that the game was built size-favouring.

## Examples

- **Byte-identical, 133 instructions — `sub_180039CD4`** (a `switch` of 20 sparse cases returning
  constants). MSVC lowers it exactly like the stock: a compare/`jg`/`sub ecx,n; je` decision
  tree. clang turns it into a `movzx` lookup table (similarity 0.04). Switch lowering is a
  compiler signature; `sub_18003B208` (89 insns, dense switch) is 0.989 under MSVC, 0.06 under clang.
- **Near-identical mid-size — `ScriptActionRecord_DecodeFromBitstream` (0x1801080DC, 102 insns,
  0.990; clang 0.68).** Twelve `Bitstream_ReadBits` calls with clamps. The only difference is
  two adjacent instructions scheduled in the other order (`lea ecx,[rax+4]` / `movzx eax,al`).
  Byte-identical OpenSSL example: `sub_18080A470` (124 insns, constant-time conditional move).
- **Diverges — `Replication_UpdateEntityState_18041D7F0` (88 insns, 0.13; clang 0.50).** Mostly
  source shape. dc types the slot index `__int64`, so MSVC emits a 64-bit `and rbx,rcx` where the
  stock does a 32-bit `and eax,edx` on the index. dc prints the bit test as `(x >> n & 1) != 0`
  where the stock code has `bt`. dc's merged `goto LABEL_1` tails reorder the blocks. `/O1` adds
  its own differences on top: it hoists `-1` into `r12` (`or r12d,-1`) and does `add [m],r12d`
  where the stock has `dec dword ptr [m]`. The 34 game functions of 80–200 insns below 0.3 are
  like this, or dc printed a stub for them (3–5 rebuilt instructions against 120–150 stock ones,
  e.g. `sub_18002BC04`), which is a decompiler problem, not codegen.

## What the MSVC prelude does (`src/emit/rm_prelude_msvc.h`)

Same vocabulary as the clang prelude, written for MSVC C. `_OWORD` is a 16-byte struct (MSVC copies
it with `movups` like the stock). The lax-vector-conversion shims are `_Generic` coercions over
`__m128`/`__m128i`/`__m128d`/scalars/`_OWORD` that use cast intrinsics.
`rm_prelude_msvc_wrap.h` (generated by `tools/msvc/gen_wrap.py` from MSVC's
`*mmintrin.h` prototypes) wraps every Intel intrinsic the tree uses so its vector arguments are
coerced. `COERCE_*` and `__RM_TO_*` use `movd`/`movq` intrinsics. `__ROL*`/`__ROR*` map to
`_rotl*`/`_rotr*`, `__bsf`/`__bsr` to `_BitScanForward64`/`_BitScanReverse64`, `is_mul_ok` to
`_umul128`, `__shld`/`__shrd` to `__shiftleft128`/`__shiftright128`, `__stos*`/`__movs*` and
`_Interlocked*` to the MSVC intrinsics, and `fmaxf`/`fminf`/`fabsf`/`sqrtf` to `maxss`/`minss`/
`andps`/`sqrtss`. dc's pseudo-ops (`_mm_shufps`, `_mm_blendps`, `_mm_dpps` with 3 or 4 operands)
use `/Zc:preprocessor` for the argument-count dispatch. The clang path is unchanged: emit still
writes the clang prelude, and `tools/msvc/prep.py` swaps in the MSVC one in a copy of the tree.

`prep.py` also makes these text rewrites, all in the copy:
- `= 0` on an `_OWORD` lvalue becomes `__RM_O0`.
- Any other value stored to an `_OWORD` lvalue goes through `__RM_OW(...)`, which does the numeric
  conversion clang's `unsigned __int128` did.
- `LABEL_n:` becomes `LABEL_n:;`, because C11 wants a statement after a label.
- 15 K&R externs that the CRT headers declare with real prototypes (`malloc`, `free`, `longjmp`,
  `__security_check_cookie`, ...) are renamed with `#define`. They are found by compiling
  `externs.h` alone.

`tools/msvc/build.py` compiles every file 12-way under wine, maps each error line to its function,
`#if 0`s the function and repeats. On top of the 57 excluded from `compile.jsonl`, 24 functions
are dropped: 14 `__asm`, 5 `__int128` (no MSVC x64 equivalent), 2 `__m128d` passed to an
`__m128` parameter of a dc pseudo-op, 1 `memchr` intrinsic arity, 2 `_OWORD` <-> scalar
reads. A full build takes about 80 s.

Reproduce:
```
python3 -I tools/msvc/build.py .reverseme/emit/haloreach /tmp/claude-1000/msvc/final --jobs 12 --flags "/O1 /Gy /Oi /fp:fast /GF /GS"
tools/.uvenv/bin/python -I tools/emit/bytecmp.py .reverseme/emit/haloreach /tmp/claude-1000/msvc/final/obj <haloreach.dll>
tools/msvc/calib.sh /tmp/claude-1000/msvc/calib      # flag sweep on every 6th file
```

## Toolset version (14.16 vs 14.29)

The Rich header gives the stock build as 14.16.27050 (VS 2017 15.9). Prodid 265 is
`Utc1900_LTCG_CPP`, so these are C++ objects compiled with `/GL`. The usual prodid table runs
260/261 = C/C++, 264/265 = LTCG C/C++, 258 = linker, 255/256/257 = cvtres/export/implib. No
POGO prodids (267–270) appear, so the build used no PGO. 14.16 is not installed locally. To
gauge how much the toolset matters, the calibration set was rebuilt with **14.44.35207** (from the
Windows disk, read only) and the same flags:

| calibration set (6,881 fns) | 14.29 | 14.44 |
|---|---|---|
| identical (reloc-masked) | 916 | 838 |
| insn-weighted similarity | 0.657 | 0.649 |
| game median (built by 14.16) | 0.792 | 0.776 |
| OpenSSL median (built by 14.31) | 0.727 | 0.731 |
| functions whose code changes 14.29 -> 14.44 | | 49 % (1,276 closer to stock, 1,973 further) |

The trend is consistent: the toolset closer to the one that built a region matches that region
better. The step is small, though: about 0.016 of median similarity and 8 % of exact matches over
about 4 years of releases (2021 -> 2025). Going from 14.29 back to 14.16 is about 3 years (2018). The likely gain
is a few points of similarity and a few hundred more exact functions, mostly small ones where
register choice or scheduling is the only difference. It would not close the source-shape gap.
14.16 is worth getting if exact matching (a matching decompilation) becomes a goal. For
separating compiler from code, 14.29 is enough. (Update 2026-10-14: 14.16 is installed now, first
section of this file: +233 reloc-masked matches, +0.012 median.)

## LTCG

You can't reproduce LTCG one object at a time: a `/GL` object holds IL, and its code is only
generated at link time. What was tried: compile all 436 files plus `globals.c` with `/GL` (same
flags; it builds cleanly). Then link
`/DLL /NOENTRY /NODEFAULTLIB /FORCE:UNRESOLVED /FORCE:MULTIPLE /LTCG /OPT:NOREF /OPT:NOICF /MAP`,
with `tools/msvc/ltcgcmp.py` written to compare the result by map symbol plus `.pdata` extents.
- The first link hit `C2268`: dc's tree defines the CRT helper `__GSHandlerCheck`, and helpers may
  not be `/GL`. That one file (`text_180780000.c`) was rebuilt without `/GL`.
- The relink then spent over 50 minutes in "Generating code" under wine, with one core busy and
  about 1 GB of memory. It was stopped without producing an image.

Even when it finishes, it is expected to *lower* similarity. dc's source already contains every
inline expansion the stock LTCG made, so a second LTCG pass would inline again across files.
`/Ob1` beating `/Ob2` per object points the same way. To try it: rerun the link with
`/LTCG /CGTHREADS:8` on a smaller set, e.g. the calibration files.

## What's left

- **Source shape**, the dominant remaining gap. Integer widths come from dc's local types
  (64-bit index arithmetic where the stock is 32-bit). Bit tests are printed as shifts (`bt` in
  the stock). Block order changes where dc merges tails with `goto`. Floats get promoted to
  double by double literals (`v != 0.0`, `x * 3.14159274`), which adds `cvtss2sd`/`cvtsd2ss` pairs where
  the stock code has none. Stub bodies (dc printing 2–5 statements for a 120-instruction function)
  were decompiler bugs; `stubfix` fixed 59 of the 70 (see above).
- **Toolset**: 14.16 is installed (first section): +4 % reloc-masked. Not tried: 19.16.27050 exactly
  (the newest 15.9 servicing build is 27054), and 14.31 in C mode for the OpenSSL range.
- **Per-region flags**: wired in through `emit --flags-map` and `build.py --file-flags` (top of
  this file); `/O2 /Ob1` for the libraries (the table above) is not tried there yet.
- 24 functions don't compile under MSVC (`__asm`, `__int128`, pseudo-op typing). See `build.py`
  `errors.jsonl`.
- Byte-identity still counts relocation targets. The relocation-masked count is the fairer
  "matching" number.
