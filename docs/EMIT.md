# Whole-binary decompile → C that compiles (`decompile-all`, `emit`)

First stage of [FULL_DECOMP_PLAN.md](FULL_DECOMP_PLAN.md) (P0 measure, P3 compilable emission, the
compile loop P5 builds on). Code: `src/emit/` (the CLI only resolves the module, the function list and
the names), `tools/emit/port_groups.py`.

```
reverseme decompile-all <module> --out <dir> [--jobs N] [--sample K | --range a-b | --list file]
                        [--resume] [--timeout S] [--no-warm]
reverseme emit <module> --out <dir> [--target clang|msvc] [--flags-map regions.csv]
                        [--compile | --fix] [--jobs N] [--fix-rounds N]
                        [--seed-groups seeds.tsv] [--clang path] [--only rva,rva,...]
                        [--bytes list|all] [--bytes-from-equiv F] [--bytes-ledger F] [--bytes-class C] [--bytes-eh catch|all|none]
```
(`--bytes*`: functions kept as original machine code, "Original bytes" below.)
`--out` is a directory here (the global `--out <file>` stdout redirect does not apply to these two
verbs). Put it under scratch or `.reverseme/emit/` (gitignored); never commit generated source.

## MSVC target (`emit --target msvc`, branch `msvcemit`)

```
reverseme emit haloreach.dll --out D --target msvc --flags-map tools/msvc/haloreach_regions.csv
make -C D -j16 MSVC_CL=cl                                   # C++ (/TP), MSVC 19.16 and later
make -C D -j16 MSVC_CL=cl MSVC_LANG="/TC /std:c11"          # C11, MSVC 19.28 and later
reverseme msvcbuild D W --flags "/O1 /Gy /Oi /fp:fast /GF /GS" [--lang c]
```
The default target stays clang; its output is unchanged except the new `manifest.jsonl` and the
`globals.c` initialiser fix below. `--target msvc` writes a tree that plain `cl /c` compiles with no other flag,
header or declaration: as C++ (`/TP`; any x64 MSVC from 19.16 = VS 2017 15.9, the toolset that built
haloreach.dll) or as C11 (`/TC /std:c11`, 19.28+). Without either the prelude stops with an `#error`
naming them (legacy MSVC C has no `_Generic`). `reverseme msvcbuild`
compiles it as written (`#if 0` only around functions it drops).

What changes against the clang tree (src/emit/EmitMsvc.cpp, src/emit/rm_prelude_msvc.h):

| clang tree | msvc tree |
|---|---|
| clang prelude (`unsigned __int128`, vector extensions, `__builtin_*`) | `rm_prelude_msvc.h` + every SSE..AVX-128 intrinsic wrapper inlined (`tools/msvc/gen_wrap.py`, 547 macros from MSVC 14.29's headers); `<intrin.h>`, `<stdarg.h>`, `<malloc.h>`; overloads in C++, `_Generic` in C |
| `_OWORD` = `unsigned __int128` | `_OWORD`/`_UOWORD` = a 16-byte struct; `x = 0;` → `x = __RM_O0;`, any other non-_OWORD value → `x = __RM_OW(v);` |
| `LABEL_n:` closing a block | `LABEL_n:;` |
| `0x100000000`, `3000000000` | `0x100000000LL`, `3000000000LL` (`ULL` past INT64_MAX): the type clang gave them |
| `void *p; p + 8` (GNU) | `_UNKNOWN *` (a byte) in the text, the prototypes and types.h |
| `_mm_shufps(a, b, i)` / `(old, a, b, i)` dispatched by `/Zc:preprocessor` | `__rm_shufps3(...)` / `__rm_shufps4(...)` (also `blendps`, `dpps`) |
| `__int64 f();` (imports, undeclared helpers) | `__int64 f(__RM_ANY);` = `()` in C, `(...)` in C++; all of externs.h in `extern "C"` |
| `free`, `malloc`, `memchr`, `__security_init_cookie` ... declared K&R | names MSVC's headers or compiler declare (490, `kCrtNames`): an import or helper is `#define`d to `__rm_crt_X` and linked back with `/alternatename:__rm_crt_X=X` (and `__imp_`); a function the tree defines under such a name gets `_<VA>` |
| pointers convert implicitly (C) | C++ wants casts: pointer arguments of direct calls, assignments to pointer variables and pointer returns get `(T *)(...)`; a pointer stored to a typed field goes through `__RM_PTR(...)` (a converting proxy in C++, nothing in C). No code change: pointer casts compile to nothing |
| `globals.c` floats as hex floats / `__builtin_nan("payload")`, `_OWORD` as `((_OWORD)hi << 64 \| lo)` | round-trip decimals (`0.785398185f`), inf/NaN as overflowing constant expressions; `_OWORD` as `{ lo, hi }` |
| `__asm { }` (17 AVX functions), `__int128` locals (3) | left out: `/* not emitted (MSVC): 0xVA name -- why */` in externs.h and in place in src/, prototype kept, `"emitted": false` in the manifest |
| Makefile for clang | Makefile for cl (`MSVC_CL`, `MSVC_LANG`, `MSVC_LANG_C`, `TLS_FLAGS`, `MSVC_CL_<tag>`, `CFLAGS ?= /O1 /Gy /Oi /fp:fast /GF /GS`, per-file `FILE_FLAGS`); not `CL`: cl.exe reads that variable as options |

Each function with a stack probe gets a comment before it: ``/* stack probe: `mov eax, 0x30; call
__chkstk; sub rsp, rax` (a frame under 4 KB: only /Gs0 emits it) */``. dc does not print the probe
(it is no C call); the frame comes from the function's locals, so a body whose locals are smaller
than the stock frame still differs there.

### Results (haloreach.dll, 33,515 functions, MSVC 14.29 under wine, every src file + globals.c)

| | failures before (prep.py path, C11) | `--target msvc` C++ (`/TP`) | `--target msvc` C11 |
|---|---:|---:|---:|
| without `--types` | 23 dropped (17 `__asm`, 3 `__int128`, `memchr` arity, `_UOWORD` from int, `__intrinsic_setjmp`) | **0** | **0** |
| with `--types` | not measured | **2** | **2** |
| left out by emit (both) | | 20 (17 `__asm`, 3 `__int128`) | 20 |

The 2 with `--types` are 0x18009A670 and 0x18009ADE4: they call 0x18009C398 with 1 argument where
its own decompile has 3 (a decompiler SCC-order issue, "Gate: uninitialised reads" below). With the
user types of tests/usertypes imported, the test sample builds in both languages. The external
builder's 483 failures (151 "constant too big", 112 "void *: unknown size", 65 `va_list`, 93
`_OWORD` assignments, 9 `__asm`) were their declarations over the clang prelude; the msvc tree
defines `va_list` through `<stdarg.h>`, has no void* arithmetic, stores `_OWORD`s through
`__RM_OW`, suffixes 64-bit literals and leaves `__asm` out.

Byte comparison against the stock code (docs/BYTECMP.md; `reverseme bytecmp`, MSVC 14.29,
`/O1 /Gy /Oi /fp:fast /GF /GS`, no `--types`):

| | prep.py (C11) | msvc C11 | msvc C++ | msvc C++, `--file-flags` (regions) | msvc C11, `--file-flags` |
|---|---:|---:|---:|---:|---:|
| functions compared | 33,487 | 33,495 | 33,495 | 33,495 | 33,495 |
| byte-identical | 2,242 | 2,242 | 2,273 | **2,370** | 2,339 |
| identical outside relocation fields | 4,459 | 4,459 | 4,487 | **5,156** | 5,129 |
| mnemonic similarity, median | 0.800 | 0.800 | 0.800 | **0.806** | 0.806 |
| insn-weighted similarity | 0.687 | 0.687 | 0.687 | **0.693** | 0.693 |
| code bytes rebuilt / stock | 1.02x | 1.02x | 1.02x | 1.06x | 1.06x |

The msvc C tree compiles to the same code as the prep.py copy (8 more functions compared: the ones
prep.py dropped). C++ adds 28 matches (the C++ front end; the engine was C++). The region flags
(`/Ot` for the libraries, `/Gs0` where the stock probes small frames) add 697 reloc-masked matches,
mostly small functions (stock < 20 insns: median 0.933 -> 0.970); `/Ot` also grows the code 4 %.

`globals.c` bytes (both targets, fixed on this branch): float/double objects used to be written as
integer bit patterns (`float flt_X[4] = { 0x3F490FDB, ... }`), which C converts numerically, and
16-byte objects as `{ lo, hi }`, which initialises clang's `unsigned __int128` from `lo` alone.
Now clang gets hex floats (`0x1.921fb6p-1f`), `__builtin_inf`/`__builtin_nan("payload")`/
`__builtin_nans` for non-finite values and `((_OWORD)hi << 64 | lo)`; MSVC gets round-trip
decimals and `{ lo, hi }` for its struct. Checked with `tools/emit/globalscmp.py` (compile globals.c, then compare every
object's bytes in the .obj with the image): clang 627/627 float/double objects and 13,316/13,316 of
all objects byte-exact (before: 559/627 and 12,658/13,316: 68 float/double and 590 `_OWORD`
objects wrong); MSVC C++ 625/627 (two doubles hold a NaN with a payload, 0x184EAAC00 and
0x184EAB300 element 170: MSVC has no constant NaN with a payload) and 13,314/13,316 of all.

## `manifest.jsonl` (every target)

One JSON line per function `emit` knows (emitted, left out for MSVC, or not a C function), from
the machine code (src/emit/EmitManifest.cpp; capstone, recursive descent from the entry):

| field | meaning |
|---|---|
| `rva`, `va`, `name`, `file` | the function, its C name, `src/<group>.c` (null when not emitted) |
| `emitted`, `why` | false + the reason for `__chkstk`/delay-load stubs and, with `--target msvc`, `__asm`/`__int128` bodies |
| `probe` | N of `mov eax, N; call __chkstk; sub rsp, rax` in the straight-line prologue (0 = none). N < 4096 only comes out with `/Gs0` |
| `frame` | the fixed frame: `sub rsp, imm` or the probe's N |
| `callee_regs` | volatile registers (rcx, rdx, r8–r11, xmm0–5) read after a direct call without being set again, where the callee's code (transitively, its own calls and tail jumps) never writes them: the function relies on an LTCG custom convention (`/GL /LTCG`) |
| `callee_sites` | `[call VA, callee VA, "regs"]` for each such call |
| `opt` | the flags of the smallest `--flags-map` region holding the function (null without a map) |
| `ret_type`, `ret_width` | dc's printed return type and its width in bytes (0 = void, null = a struct) |
| `lang`, `region_tag` | the file's language (`c` or `c++`; the regions file's `lang`, else C++ for `--target msvc`, C for clang) and the region's free-text `tag` (null = none) |
| `eha` | the prologue (before the first call, a stack probe passed over) stores -2 into a stack slot: `mov qword ptr [rsp\|rbp + X], -2`, the unwind state of a /EHa build |
| `gs`, `gs_cookie`, `gs_check` | the prologue loads a global, xors it with rsp/rbp and stores it in the frame, and a call reaches the cookie check (`cmp rcx, [cookie]`): the /GS cookie cell and the check function (VAs) |
| `helpers` | direct callees (calls, tail jumps) that no other function of this emit calls: candidates for file-local `static` helpers. Counted among the functions emitted, so a partial emit over-reports; function pointers and vtables are not looked at |
| `tls` | `--target msvc`: the `rm_tls_*` variables the function's text uses |
| `tail`, `tail_to` | `"direct"` (a `jmp` to another function, `tail_to` its VA) or `"indirect"` (`jmp [mem]`: an import thunk, a vtable slot) |

`callee_regs` is a liveness pass per function: a call's use/def are its callee's live-in and
written registers (summaries bottom-up, recursion = the ABI), an indirect call uses nothing we can
name and clobbers all volatiles, a call to a function that never returns ends the path, and
`xor r, r` / merge-only SSE destinations (`movss x, y`, `cvtsi2ss` ...) are no reads.

haloreach.dll: 2,554 functions probe (2,169 in 0x79B2D0..0x86C2B7, all but 2 with N < 4096, and
every function with a frame there probes: the region is `/Gs0`; 385 elsewhere, all N ≥ 4096);
5,079 have `callee_regs` (r11 2,330, r10 2,084, r9 1,687, r8 872, rcx 665, rdx 357, xmm2 255, xmm3 230, xmm1 186, xmm4 129, xmm5 104, xmm0 98: functions per register);
3,797 end in a tail jump. Spot checks against the disassembly are in tests/emit_msvc.sh
(0x18011F240 `mov r11, rcx; call 0x180473DC0; lea rdi, [r11+2Ch]`; 0x1802E97A0 keeps xmm0 across
`call 0x1802AAEB0` into a `divss`).

`--flags-map regions.csv`: `start,end,flags[,lang[,tag]]` per line (RVAs or VAs, end exclusive, `#` comments and a
header line skipped; the smallest region holding a function wins). `tools/msvc/haloreach_regions.csv`:
engine `/Os`; FMOD 0x4CFA98..0x688C24, 0x3E6190..0x3EC36B and OpenSSL/Havok 0x792F90..0x91CFF4 `/Ot`;
0x79B2D0..0x86C2B7 `/Ot /Gs0`. The msvc Makefile gives each file the flags most of its functions
have, plus `/Gs0` when most of its framed functions probe a small frame; files that mix regions are
listed in a Makefile comment (haloreach.dll: 18 of 435 files; manifest.jsonl has each function's own, for a per-function builder).

`lang` (`c` | `c++`, empty = the target's default) and `tag` (free text, e.g. `openssl-1.1.1c`) are optional.
They come from the smallest region that sets them, whatever the flags of a smaller region say. With
`--target msvc` a source file holds one language and one tag: a group whose functions disagree is split
(`<group>__c_openssl_1_1_1c.c`, the minority). The Makefile gives a `c` file `FILE_LANG = $(MSVC_LANG_C)`
(`/TC /std:c11`, MSVC 19.28 and later; the prelude's C branches) and a tagged file `FILE_TAG`. The
**compiler version** is for your build scripts: the Makefile compiles a tagged file with `$(MSVC_CL_<tag>)`
when you set it (`make MSVC_CL_openssl-1.1.1c=/path/to/cl-19.31`), else `$(MSVC_CL)`;
`reverseme msvcbuild` honours `FILE_LANG` (without `--lang`). The clang target ignores `lang`.
haloreach_regions.csv marks 0x792F90..0x91CFF4 `c`, `openssl-1.1.1c` (the rebuild workspace: that range only
matches with cl 19.31 in C mode, the engine with 19.16 in C++).

### /EHa, /GS, thread-local variables (`--target msvc`, 2026-10-12)

**/EHa.** `eha` marks functions that open with the -2 store (haloreach.dll: 1,131; the rebuild workspace
counted 1,035 by the first few instructions; 96 store it later, after saving arguments, e.g. 0x180033E6C).
Each gets a comment above it, and the Makefile adds `/EHa` to every file with at least one (a comment lists
files where only some do; `eha` per function is for a per-function builder). The flag is `/EHs` where
the EH tables have the /EHs bit (all of haloreach.dll's but two), else `/EHa`. Limit: without a `try` or an object dc's C has nothing to
unwind (no `try`, no destructors), so `/EHa` alone does **not** produce the slot: 0x1802D49B4 compiles to the
same 34 bytes with and without it. The flag tells a hand-written C++ source that it needs the flag.

**/GS.** `gs` (3,674 functions; 3,673 call 0x180787E00). The tree keeps no cookie in the C. `/GS` makes
one itself when the function has a buffer local, and dc's `_BYTE v1[16];` stack blobs are that: measured with
cl 14.29 `/O1 /GS`, 3,572 of 3,674 get the cookie and the check call from the compiler; 92 have no array/_OWORD
local in the C and cannot (the comment above each says which). Rule: an array of 1/2/4-byte elements of 5 bytes
or more, or an `_OWORD`; arrays of 8-byte elements are no buffer. The reverse also matters: under `/GS` the
compiler adds a cookie to 4,459 functions that have none in the original, so those (a buffer local, `gs` false)
are defined `RM_NOGS` (`__declspec(safebuffers)`; `cl /DRM_NOGS=` turns it off), leaving 23. externs.h names the
cookie (VA) and the check and, when the tree has them (a full emit), links the compiler's references to the
tree's copies: `/alternatename:__security_cookie=qword_180AFA010`,
`/alternatename:__security_check_cookie=sub_180787E00` (vcruntime.h already declares both names; a linked CRT
cookie wins over the alternate name).

**Thread-local variables.** The engine's block is `*(_QWORD *)(gs:[0x58] + tls_index * 8)`; a variable at
block offset N is `extern __declspec(thread) T v;` to MSVC (the linker assigns N). dc's
`*(T *)(*(_QWORD *)(__readgsqword(0x58) + (unsigned __int64)dword_X * 8) + N)` becomes
`rm_tls_<index cell rva>_<N>`, one variable per offset (not one per index: the original loads the variable's own
section offset, `mov r, N; mov rax, [rax + r]`, which a single block variable cannot give), declared in
externs.h with the first type seen (other widths go through `(*(T *)&v)`). haloreach.dll, index cell 0xC17B18:
3,380 functions, 3,682 reads, 0x76A80 compiles to the original's `mov ecx,[tls_index]; mov rax, gs:[58h]; mov
edx, SECREL; mov rax,[rax+8*rcx]; mov rdx,[rax+rdx]`. With a user rule (`types <m> set-tls-block 0xC17B18
"struct s_tls *"`) the block is `extern __declspec(thread) s_tls rm_tls_C17B18;` and `RM_TLS(idx)->f` is
`rm_tls_C17B18.f`; a raw access to that index is `(*(T *)((char *)&rm_tls_C17B18 + N))`. Not rewritten (they
stay as `__readgsqword`, still compile): the block pointer kept in a local (`v1 = *(_QWORD *)(gs + idx * 8);`,
about 3,900 functions: a thread variable's address adds its section offset, an `add` the original lacks) and
reads whose index sits in a local. C++ with a newer cl (19.2x) adds a thread-guard check per access;
`make TLS_FLAGS=/Zc:tlsGuards-` removes it (cl 19.16 needs nothing; C has none). The manifest `tls` lists the names.

## Equivalence gate: compiled C vs machine code (haloreach.dll, 2026-10-11, branch `argfix`)

The semantic gate (DECOMPILER.md) interprets dc's IR; it cannot see a C type or cast that makes the
printed function compute something else. This one runs the **compiled** emitted function beside the
original:

```
reverseme funcs haloreach.dll --all > funcs.txt
tools/.uvenv/bin/python -I tools/emit/machfacts.py <haloreach.dll> funcs.txt --out facts.json --imports <cache>/<sha16>.dcsum   # ~4 min, once per binary
tools/.uvenv/bin/python -I tools/emit/equiv.py D <haloreach.dll> --facts facts.json --dcsum <cache>/<sha16>.c.dcsum --funcs funcs.txt \
        --sample 500 --seed 1 --seeds 16 --jobs 16 [--verbose --out rows.jsonl] [--listed-only] [--perturb-unread]
tools/.uvenv/bin/python -I tools/emit/equiv.py D ... --list tools/corpus/haloreach_equiv.txt     # regression set (19)
tools/.uvenv/bin/python -I tools/emit/equiv.py D ... --list tools/corpus/haloreach_equiv_eqreg.txt [--listed-only]   # 0.2.3 feedback (15)
tools/.uvenv/bin/python -I tools/emit/equiv.py D ... --list tools/corpus/haloreach_equiv_sample500.txt   # the fixed sample as a list
python3 -I tools/emit/protoaudit.py facts.json D [D2 ...]   # declared register parameters the machine never reads
```

The summaries of a compilable tree are `<sha16>.c.dcsum` (decompile-all prints compilable C; readable
output keeps `<sha16>.dcsum`, DECOMPILER.md "void returns"). `--strict-regs` also compares the full 64-bit argument registers at calls (and a non-float function's leftover `xmm0`) and reports,
apart from the classes, how many equivalent functions differ only in register bits no callee reads (DECOMPILER.md, branch `dcright3`).
`--listed-only` stubs only the callees
`externs.h` lists by address and runs the others natively, as a harness that maps call targets through
`externs.h` does; `--perturb-unread` gives the rebuilt run other values in the argument registers the
original never reads.

`D` is a tree after `decompile-all` + `emit --compile` (with or without `--types`). Each function's unit
is compiled with clang -O2 (the Makefile's target flags), its COFF object relocated next to the image
in Unicorn (functions and data by the `/* 0xVA */` comments of externs.h, imports through their IAT
cells), and both versions are called on the same seeded world: arguments mostly pointers into a 4 MiB
arena whose 8-byte cells are mostly pointers, `.bss` seeded the same way, a TEB with a TLS array.
Calls are never executed: every callee is a stub that records the target and the argument registers
**the callee's machine code reads** (machfacts.py liveness, not dc's summary; compared at dc's parameter
width), returns a seeded rax (zero-extended when the callee's code always ends with a 32-bit write),
leaves rax alone when the callee never writes it, clobbers what it writes, and fills 8 bytes of an
out-parameter in the caller's frame. Compared per seed: the call sequence, every byte written outside
the stack, rax (all 64 bits) and xmm0 (when dc returns a float). Frame addresses and two copies of the
same string literal compare equal; a seed where only the original faults is skipped (the optimiser may
drop a dead load). Classes: `eq`; `~ret-upper-undef` / `~ret-undef` / `~ret-unused` (rax differs only in
bits the original never defined: `mov al, 1` over leftovers, the entry rax, the /GS cookie) count as
equivalent; the rest (`ret`, `ret-upper`, `call-arg-<reg>`, `call-count`, `mem`, `fault-rebuilt`, ...) do not.
For a callee nothing is known about (a virtual call), the arguments compared are the registers both sides set for the call, and
those the original wrote for nothing but that call: xmm0..3 (reported as "float arg N") and rcx, rdx, r8, r9.

Fixed sample (`--sample 500 --seed 1`, drawn from `fn/`, 16 seeds; `--types` trees):

| | main (fa0b4e5) | argfix |
|---|---:|---:|
| checkable (some seed compared) | 471 | 470 |
| **equivalent** | **425 (90.2%)** | **452 (96.2%)** |
| identical rax | 325 | 352 |
| differs only in undefined return bits | 100 | 100 |
| `ret-upper` (zero- vs sign-extension, narrowed returns) | 10 | 1 |
| `ret` | 6 | 2 |
| `mem` | 15 | 7 |
| call arguments / count | 13 | 7 |
| other (`xmm0`, `fault-rebuilt`, `noload`) | 3 | 2 (+1 left out: a delay-load thunk) |
| equivalence regression set (`haloreach_equiv.txt`) | 2 / 19 | **19 / 19** |

What the harness found and argfix fixed: DECOMPILER.md, "Fixed: arguments, widths and tail calls".
`tools/emit/argaudit.py facts.json <sha16>.dcsum` compares dc's summaries with the oracle (`under`: a
parameter marked unread that the code reads -- 0 on main and argfix; `short`/`extra`: parameter counts
that disagree, mostly the oracle's blind spots: indirect calls read nothing there, a home slot reused as
a local is no read). `tools/emit/signcmp.py <pe> D/.build/equiv funcs.txt` lists functions whose
recompiled code uses the other signedness form than the stock code. Limits: the 11% noise the external
harness reported is not modelled away here either (a callee's memory effects beyond the out-parameter
fill, a vcall's arguments: no machine truth for an unknown target).

### Branch `eqreg` (2026-10-12): the 0.2.3 regression

Root cause and fixes: DECOMPILER.md, "Fixed: the 0.2.3 equivalence drop". `--types` trees, main = 0.2.3:

| | main | eqreg |
|---|---:|---:|
| fixed 500 sample, equivalent / checkable | 452 / 470 (96.2%) | **454 / 470 (96.6%)** |
| same, `--listed-only` (externs.h-mapped callees) | 420 / 435 | **454 / 470** |
| same, `--perturb-unread` | 452 / 470 | 454 / 470 |
| 2,000 functions (`--sample 2000 --seed 2`) | 1,795 / 1,900 (94.5%) | **1,799 / 1,900 (94.7%)** |
| same, `--listed-only` | 1,687 / 1,772 | **1,799 / 1,900** |
| 400 callers of functions that became `void` | 327 / 363 | 333 / 363 |
| `haloreach_equiv.txt` / `haloreach_equiv_eqreg.txt` (`--listed-only`) | 18 / 18 (1 uncheckable), 8 / 8 (7 uncheckable) | 19 / 19, 15 / 15 |
| `decompile-all --types` + `emit --compile` | 33,513 / 33,515 | **33,515 / 33,515** |
| printed prototypes `void` | 617 | 5,483 |
| register parameters declared, never read by the machine, used in the body (protoaudit) | 2,647 | 2,603 |

## Inlined helpers (2026-12-30)

An optimising compiler, and with link-time code generation the linker, pastes small functions into their callers. dc prints such a block as code of the
caller, so one helper appears in the source many times and an edit of it changes only itself. `src/emit/EmitInlined.*` deals with the blocks the
scan of `inlines` finds (confidence 1 and 2, docs/DECOMPILER.md "Inlined functions"):

- **Labels.** `/* RM:inlined <helper> (13 of 14 instructions) */` above the block (`RM:inlined?` = confidence 1; `mixed into this function's own code`: no
  statement of its own, listed at the top), `/* RM:pasted-into N function(s): ... */` above the helper. decompile-all marks the statement
  (` /*@inl ...*/`), `Model::load` takes the marks out before any text pass runs and `Model::write` adds the comments last, so the C without the
  comments is the C of a tree without them (checked on the LTCG truthbench program). Edits are compared without the comments.
- **One definition.** A block that is the helper's own statements becomes `<helper>__inl(args)`, an always-inlined function in externs.h made from the
  helper's text, or from its edit. Conditions: straight code with at most one `return`, at the end; every line equal but for variable names;
  the variables of the same types (`__int64` and `_UNKNOWN *` are one type for a parameter that is only added to or passed on); no parameter
  assigned; the helper's temporaries used nowhere else in the caller, but for the result; whole statements. A helper that is one memory read or one comparison is
  replaced inside expressions. `--no-share-inlined` leaves these as labelled blocks.

haloreach.dll, MSVC 14.16: 3,202 labelled blocks; 234 copies in 152 functions call one of 17 helpers. Built and compared with the tree without
calls: byte-exact functions 7,099 in both; of the 152, 12 exact and still exact, 135 the same code, 1 closer, 4 further from the original. `behavecmp` on the
152: 148 ok and 4 partial in both trees.
What keeps the other copies as they are (counted before confidence 1 and 2 needed equal constants): the helper returns early (1,232; the caller's branches have another shape), the statements differ
(915; values shared with the caller's own code), helpers of one expression that is not there in that form.

## Build files, left-out functions and names (branch `argfix`)

- `emit` writes **`Makefile`** and **`compile_flags.txt`** beside `externs.h`: `make -j` builds every
  `src/*.c` and `globals.c` into `obj/` with clang and the flags the tree needs:
  `-target x86_64-pc-windows-msvc -msse4.2 -mpopcnt` (the tree uses SSE4.1/4.2 and popcnt intrinsics:
  `_mm_blend_ps`, `_mm_dp_ps`, `_mm_mullo_epi32`, ...; without them 7 files failed to build) plus
  `-fms-extensions -std=gnu17 -flax-vector-conversions=all -fno-builtin -fwrapv -fno-strict-aliasing
  -fno-delete-null-pointer-checks -w` (the last three are the "safer" set, below). `CC=` overrides the
  compiler; `CFLAGS=` replaces only the optimisation level (`-O2`). MSVC needs no `/arch` flag for these; `reverseme msvcbuild` builds the tree with MSVC. The
  compile check (`--compile`) uses the same target flags.
- **Functions that are not C functions are not emitted** (externs.h lists each as
  `/* not emitted: 0xVA -- why */`): `__chkstk` (size in rax, preserves every register; the CRT provides
  it; its prototype stays, `void __fastcall sub_18086C2D0(void);  /* 0x18086C2D0 */`, so a harness that maps
  call targets through these comments still finds it -- branch `eqreg`), delay-load `__tailMerge_X` thunks and their per-import stubs (they take the
  IAT slot in rax; the linker's `/DELAYLOAD` generates them; prototypes kept). haloreach.dll: 35
  (33,550 -> 33,515 emitted).
- **Names are unique** across functions, data and types: a provider name that equals a `types.h`
  identifier (a struct tag or typedef such as `ROCKALL_FRONT_END`), an import, a prelude name, another
  function's or object's name, or dc's own `a1`/`v1`/`LABEL_1` gets `_<VA>`, then `_<VA>_2`, ...

## Gate: uninitialised reads (haloreach.dll, 2026-10-11, branch `regfix`)

Compiling is not enough: a function that reads a variable no path sets is C that does not do what the
machine code does (a dropped register argument, a lost definition), and a rebuilt DLL crashes on it.
The gate number is the count of functions clang flags with `-Wuninitialized -Wsometimes-uninitialized`:

```
REVERSEME_DC_UNINIT_NOTES=1 reverseme decompile-all haloreach.dll --out D --jobs 16
reverseme emit haloreach.dll --out D --compile
python3 -I tools/emit/uninit_worklist.py D --jobs 28 --out D/uninit.tsv
python3 -I tools/emit/printer_checks.py D        # printer regression set (DECOMPILER.md, "rebuild blockers")
```

`uninit_worklist.py` compiles every unit `emit --compile` left in `D/.build/fn` against the PCH and
prints the count plus three tables: how the C reads the variable (call argument k, return, operand,
condition), the root cause, and dc's note. `REVERSEME_DC_UNINIT_NOTES=1` makes dc annotate each
declaration whose value can be undefined (`// [dc] uninit: live-in r9`, `clobber rdx by sub_X`,
`frame 0x…`) and print its lifter warnings as comments; the TSV has one row per (function, variable).

| | main (stubfix) | regfix | argfix |
|---|---:|---:|---:|
| functions with an uninitialised read | 5,303 | **11** | 11 (the same 11) |
| warnings | 11,363 | 16 | 16 |
| `emit --compile` before fixes | 33,550 / 33,550 | 33,550 / 33,550 | 33,515 / 33,515 (35 non-C functions left out) |
| printer checks (`haloreach_printer.txt`) | 2 / 20 | 21 / 21 | 22 / 22 (main: 21 / 22) |
| MSVC `/O1` build: functions dropped | 26 | 23 | 23 |

`uninit_worklist.py` compiles against emit's PCH, so it uses emit's target flags (`-msse4.2 -mpopcnt`);
it stops when the PCH and its flags disagree (that silently reported 0 before). With `--types`, 2
functions (0x9A670, 0x9ADE4, on main too) still fail: a caller's summary of 0x9C398 (1 parameter)
and the callee's own decompile (3) disagree, an SCC order effect.

The 11 left: DECOMPILER.md, end of "Fixed: rebuild blockers".

## Results with `--types` (haloreach.dll, 2026-10-09, branch `dctypes`)

```
reverseme decompile-all haloreach.dll --out hr --types      # also writes hr/types.h (Db::header)
reverseme emit haloreach.dll --out hr --compile --types     # prototypes/protoFor typed, types.h rewritten
```
The type DB is loaded once in the master (cached facts + solve) and inherited by the forked workers.
`externs.h` already includes `types.h`; the `fn/<RVA>.c` signature lines carry the struct-pointer
parameters, so every prototype in `externs.h` is typed the way dc's call sites convert to it.

| | without | `--types` |
|---|---:|---:|
| functions compiling (`emit --compile`, no fix pass) | 33,568 / 33,568 | **33,568 / 33,568** |
| raw-offset derefs `*(T *)(… + K)` | 344,198 | **180,677** (−47.5 %) |
| all `*(T *)(…)` derefs of an address expression | 402,595 | 216,636 |
| `->` member accesses | 63 | 213,291 |
| `(__int64)` casts, decompile-all (`--compilable`) | 66,496 | 82,497 |
| `(__int64)` casts, readable (`REVERSEME_EMIT_READABLE=1`, as `func`) | 20,679 | 51,086 |
| struct-pointer casts `(t_x *)`, compilable / readable | 0 / 0 | 72,916 / 17,694 |
| `(char *)` casts | 9,818 | 38,153 |
| `(void *)` casts | 69 | 3,780 |
| extra time | — | DB load: ~5–10 s from cached facts (first run extracts them: ~30 s haloreach.dll, ~300 s reach_tag_test.exe) |

The casts are the cost of real pointer types in a binary whose DB is imperfect: a struct-pointer
value that reaches an integer (a param the DB types as a pointer but the code uses as an index, a
callee whose parameter is still `__int64`) needs `(__int64)`; an integer passed to a typed parameter
needs `(t_x *)` (mostly frame buffers `v40` and `&unk_X` globals, which dc does not type yet); a
field access whose width or kind disagrees with the DB keeps the cast form through `(char *)p + k`.
Counting address derefs plus all casts as "noise", readable output goes from 523k to 409k tokens.
Variable typing picks whichever choice prints fewer casts (DECOMPILER.md), so these are the
residue. Composite vs IDA is unchanged (92.4; the scorer counts `field_XX` as the constant `0xXX`).

## Results after `dcfix2` (haloreach.dll, 2026-10-09)

| Stage | Result |
|---|---|
| `decompile-all`, cold summary cache, 12 jobs | 36.9 s (warm phase 29.4 s), 33,568 ok, 0 `(decompiler bug)`; a second run on the warm cache prints byte-identical text for every function |
| `emit --fix`, 12 jobs, 275 s | **33,568 / 33,568 compile before any fix** (was 33,391); fixes applied 0 (was 877: 578 vector-parameter, 298 assignment, 1 operand) |

After `stubfix` (2026-10-10): 33,550 functions (18 chunks now belong to their owner), `decompile-all`
29 s warm, `emit --compile` **33,550 / 33,550** before any fix; the tree has no
`-Wtautological-constant-out-of-range-compare` left (was 759 functions), see BYTECMP.md.

The tables below are the state before `dcfix2`.

## Results (haloreach.dll, 33,568 functions, 2026-10-09, after merging dcprint)

`decompile-all` drives dc in its `--compilable` mode (pointer arguments of direct calls cast to
`(__int64)`, required because `externs.h` prototypes every callee). `REVERSEME_EMIT_READABLE=1`
turns that off.

| Stage | Time | Result |
|---|---:|---|
| `decompile-all`, cold summary cache | 31.5 s (warm phase 28.2 s + parallel 3.3 s, 12 jobs) | 33,568 ok, 0 fail, 0 timeout, 0 crash, 0 `(decompiler bug)` markers |
| `emit` layout | 2–4 s | 657 files, 13,296 data objects, 378 imports, 33,601 prototypes |
| `emit --fix` compile + fixes, 16 jobs | ~280 s | **99.5 % → 99.8 %** of functions compile (33,391 → 33,511 of 33,568) |
| whole files (`src/*.c`, `globals.c`) | 13 s, 16 jobs | 629 / 658 files compile; the 29 others hold the 57 failing functions |

Before the dcprint merge (same emit layer, old printer): 64.7 % → 99.8 % (21,723 → 33,512), with
41,862 argument casts, 13,126 lane conversions, 6,681 assignment casts, 529 return casts and 502
operand casts inserted by the fix passes; decompile-all took 52 s cold. The printer now does most of
that itself. For scale: a crude prelude (5 typedefs + `extern char X[]`) on a 1-in-100 sample of the
old output compiled 43 %.

reach_tag_test.exe: 102,288 functions decompiled in 95 s (warm phase 83 s), 0 failures; `emit` in 7 s.

### Compile rate by error class (first error per function)

| Error class | before fixes: fns (errors) | after fixes |
|---|---:|---:|
| passing a scalar to an `__m128` parameter (`sub_18017FA64(…, 0.2)`) | 106 (484) | 0 |
| assigning a vector to a scalar / a scalar to a vector (`a3 = _mm_xor_ps(…)` with `double a3`) | 15 (244) | 0 |
| too few / too many arguments (call-site arity ≠ callee signature) | 53 | 53 |
| `pointer cannot be cast to 'float'` (odd-size global load printed as bare `unk_X`) | 2 | 2 |
| `operand of type 'double' cannot be cast to a pointer` (0x780158) | 1 | 1 |
| `used type '__m128' where integer is required` (0x67DCF0) | 1 | 1 |
| invalid operands (`COERCE_FLOAT(0) \| 1 << v3`, 0x2A5A94) | 1 | 0 |
| **compiles** | **33,391 (99.5 %)** | **33,511 (99.8 %)** |

Fixes applied: 578 vector-parameter conversions (`__RM_SS`), 298 vector/scalar assignment
conversions, 1 operand cast, over 4 rounds (clang reports only the first bad argument of a call).

### Grouping (which .c file a function goes in)

haloreach.dll has almost no `__FILE__` strings of its own (release build): only the statically linked
libraries (OpenSSL `crypto\...`, fmod `d:\p4\...\fmod*.cpp`, Havok) carry paths. The engine's files come
from reach_tag_test.exe, which asserts everywhere, through `builddiff`:

```
reverseme emit reach_tag_test.exe --out rtt                                  # groups.json with assert evidence
reverseme builddiff haloreach.dll --a bins/reach_tag_test.exe --b <haloreach.dll> --json > bdiff.json
python3 tools/emit/port_groups.py rtt/groups.json bdiff.json > seeds.tsv      # 2,230 seeds from 6,312 matches
reverseme emit haloreach.dll --out hr --seed-groups seeds.tsv --fix
```

| Evidence | haloreach.dll (with seeds) | reach_tag_test.exe |
|---|---:|---:|
| `file` (own path / `file.cpp:line` strings) | 1,000 | 27,819 |
| `port` (seed from the other build) | 1,383 | — |
| `callgraph` | 4,359 | 6,298 |
| `address` | 5,027 | 21,883 |
| `name` (provider-name prefix, `name_<prefix>.c`) | 1,119 | 1,284 |
| `bucket` (128 KiB range, `text_<VA>.c`) | 20,680 | 45,004 |
| files | 657 | 2,472 |

Precision of the propagation, held-out test on haloreach (20 % of the port seeds removed, their group
predicted from the rest): callgraph 73/76 (96 %), address 115/120 (96 %); 83 of the held-out
functions fell back to a bucket.

Rules (src/emit/EmitGroups.cpp): a `.cpp` assert beats a header assert in the same function; header
groups (`*_h`, `*_inl`: asserts in inlined/template code) label a function but never spread; a
callgraph label needs a 2/3 majority of the labelled non-hub neighbours (hubs: in-degree > 40) and
must lie within ±64 KiB of that file's seeded span; the address rule fills at most 24 functions /
32 KiB between two functions of the same file. Without these limits one header (`static_array.h`)
swallowed 8,126 functions.

## Layout of `<dir>`

| File | Contents |
|---|---|
| `fn/<RVA>.c`, `status.jsonl`, `meta.json` | decompile-all: dc text with **auto names** (`sub_`, `qword_`, `unk_`), so it never depends on the name store; one status line per function (`ok/fail/timeout/crash`, ms, bug markers, `__asm` count, bytes, error) |
| `prelude.h` | the dc/Hex-Rays vocabulary (`src/emit/rm_prelude.h` + `rm_prelude_sse.h`, embedded in the binary with `#embed`) |
| `externs.h` | imports (`__declspec(dllimport)`, K&R so dc's integer arguments pass), every data object typed by its accesses, a prototype for every function (its own dc signature line), undeclared helpers; `#include "types.h"` when the types DB provides one |
| `types.h` | `--types`: the type DB's header (`types <module> header`), written by `decompile-all` and `emit` |
| `globals.c` | a definition with the image's initial bytes for every data object (trailing zeros left to zero-init, read-only ASCII as string literals, floats as exact literals; `.bss` uninitialised). A relocated pointer in a scalar or array is `(_QWORD)(&symbol)`; `bytes` objects keep raw VAs (globals.S has them all) |
| `globals.S`, `holes.txt`, `link.rsp`, `exports.def`, `imports/*.def`, `rm_support.S`, `rm_support.c` | the data image and the link recipe, "2026-10-14 (branch `relocs`)" below |
| `src/<group>.c` | the functions of one recovered source file, in address order, each with `/* VA [evidence] */` |
| `groups.json` | per group: count and evidence mix; per function: rva, C name, group, evidence |
| `compile.jsonl` | per function: ok, error count, first error, error class (`--compile`/`--fix`) |
| `manifest.jsonl` | per function: stack probe, frame, callee_regs, tail jump, return width, region flags ("MSVC target" above) |
| `.build/` | PCH and per-function compile units + clang output (debugging) |

## How it works

### decompile-all
- **Warm phase**: one worker computes every function's callee summary (`Decompiler::summary`,
  recursion = bottom-up along the call chain) and flushes the shared `<cache>/<sha16>.dcsum`. Without
  it, each of N workers would re-derive most of the binary's summaries.
- **Decompile phase**: N forked workers (default min(12, cores/2)) start from that cache; the master
  hands out one function at a time over a pipe, kills a worker past `--timeout` (default 120 s) and
  respawns it, and records a worker death as `crash` for that function. `--resume` skips functions
  already `ok`/`fail` in status.jsonl.
- Auto names on purpose: names change without re-decompiling; `emit` applies them.
- Tip: use your own `REVERSEME_CACHE_DIR` when other ReverseMe builds share the store; the summary
  cache is keyed to the tool build, so two builds keep invalidating each other's file.

### emit: rewrites (token-level, never inside literals or comments)
- `sub_X` → the provider's name (sanitised, unique, never a prelude/import name) or stays `sub_X`.
- Provider names that are C library functions (`free`, `memset` …), prelude names or import names get a `_<VA>` suffix.
- **Data objects**: every referenced data address, merged when accesses overlap, sized to the next
  referenced address (or section end). One sized access form and no indexing → `extern _QWORD qword_X;`;
  indexed → `extern _DWORD dword_X[n];`; mixed sizes, inner offsets or address-only →
  `extern _BYTE unk_X[size];` with `(*(_DWORD *)(unk_X + 8))` / `((_WORD *)unk_X)[i]` at the use sites.
  Provider data names win over auto names.
- **Addresses are integers**: dc's value model has no pointers (`a1 - &unk_X`, `-(c != 0) & &byte_X`,
  `&g` passed as `__int64`), so `&g` becomes `((__int64)&g)` / `((__int64)unk_X)` — byte-granular, as dc
  means it. On the pre-dcprint output this alone removed ~3,000 failing functions.
- **Vector lanes** (pre-dcprint output only): `x.m128_f32[i]` → `x[i]` for a declared `__m128`
  variable, else `__RM_PS(x)[i]`; `x.m128d_f64[i]` → `__RM_PD(x)[i]`.
- Raw import names (`WS2_32.dll_Ord8(`, `?…@@YAXXZ(`) → dc's identifier spelling.

### prelude.h
Hex-Rays `defs.h` types and helpers (`_BYTE`.. `_QWORD`, `_OWORD` = `unsigned __int128`, `_UNKNOWN`,
`LOBYTE`/`BYTE1`.., `__ROL4__`, `__PAIR64__`, `COERCE_*` as `_Generic` bit reinterpretations,
`__isunordered`), clang's `<immintrin.h>` for the Intel intrinsics dc prints (compiled with
`-flax-vector-conversions=all`; `__MM_MALLOC_H` is predefined so no libc header is needed), MS
intrinsics dc prints with integer addresses (`__readgsqword`, `_Interlocked*`, `__stos*`, `__movs*`,
`__mulh`, `_byteswap_*`), dc-only helpers (`__bsf`, `__bsr`, `__shld`, `__shrd`, `is_mul_ok`,
`__OFMUL__`, `_xgetbv_lo/hi`, `__readeflags`, `__cpuid`/`__cpuid_out`, `__cookie`, `__flags`/`__cc2`),
and shims for the instruction-named `_mm_<mnemonic>` calls dc still prints for unmapped instructions
(`_mm_shufps` 4-operand, `_mm_blendps`, `_mm_dpps`, `_mm_perm2f128`, `_mm_insertf128`,
`_mm_broadcastss` …). Each shim accepts a scalar (lane 0) or any 16-byte value (`__RMV`). The fix-pass
helpers `__RM_SS` (scalar → lane 0) and `__RM_TO_F/D/Q/O` (vector → scalar) live there too.
Import names follow dc's spelling (`?_Xlength_error@std@@YAXPEBD@Z` → `_Xlength_error_std_YAXPEBD_Z`,
`WS2_32.dll_Ord8` → `WS2_32_dll_Ord8`).

### Compile loop and fix passes (`--compile`, `--fix`)
Flags: `clang -fsyntax-only -target x86_64-pc-windows-msvc -fms-extensions -std=gnu17
-flax-vector-conversions=all -fno-builtin -fwrapv -fno-strict-aliasing -fno-delete-null-pointer-checks -w` (`-w` keeps clang's default-error diagnostics such as
`-Wint-conversion` and implicit declarations as errors). `externs.h` is precompiled once; each function
is its own unit, so the verdict is per function and one error never hides another.

Fixes use clang's own location data (`-fdiagnostics-print-source-range-info`):
- conversion errors (passing / assigning / initialising / returning): wrap the expression in a cast to
  the type the diagnostic names; vector ↔ scalar becomes `__RM_SS(…)` / `__RM_TO_F(…)` etc. A passed
  argument is taken from the caret to the next top-level `,`/`)`, because clang reports the whole macro
  invocation as the range when the argument sits inside a prelude macro.
- invalid operands: a pointer, array or function operand gets `(__int64)(…)`; a `float`/`double`
  operand of a bit operation gets `COERCE_UNSIGNED_INT(…)`/`COERCE_UNSIGNED_INT64(…)`.
- a round's rewrite is kept only if the function then has fewer errors or different ones (clang stops at
  the first bad argument of a call); up to `--fix-rounds` (6). The fixed bodies are written back to
  `src/`.
- implicit declarations: identifiers dc prints in call position that nothing defines are declared K&R
  in `externs.h` ("undeclared helpers"); none remain on haloreach.dll.

## User-supplied types
With user types imported for the build (`types <m> import`, TYPES.md section 8), `decompile-all` and
`emit` use them without `--types`: `types.h` gets the user structs (and the `RM_TLS(idx)` macro for a
TLS rule), prototypes carry the applied argument and return types, and a typed global is declared as
`union rm_u_<name> { <raw>; <user type> v; }` plus `#define <name> (<name>_u.v)` (its bytes stay
in `globals.c`). `--no-user-types` turns this off.

## The types DB (`--types`)
`decompile-all --types` writes `types.h` beside `fn/` and prints typed signatures and bodies;
`emit --types` loads the DB too (rewrites `types.h`, and `Model::protoFor` types the prototypes of
functions that were not decompiled with the same `Decompiler::typedParam` rule). Not done yet:
**globals of struct type** are still declared by their access forms (`_BYTE unk_X[n]`). Typing them
needs dc to print `g.field`, emit to declare `extern T g;` (object merging must then respect the
struct's extent, the `&g` → integer rewrite must use `&g`) and `globals.c` to initialise a struct
from the image bytes (a designated initialiser per declared field/gap). 2,237 DB globals on
haloreach.dll would benefit.

## Printer issues (handed to the `dcprint` worktree, then `dcfix2`)

Counts over the raw dc output of all 33,568 haloreach.dll functions. Fixed by the dcprint merge
(the emit workarounds stay as a safety net): pointers in integer contexts (was 49k int-conversion
errors), `.m128_f32` lane syntax (23.5k), instruction-named intrinsics for mapped instructions,
ordinal/mangled import names, `__undefined` (297).

Fixed on branch `dcfix2` (counts are before -> after over the raw dc output of all 33,568 functions;
details in DECOMPILER.md, "Fixed printer issues"):
1. ~~**Call-site arity ≠ callee signature**~~ (53 failing functions -> 0):
   - calls past 16 arguments: the lifter takes as many outgoing stack slots as the callee's summary
     has parameters (up to 24); `sub_180276398` gets its 20 (0x2769A8, 0x27714C, 0x4630C4, 0x323BF8);
   - recursion: summaries are computed with Tarjan's SCC algorithm on the on-demand search, and a
     recursive cycle is settled by a fixpoint in address order from a reset state, so the result no
     longer depends on the entry point or the cache state (`ScriptCommand_InvokeWithState(a1, …, &v40)`
     with all 3 arguments; `sub_1804E6A10` calls itself with 6). Cold, warm and `--no-warm` runs print
     identical text for every function;
   - import summaries: `ldexp/frexp/modf` (+`f` forms), `_hypot`, `_copysign`, `setjmp` forms.
2. ~~**Scalar passed to an `__m128` parameter**~~ (106 fns / 484 calls -> 0): an xmm parameter read only through its low lane (`Low4`, `shufps(v, v, 0)`) is a
   `float`/`double`; a genuine `__m128` parameter receives `_mm_set_ss(x)`. Reverse direction
   (15 fns / 244 assignments -> 0): a float web assigned a vector takes its lane; a 16-byte web
   assigned a vector is a vector.
3. ~~**Odd-size global loads / pointer constant as a double**~~: 256-bit loads are 16-byte loads of the
   low half (0x790E60); known integer imports never get a guessed xmm argument (0x780158 was passing a
   string constant read through `movsd` as `_wcsnicmp`'s first argument: a real semantic bug).
4. ~~**Unmapped instructions**~~ (578 `_mm_<mnemonic>` calls -> 0): VEX 4-operand forms
   (`vshufps`, `vblendps`, `vdpps` …) drop the old destination; `vbroadcastss` is a broadcast;
   `movlps/movhps/movlpd/movhpd` are `_mm_move_sd` / `_mm_unpacklo_pd` with a 64-bit load, their
   stores 8-byte stores; 256-bit operations run on the low-half model (exact for lane-wise ops,
   `vinsertf128`, the low-half selections of `vextractf128`/`vperm2f128`); what needs a high half
   (32-byte stores, `vperm2f128 …, 1`, `vmaskmovps`) prints as `__asm { … }` with opaque outputs
   (`__asm_out_xmm()`), never approximated; `vzeroupper` is a no-op on that model. `__asm` lines:
   61 -> 368, all in the same 17 AVX functions (237 are 32-byte `vmovups` stores).
5. ~~**Vector shift / float bit ops**~~: an integer computed into xmm0 returns `COERCE_FLOAT(…)`
   (0x67DCF0); `movd xmm, r` used as an integer prints the integer (0x2A5A94).
6. ~~**Leaked pseudo-ops**~~: shift CF and `adc`/`sbb` carry chains fold to conditions (`__flags`/`__cc2`
   3 -> 0); `cpuid` outputs are `__cpuid_eax(leaf, sub)` … `__cpuid_edx` (`__cpuid_out` 16 -> 0);
   `__intrinsic_setjmp(buf, frame)` takes its arguments.
7. ~~**Empty parameter lists**~~: zero-parameter functions print `(void)` (2,898 `()` -> 0).

Still open:
8. **Global data types**: one address still prints under several names by access size (`dword_X`,
   `qword_X`, `&unk_X`); the emitter merges them into one object (array/byte object with casts).
9. 256-bit code needs a two-half register model to lose its `__asm` lines (17 functions).

## Original bytes: `--bytes*` (a hybrid image)

`emit` can keep chosen functions as their ORIGINAL machine code instead of C: one assembly file,
`bytes.S`, that the C objects link against. Every function the C side cannot be trusted with (it differs
under the equivalence harness, it has `catch`/`__except` handlers the C output drops, it is not C at all)
stays exactly as the compiler made it, and the rest is the decompiled C.

```
reverseme emit <module> --out <dir> [--target clang|msvc]
    --bytes <list|all|none>          rvas / VAs / names (comma list), a file of them, `all`; repeatable
    --bytes-from-equiv equiv.jsonl   tools/emit/equiv.py rows (repeatable)
    --bytes-ledger ledger.csv        a `ledger_v` export (jsonl, csv or tsv with an rva column; repeatable)
    --bytes-class differs,fault      which verdicts / raw classes / ledger statuses select a function
    --bytes-eh catch|all|none        functions with catch/except handlers (catch), with any C++/SEH handler (all)
```
Any `--bytes*` option also keeps the functions `emit` leaves out today (delay-load thunks, `__chkstk`,
assembly-only functions; with `--target msvc` the `__asm`/`__int128` ones) as bytes. Without one the output
is unchanged. `--bytes-class` defaults to `differs,fault` (equiv rows) and `differs,fault,compile-fails`
(ledger rows); values are the verdicts `equivalent`, `equivalent-soft`, `uncheckable`, `not-run`, `fault`,
`differs`, the raw `equiv.py` classes (`call-count`, `~ret-unused` ...) and the `ledger_v.status` values.

Files added to `<dir>`:

| file | content |
|---|---|
| `bytes.S` | the blobs: `.byte` data in `.text` under the function's own symbol (the store name or `sub_<VA>`, the name the C side uses), `.pdata`/`.xdata` for the functions with unwind data, jump tables and C++ EH tables in `.rdata` |
| `bytes.json` | every blob and why (schema below), the functions that stayed C, unresolved fixups, totals |
| `bytes_fixups.jsonl` | one line per piece: every fixed field with its symbol expression and the original target |
| `bytes_syms.tsv` | symbol, original rva, kind: what `reverseme bytesverify` checks the link map against |

Assemble with `clang -c --target=x86_64-pc-windows-msvc bytes.S -o bytes.obj` and link `bytes.obj`
with the C objects, `lld-link` or MSVC `link.exe` (the object is plain COFF; `ml64` cannot spell the
symbolic `rel32` fields, so there is no MASM variant).

### Linking with the tree's recipe

With the link recipe (`link.rsp`, `make dll`, docs "Linking the tree") `bytes.S` is one more object: `emit` adds
`obj/bytes_s.o` to `link.rsp` and a rule to the Makefile (`$(OUT_DLL): obj/bytes_s.o`), so
`make -C <dir> && make -C <dir> dll` links the C objects, `globals.S` (the data image: every pointer symbolic),
`bytes.S` and the import libraries into one DLL. A blob and a C function never define the same symbol: the
link recipe adds no stand-in for a function bytes.S defines. `emit` also keeps as bytes, with the reason in
`bytes.json`, the functions the C side calls that nobody defines (decompile failed, helpers without `.pdata`,
`no-c:<status>`, `undefined`), and writes a name for a place in the middle of a function that the C names
(`.set sub_X, owner+0x173`).

Delay-load machinery is the linker's (`/DELAYLOAD`): each import stub (`lea rax, [slot]; jmp __tailMerge`) becomes
`jmp [__imp_X]` under the stub's own symbol (`delay_stubs` in `bytes.json`), and the shared `__tailMerge`
helpers are not emitted (`linker_made`). `__chkstk` stays the recipe's `rm_support.S`. C functions that call a
helper dc printed and nothing defines (`__ccN`, custom-convention pseudo calls) cannot link: `bytes.json`
lists them in `c_unlinkable`; add them to `--bytes`.

### Library primitives stay original bytes

With `--link` or any `--bytes*` option, libc/CRT primitives are kept as original bytes by default: a C compiler turns
a copy or fill loop into a call to the very function being translated, and the equivalence harness stubs or mis-judges
them. Found by name (the store's names, signature names: memcpy, memmove, memset, memcmp, memchr, str* and wcs* /
wmem* families, `_s` variants, `__chkstk`, `_alloca_probe`, `__scrt_*`, `_DllMainCRTStartup`,
`__isa_available_init`, `__favor`, vector constructor/destructor iterators, `__report_gsfailure`, `__GSHandler*`),
by machine code (a `rep movs/stos/cmps/scas` in a function of at most 200 bytes, an SSE2/AVX compare-and-mask loop of at
most 700 bytes, an AVX copy loop of at least 300 bytes) and by the start-up chain (the entry point and its direct
callees, two levels). `--bytes-primitives FILE` adds more (an rva, VA or name per line); `--no-bytes-primitives` turns
the policy off. `bytes.json` records `primitive:name`, `primitive:rep-string`, `primitive:simd-compare`,
`primitive:vector-copy`, `primitive:startup`, `primitive:indirect-jump` or `primitive:user`. `indirect-jump` is a function
that is only `jmp reg` (the CFG dispatch stub `__guard_dispatch_icall_nop`: the target is in a register the caller set; C has
no way to take it, dc printed `((void (*)(void))0)()` and clang deleted the call, so every `call [__guard_dispatch_icall_fptr]`
in a blob silently did nothing).

For the MSVC target two of these are not bytes any more: the start-up chain is emitted as C, and `jmp rax`, the dispatch stub of
control-flow guard, is an alias of the one in `rm_support.S` (it comes from the compiler's library, as `__chkstk` does). A `jmp`
table that a function list mistakes for a function is left out as part of the function before it. `emit --target msvc --bytes none`
then keeps no original function in haloreach.dll.

Data that only `bytes.S` names (an address in the middle of an object the C text defines) is an interior label of that
object, not an object of its own, so the C side keeps its types and alignment (`movaps` on a `_UOWORD` object needs it).

### Native differential test of the C half

Real native execution as the oracle: the original DLL and the rebuilt one are mapped side by side in a small Windows host
under Wine, the same function is called in both with identical random arguments and identical scratch memory, and the
return value and every byte of the scratch memory are compared. No emulator, no stubs: the C that clang produced runs on
the CPU. Needs an existing Wine prefix (`WINEPREFIX`; the test never creates one), mingw-w64 and a rebuilt DLL
(`emit --link`, then `make` and `make dll`, section "Linking the tree").

```
x86_64-w64-mingw32-gcc -O0 -o fnhost.exe tests/emit_bytes_fn.c
reverseme funcs <module> --all > funcs.txt
(cd T && lld-link @link.rsp /libpath:<MSVC lib dir> /out:rebuilt/<module> /map:hr.map)       # the link map names the rebuilt rvas
python3 -I tools/emit/fnlist.py <original.dll> T T/hr.map funcs.txt --only-c > list.tsv      # leaf functions;  --calls --nonleaf adds callers
WINEPREFIX=<existing prefix> python3 -I tools/emit/fndiff.py fnhost.exe <original.dll> T/rebuilt/<module> list.tsv 12 \
        --jobs 8 --out res.tsv                                                                   # 12 trials per function
```

`fnlist.py` lists the functions the machine code makes callable without a world around them: no import, no indirect call, no
segment access, no jump out of the function; calls only with `--calls` and then only to functions of the module that qualify
themselves (direct calls and tail jumps, transitively, at most 40 functions; RIP-relative data is allowed; the rebuilt side then
runs the C of the callees, the original side the original: an end-to-end comparison). Each row is the name, the original rva, the
rebuilt rva (from the link map), the argument count (at most four, no float / vector parameter), the number of bits of the result and
one kind letter per argument (`p` pointer, `q` 64-bit, `d` 32-bit, from the prototype). The result width comes from a dataflow
over the machine code (the part of `rax` every path to a `ret` defines: a function that returns `bool` in `al` leaves the rest
of `rax` to the caller, and the prototype's `__int64` would compare garbage).

The host (`tests/emit_bytes_fn.c`) maps both images without running DllMain (`DONT_RESOLVE_DLL_REFERENCES`), then per function and
trial draws arguments (small integers, -1, single bits and masks, lengths up to 4,096, zero-extended 32-bit values, full 64-bit
values; pointers into a 64 KB scratch buffer between two 16 MB uncommitted regions, so a wild index faults in both copies) and fills the
buffer in one of six shapes (random bytes, bytes 0..3, sparse, pointer slots, text with NULs, small counts). In three trials of four
each pointer argument has its own 8 KB slot (structure copies between two arguments are not meant to overlap); in the fourth they
overlap, and a difference found only there is reported as `ALIAS`. Every call runs on a stack scrubbed with one of two patterns: the original is
called with both, and a trial whose original depends on the pattern (it reads uninitialised stack) is not compared; a translation
whose result depends on the pattern while the original's does not is `UNINIT` (it reads an uninitialised variable the original
initialised). A fault must happen in both copies or in neither; a call that runs longer than 1.5 s counts as a hang in that copy
(the thread is resumed as if the call had faulted), a hang in one copy while the other merely took more than 0.1 s is a huge loop
count and is skipped. Addresses of either image and of the stack compare equal when both copies produce one (the layouts differ).

`fndiff.py` runs the host in `--jobs` Wine processes over chunks of `--chunk` functions (default 40), restarts after a function
that kills the host (`CRASH`) or stops answering (`SLOW`, no output for `--hang-timeout` seconds), and prints the classes:

| class | meaning | counted wrong |
|---|---|---|
| `RET` | the return values differ | yes |
| `BUF` | the scratch memory differs (the report names the first offset, both bytes and the seed byte) | yes |
| `FAULT-REB` / `HANG-REB` | only the rebuilt copy faults / does not return | yes |
| `UNINIT` | the rebuilt result depends on the stack's old contents | yes |
| `CRASH` | the host died | yes |
| `FAULT-ORIG` / `HANG-ORIG` | only the original faults or loops (clang moved or deleted a load nobody uses, a division by zero, a countdown loop with no body; the report gives the fault code and the original's rva) | no |
| `ALIAS`, `SLOW`, `NODET` | overlapping arguments; every trial hits the call limit; the original reads uninitialised stack in every trial | no |

Reading a failure: C text, original disassembly and rebuilt disassembly side by side (`llvm-objdump -d --start-address ...`, the
rebuilt rva is in the row), then ask whether the original reads something the C cannot (an uninitialised stack or home slot, a
register a callee leaves alone) or the C computes something else. `FN_VERBOSE=1` prints each function first; `FN_ALL=1` prints
every failing trial with its arguments; the host takes `original rebuilt list [trials] [seed] [skip] [count]` and seeds each
function from its name, so one function runs alone exactly as it did in the batch.

### What a blob is

The bytes of each `.pdata` range of the function (the entry and its chained or re-rooted pieces), copied
unchanged, with every field that names something outside its own piece rewritten as a symbolic fixup
(`.long sym+off - . - 4 - trail`, `.rva sym+off`, `.quad sym+off`). capstone finds them by decoding the
reachable code (and the gaps that decode cleanly):

| fixup | where | written as |
|---|---|---|
| `call`, `jmp`, `jcc` | rel32 branch leaving the piece | `.long target - . - 4` |
| `rip_data`, `rip_code` | RIP-relative operand leaving the piece (data, `lea` of a function) | `.long sym+off - . - 4 - trail` (trail = bytes of the instruction after the field) |
| `__imp_<name>` | `call [rip+IAT]`, `mov rax,[rip+IAT]` | the import's `__imp_` symbol (the same name the C side links) |
| `imgrel` | `[base + index*scale + disp32]` where the base holds `__ImageBase` (`lea r8, __ImageBase`): switch tables, global arrays | `.rva sym+off` |
| `jump_table` | the dword entries of a switch table (inside the function's range or in `.rdata`) | `.rva label+off` per entry |
| `abs64` | a base-relocated 64-bit constant (`mov rax, imm64`, pointer tables inside code) | `.quad sym+off` (the linker emits the base relocation) |
| `unwind`, `eh_table` | handler RVAs, scope tables, FuncInfo/unwind-map/try-map/handler-map/IP-to-state tables | `.rva` |

A short branch (`jmp rel8`) that leaves its piece keeps its distance only if the target stays next to it:
the two pieces form a group, emitted back to back with the original padding, and the target's function
becomes a blob too (`why: dep:short-branch`). A call into the middle of another function, a funclet named by
an EH table and helper code no function list covers are pulled in the same way (`dep:...`). A function
whose code cannot be kept valid (a short branch to non-adjacent code, an unknown language handler)
stays C and is listed in `stayed_c`.

### Unwind data

The unwind data is copied byte for byte, not re-encoded. For each blob piece with a `.pdata` entry,
`bytes.S` has `{begin, end, unwind}` as three `.rva` fields and the original `UNWIND_INFO` in `.xdata`:
header and codes unchanged; a chain parent as three `.rva` fields (begin, end, parent unwind); a language
handler as `.rva handler` followed by its data, relocated by kind: `__C_specific_handler` scope tables
(`.rva` for begin, end, handler or filter, jump target), `__CxxFrameHandler3` FuncInfo
(unwind map actions, try map, handler map with type descriptors and catch funclets, IP-to-state map),
`__GSHandlerCheck`, `_SEH` and `_EH` variants (the cookie word is copied raw). The handler identity comes
from the name store, an import thunk (`jmp [__imp___C_specific_handler]`) or the calls its body makes;
a handler that cannot be identified stops the function (it stays C). `lld-link` sorts the merged `.pdata`.

### Exception-handling policies (`--bytes-eh`)

`emit` measures the unwind data of every function whenever a `--bytes*` option is given:

```
exception handling (N functions, B code bytes):
    with a language handler H: C++ ... (try/catch, unwind actions only, other), SEH ... (__except, __finally only, other), unidentified U; /GS cookie check only G
    --bytes-eh none: 0 functions, 0 B;  catch: ... ;  all: ...
```
`catch` takes functions with a C++ try block or an SEH `__except` (their handler bodies are code the C output
drops); `all` takes every function with a C++ or SEH language handler (cleanup-only unwind actions, `__finally`);
a function whose only handler is a `/GS` cookie check is never selected for that reason. The C output loses
unwinding actions altogether, so a function that must run destructors while an exception passes through it
is in the `all` set.

### `bytes.json` (schema 1)

```
{ "schema": 1, "module", "image_base", "target", "eh_policy", "assemble",
  "blobs": [ { "rva", "va", "symbol", "size", "why": ["omitted", "equiv:call-count", "user", "eh:catch",
                "eh:handler", "ledger:status=compile-fails", "all", "dep:short-branch:0x18..." ],
               "eh": "none|cxx|cxx-cleanup|cxx-catch|seh|seh-except|seh-finally|gs|unknown[,...]",
               "fixups": { "call": n, "rip_data": n, ... },
               "pieces": [ { "rva", "size", "symbol", "pdata": bool, "unwind": "0x.." | null, "raw_gaps": n } ],
               "errors": [...] (only when the blob was dropped at write) } ],
  "data_pieces": [ { "rva", "size", "kind": "unwind|funcinfo|unwindmap|trymap|handlers|ip2state|jumptable",
                     "section", "fixups": n } ],
  "stayed_c": [ { "rva", "reason" } ], "unresolved": [ "..." ],
  "totals": { "blobs", "code_pieces", "code_bytes", "data_pieces", "data_bytes", "fixups": { kind: n } } }
```
`why` records every source that picked the function; `omitted` = a function `emit` leaves out; `dep:` = another
blob needs it.

### Checking a hybrid: `reverseme bytesverify`

`reverseme bytesverify <dir> <original.dll> <linked.dll> <link.map> [--map pieces.tsv]` (native; it replaces
`reverseme bytesverify`, which needed Python with pefile and capstone) compares, for every code piece,
the linked image with the original after zeroing the fixed fields, then follows each fixed field in the linked
image to the symbol the expression names (the `lld-link /MAP` address) and to the original target (an import
slot must hold the same import), recursing into unwind data, tables and sibling pieces, checks the linked
`.pdata` entry (extent, sorted) and that every absolute pointer has a base relocation. `tests/emit_bytes.sh`
runs it, then a mingw host under Wine (`tests/emit_bytes_host.c`) that loads the rebuilt and the original
DLL, calls the same exports in both, unwinds every `.pdata` function from the same synthetic context in both and
raises exceptions inside blob frames.

### `equiv.jsonl` rows (tools/emit/equiv.py `--out`; stable schema)

`--bytes-from-equiv` (and `reverseme db <module> --import-equiv`) read one JSON object per line:

| key | type | meaning |
|---|---|---|
| `rva` | number (decimal) or string (`"0x..."`) | the function |
| `cls` | string | the first difference over all seeds: `eq`; soft classes `~ret-unused`, `~ret-undef`, `~ret-upper-undef`; `ret`, `ret-upper`, `xmm0`, `call-count`, `call-target`, `call-arg-<reg>[-upper]`, `mem`, `fault-rebuilt`, `noreturn`; the check did not run: `nocompile`, `noload`, `nounit`; `uncheckable` (every seed faulted or timed out on both sides) |
| `seeds` | number | seeds compared |
| `classes`, `skips` | object | class (or skip reason) -> seeds |
| `unresolved` | array | callees the harness could not map |
| `detail`, `example` | string, object | `nocompile`/`noload`: the first error line; with `--verbose`: the first differing seed (`seed`, `cls`, `detail`, `rax`, `calls`, `fault`) |

Verdicts (`--bytes-class` accepts them and the raw `cls` values; the SQL `equiv.verdict` column is the same
mapping except that `fault*` is `differs` there): `eq` -> `equivalent`; `~...` -> `equivalent-soft`;
`uncheckable` -> `uncheckable`; `nocompile`/`noload`/`nounit` -> `not-run`; `fault-rebuilt` -> `fault`;
anything else -> `differs`. Default selection: `differs,fault`. `--bytes-ledger` files need a column
`rva` and any of `status`, `equivalent`, `verdict`, `equiv_class`, `cls`; a row is picked when one of them
matches a class (a `ledger_v.status` such as `compile-fails` or `not-emitted` included; default
`differs,fault,compile-fails`).

### Measurements (haloreach.dll, 33,550 functions, 9,439,542 code bytes; 2026-10-14, branch `bytes`)

`--bytes-eh` census (every function's unwind data parsed; no handler is unidentified):

| | functions |
|---|---:|
| with a C++ or SEH language handler | 1,437 |
| ... C++ (`__CxxFrameHandler3`): try/catch 183, unwind-map actions only 1,162, neither 81 | 1,426 |
| ... SEH (`__C_specific_handler`): `__except` 7, `__finally`/fault only 4 | 11 |
| `/GS` cookie check as the only handler | 3,492 |
| call `_CxxThrowException` (SQL: `import_refs` -> the thunk 0x78933C; `xrefs` to it) | 73 (70 with try blocks) |

Fallback size of each policy as `emit` writes it (the closure included: EH cleanup funclets that have their own
`.pdata`, a name the C side uses for the middle of a function; a `none` run lets the 190 `catch` functions' C
references stay, which is why its mid-target count is higher):

| `--bytes-eh` | blobs | code bytes | data pieces | of which the 35 omitted functions |
|---|---:|---:|---:|---|
| `none` (`--bytes none`: what emit omits and what the tree needs) | 85 (35 omitted, 17 reached by name in the middle of a function from C, 33 EH funclets of those) | 5,960 | 136 (3,164 B) | 1,143 B |
| `catch` | 230 (190 catch, 35 omitted, 4 EH funclets, 1 mid-target) | 23,080 | 545 (12,712 B) | 1,143 B |
| `all` | 1,890 (1,437 handler, 417 EH funclets, 35 omitted, 1 mid-target) | 407,113 | 4,486 (118,140 B) | 1,143 B |
| `--bytes all` (everything) | 33,553 | 9,439,583 | 16,772 | |

haloreach.dll, `--bytes all`, assembled (3 s), linked with `lld-link /force:unresolved` against `globals.S` (only
import libraries missing) and checked with `bytesverify --skip-imports`: 33,518 of 33,519 functions are blobs
(0x57C315 is 9 bytes of data the function list calls a function), 248,473 fixed fields (2,907 import slots,
29,026 `.pdata` entries, sorted), 54,796 pieces: all identical outside their fixed fields, every field pointing to
the original's target. reach_tag_test.exe, `--bytes all` (102,251 functions, 21,605,183 code bytes, 169 MB of
`bytes.S`, assembled in 10 s, linked in 12 s): see "reach_tag_test.exe" below.

`--bytes all` on haloreach.dll: `bytes.S` is 62 MB and assembles in 3 s (clang 22); 114,676 call, 4,204 jmp, 2,621
jcc, 88,724 RIP-relative data, 2,531 RIP-relative code, 4,779 image-relative (switch tables, global arrays through
`__ImageBase`) and 6,012 jump table entries are fixed; 16,772 data pieces (427 KB: 13,695 unwind infos, 1,299 FuncInfo,
the unwind/try/handler/IP-to-state tables). The dependency closure pulled in 3 more functions (helpers without
`.pdata`).

vcruntime140.dll (293 functions), `--bytes all`, linked with lld-link against the kernel32/ntdll/ucrt import
libraries: `reverseme bytesverify` finds all 295 blobs (2,261 fixed fields, 113 imports) identical outside
their fixed fields, every field pointing to the original's target, the `.pdata` sorted; under Wine
`tests/emit_bytes_host.c` loads the rebuilt DLL next to the original (DllMain runs), compares 32,501 call results
of memcpy/memmove/memset/memcmp/memchr/strchr/strrchr/strstr/wcschr/wcsstr, unwinds 1,206 pcs of every
`.pdata` function from the same synthetic context in both images (Rip, Rsp, saved registers, establisher frame,
handler: 0 differences), and raises exceptions inside blob frames (an access violation in `__RTCastToVoid`'s
`__try` whose scope table dispatches to its `__except`, which throws a C++ exception; `_CxxThrowException`;
`__RTtypeid`; faults in leaf and non-leaf functions): same exception sequence, same frames in the original and the
rebuilt image.

### reach_tag_test.exe, `--bytes all` (102,251 functions, 21,605,183 code bytes)

`decompile-all --sample 400` first (emit needs one decompiled function), then `emit --bytes all` (1,119 s on a loaded
machine: capstone over all functions, 1.0 M fixups): 102,210 blobs, 21,603,935 B in `bytes.S` (169 MB; clang assembles it in
10 s, `lld-link /force:unresolved` against `globals.S` links it in 10 s); fixups call 453,117, jmp 21,820, jcc 22,587, RIP
data 321,160, RIP code 4,794, image-relative 4,037, jump-table entries 17,543; 122,967 data pieces (2.36 MB); 40 delay-load
stubs as `jmp [__imp_X]` and 8 `__tailMerge` helpers left to the linker. EH census: 4,671 functions with a language handler
(C++ 4,654: try/catch 727, unwind actions only 3,562; SEH 17: `__except` 15, `__finally` 2), 11,950 with only a `/GS` check;
`catch` = 742 functions / 102,231 B, `all` = 4,671 functions / 2,327,926 B. `bytesverify --skip-imports` on the linked
image: 268,867 pieces, 1,025,825 fixed fields (5,340 import slots), 109,689 `.pdata` entries, sorted; identical outside the
fixed fields everywhere; 10 targets disagreed: 8 were EH helper code entered from a handler table that no function list or
`.pdata` range covers (now blobs of their own), 2 were calls to a function followed by a switch table in `.text` whose bytes
flow ran into (the function stays absent: "data decoded as code").

## What is left
- Every haloreach.dll function compiles straight from dc (branch `dcfix2`); the fix passes stay as a safety net.
- Semantics: the casts make the text compile; they do not make it right where dc's types are wrong
  (issues 2, 3). The relink (`.reloc`, linking the tree into a DLL) is done: "2026-10-14 (branch `relocs`)" below.
- Function prototypes for imports are K&R (`__int64 Name();`), except libm, which has real float
  signatures in the prelude.
- Grouping: 20,680 haloreach.dll functions still sit in address buckets; more `builddiff` matches (and
  the halo3/halo4 corpora) are the way to more file evidence.
- Types DB: `--types` is in (above); struct-typed globals and frame variables (`(t_x *)v40`) are next.

## 2026-10-14 (branch `bytes`): original bytes in the emit

* **`emit --bytes*`** (src/emit/EmitBytes*.cpp; "Original bytes" above). What is left: no MASM variant (rel32 fields
  against external symbols cannot be spelled in ml64); `[base + disp32]` operands count as image-relative only when the
  base register was last loaded with `lea reg, __ImageBase` in address order (a base kept elsewhere is missed), and
  switch tables are cut where their entries stop pointing into the function; a `__CxxFrameHandler4` (compressed
  FuncInfo), an exception specification list or an unidentified handler leaves the function C; a short branch to code that
  cannot sit next to it makes the function stay C; data pointers into the middle of a function that stays C carry the
  original's offset. **The C half is the weak side**: of ten string functions the equivalence harness called `eq` (16 seeds),
  the decompiled C of memchr, strchr and wcschr passes 32,501 calls against the original in the Wine host, memcmp, memset and
  memcpy do not (memcmp returns the wrong sign, memset and the AVX memcpy fault): the host is the check the harness lacks.
  Hybrids whose CRT start-up code was C did not load in my attempts (crashes in DllMain, a wild jump); with the CRT as bytes
  they do.
* Hybrid haloreach.dll (fresh decompile, `emit --link --bytes-eh all`, then `make && make dll`): 1,855 blobs / 405,437 B
  (1,437 handler functions, 417 EH funclets, 1 helper); the 33 calls the link recipe used to trap (EH funclets, mid-function
  names) drop to 1 trap stub (the wild constant 0x27FFFFFFF, not code); the DLL links; `bytesverify` (1,855 blobs, 22,869
  fixed fields, 163 imports, 1,477 `.pdata` entries) and relocverify.py (73,967 pointer sites match, 3,095 pointer-free
  objects equal) pass statically. Not run: loading haloreach.dll (this task allows only the small sample DLLs in a host).
  initcmp.py on vcruntime140.dll (loadhost --dump): all-bytes and mix both reproduce 11 of 13 objects the start-up changed
  (1 address-valued, 1 the stack cookie), 28 of 29 untouched equal.
* Selection from verdicts: `--bytes-from-equiv` on the 4-seed rows of tools/emit/equiv.py over vcruntime140.dll (293
  functions: 174 `eq`, 9 soft, 69 `uncheckable`, 41 differ, 2 `nocompile`) puts 113 functions into bytes; with
  `--bytes-eh catch` and the four C functions that call undefined helpers (`c_unlinkable`) 125.

* **Library primitives** (haloreach.dll, `emit --link`): 49 functions / 27,529 B by default, no store name matches (the
  store has no CRT names): 29 `rep-string` (6,559 B), 16 AVX copy loops (20,296 B), 4 start-up functions (674 B: the entry
  0x7888C4 and `__security_init_cookie` among them). With the 35 omitted functions and their closure, `emit --link` alone
  keeps 102 functions / 31,849 B as bytes. On vcruntime140.dll the policy keeps 20 of 293 (4,809 B): memchr, memcmp,
  memcpy/memmove, memset, strchr/strrchr/strstr, wcschr/wcsrchr/wcsstr, `__report_gsfailure`, the start-up functions and two rep loops.
* **Native differential test** (tests/emit_bytes_fn.c + tools/emit/fnlist.py + fndiff.py, both DLLs mapped in a Wine host,
  identical random arguments and buffers): vcruntime140.dll, 27 pure C functions, 10,008 calls: 2 differ (the two
  `__intrinsic_setjmp*`, which save the caller's registers); `FindPESection` (0xFEC0) agrees in 140 trials of which 20 carry a PE
  header at the pointer argument (the difference seen with the first host is gone with the current dc text). haloreach.dll, results
  and root causes: DECOMPILER.md "Fixed: what real native execution finds" (2026-10-20): 4,532 leaf functions 22 wrong -> 2 (the original
  reads an uninitialised stack slot), 2,193 functions with callees 84 -> 65. Before this test the same host found memcmp, memset
  and the AVX memcpy wrong (first run, pre-policy), which the Unicorn harness had called `eq`; the policy keeps those as bytes. The
  pure-C vcruntime140.dll does not even compile without the policy (`call to undeclared function 'memcpy'`: dc prints the idiom as
  a call).
* **Hybrid haloreach.dll under Wine** (own host, tools/emit/loadhost.c, fresh decompile; control = bare load of the
  original; success = LoadLibrary with DllMain and static initialisers, exports resolve, FreeLibrary; then initcmp.py, 2026-10-20 on
  the `nativediff` build, one Wine run per configuration):

  | configuration | bytes | loads | changed by the original start-up | same | address-valued | other |
  |---|---|---|---:|---:|---:|---:|
  | pure C (`--no-bytes-primitives`) | 0 | yes | 1,132 | 660 | 423 | 49 |
  | `emit --link` (primitives) | 103 / 31,851 B | yes | 1,132 | 660 | 423 | 49 |
  | `--bytes-eh catch` | 247 / 48,610 B | yes | 1,131 | 659 | 423 | 49 |
  | `--bytes-from-equiv` on the 4,000-row sample (differs, fault, uncheckable, not-run) | 441 / 240,809 B | yes | 1,109 | 637 | 423 | 49 |
  | `--bytes-eh all` | 1,903 / 432,429 B | yes | 1,103 | 637 | 418 | 48 |

  (The columns count what `initcmp` can compare; the "other" column includes values that depend on the run, and the
  address-valued rule no longer needs a heap above 4 GB, which Wine does not always give: the same pure-C build counted 24 "other" with the old rule and
  54 with the old tree's run under the new one.) Every configuration is at least as good as pure C on the objects both
  can name; "changed" shrinks as bytes grow because an object that only blob code references has no symbol in a hybrid and `initcmp` leaves it out
  (`--status FILE` lists the verdict per object; of the 53 objects pure C compared and `all` does not, none differs). The earlier
  "`--bytes-eh all` leaves more (75 against 24)" was real, and it was one bug: **the CFG dispatch stub**. `call [__guard_dispatch_icall_fptr]`
  in a blob jumps to a function that is only `jmp rax`; dc lifted it as a call through rax at entry, printed
  `((void (*)(void))0)()`, and clang (undefined behaviour) made it an empty function, so every indirect call through the stub
  silently did nothing: the pointer cells and `-1` fills those calls would have written were missing. With
  `-fno-delete-null-pointer-checks` the same text calls address 0 and the load fails (`rip=0`). A function that is only `jmp reg` is now a primitive
  (`primitive:indirect-jump`), i.e. bytes with `--link` or any `--bytes*`. Statically `bytesverify` passes on all of them (23,147 fixed fields in the
  `all` hybrid) and its completeness check (an independent decode of every piece must find no RIP-relative field or rel32
  branch leaving the piece without a fixup) found a capstone bug: a 66-prefixed word operation (`and word ptr [rip+x], 0`)
  reports `disp_size` 2, so such fields were left raw; fixed in the scanner.

## 2026-10-14 (branch `fb5`): rebuild feedback round 5

* **TLS, typed and untyped** (`src/emit/EmitMsvc.cpp`, `MsvcTls`). `--types` text reads the block as
  `*(t_tls **)(__readgsqword(0x58) + (unsigned __int64)dword_180C17B18 * 8)`; the old matcher only knew the
  untyped `*(T *)(*(_QWORD *)(...) + N)`. Now a pre-pass votes for `(type, index cell)` over all function
  texts (the type must be a `types.h` struct), that pair becomes the "rule" (a user `set-tls-block` rule wins,
  `--tls-index-global <rva|va>` forces the cell), and `*(t_tls **)(gs + idx * 8)` becomes `(&rm_tls_C17B18)`
  with `extern __declspec(thread) t_tls rm_tls_C17B18;`; raw offsets from the same cell then use the struct
  too (`(*(T *)((char *)&rm_tls_C17B18 + N))`), so one object has one variable. The index may be a global
  by any name carrying its VA (`dword_`, `g_`) or a local assigned once from it (`v2 = dword_180C17B18;`).
  haloreach.dll, 2026-10-14: `--types` 7,271 functions rewritten, 7,902 reads (of 7,525 functions that print
  `__readgsqword(0x58)`; the rest index through an unrelated local or keep the base in a local); untyped
  2,986 functions, 3,223 reads (main prints the same: the untyped matcher is unchanged, most texts are typed `t_tls` reads).
* **msvc tree, cl 14.29, 0 errors** with and without `--types`, C++ and C11 (the 23 files of the rebuild
  workspace's cl 19.44 run reproduce with 14.29 as 22 files): `a->f = "literal"` and `a->f = b->g` between
  pointer members (struct member types are read from `types.h`) go through `__RM_PTR`; `(v4 = f())` inside a
  condition or an argument gets the cast of the pointer variable; a call's arguments no longer make its
  result a pointer (`__RM_PTR(float)` was a C2440 `type cast`); a non-void function ending in
  `__debugbreak();` / `terminate();` / `_CxxThrowException(..);` ends in `__assume(0);` (C4716); a function
  indented deeper than 50 levels has its plain `if (c) { }` from level 30 on turned into `if (!(c)) goto
  rm_end_N; ... rm_end_N: ;` (C1061: cl allows 128 nested blocks and `if` + `{` are two; 0x18057C4B0 was 85 deep).
* **Annotations.** Each msvc function with a probe / `/EHa` frame / `/GS` cookie is preceded by `/* RM:probe N */`
  + `RM_PROBE(N)`, `/* RM:eha */` + `RM_EHA`, `/* RM:gs cookie check */` + `RM_GS(cookie, check)`; the macros are
  empty in `rm_prelude_msvc.h` and can be defined with `__pragma`. cl has no pragma that lowers the probe
  threshold (`/Gs0` is the option, already per file in the Makefile). The clang tree is unchanged
  (byte-identical to main apart from `manifest.jsonl`: `diff -r` of the whole haloreach.dll tree, plain and `--types`).
* **Deliberate prototype changes** in the manifest: `ret_void` (+ `ret_void_reason`: `unread_by_callers`, or
  `no_result_written` when the function leaves nothing in rax/xmm0), `ret_narrowed` `"int"` (+ `_from`, `_reason`
  `eax_only_callers`: dc/RetUse.h found every caller reads eax at most), `params_narrowed` (`body_reads_low_bits`).
  haloreach.dll: 6,603 void (3,448 `unread_by_callers`), 882 narrowed, 14,686 functions with a narrowed parameter.
* `emit` without `--types` after `decompile-all --types` keeps the folder's `types.h` (it used to overwrite it
  with the user-types-only header, and `externs.h` stopped on `unknown type name 't_..._a1'`), the error now
  says so, and `meta.json` records `"types":"inferred"` (`"inferred-nouser"`, `"user"`, `"none"`) so that a plain
  `emit` of a typed folder loads the type DB itself (a 112-function sample: 68/112 compile before fixes without
  the DB, 112/112 with it).
* `--no-user-types` also works together with `--types` (the user store was attached after the type DB was loaded).

## 2026-10-14 (branch `relocs`): linking the tree into a DLL (`make dll`)

The emitted tree links into a DLL whose data is the image's, with every pointer in it (vtables, function-pointer tables,
pointers between objects) pointing at the rebuilt symbols, and that loads under Wine/Proton. The external rebuild
workspace's private scripts (objpatch.py, passthru.py, argfix.py) did this by hand; `emit` now writes the recipe itself.

```
reverseme decompile-all haloreach.dll --out D --jobs 16 --types
reverseme emit haloreach.dll --out D --types --link          # --link: the C text fixes below; the recipe is written without it
make -C D -j16                                               # every src/*.c into obj/ (clang -O2)
make -C D dll MSVC_LIB=$HOME/tools/msvc/14.29/lib/x64        # D/rebuilt/haloreach.dll   (lld-link + llvm-dlltool; MSVC_LIB holds delayimp.lib)
reverseme relocverify <haloreach.dll> D D/rebuilt/haloreach.dll D/rebuilt/haloreach.map   # static check, /lldmap output
wine tools/emit/loadhost.exe ... --dump x.dump; reverseme initcmp <haloreach.dll> D D/rebuilt/haloreach.map orig.dump rebuilt.dump   # runtime state (was initcmp.py)
```
Without `--link` the `src/*.c`, `externs.h` and `prelude.h` are byte-identical to 0.2.7 (diff -r of the whole haloreach.dll
tree, `--types`); `globals.c` changes by design; `manifest.jsonl` is the same; the Makefile gains the `dll` target; new files:
`globals.S`, `holes.txt`, `link.rsp`, `exports.def`, `imports/*.def`, `rm_support.S`, `rm_support.c`. `WriteFile` leaves a file
alone when the text is unchanged, so re-running emit does not make `make` rebuild the tree.

### Relocation symbolisation (`src/emit/Syms.h`, `PeInfo.h`, `EmitData.cpp`)

`PeInfo.h` reads the `.reloc` directory (`IMAGE_REL_BASED_DIR64`/`HIGHLOW`), the imports (also by ordinal), the delay imports, the
exports with ordinals, entry point, subsystem, stack sizes, DllCharacteristics and the byte ranges the linker rebuilds. `Syms.h`
turns a pointer value into symbol + addend: a function start (`sub_X` or the provider's name), the inside of a function
(only within its `.pdata` extent; the offset is the original's, the rebuilt code differs), a data object start or interior, an IAT /
delay-IAT slot (`__imp_<name>`), an address in a data section outside every object (a local label in globals.S), or unresolved.
haloreach.dll: 73,995 DIR64 relocations (0 HIGHLOW; 163 ABSOLUTE padding entries), **none in `.text`** (the code is rip-relative;
`mov rax, imm64` of an address does not occur), 73,967 in data, 28 in the delay IAT (its initial values are the per-import stubs;
the linker's own delay IAT replaces them):

| target | count |
|---|---:|
| function start | 31,430 |
| function interior | 0 |
| data object start | 1,169 |
| data object interior | 41,367 |
| address in a gap between objects (anchor) | 1 |
| IAT slot | 0 |
| unresolved | 0 |

Data pointers into the middle of the big `bytes` objects are the common case (vtables and tables are one object each, the
objects are tiled up to the next one). `globals.c` has 10,601 symbolic initialisers (`(_QWORD)(&sub_X)`, a scalar or an array
element of 8-byte type, clang and cl: 10,600/10,601 `ADDR64` records in the .obj, no dynamic initialisation); the `bytes` objects
with pointers keep raw VAs there. Both compile: clang, cl 14.29 C++ (`/TP`) and C11.

### Data layout (`globals.S`)

Every non-code section except `.pdata .xdata .reloc .rsrc .edata .idata .didat` is written as one block under its name and
attributes (`.section .rdata,"dr"`, `.data` `"dw"` with its `.bss` tail as `.section .bss,"bw"`, `_RDATA`, a `.CRT` section of a test
module; the CRT's `.CRT$XC*` tables are already merged into `.rdata` in the image, in order, and stay so): the image's bytes, a
global label at each of the 13,224 data objects (the name externs.h declares), `.quad symbol+addend` at each relocated pointer,
`_tls_used` / `_load_config_used` labels where the directories point (the linker builds the TLS and load-config directories from
those symbols; haloreach.dll's TLS callbacks and index pointers relocate with the rest). **Every offset is the image's**: the
ranges the linker writes itself (IAT 0xC68 bytes, import / delay-import / export tables and names, debug directory: 15,718 bytes)
are zeros of the same length (`holes.txt` lists them), so code that indexes across objects keeps working and a verifier can use
`rva - section start` as the offset. Objects in the PE header (e_lfanew, `MZ`, ...) read a copy of the original's header bytes;
`__ImageBase` itself is the linker's (`/alternatename`). The 70 MB `.bss` is a real `.bss` (not file bytes).

### Link recipe

`link.rsp` (one option or input per line, lld-link and link.exe): `/DLL /MACHINE:X64 /SUBSYSTEM:WINDOWS,6.00
/ENTRY:sub_1807888C4 /DEF:exports.def /BASE:0x180000000 /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /NODEFAULTLIB /GUARD:NO
/OPT:NOREF /OPT:NOICF /FILEALIGN:512 /STACK:1048576,4096 /Brepro`, `/DELAYLOAD:` for the 6 delay-loaded DLLs (DINPUT8, bink2w64,
MSACM32, XAudio2_9Redist, D3DCOMPILER_47, dxgi), 32 `/alternatename`s, the objects, `obj/imports/*.lib` and `delayimp.lib`.
`exports.def` has the 3 exports with their ordinals (`CreateDataAccess @1`, `CreateGameEngine @2`, `SetLibrarySettings @3`).
`imports/<dll>.def` (25 DLLs, 19 + 6 delay) become import libraries with `llvm-dlltool` (clang tree) or `lib.exe` (msvc tree),
so no SDK import library is needed and ordinals (WS2_32's 28 by-ordinal imports, XAudio2_9Redist's 4) and mangled C++ names
(`?_Xlength_error@std@@YAXPEBD@Z`, which dc spells `_Xlength_error_std_YAXPEBD_Z`: `/alternatename:__imp_<spelled>=__imp_<real>`) work.
The code calls imports through their IAT (`__declspec(dllimport)` declarations, `call [__imp_X]`); the delay-load stubs
(`lea rax,[slot]; jmp __tailMerge`) are not called by the C: the code calls through the delay IAT slot, so the 28 objects that
sit on delay-IAT slots are `/alternatename:unk_180C17480=__imp_BinkDoFrame` etc. (the thunk lld generates points there first).
`rm_support.S` / `.c` hold what the objects need and the tree does not define: `__chkstk` (the original's is the CRT's non-C
function), `_fltused`, `__floattisf` / `__fixunssfti` (dc prints `(float)__int128`; MSVC's compiler-rt has empty objects for them),
`__guard_dispatch_icall_fptr` (delayimp.lib is built with CFG), and **33 trap stubs** (`int3`) for the code addresses the C calls
that are no function of the tree: calls into the middle of a function (EH funclet entries like 0x1807949A2..0x180794FCC from the
tiny funclet thunks at 0x18091C5C9..) and one wild constant (`sub_27FFFFFFF`). They exist so the link succeeds; nothing calls them
in a normal run. The Makefile's `dll` target for the msvc tree uses `link.exe` (`MSVC_LINK`, `MSVC_LIBTOOL`, `CLANG` for globals.S);
`reverseme msvcbuild <tree> <work> --link` does the same after its compile rounds (formerly `reverseme msvcbuild --link`).

### What stopped the first loads, and what fixed each (`--link`)

Wine's `LoadLibrary` of the first link failed with 998 (a crash in DllMain). `tools/emit/loadhost.c` installs a vectored exception
handler, so the crash prints registers and image offsets; `lld-link /lldmap` names the function; gdb on wine (`catch exec`, `hbreak`)
single-stepped the first one.

1. **`(char)_xgetbv_hi(0) << 0x20 | (char)_xgetbv_lo(0)`** in `__isa_available_init` (3 functions): dc prints the 64-bit
   `xgetbv` value as a `char` shifted by 32, which is a poison shift on `int`; clang dropped everything after `xgetbv`, so the
   function fell through its `push rbx` frame and returned to garbage. `--link` rewrites the expression to unsigned 64-bit. (Root
   cause is dc's printer; the only 3 shift-count-overflow sites of the 33,515 functions, found with `-Wshift-count-overflow`.)
2. **16-byte globals not 16-aligned in the image** (61 of the 936 `_OWORD` objects, e.g. 0x180973528): the declaration `_OWORD`
   promises 16-byte alignment, clang loaded one with `movaps` (the original used `movups`), and the unchanged layout puts it at
   8 mod 16. `--link` declares these `_UOWORD` (the prelude's `aligned(1)` typedef). The data is not moved.
3. **Import thunks lose their arguments.** A function that is only `jmp [IAT slot]` and whose import dc has no prototype for is printed
   `return imp();`; clang is then free to clobber rcx..r9 before the tail call. `_initialize_onexit_table(table)` was called with
   garbage, which crashed in `DLL_PROCESS_DETACH` (FreeLibrary / process exit, not in attach). 5 thunks (`__std_type_info_destroy_list`,
   `_seh_filter_dll`, `_initialize_narrow_environment`, `_initialize_onexit_table`, `BCryptGenRandom`) are now old-style
   definitions `f(a1, a2, a3, a4) __int64 a1, a2, a3, a4; { return imp(a1, a2, a3, a4); }` (a `(void)` thunk stays as it is).
   Callers already pass their arguments (the call sites print them), and the declaration stays `()`.

4. **A bare `-1` passed to an import** (found by the runtime comparison below, not a load blocker): `CreateIoCompletionPort(-1, 0, 0, 1)`
   passes an `int` to the unprototyped call, so rcx is 0xFFFFFFFF, not INVALID_HANDLE_VALUE, and the port is NULL
   (`qword_180B87F00` was 0 where the original has the handle). `--link` writes a negative literal argument of an import call
   as `-1LL` (32 call sites, `WaitForSingleObject(h, -1)` and others; the same to a 32-bit parameter).

Link-level causes, fixed in the recipe: undefined `__chkstk`, `_fltused`, `__floattisf`, `__fixunssfti`,
`__guard_dispatch_icall_fptr`, three PE-header objects (`word_180000000` = `__ImageBase`, `unk_180000002` and `dword_18000003C` read
the header copy), 33 calls into the middle of functions (trap stubs).

### Results (haloreach.dll 0.2.7 + branch `relocs`, 2026-10-14, the existing prefix `reverseme-instr/wineprefix`)

| | original | rebuilt (`make dll`, clang -O2, lld-link) |
|---|---|---|
| `LoadLibraryA` (DllMain attach, static initialisers) | ok, base 0x6FFFF5F70000 | ok, base 0x6FFFF5D00000 |
| exports (GetProcAddress, not called) | 3, +0x10558 / +0x10468 / +0x103F4 | 3, +0x1A2F0 / +0x19F10 / +0x19E90 (inside the image) |
| `FreeLibrary` (DllMain detach) | ok | ok |
| `WINEDEBUG=err+all,warn+module,+loaddll` | no `err:` lines; `warn:module:find_builtin_dll` only (the file is native) | the same |
| SizeOfImage | 0x4EDA000 | 0x514F000 |
| .text / .rdata / .data (vsize) | 0x91CD0C / 0x1DB214 / 0x4359AB0 | 0xB115A0 / 0x26CC1C / 0x4359C2C |
| .pdata | 0x550E0 | 0x44C28 (regenerated by clang) |
| sections | .text .rdata .data .pdata _RDATA .rsrc .reloc | .text .rdata .data .pdata _RDATA .reloc (no .rsrc) |
| DllCharacteristics | 0x160 | 0x160 |

The text is 1.5x the original (clang -O2 against /O1 /Os MSVC), `.rdata` 0x91 KB bigger (clang's own constants and jump tables
after the image's). `reverseme relocverify` (no execution): **73,967 / 73,967 data pointer sites** of the original resolve, in the
rebuilt DLL, to the same symbol + offset (function by name, data by the section block / object); 28 sites in the delay IAT are
the linker's; **2,892 pointer-free objects (1,414,144 bytes) are byte-equal** after the relink; sections compared.

### Runtime state after DllMain (`tools/emit/loadhost.c --dump`, `reverseme initcmp`)

`LoadLibrary` succeeding says the static initialisers did not crash, not that they did the same. The host dumps the writable
sections right after attach; `initcmp` compares original and rebuilt per data object (externs.h names, lld map for the
rebuilt address), for objects with no relocated pointer and no linker table. haloreach.dll: 9,102 objects compared; **1,132 are
changed by the original's start-up and 1,108 of those match** in the rebuilt DLL (658 byte for byte, 450 apart from cells that hold a
module / heap / stack address, which differ by construction); the other 24 are run-dependent (stack cookie, time, thread ids) or
real: five floats at 0x1829F2B08.. are NaN in the rebuilt DLL: the function at 0x180005878 declares `int v42;` and assigns it
`logf(2.0f)` (dc types a float call result as `int`: 64 such assignments in 49 functions), so `/ v42` divides by 0. That is a
decompiler typing bug (src/dc), listed, not fixed here. Of the 7,970 objects the original's start-up leaves alone, 7,969 are equal.

### Tests

`tests/rebuild_link.sh` (skips cleanly without the wine prefix or a tool): builds `tests/rebuild_target/rt.c` (no CRT: a function table,
a vtable, string pointers, `.CRT$XC*` static initialisers between their markers, a `.bss` global, an import, an ordinal export), then
decompile-all, `emit --link`, `make`, `make dll`, relocverify, and loads original and rebuilt in `tools/emit/loadhost.c` under wine;
`rt_selftest()` must return 0x1F in both. `tests/emit_msvc.sh` checks the recipe files, `link.rsp`, the `dll` target and
that `globals.S` assembles.

### Open

* The rebuilt `.text` is clang's, not MSVC's: `rt_selftest`-style checks pass, the engine itself was not run (the load test stops
  at DllMain and the export addresses).
* dc's C has no exception handlers, so a C++ exception thrown through rebuilt code terminates; the C++ EH / RTTI tables in the data
  (ThrowInfo, RTTICompleteObjectLocator, FuncInfo) hold 32-bit RVAs of the original image (no base relocation), which a relink does
  not move: they are copied as they are and wrong after the link.
* `.rsrc` (0x50C bytes, version info), the original `.pdata`/unwind data and the Authenticode signature are not carried.
* `/GUARD:NO`: the original has no CFG either (DllCharacteristics 0x160).
* The msvc tree (`--target msvc --link`, `reverseme msvcbuild <tree> <work> --link --file-flags`, cl 14.29 C++ under wine, plain
  fn/): all files compile, 53 trap stubs (the 33 above and the 20 functions MSVC cannot compile), and link.exe then stops on 209
  undefined `rm_tls_*` thread-local variables: the msvc target only *declares* them (`extern __declspec(thread)`, a compile-time
  rewrite of the engine's own TLS block), nothing defines them. The same route links and loads a module without TLS (the
  `rt.dll` fixture: `rt_selftest` 0x1F after cl + link.exe + lib.exe). It also gets the `xgetbv` and import-literal fixes but not
  the thunk / `_UOWORD` ones (they need old-style definitions, which C++ does not have); the clang tree is what was loaded.
* Calls into the middle of functions (33 trap stubs) are trapped, not carried: the `bytes` fallback (original code bytes) is the real
  fix.
