# Library signatures (`sigs`)

ReverseMe can name statically linked library functions (CRT, STL) the way IDA's FLIRT
does: by matching their bytes against signatures generated from the libraries
themselves. Code: `src/LibSig.h/.cpp` (format, COFF reader, matcher), `src/SigsVerb.h`
(the verb). Tools: `tools/sigs_gen.sh`, `tools/sigs_eval.py`, `tools/ida_libfuncs.py`.

```
reverseme sigs stats                                            sets found, with counts
reverseme sigs make --lib <set> <x.lib|y.obj>... [--toolset T] [--to F]
reverseme sigs make <module> --from-names --lib <set> [--by WHO[,WHO]] [--rvas F] [--to F]
reverseme sigs <module> match [--lib a,b*] [--list] [--ambiguous] [--json] [--min-concrete N]
reverseme sigs <module> match ... --apply [--dry-run]           writes by=sig:<set>
reverseme sigs <module> clear [--dry-run]                       deletes every by=sig:* record
```
`--to` names the output file (`--out` is the global stdout redirect). Without it, `make`
writes `<repo>/sigs/<set>.sig`. Sets are read, in this order, from `$REVERSEME_SIGDIR`
(`:`-separated), `<dir of the executable>/sigs/` (release archives), `$REVERSEME_ROOT/sigs/`,
the repo's `sigs/` (next to `build/`, or beside the store) and `.reverseme/sigs/`; a set
found twice is read from the first. `--lib` selects by file stem, `x*` by prefix.

## 1. What a signature is

One text line per function (`F  name  length  pattern  refs`):

* **pattern**: the function's bytes, `..` for every relocated byte. From a `.lib` the
  relocated bytes are exactly the COFF relocation fields (REL32/REL32_1..5, ADDR64,
  ADDR32NB, SECREL, ...). From a named PE (`--from-names`) they are found by decoding:
  rel32 branch targets outside the function, RIP-relative displacements, DIR64
  base-relocation fields, and 32-bit displacements that are image RVAs (MSVC switch tables).
* **refs**: per relocated field, what it points at, when that can be checked in the target:
  * `import` — `__imp_X`: the target's IAT slot must import `X`;
  * `data` — a read-only constant (string literal, `__real@...`, a jump-free `.rdata`
    COMDAT; up to 24 bytes, stopping before any relocation inside it): the bytes must be equal;
  * `func` — a code symbol: the callee in the target must match that symbol's own signature
    (only when the set has one; ICF-folded callees still pass because the bytes are equal).
* Functions are split at function symbols (type 0x20; externals for assembler objects),
  trailing `int3` padding is dropped, functions under 6 bytes are not kept, and an identical
  (name, bytes) pair is stored once. `/GL` objects (LTCG IL) carry no machine code and are
  counted, not used. Short import records, bigobj and machine-0 objects are handled.

## 2. Matching rules (precision first)

For each function of the module's index:

1. candidates = signatures whose leading concrete bytes (up to 8) hash to the function's;
2. the masked bytes must be equal **and the function must end there**: the next byte is
   `int3` padding or another function's start (a short signature cannot name the prefix
   of a longer function);
3. an `import` or `data` reference that disagrees rejects the candidate (a different
   function); a `func` reference that disagrees is soft (that callee may differ between
   toolset versions while the caller did not);
4. if different names remain: keep those with the fewest soft disagreements, then the most
   confirmed references; if several names still fit, the function is **left unnamed**;
5. strength: concrete bytes + 8 per confirmed reference must reach `--min-concrete`
   (default 16), so `jmp [__imp_X]` wrappers and `lea rax,[g]; ret` getters stay unnamed;
6. a name that lands on more than one function is dropped everywhere (a library function
   is linked once; a repeat means a generic body).

`--apply` writes `by=sig:<set>`, `confidence=med`, the decorated name in the note and the
evidence (`library signature msvc14.29-libcmt: 133-byte signature (127 concrete), 1
reference(s) confirmed`). It **never** writes over a function that already has a
non-signature name (project, store, export). Signature names are the weakest real names:
`names import` and `registrations --apply` replace them without `--force`.
`REVERSEME_SIG_DEBUG=<rva hex>` prints every candidate and why it passed or failed.

## 3. Sets in the repo

| set | from | sigs | committed |
|---|---|---|---|
| msvc14.29-msvcrt | `msvcrt.lib` static objects (vcstartup: `__scrt_*`, `_Init_thread_*`, GS, `_DllMainCRTStartup`) | 901 | yes |
| msvc14.29-msvcprt | `msvcprt.lib` static part (`__std_fs_*`, `_Fs_file`) | 91 | yes |
| msvc14.29-libvcruntime | `libvcruntime.lib` (EH, `memcpy`/`memset`, `__std_exception_*`) | 526 | yes |
| msvc14.16-msvcrt | 14.16 (VS 2017 15.9) `msvcrt.lib` static objects | 327 | yes |
| msvc14.16-msvcprt | 14.16 `msvcprt.lib` static part | 106 | yes |
| msvc14.16-libvcruntime | 14.16 `libvcruntime.lib` | 492 | yes |
| reach-crt | reach_tag_test.exe, `--from-names` (below) | 162 | yes |
| msvc14.29-libcmt | `libcmt.lib`: the same 1,200 objects as msvcrt (for /MT binaries) | 901 | no (gitignored) |
| msvc14.29-libcpmt | `libcpmt.lib` (/MT STL) | 4,015 | no |
| msvc14.16-libcmt | 14.16 `libcmt.lib` (the same objects as msvcrt) | 327 | no |
| msvc14.16-libcpmt | 14.16 `libcpmt.lib` | 3,709 | no |
| sdk-libucrt | Windows SDK `libucrt.lib` (/MT UCRT) | 5,734 | no |

`bash tools/sigs_gen.sh [msvc-lib-dir] [ucrt-lib-dir] [tag]` regenerates them (a few seconds).
The 14.16 sets: `bash tools/sigs_gen.sh ~/tools/msvc/14.16/lib/x64 ~/tools/msvc/sdk/Lib/ucrt/x64 14.16`
(toolset installed by `tools/msvc/get_toolset.sh`, docs/BYTECMP.md "MSVC 14.16").
Committed sets are 1.7 MB; all sets are 8 MB. Matching all 12,330 signatures over
haloreach.dll's 33,568 functions takes 1.1 s.

**reach-crt** (names moved between builds). reach_tag_test.exe and haloreach.dll link the
same CRT build (Rich header: their CRT objects are compiler build 26706 = the VS 15.9 /
14.16 libraries). Recipe, on a COPY of the store (`REVERSEME_ANNOT_DIR`):
```
~/.cache/reverseme/idavenv/bin/python tools/ida_libfuncs.py <copy of reach_tag_test.exe.i64> ida.json
python3 tools/sigs_eval.py m.json ida.json --emit-credible cred.json      # 152 credible IDA FLIRT names
reverseme names reach_tag_test.exe import --from file cred.json --by ida-flirt --funcs-only
reverseme sigs reach_tag_test.exe match --lib 'msvc14.29-*' --apply
reverseme sigs make reach_tag_test.exe --from-names --by 'sig:*' --rvas cred.json --lib reach-crt
```
Names come from the store's **winning** record, so an IDA FLIRT name that the project
already contradicts is not carried. That matters: two "credible" IDA names are wrong,
`+0xCB56D0 UnDecorator::getZName` (its assert reads `simulation_player_update_apply_swap`)
and `+0x13D9480 write_double_translated_ansi_nolock` (`sector_optimization_compress_list`).

## 4. Results (2026-10-09)

**reach_tag_test.exe vs IDA 9.3 FLIRT** (`tools/sigs_eval.py`). IDA marks 1,885 functions
FUNC_LIB, but most are one name repeated on dozens of small game functions
(`?raw_length@charNode@@UEBAHXZ_84`, 263 `unknown_libname_N`); the reference keeps the 152
whose name occurs once and whose size is at least 16 bytes ("credible").

| sets | named | agree with IDA | other | recall (credible) |
|---|---|---|---|---|
| msvc14.29 (all) | 65 | 55 | 10, **all 10 hand-checked correct** | 54 / 152 (35.5%) |
| msvc14.41 | 38 | 33 | 5 | 32 / 152 (21.1%) |
| msvc14.44 | 30 | 23 | 7 | 22 / 152 (14.5%) |
| 14.29 + 14.41 + 14.44 | 64 | 53 | 11 | 52 / 152 |

The 10 "other": IDA has no function or no name there (`__std_fs_close_handle`,
`_Query_perf_counter`, `__std_reverse_trivially_swappable_1/2`, two EH funclets, ...), and
`+0xE97294`, which IDA calls `fegetround_1` and we `__scrt_file_policy::set_fmode` (it calls
`_get_startup_file_mode` and tail-jumps to `_set_fmode`; IDA is wrong). Precision 65/65.
Against the project names already in the store, all 28 overlapping functions agree.

**Version skew** is the recall limit: the targets' CRT is 14.16, the oldest libraries on
this machine are 14.29 (also 14.41, 14.44; the 14.50/14.51 x64 lib dirs are incomplete).
Recall falls with distance (54 → 32 → 22) and the union is *worse* than 14.29 alone (52):
more versions mean more same-bytes/different-name collisions, which are left unnamed.
Byte diffs show real code changes, e.g. `__scrt_uninitialize_crt` passes a second argument
in 14.16. The other misses are STL template instantiations compiled into game objects
(`basic_string<wchar_t>::_Take_contents`), which /GL compiles differently from any library.

**haloreach.dll**: 49 functions named (msvc14.29 sets 28, reach-crt 21). 32 of them already
had a project name: 31 identical, 1 alias (`_DllMainCRTStartup` = proj `entry`). **17 are
new**: `__scrt_initialize_onexit_tables`, `__scrt_initialize_thread_safe_statics`,
`__scrt_uninitialize_thread_safe_statics`, `std::allocator<wchar_t>::deallocate` (`+0x10C9C`,
the `2*n >= 0x1000` big-block check), `__GSHandlerCheck_SEH`/`_EH`,
`std::bad_alloc::bad_alloc`, `std::bad_array_new_length::bad_array_new_length`,
`std::exception::what`, `__static_scalar_sin`, `__common_spow_cout_rare`,
`std::basic_stringbuf<char>::~basic_stringbuf` and 5 EH funclets (`$filt$0`, `fin$0`, `catch$1`).
In the emitted source that moves named definitions from 3,351 to 3,368 of 33,568 (10.0%).

**The 14.16 sets (2026-10-14).** The targets' CRT is 14.16 (above), and the toolset is installed now
(docs/BYTECMP.md, "MSVC 14.16"): `msvc14.16-msvcrt` 327 sigs, `-msvcprt` 106, `-libvcruntime` 492
committed; `-libcmt` 327 and `-libcpmt` 3,709 gitignored. Fewer sigs than 14.29's 901 / 91 / 526 (14.16's msvcrt.lib has 466 functions,
108 of them too short to sign), but they are the right bytes.

| haloreach.dll, `sigs ... match --list` | named | notes |
|---|---:|---|
| `msvc14.29-*` + reach-crt (0.2.7 default) | 51 | msvcrt 28, reach-crt 21, msvcprt 1, libvcruntime 1 |
| `msvc14.16-{msvcrt,msvcprt,libvcruntime}` | **65** | msvcrt 62, libvcruntime 2, msvcprt 1 |
| 14.16 three + reach-crt | 64 | reach-crt names 3 of them (msvcrt 58, libvcruntime 2, msvcprt 1) |
| 14.16 + 14.29 + reach-crt, every set in `sigs/` | 63 | libcmt/libcpmt add same-bytes collisions |

Against the 51: 47 kept (45 same name), **18 new** (12 on functions that had no name at all, 6 on functions
with a project name), 4 lost (all reach-crt names, e.g. `std::allocator<wchar_t>::deallocate`).
All 18 were checked: `dllmain_crt_process_attach`/`_detach` (decompiled body is the CRT source: lock,
`__scrt_initialize_crt`, `_initterm_e`, `dword = 2`), `fin$0` of `_detach`, the libm family
(`__sse2_sin2` 1,216 bytes with `__vdecl_sin2` a 16-byte jump to it, `__libm_sse2_sincos_`,
`__sse2_sinf4`/`cosf4` 2,240 bytes, `__sse2_powf4`, `__vdecl_sinf4`, `__libm_sse2_sincosf_`/`sincosf4_`:
SSE2 bodies of 1.2-2.2 KB with 1.0-1.9 KB of concrete bytes), and 6 that agree with the project name
(`__scrt_is_nonwritable_in_current_image`, `dllmain_dispatch`, `std::exception::exception`,
`filt$0` of `__ArrayUnwind`, `eh vector ctor/dtor iterator` = `eh_vector_constructor/destructor_iterator`).
No wrong name. Of the 38 hits on functions with a project name: 31 identical, 7 spelling variants of the
same name (`entry` = `_DllMainCRTStartup`, `operator_new`, ...), none contradicting. Two sets differ on the
same function: `+0x9480` (it calls `atexit(dtor)`) is `dynamic initializer for 'std::_Fac_tidy_reg'` in
14.16, `dynamic atexit destructor for ...` in 14.29's msvcprt, which the store holds: **14.29 had it wrong,
14.16 is right**; `+0x86C2D0` is `_alloca_probe` or `__chkstk` (aliases, same bytes).

**reach_tag_test.exe** (14.16 CRT), scored with
`tools/sigs_eval.py` against the 152 credible IDA FLIRT names (`~/.cache/reverseme/libsig/rtt_funcs.json`):

| sets | named | agree with IDA | other | recall |
|---|---:|---:|---|---:|
| `msvc14.29-*` (no reach-crt) | 58 | 48 | 10 | 48 / 152 (31.6 %) |
| `msvc14.16-{msvcrt,msvcprt,libvcruntime}` | **120** | 104 | 16 | **99 / 152 (65.1 %)** |
| 14.16 + 14.29 | 131 | 110 | 21 | 105 / 152 (69.1 %) |

The 16 "other" of the 14.16 run: 8 where IDA has no function, 5 where IDA has no name (`__std_fs_*`,
`__std_reverse_trivially_swappable_*`, EH funclets), and 3 where IDA has another library name: `__chkstk`
vs `_alloca_probe` (aliases), `__scrt_file_policy::set_fmode` vs `fegetround_1` (ours is right, above),
`__sse2_sin2` (1,216 bytes) vs IDA's `__vdecl_sin2_0` (that is the 16-byte thunk: IDA is wrong). No
wrong name, so the 14.16 sets can be loaded next to the 14.29 ones; the union recovers 6 more IDA names
but is not needed.

The big library blocks of haloreach.dll stay unnamed: OpenSSL (~3.2k functions, 14.31, C),
FMOD (~2.2k) and Havok (~3.1k). No libraries or names for them exist on this machine;
reach_tag_test.exe links the same OpenSSL objects but has no names for them either.

**Whole-store transfer (experiment, not committed).** `sigs make reach_tag_test.exe
--from-names --lib reach-all` (all 6,627 named functions, game code included) matched 157
haloreach.dll functions: 57 equal to the existing project name, 3 different, 97 new. Game
code is mostly recompiled between the tool and release builds, so `builddiff --port`
remains the tool for game names; byte-exact signatures are the high-precision subset.
