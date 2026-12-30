# Whole-binary decompile to C that compiles: `decompile-all`, `emit`

`decompile-all` decompiles every function of a module into a folder. `emit` turns that folder
into a C source tree: functions grouped into files, every import, global and prototype declared,
the image's initial data written out, and a per-function manifest of facts the C text cannot say.
To decompile, compile and check a whole binary in one command see `reverseme docs rebuild`.
Two targets: **clang** (the default, checked with `emit --compile`) and **msvc** (a tree plain
`cl /c` compiles, built with the tree's own Makefile).

The output is evidence for a rebuild or a comparison, not finished source. Check what matters with
`func --check`.

```
reverseme decompile-all <module> --out <dir> [--jobs N] [--types] [--no-user-types]
                        [--sample K | --range a-b | --list file] [--resume] [--timeout S] [--no-warm]
reverseme emit <module> --out <dir> [--types] [--no-user-types] [--target clang|msvc]
                        [--flags-map regions.csv] [--tls-index-global <rva|va>]
                        [--compile | --fix] [--jobs N] [--fix-rounds N] [--clang path]
                        [--bytes list|all] [--bytes-from-equiv F] [--bytes-ledger F] [--bytes-class C] [--bytes-eh catch|all|none]
```

`--out` is a directory here (the global `--out <file>` redirect does not apply to these two verbs).
`emit` reads and writes the same folder `decompile-all` filled, in place. Never point it at a folder
you care about.

## Typed output: `--types`, user types, `--no-user-types`

* `decompile-all --types` decompiles with the whole-program type database (`reverseme docs types`):
  struct pointers and `p->field_1CC` instead of `*(_DWORD *)(p + 0x1CC)`. It writes `types.h` into
  the folder; the text names the inferred types (`t_1CA720_a1`) that file declares.
* Types you supplied (`types <module> import|apply|set-*`) are used by default, without `--types`.
  `--no-user-types` turns them off, with or without `--types`.
* `emit` must see the same types as the decompile. `decompile-all` records in `meta.json` whether it used
  the type database; a plain `emit` of such a folder loads the database itself (it says so on stderr) and
  keeps the folder's `types.h`, so `emit --fix` works without repeating `--types` (repeating it is fine).
  A folder made by an older version has no such record: if `externs.h` stops with `unknown type name
  't_..._a1'`, run `emit --types`.

## Files in `<dir>`

| File | Contents |
|---|---|
| `fn/<RVA>.c`, `status.jsonl`, `meta.json` | decompile-all: one dc text per function with auto names (`sub_`, `qword_`, `unk_`), one status line each (`ok`/`fail`/`timeout`/`crash`) |
| `prelude.h` | the Hex-Rays-style vocabulary (`_DWORD`, `__int64`, `__readgsqword`, ...); msvc: intrinsic wrappers and the helpers named below |
| `externs.h` | imports, every data object typed by its accesses, a prototype for every function, undeclared helpers; includes `types.h` when there is one |
| `types.h` | `--types` or user types: struct definitions |
| `globals.c` | a definition with the image's initial bytes for every data object; a relocated pointer in a scalar or array is the address of its target |
| `globals.S`, `holes.txt` | the whole data image: every section in order, a label per data object, symbolic pointers ("Linking the tree") |
| `link.rsp`, `exports.def`, `imports/*.def`, `rm_support.S`, `rm_support.c` | the link recipe; `make dll` runs it |
| `src/<group>.c` | the functions of one recovered source file, in address order, each under a `/* 0xVA [evidence] */` comment |
| `groups.json` | per group: count and evidence (own path strings, call graph, address neighbours, name prefix) |
| `compile.jsonl` | per function: ok, errors, first error, class (`--compile` / `--fix`, clang target) |
| `manifest.jsonl` | per function facts, see below |
| `Makefile` | msvc target: one `cl` command per file with the per-file flags |

## The clang target

`emit --compile` compiles each function on its own with `clang -fsyntax-only --target
x86_64-pc-windows-msvc`, so one error never hides another, and records the result in
`compile.jsonl`. `--fix` then repairs what does not compile (argument casts, vector/scalar
conversions, ...) and retries, up to `--fix-rounds` times. Exit 3 means `externs.h` itself does not
compile (see the typed-output note above).

## The MSVC target

```
reverseme emit <module> --out D --target msvc [--flags-map regions.csv]
make -C D -j16 MSVC_CL=cl                                   # C++ (/TP), MSVC 19.16 and later
make -C D -j16 MSVC_CL=cl MSVC_LANG="/TC /std:c11"          # C11, MSVC 19.28 and later
reverseme msvcbuild D W [--flags "<cl flags>"] [--lang c] [--link]   # drops what MSVC rejects, compiles again
```

The tree compiles as written: no extra flag, header or declaration. It needs **the compiler's own
include path**: `<intrin.h>`, `<stdarg.h>` and `<malloc.h>` come from the toolset's `include` folder
and the CRT headers from the Windows SDK (UCRT). A VS developer prompt sets `INCLUDE`/`LIB`; a wrapper
script (for example one that runs `cl.exe` under wine) must export them. A toolchain folder holding
only `cl.exe` stops at `#include <intrin.h>`.

Makefile variables: `MSVC_CL` (the compiler or a wrapper; not `CL`, which `cl.exe` reads as options),
`MSVC_LANG` (`/TP`), `MSVC_LANG_C` (`/TC /std:c11`, used for files whose region says `c`), `CFLAGS`
(`/O1 /Gy /Oi /fp:fast /GF /GS`), `TLS_FLAGS`, `MSVC_CL_<tag>` (another compiler for the files of a
tagged region). Per-file flags come from the regions file and the manifest.

What the msvc text does differently from the clang text: an `_OWORD` is a 16-byte struct; labels end
in `;`; 64-bit constants get `LL`/`ULL`; `void *` arithmetic becomes `_UNKNOWN *` (a byte);
unprototyped functions are `T f(__RM_ANY)`; names MSVC's headers declare are renamed and linked back;
pointer arguments, assignments and returns get the casts C++ wants; functions MSVC x64 cannot compile
(`__asm`, `__int128`) are left out and listed in `externs.h`; a function whose last statement never
returns (`__debugbreak();`, `terminate();`) ends in `__assume(0);`; a function nested deeper than cl's
128 blocks has its deepest plain `if` blocks flattened to `goto rm_end_N` (same control flow).

### Regions file (`--flags-map`)

`start,end,flags[,lang[,tag]]` per line, RVAs or VAs (hex or decimal), end exclusive, `#` comments and
one header line allowed. The smallest region holding a function wins. `tools/msvc/regions.example.csv`
is a template.

| column | meaning |
|---|---|
| `flags` | what the region adds to the Makefile's base flags (`/Os`, `/Ot`, `/Gs0`, ...); manifest `opt` |
| `lang` | `c` or `c++` (empty = the target's default: C++ for msvc); a `c` file builds with `MSVC_LANG_C` |
| `tag` | free text; manifest `region_tag`; `make MSVC_CL_<tag>=<cl>` picks the compiler for the region |

`lang` and `tag` come from the smallest region that sets them, whatever a smaller region says about
flags. A source file holds one language and one tag: a group whose functions disagree is split.

### Annotations in the msvc sources

Facts about the machine code that the C cannot express are written before each function, as a
comment for scripts and as an empty macro for the build:

```
/* RM:probe 0x1000 */      RM_PROBE(0x1000)           mov eax, 0x1000; call __chkstk; sub rsp, rax
/* RM:eha */               RM_EHA                     prologue stores -2 into a frame slot (/EHa unwind state)
/* RM:gs 0xCOOKIE 0xCHECK */ RM_GS(0xCOOKIE, 0xCHECK)  /GS cookie cell and its check function (VAs)
```

The macros expand to nothing. Define one on the command line to switch it on, with `__pragma`, for
example `cl /D"RM_PROBE(n)=__pragma(check_stack(on))"`. To make cl emit the probe for a small frame
the compiler option is `/Gs0`, which the Makefile already adds per file from the manifest's `probe`
(a pragma cannot lower the threshold). The clang tree is unchanged.

### Thread-local variables

The engine's per-thread block is read as `*(_QWORD *)(__readgsqword(0x58) + (unsigned __int64)idx * 8)`,
where `idx` is a plain global (the thread index; not the PE's own TLS index). With `--target msvc`:

* untyped text: `*(T *)(block + N)` becomes the variable `rm_tls_<cell>_<N>`, declared
  `extern __declspec(thread) T rm_tls_<cell>_<N>;` in `externs.h`;
* typed text (`--types`: `*(t_tls **)(gs + idx * 8)`, `idx` a global or a local assigned once from
  it): the block is the struct variable `extern __declspec(thread) t_tls rm_tls_<cell>;`, the block
  pointer becomes `(&rm_tls_<cell>)` and raw offsets from it `(*(T *)((char *)&rm_tls_<cell> + N))`;
* `types <module> set-tls-block <cell> "struct s_tls *"` does the same with your struct;
* `--tls-index-global <rva|va>` names the index global when no data object carries its name.

The summary line `thread-local variables: N functions rewritten, M reads` counts them. Reads whose
index is in an unrelated local, or whose block base is a local `__readgsqword(0x58)`, stay as written
(they compile). A newer cl (19.2x) adds a thread-guard check per access in C++; `make
TLS_FLAGS=/Zc:tlsGuards-` removes it.

## `manifest.jsonl`

One JSON line per function `emit` knows (emitted, left out, or not a C function), from the machine code
(capstone, recursive descent from the entry). All addresses are `"0x..."` strings.

| field | meaning |
|---|---|
| `rva`, `va`, `name`, `file` | the function, its C name, `src/<group>.c` (null when not emitted) |
| `emitted`, `why` | false and the reason for stubs and, msvc, `__asm` / `__int128` bodies |
| `probe` | N of `mov eax, N; call __chkstk; sub rsp, rax` in the prologue (0 = none). N < 4096 only comes out of a `/Gs0` build |
| `frame` | the fixed frame: `sub rsp, imm` or the probe's N |
| `callee_regs`, `callee_sites` | volatile registers (rcx, rdx, r8-r11, xmm0-5) read after a direct call without being set again, where the callee's code never writes them (an LTCG custom convention); `[call VA, callee VA, "regs"]` per call |
| `opt`, `lang`, `region_tag` | the regions file's flags, the file's language, the region's tag (null = none) |
| `eha` | the prologue stores -2 into a stack slot: the unwind state of a /EHa build |
| `gs`, `gs_cookie`, `gs_check` | /GS: the prologue loads a global, xors it with rsp/rbp and stores it; the cookie cell and the check function |
| `helpers` | direct callees only this function calls: candidates for file-local `static` helpers |
| `tls` | msvc: the `rm_tls_*` variables the text uses |
| `ret_type`, `ret_width` | dc's printed return type and its width in bytes (0 = void, null = a struct) |
| `ret_void`, `ret_void_reason` | the return is `void` (`ret_width` 0). Reason `unread_by_callers`: every caller was followed and none reads rax/xmm0; `no_result_written`: the function leaves nothing in rax/xmm0 |
| `ret_narrowed`, `ret_narrowed_from`, `ret_narrowed_reason` | `"int"` / `"__int64"` / `eax_only_callers`: the machine returns rax but every caller reads eax at most |
| `params_narrowed` | `[{"index","type","width","reason"}]`: parameters printed narrower than 8 bytes (`body_reads_low_bits`: the function reads only that many bytes of the register; an argument is at least an `int`) |
| `tail`, `tail_to` | `"direct"` (a `jmp` to another function, `tail_to` its VA) or `"indirect"` (`jmp [mem]`) |

`ret_void`, `ret_narrowed` and `params_narrowed` mark a prototype that was changed **on purpose**
from the machine-level one. A test that calls the rebuilt function with a full register image can
use them to tell a deliberate change from a regression: set the result aside when `ret_void` is true,
compare only `eax` when `ret_narrowed` is `"int"`, and pass the narrowed parameters at their width.
The analysis (a whole-module "is the result read" scan) treats a function whose address escapes
(exports, data pointers, the entry point) as read. `REVERSEME_EMIT_READABLE=1` keeps every written
return (nothing is void or narrowed).

## Linking the tree into a DLL

`emit` writes a link recipe next to the sources, so the tree builds a DLL with the original's data layout and symbolic pointers
(`reverseme howto link-dll`):

```
reverseme emit <module> --out D --link
make -C D -j16 && make -C D dll          # D/rebuilt/<module>
```

* **Relocations.** Every base-relocated pointer (`.reloc`, 8-byte `DIR64`; `HIGHLOW` handled) is resolved to a symbol and an
  addend: a function, a data object (start or interior), an import slot (`__imp_X`), or a place between objects. `emit` prints
  the counts (`relocations: N (n in code, n in data, n in linker tables, n padding): function, function interior, data object, data
  interior, anchor, import, unresolved`). A pointer that names no symbol is `unresolved` and stays image-relative.
* **`globals.S`.** Each data section is one block with its original name and attributes, a label at every data object (the names
  `externs.h` declares) and `.quad symbol+addend` at each pointer, so a link moves a vtable with its functions. Offsets are the
  image's: the ranges the linker writes itself (IAT, import / delay-import / export tables, debug directory) are zeros of the same
  length (`holes.txt`). `.bss` is a real `.bss`; `_tls_used` and `_load_config_used` are labelled where the directories point.
  `globals.c` (the C view) has symbolic initialisers for scalar and array elements; objects of unknown layout keep raw addresses
  there. clang assembles `globals.S` (also for the msvc tree).
* **`link.rsp`, `exports.def`, `imports/*.def`.** The options (`/DLL /ENTRY:<the entry function> /DEF /BASE /DYNAMICBASE
  /NODEFAULTLIB /OPT:NOREF /OPT:NOICF /DELAYLOAD:...`), the exports with their ordinals, and one import library definition per
  imported DLL (names, ordinals, mangled C++ names; `llvm-dlltool -d x.def` or `lib /def:x.def`). `rm_support.S` / `.c` provide
  `__chkstk`, `_fltused`, 128-bit conversions and a trap for every code address the C calls that is no function of the tree.
* **`--link`** (off by default; without it `src/`, `externs.h` and `prelude.h` are as before): rewrites the kinds of C text that
  compile into a DLL that crashes or misbehaves: a `char` shifted by 32 in dc's `xgetbv` expression, import thunks that must pass
  their argument registers on, 16-byte globals that are not 16-aligned in the image (declared unaligned), and a bare negative
  literal passed to an import (`-1` as `-1LL`, so a handle argument keeps its upper half).
* **Check it.** `reverseme relocverify` compares the rebuilt DLL with the original without running it: every relocated pointer
  must point at the same symbol and offset, pointer-free data must be byte-equal, sections are listed. `tools/emit/loadhost.c` is a
  throwaway host that loads a DLL, resolves its exports (it calls none unless asked) and unloads it; `loadhost.exe --dump` writes
  the writable sections after DllMain and `reverseme initcmp` compares them object by object with the original's, which says
  whether the static initialisers wrote the same values; `tests/rebuild_link.sh` runs the whole chain on a small test module under
  wine.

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
no way to take it, so every `call [__guard_dispatch_icall_fptr]` in a blob would call address 0).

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
`tools/emit/bytesverify.py`, which needed Python with pefile and capstone) compares, for every code piece,
the linked image with the original after zeroing the fixed fields, then follows each fixed field in the linked
image to the symbol the expression names (the `lld-link /MAP` address) and to the original target (an import
slot must hold the same import), recursing into unwind data, tables and sibling pieces, checks the linked
`.pdata` entry (extent, sorted) and that every absolute pointer has a base relocation. `--map` writes the
original and linked address of every piece, for a test host that loads the rebuilt and the original image,
calls the same exports in both, unwinds every `.pdata` function from the same synthetic context in both and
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


## SQL

`reverseme db <module> --import-emit <dir>` loads `manifest.jsonl` and `compile.jsonl` into the table
`emit` and fills `functions.probe`, `frame`, `eha`, `gs`, `callee_regs`, `tail`, `ret_width`, `lang`,
`opt`, `region_tag`, `helpers`, `ret_void`, `ret_narrowed` (`reverseme help sql`).

## Next steps

* Compare the rebuilt objects with the original bytes: `reverseme docs bytecmp`.
* Types and the TLS rule: `reverseme docs types`.
* Step by step: `reverseme howto decompile-all`, `reverseme howto msvc-rebuild`, `reverseme howto link-dll`.

* Step by step: `reverseme howto decompile-all`, `reverseme howto msvc-rebuild`, `reverseme howto emit-bytes`.
