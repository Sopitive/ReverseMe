# Comparing a rebuild with the original bytes (`reverseme bytecmp`)

How close does the C that `emit` writes come to the original machine code once it is compiled again?
`reverseme bytecmp` answers that per function: it compares each compiled function with the bytes of the
original binary and writes one row per function, which `reverseme db --import-bytecmp` loads into
SQL (table `bytecmp`, joined into `ledger_v`).

Two compilers separate "different compiler" from "different code". The original vendor's compiler
(MSVC, with the toolset and flags the binary was built with) mostly leaves the *source* gap; clang
adds the *codegen* gap on top. Use MSVC when you have it.

## 1. Run it

`reverseme rebuild` runs all of this and the behaviour check in one go (`reverseme docs rebuild`). By hand:

```
reverseme decompile-all mylib.dll --out D --jobs 8
reverseme emit mylib.dll --out D --target msvc [--flags-map regions.csv]
make -C D -j16 MSVC_CL=<cl or a wrapper>            # objects in D/obj/src/*.obj   (see "emit", MSVC target)
reverseme bytecmp mylib.dll D D/obj/src [--rows D/obj/rows.json]
reverseme db mylib.dll --import-bytecmp D/obj/rows.json
```

* `<emit dir>` is the emit tree: its `src/*.c` name every function through the `/* 0x18... */` comment
  above it.
* `<obj dir>` holds COFF objects, `.obj` or `.o`, with **one section per function**: MSVC `cl /c /Gy`
  (the msvc tree's Makefile uses it) or clang `-c -O2 -ffunction-sections -fms-extensions
  -fno-asynchronous-unwind-tables --target=x86_64-pc-windows-msvc` on each `src/*.c`.
* `<module>` is the original binary, named as every verb names it (`reverseme help modules`); the
  function extents come from its own analysis.
* `rows.json` is written next to `<obj dir>` (in `D/obj` above), or where `--rows` says.
* Needs nothing beyond the binary (capstone is built in; the older `tools/emit/bytecmp.py`, which needed
  Python with capstone and pefile, stays in the tree for reference). Use the same compiler flags for the whole run;
  the manifest's `opt` / `probe` / `eha` and a regions file (`reverseme docs emit`) tell you which
  functions need other flags (`/Ot`, `/Gs0`, `/EHa`).

`reverseme msvcbuild` is a variant of the `make` step for an msvc tree: it compiles every file, drops
the functions MSVC rejects and repeats until everything builds
(`reverseme msvcbuild D W --flags "/O1 /Gy /Oi /fp:fast /GF /GS" [--lang c] [--link]`; objects in `W/obj`;
`--cl` or `RM_MSVC_CL` names the `cl` or wrapper to run). Each file's `FILE_FLAGS` from the tree's Makefile
are added by default (`--no-file-flags` leaves them out). It replaces `tools/msvc/build.py`.

### Which toolset

`reverseme msvcbuild` runs `cl` through a wrapper: `~/tools/msvc/cl.sh` if it exists, else the
repo's `tools/msvc/cl_wine.sh` (MSVC under wine; `RM_MSVC_DIR` is the folder with the toolsets,
default `~/tools/msvc`, laid out `<ver>/{bin/x64,include,lib/x64}` plus `sdk/{Include,Lib}`).
`RM_MSVC_VER` (or `msvcbuild --msvc-ver`) picks the toolset folder, 14.29 by default. The closer the
toolset is to the one that built the binary (`resources <module> rich` lists its build number),
the more functions match: build 27050 is MSVC 14.16 (VS 2017 15.9, `cl` 19.16). Get it with
`tools/msvc/get_toolset.sh <msvc-wine checkout> ~/tools/msvc/14.16` (mstorsjo/msvc-wine downloads
the packages from Microsoft's Visual Studio 2017 channel and checks their hashes; read the
licence it asks you to accept). Notes for 14.16: it compiles the msvc tree as **C++ only**
(its C mode has no C11 or `_Generic`), so a region marked `c` in the flags map is built as C++
(`msvcbuild --lang cpp`); and a whole-program `/GL` + `/LTCG` link of the tree takes about a minute (14.29: far longer).

## 2. What it prints, and the rows

```
functions compared: N
byte-identical: N                              the function's bytes equal the original's
byte-identical outside relocation fields: N    equal once the 4-byte fields a relocation patches are zeroed
total code bytes: stock S, rebuilt R (R/S x)
size ratio rebuilt/stock: median, p10, p90
instruction-sequence similarity: mean, median  difflib ratio over the mnemonic sequences
  sim 1.0 .. 0.0-0.5: counts per bucket
insn-weighted similarity
  stock 0-20 / 20-60 / 60-200 / 200+ insns: functions and median similarity
```

`rows.json` is a JSON array of objects: `va`, `name`, `orig` (stock size), `new` (rebuilt size),
`exact`, `exact_reloc`, `sim` (0..1), `ni_orig`, `ni_new` (instruction counts). In SQL:

```
reverseme sql mylib.dll "SELECT count(*), sum(exact), sum(exact_reloc), avg(sim) FROM bytecmp"
reverseme sql mylib.dll "SELECT status, count(*) FROM ledger_v GROUP BY status"
```

## 3. Reading the numbers

* "Identical outside relocation fields" is the practical match: an object file leaves call and data
  targets to the linker.
* The mnemonic similarity ignores operands. A similarity of 1.0 that is not byte-identical differs in
  registers, immediates or encodings.
* Stubs (a rebuilt function below ~0.3x the stock instruction count) are inlined or folded code, or a
  decompiler gap; list them with `SELECT ... FROM bytecmp WHERE new_size * 1.0 / orig_size < 0.3`.
  `reverseme inlines <m> <function>` shows which small functions the stock code pasted into a given function.
* Whole-tree flags are a blunt instrument. Per-function facts in `manifest.jsonl` (stack probe,
  `callee_regs`, tail jump, region flags) say which functions a different flag or convention can fix:
  for example, rebuild the functions with `probe > 0` and a frame under 4 KB with `/Gs0`.
* A compiler other than the one that built the binary will not reproduce its choices; compare
  like with like (same toolset, flags, language).

## 4. Checking behaviour instead of bytes

Equal bytes are the strictest test. If the compiler or flags differ, compare behaviour instead: run
the original and the rebuilt function on the same inputs (an emulator) and compare results. Use the
manifest to interpret differences: `ret_void` / `ret_narrowed` / `params_narrowed` mark a prototype
that was changed on purpose (`reverseme docs emit`, "manifest.jsonl"), and `callee_regs` marks a
function that depends on registers an ordinary C call does not preserve.
