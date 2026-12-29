# Xbox 360 (PowerPC) modules

ReverseMe reads Xbox 360 (Xenon) executables: the big-endian PowerPC code of a title, unpacked from its XEX2
container into a plain PE32 image (machine `0x01F2`, headers little-endian, code and data big-endian, base
usually `0x82000000`). Everything on this page works on that PE; unpacking the XEX is a separate step.
The x64 verbs are untouched: a module is routed to the PowerPC stack only when its PE machine type says so.

## What works

| Verb | On a PowerPC module |
|---|---|
| `sections`, `addr` | as for x64 |
| `funcs <m> [pattern]` | every function: `.pdata` entries, import thunks, `bl` / tail-`b` targets, pointer-table entries, leaf functions found by sweeping the gaps; the column at the end says how each was found |
| `func <m> <fn>` | pseudo-C (the dc decompiler with a PowerPC front end; see "Decompiler" below) |
| `func <m> <fn> --asm` (also `--raw`, `--from`, `--to`, `--around`, `--bytes`) | annotated disassembly |
| `ppc dis <m> <addr> [count]` | disassemble exactly `count` words from an address, ignoring function boundaries |
| `ppc decode <hexword>...` | decode words typed on the command line (`--addr`, `--raw`, `--verbose`) |
| `callers`, `callees`, `calltree`, `callpath`, `xref`, `entry`, `digest`, `explain` | call graph and references; `bl` and tail `b` are calls, address formation (`lis` + `addi` / `ori`) and loads / stores through a formed address are references |
| `strings`, `findstr` | ASCII and UTF-16BE strings, with the instructions that form their address |
| `readstatic` | bytes with big-endian floats and pointer annotation |
| `imports` | the XEX import thunks (`Ordinal_N`); names come from an imported linker map or the annotation store |
| `vtable`, `classes` | runs of function pointers in data; constructors that store the table address at offset 0 name the class; MSVC RTTI is read when present |
| `ppc info`, `ppc bench`, `ppc oracle`, `ppc lift` | module summary, ground-truth bench, Capstone cross-check, decompiler coverage |

Names resolve through the usual provider (annotation store, project, imported map), so `tag --name`
and `names import` apply to PowerPC modules exactly as to x64 ones.

## Disassembly syntax

Standard PowerPC assembler with the extended mnemonics: `li`, `lis`, `mr`, `not`, `nop`, `blr`, `bctr`, `bctrl`,
`mflr` / `mtlr` / `mtctr`, `slwi` / `srwi` / `clrlwi` / `rotlwi` (and the `d` forms), `cmpwi` / `cmplw` / `cmpdi`
(the `crN` operand is omitted for `cr0`), `beq cr6, label`, `bne`, `bdnz`, `beqlr`, `bnectr`, `crclr`, `crset`,
`lwsync`, `trap`. `--raw` shows the operands as encoded. Branch targets are labels (`loc_<VA>`) inside the
function and function names outside it. Comments after `;` give the address a `lis` + `addi` pair forms (with the
string, function or section it points into) and the cases of a jump table. The VMX128 vector extension
(`vaddfp128`, `lvx128`, `vperm128`, `vrlimi128`, `vpkd3d128` ...) is decoded with its 7-bit register numbers.

## Function discovery

`.pdata` holds the packed 8-byte entries of the Xbox 360 linker (begin, prolog length, function length in words,
32-bit flag, exception flag) - only functions with a frame. A typical title has as many again without one
(getters, thunks, tail-call stubs), so discovery adds: import thunks; `bl` targets; extra entry points inside
a `.pdata` function (the `__savegprlr_N` chains); `b` targets that start a function; 32-bit pointers in data
that point at code; and a sweep of the uncovered bytes that ends a function at its `blr` / `bctr` / tail `b` once no
forward branch or jump-table entry reaches past it, skipping jump tables that sit inline after a `bctr`. Exception
handling records (`.pdata` entries with the exception flag keep `{handler, data}` in the two words before the
function) name the unwind and catch funclets, which are marked and not reported as functions.

## Checking it

```
reverseme ppc bench title.pe --map title.map      # discovery precision / recall against an MSVC linker map,
                                                  # decoder coverage, call-graph sanity
reverseme ppc oracle title.pe --fuzz 1000000      # every executable word vs Capstone's PowerPC decoder
reverseme ppc lift title.pe --sample 500          # decompile a sample, list the instructions not yet modelled
reverseme ppc semtest title.pe                    # every instruction encoding of the image, lifted and run against Unicorn
```

`ppc semtest` needs libunicorn (`REVERSEME_UNICORN=/path/libunicorn.so.2`, the system library, or a `pip install unicorn` venv under
`tools/.uvenv`). Unicorn's PowerPC core cannot run 64-bit-only instructions, floating point or VMX in this setup, so those are listed as
"core fault" and left unchecked; the integer, compare, carry, rotate and load / store families are compared bit for bit (registers, CR,
LR, CTR, XER.CA and memory). `tools/ppc/roundtrip.py <reverseme> <module>` additionally assembles the disassembly with `llvm-mc` and
checks that the original word comes back.

`ppc oracle`'s Capstone cross-check needs a `reverseme` built against a Capstone with PowerPC enabled, which the release build is
not (the vendored one is x86 only): `RM_CAPSTONE_DIR=<dir with include/ + libcapstone.a, PPC arch on> RM_BUILD_DIR=<out> bash build.sh`.
Without it, `oracle` errors clearly instead of silently reporting 0 words for both passes.

The map only needs to list function symbols (`f` in the `Lib:Object` column). Its functions are the truth the bench
scores against; private functions without a symbol count as false positives, so precision is a lower bound.

## Decompiler

`func` on a PowerPC module runs the dc pipeline with a PowerPC front end: the lifter turns each function into
dc's IR (registers `r0`..`r31`, `f0`..`f31`, one location per condition-register bit, `lr`, `ctr`, `xer.ca`;
frame offsets from the entry `r1`), and SSA, optimisation, structuring and the C printer are shared with x64.
Integer code, loads and stores, comparisons and branches, calls, `bctr` switches and the rotate / mask family are
modelled; floating point, VMX128 and a few system instructions print as `__asm { ... }` for now (never dropped
silently). Calling convention: arguments in `r3`..`r10` and `f1`..`f13`, result in `r3` / `f1`, volatile
registers undefined across calls.

## Limits

- The XEX container is not read here; give the unpacked PE.
- Libraries of the imports are not in the PE: thunks are named by ordinal until a map or the store supplies names.
- Jump tables are recognised in the `lis` / `addi` + `slwi` + `lwzx` + `mtctr` + `bctr` form MSVC emits.
- Live debugging of an Xbox 360 target is out of scope.
