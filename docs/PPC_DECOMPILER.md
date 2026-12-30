# PowerPC (Xbox 360) decompiler: design

Status: phase 1 (foundation + a working prototype front end). Phases 2+ are planned at the end.
User-facing description: `docs/release/PPC.md`. Code: `src/ppc/` (decoder, analysis, CLI) and `src/ppc/lift/` (dc front end).

## 1. Goal and approach

A strong decompiler for Xenon code (Xbox 360 titles: big-endian PowerPC, 64-bit registers with 32-bit pointers,
VMX128 vector unit, MSVC-generated) **by reusing the dc pipeline** (SSA, optimisation, structuring, C printer,
summaries, devirtualisation, type database) instead of building a second one. dc is x64-centric in its *front half*
(lifter, call resolution, signature inference, a handful of cleanups keyed on rcx/rdx/xmm) and generic in its
*back half* (BuildSSA, Optimize, DCE, OutOfSSA, Structure, EmitC). The plan is therefore a new front half:

```
 XEX -> PE (src/xex, other branch)
   |
   v
 ppc::Image  -- big-endian view, .pdata, sections            src/ppc/PpcImage.*
 ppc::Decode -- table-driven Xenon ISA (+AltiVec, VMX128)    src/ppc/Ppc*.{h,cpp}, PpcTable.inc (generated)
 ppc::Analysis -- functions, edges, thunks, EH, jump tables,
                  xrefs, strings, vtables                    src/ppc/PpcDiscover*.cpp, PpcRefs.cpp ...
   |
   v
 ppc::lift::Lifter  -> dc::Function (pre-SSA)                src/ppc/lift/PpcLift*.cpp
 ConvertStackSlots, BuildSSA                                  dc (unchanged)
 ResolvePpcCalls, InferPpcSignature, UndefPpcLiveIns          src/ppc/lift/PpcCalls.cpp, PpcSig.cpp
 Optimize, OutOfSSA, Structure, EmitC                         dc (unchanged)
```

`Decompiler::analyze` dispatches to `AnalyzePpc` when the image is big-endian (`Image::be`); callee summaries,
the summary cache, `func`, `explain`, `decompile-all` and the equivalence gate therefore see PowerPC functions
through the same API as x64 ones.

## 2. Why the IR can carry PowerPC

`Ir.h` was checked against every PowerPC feature; one enum grew, nothing else.

| Need | Representation |
|---|---|
| r0..r31, 64-bit | `Loc{LocKind::PGpr, idx, 8}`. A **distinct kind** from x64's `Reg`: passes that test `kind == Reg && idx == RCX` (Calls, Cleanup, Devirt, Slots, SemInterp) never fire on PowerPC values, so a PowerPC function cannot be misread through x64 rules. |
| f0..f31 | `PFpr`, 8 bytes (double); single-precision results are `FConv` of a size-4 expression |
| v0..v127 | `PVr`, 16 bytes; `Ty::Vec`; operations are `Intrin("__vaddfp", 16, ...)` named after the XDK `<ppcintrinsics.h>` |
| CR0..CR7 | **one location per CR bit** (`PCr`, size 1, idx = 4*crN + lt/gt/eq/so). `cmpw crN` writes four booleans (`Slt`, `Sgt`, `Eq`, 0); `bc` reads one (`LNot` for the "false" sense); `cror`/`crand`/`crxor`/`crnor` are `LOr`/`LAnd`/`Ne`/`LNot(LOr)`; `mcrf` copies four; `mfcr`/`mtcrf` pack/unpack. This reuses the *boolean* part of dc's flag threading and none of the x86-specific `Flags`/`CC` machinery: no new `FK` kinds, no change to Simplify. Dead bits (3 of every 4) disappear in DCE. |
| LR, CTR, XER.CA/OV/SO | `PSpr` (idx 8, 9, 0x100..0x102). `mflr r12; stw r12,-8(r1)` ... `lwz r12,-8(r1); mtlr r12; blr` is dead traffic after SSA + DCE, no special casing. CA is a boolean threaded exactly like a flag: `addc`/`adde`/`addze`/`subfc`/`srawi`/`addic` define it, `adde`/`addze`/`subfe` use it. |
| big-endian memory | no change: `Load`/`Store` are in target byte order; the byte-reversed forms are `Intrin("__lwbrx")` etc. `Image::be` makes the image accessors (`u16/u32/u64`, string probes, constant folding of read-only loads) swap. |
| rotate / mask | `Rol` + `And` with the MASK constant; the common cases are matched to `Shl` / `Shr` / `And` directly (slwi, srwi, clrlwi, sldi, srdi) so output is C, not `rlwinm`. `rlwimi` is `(rot & m) | (ra & ~m)`. |
| extsb/h/w, cntlz, mulhw, divw | `SExt(Low)`, `Intrin("__cntlzw")`, `SMulHi`, `SDiv` (existing ops) |
| 32-bit ops in 64-bit registers | registers are 8 bytes; 32-bit instructions produce `ZExt`/`SExt` of size-4 expressions (`lwz` zero-extends, `lwa`/`extsw` sign-extend, `slw`/`rlwinm` zero-extend). `NarrowVars`/signature inference (PowerPC variants in phase 2) shrink variables that are only ever read as `Low(4)`. |
| frame | r1 is tracked as an offset from its entry value (`StackAddr`): `stwu r1,-N(r1)` moves it, `addi rX,r1,k` and copies of frame addresses are tracked like x64's rbp/rsp aliases, so `ConvertStackSlots` turns non-escaping slots into variables. Callee-save spills (`std r31,-0x10(r1)`) and the LR slot become dead slot variables. |
| calls | `SK::Call` with `candArgs` = r3..r10, f1..f13 (renamed by SSA); `ResolvePpcCalls` picks the real argument count from the callee summary or from which registers the caller set since entry / the previous call, then builds `Call(target, args)` exactly as x64 does. Results: r3 (or f1); every other volatile register (r0, r4-r12, f0, f2-f13, cr0/1/5/6/7, lr, ctr, ca) is assigned `Undef` after the call, which both documents the ABI and lets `Optimize` treat reads as garbage. |
| tail calls | `b` out of the function and `bctr` without a table: `CallInfo::tail` + `TK::Ret`, the same convention x64 uses for `jmp`. A conditional branch out of the function (`beq cr6, other`) becomes a synthetic block holding the tail call. `blr` conditional (`beqlr`) becomes a synthetic return block. |
| switches | `RecoverJumpTable` (analysis layer) finds `lis/addi + slwi 2 + lwzx + mtctr + bctr`, tables inline after the `bctr` (the 360 linker puts them in `.text`) or in `.rdata`; the lifter emits `TK::Switch` with the unscaled index and the default from the bounds-check branch. |
| noreturn | `bl` to a function whose summary is noreturn ends the block `TK::Unreachable` (summary driven, as x64). |
| varargs | the home area (r3..r10 spilled to the caller's frame) is the PowerPC analogue of the Windows x64 shadow space; `va_start` detection is phase 3. |
| unmodelled instruction | `SK::Asm` with the assembler text, and its destination registers assigned `Undef` so nothing stale propagates. Never dropped silently. |

### IR changes made in phase 1
1. `LocKind` gained `PGpr, PFpr, PVr, PCr, PSpr` (and the three name printers learned them).
2. `dc::Image` gained `be` (swapping accessors), `loadPpc()` and `finishPdata()`; `LoadImageCached` falls back to `loadPpc` for a non-x64 PE.
3. `Decompiler::analyze` dispatches big-endian images to `AnalyzePpc`; the printer omits `__fastcall` for them.

Nothing in Simplify, SSA, Opt, OutOfSSA, Struct or the expression printer changed.

### Extensions proposed for later phases (not needed by the prototype)
- A 16-byte vector value already exists (`size 16`, `Ty::Vec`); VMX128 needs only intrinsic *names* and a type-printing rule (`__vector4`); no new `Op`.
- `Op::Bswap` would let loads/stores through `lwbrx`/`stwbrx` fold with `Load`; `Intrin("__lwbrx")` is enough until then.
- A per-function `Abi*` (argument registers, volatile masks, stack-argument base) would replace the PowerPC copies of `ResolveCalls`/`InferSignature` with one parameterised pass; deferred until two ABIs are proven stable (x64 passes stay untouched until then so x64 output is byte-identical by construction).

## 3. Pass-by-pass reuse

| dc stage | PowerPC | Notes |
|---|---|---|
| decode | **new** `ppc::Decode` (table driven) | Capstone is only an oracle: it has no VMX128 and mis-reads 16.5k image words as POWER9 vector ops |
| lift (`Lift.cpp`) | **new** `PpcLift*.cpp` | blocks from the analysis layer's function extent, jump tables, inline-table skipping; per-instruction lifting split by group |
| `ConvertStackSlots` | reused | works on `StackAddr` loads/stores; the x64 "home area" / cookie heuristics are inert for PPC kinds |
| `ThreadFlagBranches` | not needed | PPC has no flag register to thread; CR bits are plain booleans |
| `BuildSSA`, `OutOfSSA` | reused unchanged | generic over `Loc`s |
| `ClassifyCallArgs`, `ResolveCalls` | **PowerPC copy** `ResolvePpcCalls` | r3..r10 / f1..f13, separate int and float counters |
| `Devirtualize` | not yet | needs the PPC vtable store idiom (`lis/addi; stw rX,0(r3)`), already found by the analysis layer (`classes`) |
| `Optimize`, `Simplify`, DCE | reused unchanged | |
| `InferSignature` | **PowerPC copy** `InferPpcSignature` | live-in r3..r10 / f1..f13 read by statements other than a return; return r3 or f1 |
| `UndefGarbageLiveIns`, `UndefCallClobbers` | **PowerPC copy** `UndefPpcLiveIns`; clobbers are explicit `Undef` assignments after each call | |
| `NarrowVars`, `NarrowExtVars`, `InferPointerParams` | phase 2: PowerPC variants (32-bit ints / pointers in 64-bit registers) | the biggest readability item |
| `SwitchFromCompareTrees`, `PrepareCfg`, `Structure`, `RefineAst` | reused | the bounds-check branch before a `bctr` is folded by the existing pattern |
| `EmitC` | reused | `__fastcall` omitted; type names are `__int64`/`_DWORD` style until pointer typing lands |
| summaries, `dcsum` cache, `decompile-all`, `explain`, `devirt`, type DB | reused through `Decompiler` | |

## 4. ABI (Xbox 360 PowerPC, as used)

- Integer / pointer arguments `r3`..`r10`, floating `f1`..`f13` (each class has its own counter), vector `v2`..`v13`; more
  arguments on the stack. A mixed prototype `f(int, double, int)` is `r3, f1, r4`.
- Result `r3` (64-bit register, 32-bit `int` in the low half), `f1`, `v2`.
- Volatile: `r0`, `r3`..`r12`, `f0`..`f13`, `v0`..`v19` (+ `v32`..`v63`, `v64`..`v127` per the XDK), `cr0`, `cr1`, `cr5`..`cr7`,
  `lr`, `ctr`, `xer`. Non-volatile: `r14`..`r31`, `f14`..`f31`, `v20`..`v31`, `cr2`..`cr4`. `r1` stack pointer, `r13` PCR / TLS block.
- Frame: `mflr r12; stw r12,-8(r1); std r31,-0x10(r1); ...; stwu r1,-N(r1)` ... `addi r1,r1,N; lwz r12,-8(r1); mtlr r12;
  ld r31,-0x10(r1); blr`. `.pdata` gives the prolog length in instructions (used by the entry report; not needed by the lifter).
- Register save/restore helpers: `bl __savegprlr_N` / `b __restgprlr_N` (and `__savefpr_N`, `__restfpr_N`, `__savevmx_N`).
  The linker places them as **extra entry points inside one `.pdata` function** (the `DF_ALT` entries of the function list);
  the lifter treats them as calls whose body stores/loads callee-saved registers: phase 2 inlines the helper's stores/loads
  as ordinary frame traffic (dead after SSA), phase 1 prints them as calls.
- Tail calls: `b target` (target outside the function) and `bctr`; noreturn calls (`__assert`-like) end the block.
- Varargs: callee spills r3..r10 into the caller-allocated home area; `va_start` detection analogous to the x64 home-slot rule (phase 3).
- Switches: `cmplwi crN,rX,N; bgt crN,default; lis/addi base; slwi rX,2; lwzx; mtctr; bctr` with 32-bit absolute entries,
  tables inline after the `bctr` or in `.rdata`.
- Exceptions: a `.pdata` entry with the exception flag has `{handler, FuncInfo* | scope table*}` in the two words before the
  function; the unwind / catch / filter funclets they name are separate `.pdata` entries and are not functions (flagged
  `DF_FUNCLET`, owner recorded). The `ip -> state` map (`nIPMap`) of the C++ FuncInfo is the data a later phase uses to
  rebuild try / catch structure.
- `r13` holds the PCR: `lwz rX, 0(r13)` style loads are the TLS access idiom (phase 3).

## 5. Equivalence: what exists and what the full gate needs

The x64 gate (`func --check`, `compare --semantic`) runs the machine bytes under Unicorn and dc's final IR under an interpreter on
seeded inputs and compares outcome, return value, call sequence with arguments, and memory written outside the frame.

**Built in phase 1 (`ppc semtest`, `src/ppc/lift/PpcSemTest.cpp`, `PpcEval.cpp`, `PpcUc.cpp`)**: the same idea one instruction at a
time. Every distinct encoding found in the image (compiler-emitted words, so reserved bits are right; 24 per opcode) is lifted to
pre-SSA IR, evaluated on a random register file / CR / LR / CTR / XER.CA / memory, and the result compared with Unicorn executing the
word. It found and fixed five real lifter bugs on its first runs (update forms read the register they had just rewritten, rotate-insert
with a wrapping mask lost the duplicated upper word, `mullw` truncated the 64-bit product, `adde`/`addze`/`subfe` read the carry they had
just overwritten, `sraw` did not set CA). Current result on the test image: **4279 instances of 75 mnemonics, 0 mismatches**.
`tests/ppc.sh` enforces it.

What Unicorn 2.1.4 allows (all measured, see `PpcUc.h`): `UC_ARCH_PPC` PPC64 needs an explicit CPU model (the default faults on the first
instruction); the 970 models silently drop stores, the **POWER7 model works**; the core starts in 32-bit ("narrow") mode and MSR cannot be set
from outside, so compares, `Rc` forms and carries run at 32-bit width, every 64-bit-only instruction (`rld*`, `ld`/`std`, `sld`/`srd`/`srad`,
`extsw`, `mulld`, `divd`, `cntlzd`), every floating-point instruction (MSR[FP] = 0) and VMX raise an exception, and an exception makes XER
unreadable on that core. The harness therefore (a) feeds sign-extended 32-bit operands in the "clean" trials where 32- and 64-bit semantics
coincide and skips the width-dependent outputs otherwise, (b) reads XER.CA through a guest `mtxer`/`mfxer` pair around the instruction,
(c) probes every opcode on a throw-away core and gives a faulting opcode a fresh core, (d) puts every run on its own code page (Unicorn keeps
translated blocks of rewritten code). Instructions the core cannot run are reported (`--verbose`), never failed: 64-bit data operations,
floating point and VMX128 stay unchecked by this oracle and are covered by review, the `llvm-mc` round trip (below) and, later, the whole-function gate.

**Independent decoder oracles**: `ppc oracle` (every executable word of the image vs Capstone: 0 words Capstone decodes that we do not;
0 name / operand disagreements after normalisation; the only differences are the 16.5k words in which Capstone reads a VMX128 encoding as a
POWER9 vector op) and `tools/ppc/roundtrip.py` (our text assembled by `llvm-mc -triple=powerpc64` must give the original word: 48,592
sampled words, 0 mismatches).

**Still to build (stream H)**: the whole-function gate, shaped like the x64 one: machine side = Unicorn PPC64 (POWER7 model) with seeded
registers (r1 = arena top, magic LR), every byte nobody wrote = image byte or seeded cell, `bl` / `bctrl` never executed (stop at the call,
record target and r3..r10 / f1..f13, resume with a seeded result and garbage in the volatile registers); IR side = `SemInterp.cpp` (it already
interprets every `Op` the lifter emits; only the entry register binding for `PGpr`/`PFpr`/`PCr` and the call-argument binding differ).
Compared per seed: outcome, return value per the signature, call sequence with arguments, bytes written outside the frame. Functions
using 64-bit-only instructions, floating point or VMX are `uncheckable` until a PPC emulator with full 64-bit/FP state is available (a
patched Unicorn MSR, or QEMU user mode).

## 6. Prototype results (phase 1)

Measured on the retail-era 24 MB `.text` test image and its linker map (numbers are regenerated by `ppc bench` and
`ppc lift`; see `tests/ppc.sh` for the thresholds that are enforced):

| What | Result |
|---|---|
| Decoder coverage (24 MB `.text`, 6,092,578 words) | 100% classified: 6,000,498 instructions, 16,387 inline jump-table words (data), 74,857 zero padding, 836 import-thunk words; **0 undecodable words** inside or outside functions |
| Decoder vs Capstone (`ppc oracle`, every executable word) | Capstone decodes 0 words we do not; 0 name / operand disagreements on 5,956,043 common words; 60,842 words only we decode (Xenon VMX128); 16,564 words where Capstone reads a VMX128 encoding as a POWER9 vector op |
| Decoder vs LLVM (`tools/ppc/roundtrip.py`) | 48,592 sampled words: text assembled by `llvm-mc` gives the original word, 0 mismatches (branches, VMX128, `mftb` excluded) |
| Hand-encoded vectors (`tests/ppc.sh`) | 155 words over every instruction format, VMX128 split-register forms included: exact text |
| Function discovery vs the linker map (152,231 function symbols, 372 funclets) | `.pdata` only: precision 99.30%, **recall 53.40%** (70,765 leaf functions have no unwind data). Discovered: **precision 99.84%, recall 99.91%** (151,722 hits, 246 false positives - mostly real unnamed functions, 137 misses - mostly 8-byte `blr` stubs behind a tail branch). By source: pdata 99.91%, import thunks 100%, `bl` targets 99.42%, tail targets 100%, data pointers 100%, gap sweep 99.74% correct. The debug-build image (36 MB, unoptimised): precision 98.70%, recall 99.99% |
| Call graph | 460,551 `bl` sites, **all** land on a function start (2,307 on import thunks); 62,826 tail branches; 1,034,056 references (167k address-formed, 77k loads, 22k stores, 245k data pointers); 548 jump tables / 16,387 targets recovered; 322 exception records parsed; 7,367 vtable candidates; 85,882 strings (ASCII + UTF-16BE); 18,137 indirect call sites |
| Analysis cost | whole-module analysis 1.9 s for the 24 MB image (not yet cached on disk) |
| Lifter vs Unicorn (`ppc semtest`) | 4,279 instruction instances, 75 mnemonics, **0 mismatches** (after fixing the five bugs it found) |
| Decompiler coverage (`ppc lift`) | optimised image: 8,414 functions sampled, **0 failures**, 189 (2.2%) contain an instruction not yet modelled (all VMX / VMX128 plus `mtmsrd`), 760 gotos in 238k lines, 0 decompiler-bug markers, 3.5 ms per function with warm summaries; unoptimised image: 4,041 functions, 0 failures, 43 with unmodelled (VMX) |
| x64 | `compare reach_tag_test.exe --corpus` composite vs IDA **93.1**, `--semantic` 335 ok / **0 MISMATCH** / 7 uncheckable (unchanged); `func` on 120 corpus functions and `decompile-all --sample 250` byte-identical to a build without this branch |

(`halo3_tag_test.pe` is not scored: its `.map` describes a different link - only 1969 of the first 5000 `.pdata` entries coincide with a map symbol - so the
numbers would measure the pairing, not the discovery.)

What the prototype proves: `Decompiler::decompile` on a PowerPC function runs lift -> SSA -> calls -> optimise -> signature ->
structure -> C printer with no change to those back-half passes. A typical thread entry point prints as straight C:

```
__int64 sub_825311B0(void)
{
  sub_82530710();
  sub_82A77188();
  sub_825326C0(0x400000);
  sub_82A773E0(1);
  if ( (char)sub_825307D0() != 0 )
  {
    sub_82A6C140();
    sub_82530318();
  }
  ...
```

## 7. Work breakdown, phases 2+

Sizes are in focused agent-sessions (one session ~ 4-6 hours of work with builds and tests). "Files" lists what a stream
owns so streams can run in parallel without merge conflicts; `dc/*` files are shared with x64 and have a single owner.

| # | Stream | Content | Size | Files (owner) | Depends on |
|---|---|---|---|---|---|
| A | Lifter coverage, integer / float | OE forms and XER.OV/SO, `lmw/stmw`, `lswi`, `lwarx/stwcx.` atomics, `mftb`/`mfmsr`, `dcbz128` (memset), `sync`/`eieio`, `fctiw*`/`fcfid` bit-casts, `lfs/stfs` single semantics, `mtfsf`; inlining of `__savegprlr_N` / `__restgprlr_N` / `__savefpr_N` helper bodies as frame traffic | 3 | `lift/PpcLiftInt|Float|Carry|Mem|Spr.cpp`, new `lift/PpcLiftFrame.cpp` | - |
| B | VMX128 | intrinsic name table (XDK `__vaddfp` ...), lane semantics for `vperm128`, `vsldoi128`, `vrlimi128`, `vpkd3d128`/`vupkd3d128`, compares with Rc, `lvlx/lvrx/stvlx/stvrx` unaligned idioms, `v64..v127`, vector constants from `.rdata`, `__vector4` printing | 5 | new `lift/PpcLiftVmx*.cpp`, `PpcVmx.inc`; one shared edit to `dc/EmitExpr.cpp` (vector printing) | A merged |
| C | ABI, signatures, widths | stack arguments > 8, hidden struct return (r3), `this` in r3, variadic (`va_start` over the home area), float / int interleaving, `NarrowVars` / `InferPointerParams` PowerPC variants (32-bit ints and pointers in 64-bit registers: the biggest readability item), tail-call argument forwarding, constructor / factory summaries | 5 | `lift/PpcSig.cpp`, `PpcCalls.cpp`, new `PpcNarrow.cpp`, `PpcPtr.cpp` | A |
| D | Idioms | magic-number division (`mulhw` + `srawi` + `addze`), `cntlzw/srwi` = `== 0`, `fsel` min / max / abs, sign / zero extension, bit-fields (`rlwinm` / `rlwimi` pairs), 64-bit integer emulation, boolean materialisation from CR (`mfcr`/`rlwinm`), `_penter`-style hooks, security cookie | 3 | new `lift/PpcIdiom*.cpp` (post-Optimize rewrites) | A |
| E | Control flow | two-level jump tables (`lbzx` -> `lwzx`), tables in `.rdata`, bounds checks with `cmpldi`, switches in loops, C++ EH reconstruction from `FuncInfo` (`nIPMap` state ranges -> try / catch), SEH `__try` from scope tables, funclet bodies shown under their owner, noreturn propagation | 4 | `lift/PpcLiftSwitch.cpp`, new `PpcEh*.cpp`; shared `dc/SwitchTree.cpp` (dc owner) | - |
| F | Signatures from MSVC names | decode `?f@ns@@YA...@Z` return and parameter types (and `this` for `QAA`) into `types::UProto` user prototypes; this is ground truth for A/C and the map importer's natural product | 3 | new `ppc/PpcMsvcDecorate.cpp` + glue next to the xex branch's map importer | map importer (xex branch) |
| G | Types and classes | vtable -> class (ctor stores), `this`-based field recovery (`RecoverStructAt` for r3), virtual call devirtualisation (`lwz r11,0(r3); lwz r12,slot(r11); mtctr; bctrl`), RTTI where present (Havok), link to `types` / `cls` | 5 | PowerPC feeders for `cls/`, `types/`, `dc/Devirt.cpp` (dc owner) | C |
| H | Equivalence gate | `PpcSemEmu` (Unicorn PPC64, 970 model), PowerPC register binding for `SemInterp`, per-instruction mode, corpus file | 3 | `lift/PpcSem*.cpp`; small hooks in `dc/Sem.cpp` | A |
| I | Analysis surface | SQL `insns` tables for PPC (`sql/Insns.h` is x64 Capstone), `digest --where` traits, MCP / GUI listings (disassembly pane, big-endian hex), `findbytes` / `strsearch` with big-endian patterns, `reach` / `dataxref`, library signatures (`sigs`) for the SDK libraries, `index` persistence of the PowerPC analysis (currently rebuilt per process in 1.7 s) | 4 | `ppc/PpcCli*.cpp`, `sql/`, `gui/` per stream | - |
| J | Benchmark | score the decompiler against the map: parameter count / kinds and return from the decorated names, class membership from `?f@class@@`, goto rate, compile-back rate with a PowerPC-targeting clang if available, equivalence pass rate | 2 | `tools/ppc/`, `ppc bench` | F, H |

Critical path: A -> (C, D, H) -> G. Streams A, E, F, I can start immediately and in parallel; B waits for A only to avoid
double edits in the Float / Mem files. Total about 37 sessions; four to five agents in parallel reach a usable decompiler
(streams A, C, D, E, H) in roughly two weeks of wall-clock, with VMX128, classes and the benchmark following.
