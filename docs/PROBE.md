# `probe` — automatic input exploration and fault discovery

Status: implemented. The verb is `reverseme probe` (aliases `sweep`, `explore`); the engine is
`src/dc/Sweep.{h,cpp}` with strict-memory support in `src/dc/SemEmu.cpp`, the CLI in `src/SweepVerb.h`,
and a GUI panel (the function view's "Probe" button → a Probe tab; `gui/src/ui/probe.rs`). This file is
the design note and still the reference for the input model, fault classes and case format.

Beyond v1: probe now **chases pointer fields** by default: when a pointer stored inside an input buffer is
dereferenced (`*(struct+off)`), it points that field at a fresh, mapped child buffer and keeps searching, so a
pointer-chasing parser is explored instead of stopping at the first "that field is garbage" fault. The child
buffers are themselves seeded, so a whole pointer graph gets fuzzed (`--chase`, `--chase-depth`, default 3 hops).
It also **follows calls** by default — it steps into direct in-image callees under the
same strict memory (down to `--follow-depth`, default 3), so a fault inside a helper (an unbounded
write, a read through a wild pointer) is found without targeting the helper separately. `--no-follow`
restores stub-everything. And `--batch` probes every (filtered) function in a module and ranks them by
fault count (also a GUI batch tab, "Batch…"). See sections 9 (follow) and the command line (section 2).

`reverseme probe` is a new verb for one function in a PE module. It builds many candidate
inputs, runs each against the function's own machine code in the existing Unicorn world, and
reports the inputs that make the function misbehave. It keeps an input when it reaches an
instruction no earlier input reached, so the search follows what the function actually
executes instead of walking a fixed list. The deliverable for each distinct defect is a small,
reproducible input plus a one-line replay command.

The defects are the ordinary memory-safety and robustness classes: a read or write outside
the buffer the caller passed, an access through a null or small-integer pointer, a
non-canonical pointer, division by zero, an invalid instruction, an unbounded loop, and a
return value that points outside every mapped region. Finding these by hand usually means
guessing the length field, the offset and the boundary value at the same time. `probe` tries
the combinations and checks the outcome automatically.

Mechanically this is `emulate` in a loop: the same seeded `dc::SemWorld`, a memory budget, a
retention rule and a deduplicator around it. The new work is the input model, the bounded
memory mode that makes an out-of-range access visible, and the case/replay format.

This is a normal offline reverse-engineering feature. The only target is a PE the operator has
already opened with ReverseMe. Execution happens inside the in-process Unicorn sandbox
(`src/dc/SemEmu.cpp`); the host never runs the target. `probe` does not talk to the network,
does not write outside the ReverseMe store, and does not try to turn a fault into a working
exploit. It reports the input and the fault class, nothing more.

Short version for the implementer: add a `probe` verb; reuse `dcbridge::Emulate`; extend the
emulator with bounded memory so out-of-range accesses fault; generate and transform inputs;
retain the ones that reach new instructions; classify, deduplicate, shrink and store the
faults; provide a replay command. Sections 2, 6 and 9 are the checklist; the rest explains
why.

---

## 1. What already exists

Read these first; the new verb is mostly composition, not new emulation.

| File | What it gives you |
|---|---|
| `src/EmulateVerb.h` | The closest verb. CLI parsing, module/function resolution, `--args`/`--reg`/`--mem` handling, JSON output, exit codes. Copy its shape. |
| `src/dc/Bridge.h` | `dcbridge::Emulate`, `EmuIn`, `EmuOut`; `ParamShapes` for a first guess at argument types. |
| `src/dc/Bridge.cpp:188` | `Emulate` implementation: loads the decompiler, analyzes the function, builds a `dc::SemWorld`, runs `dc::SemEmuRun`, fills `EmuOut`. |
| `src/dc/Sem.h` | `SemWorld` (fixed stack/heap/TEB addresses; seeded bytes), `SemRun` (`end`, `why`, `pcs`, `reads`, `writes`, `nullPage`, `steps`, `calls`), `SemOptions` (`coverage`, `maxSteps`). |
| `src/dc/SemEmu.cpp` | The machine-code emulator. Fault hooks are `OnUnmapped`, `OnRead`, `OnWrite`; lazy mapping is `mapPage` (around line 277). |
| `src/dc/Sem.cpp` | `SemEndName` and the side-by-side comparison worlds (`SemCheck`, `SemCheckRebuilt`); `SemEmuRun` itself is in `SemEmu.cpp`. |
| `src/Cli.cpp:10011` | Where `EmulateVerb.h` is included. |
| `src/Cli.cpp:10481` | Where `emulate`/`emu` is dispatched. |
| `src/help/HelpVerbsDecompile.cpp:293` | The `emulate` help entry; copy it for `probe`. The help registry is checked against the dispatcher by `tests/help_selfcheck.sh`. |
| `build.sh:256` | The dc source list; a new `src/dc/Sweep.cpp` goes here. |
| `src/Names.h` / `rmnames` | Name lookup for reporting a faulting instruction (`rmnames::For`, `Provider::find`, `rmnames::Shown`). |

Useful existing facts:

- `Emulate` already sets `dc::SemOptions::coverage = true`, so `SemRun::pcs` is populated.
  It is simply not copied into `EmuOut` yet.
- Calls are recorded, not entered (`SemCall`): a callee returns a seeded value. This is still
  the default for `emulate`/`behavecmp`. `probe`, however, now follows direct in-image calls by
  default (`SemOptions::followCalls`, down to `followDepth`): it performs the call by hand (push
  the return address, jump) and lets the callee run under strict memory, decoding its blocks on
  demand (`followAdopt`). Imports and indirect calls are still stubbed. `--no-follow` reverts to
  the stub-everything rule. See section 9.
- The emulator currently maps any address on first touch (`mapPage`), up to 512 distinct
  64 KiB granules. That is right for `emulate` and `behavecmp`, but it hides ordinary
  out-of-range accesses: the access silently lands in seeded memory. Section 6 adds a strict
  memory mode for `probe`.

---

## 2. Command line

```
reverseme probe <module> <fn> [options]
reverseme probe replay <module> <case.json>
reverseme probe list   <module> [<fn>]
```

`<module> <fn>` use the same forms as every other verb (`haloreach.dll Player_SetUnit`,
`haloreach.dll+0x45814`, `haloreach.dll sub_180045814`, name+offset). Resolution is
`ResolveModuleName` + `FindModulePath`/`ResolveFnArg`, exactly as in `EmulateVerb.h`.

Options:

```
--args rcx=TYPE,rdx=TYPE,r8=TYPE,r9=TYPE
                     argument model (see section 3)
--reg NAME=V         a register that stays fixed for every case (repeatable)
--mem VA=HEX         fixed bytes mapped before every case (repeatable)
--corpus DIR         extra seed inputs loaded before the built-in seeds: *.json case files
                     and raw *.bin buffers (repeatable; file names sorted for determinism)
--resume             also seed from case-*.json already in --out (continue a prior run)
--seed N             PRNG seed (default 1)
--cases N            generated cases (default 2000)
--max-steps N        instruction budget per run (default 200000; 40000 when following, unless set)
--max-ms N           wall-clock budget for the whole probe (default 0 = no limit)
--shrink-rounds N    shrink passes per retained case (default 3; 0 = off)
--max-corpus N       retained-input queue cap (default 4096)
--follow[=DEPTH] / --no-follow / --follow-depth N
                     step into direct in-image callees under strict memory (default on, depth 3)
--chase[=HOPS] / --no-chase / --chase-depth N
                     point a dereferenced buffer pointer-field at a child buffer and keep searching (default on, 3 hops)
--batch [--filter S] [--min-size N] [--max-size N] [--max-fns N]
                     probe every (filtered) function in the module (no <fn>); ranked by fault count
--out DIR            case directory (default <store>/probe/<sha16(module)>/<rva-hex>)
--strict-memory      on by default; --no-strict-memory restores lazy mapping
--dry-run            print the argument model, seed table and planned case count (incl. corpus); run nothing
--json               one JSON object per line on stdout instead of the text report
--selftest           run the built-in generator/transform/classifier checks and exit
```

Each stored case records the options it was found under (`options` block: `max_steps`,
`strict_memory`, `follow`, `follow_depth`, `chase`, `chase_depth`, `fixed_regs`, `fixed_mem`,
`sha16`). `replay` reads them and reproduces the case under the same options rather than the
defaults; a module-hash mismatch prints a warning and replays anyway.

Exit codes mirror `emulate`: `0` ran (whatever the outcome), `1` usage or unresolved
function, `3` analysis or Unicorn unavailable. A run that finds faults still exits `0`;
`--json` carries the counts.

---

## 3. Input model

One case is an `Input` record:

```cpp
struct ProbeArg {
    enum Kind { Int, Buf, Str, Ptr } kind = Int;
    uint64_t value = 0;                 // Int / Ptr
    std::vector<uint8_t> bytes;         // Buf / Str
};

struct ProbeInput {
    uint64_t seed = 1;
    ProbeArg arg[4];                    // rcx, rdx, r8, r9 in Windows x64 order
    std::map<uint64_t, std::vector<uint8_t>> fixedMem;   // from --mem, same every case
};
```

`--args` grammar:

| Type | Meaning |
|---|---|
| `int` | an integer value in the register |
| `u32` | an integer constrained to the low 32 bits |
| `buf:N` | a pointer to an N-byte buffer in the scratch heap |
| `str:N` | a pointer to an N-byte buffer, NUL-terminated, in the scratch heap |
| `ptr` | a pointer-like value (heap, stack, image, null page) |
| `same:rcx` | the same value as another argument (a second view of the same buffer) |
| `len:rcx` | the current byte length of the buffer in argument `rcx` |

Default when `--args` is omitted: call `dcbridge::ParamShapes`. A slot whose `ptr` is
non-zero becomes `buf:256`; a float slot stays `u32`; everything else is `u64`/`int`. If
`ParamShapes` has no summary, fall back to `rcx=buf:64, rdx=len:rcx, r8=int, r9=int`, which
is the common `(buffer, length, ...)` shape. More generally, when a buffer is followed by an
integer slot, infer `len:` for that slot.

Buffer placement matters. Do not put a buffer in the middle of a mapped granule and rely on
the next granule being free: an access at `buf[N]` would land in the same mapped granule.
Give each buffer its own mapped run with an unmapped 64 KiB guard on both sides. Because a
run rounded up to 64 KiB has padding on one side, alternate the placement by case index:

```
even case:  [ guard 64K ][ mapped run, buffer at run_end - N ][ guard 64K ]   catches buf[N]
odd case:   [ guard 64K ][ mapped run, buffer at run_start  ][ guard 64K ]    catches buf[-1]
```

An overrun that only shows up with one placement is still a finding; the case file stores the
placement so replay is exact. Allocate each argument's buffer in its own run, upward from
`SemWorld::kHeap` and far enough apart that no two runs share a granule. `str:N` additionally
writes a NUL at `buf[N-1]` and treats `N-1` as the usable length.

`--mem` bytes are mapped at their stated address, in a normal granule, before every run.
They are not varied. A `--corpus` directory adds seeds: `*.json` files are loaded as exact
cases (registers, memory, seed), and `*.bin` files seed the first `buf:` argument. Corpus
seeds run before the built-in seed table but do not change the PRNG sequence.

---

## 4. The search loop

Keep the loop small and deterministic. No threads in the algorithm; a later process-level
`--jobs` wrapper can fork workers, but v1 is one process.

```
1. Resolve the function and its argument model.
2. Run the seed table once (section 5), classify each result, fill the queue and the
   seen-instruction set.
3. For caseIndex in (seedCount .. --cases):
     a. With probability 0.8 pick a retained case; otherwise pick a fresh seed.
     b. Apply one transform (0.8) or two (0.2) to it (section 5).
     c. Run it under strict memory with --max-steps.
     d. Classify the outcome (section 6).
     e. If the outcome reached an instruction address not in seenPcs, insert the new
        addresses and retain the input.
        If the outcome produced a fault signature not in the signature map, retain it.
        If it produced a known signature, record the case count only.
     f. Stop early when --max-ms or --cases is reached.
4. Shrink each retained fault case (section 7).
5. Write the manifest, the case files and the report (section 8).
```

The seed table is fixed and ordered, so `--dry-run` can print it. Use a documented 64-bit
xorshift/PCG generator seeded from `--seed`; do not use `std::random_device`. The same seed,
case count and single process must produce byte-identical `--json` output. `--max-ms` is the
one exception: it can end a run early, so determinism is only promised when it is `0` or the
run finishes inside the budget.

Queue policy: retained cases are a FIFO. Fault cases are pinned. When `--max-corpus` is
reached, evict the oldest non-fault entry. This keeps the queue useful without unbounded
memory.

---

## 5. Seeds and transforms

Seed integers, in this order: `0`, `1`, `2`, `7`, `8`, `0xFF`, `0x100`, `0x7FFF`,
`0x8000`, `0xFFFF`, `0x7FFFFFFF`, `0x80000000`, `0xFFFFFFFF`, `0x7FFFFFFFFFFFFFFF`,
`0x8000000000000000`, `0xFFFFFFFFFFFFFFFF`, `kHeap`, `kHeap - 1`, `kHeap + 0x1000`,
`imageBase`, `0x1000`, and the current `rsp`.

Seed buffers:

- `N` zero bytes, `N` `0xFF` bytes, `N` `0x41` bytes, alternating `0x00/0xFF`;
- the ASCII decimal string of `N`, `"123456789"`;
- `"%s%s%n"`, `"%n"`, `"../../"`, `"\\"`;
- `"MZ"` followed by zeros (PE parsers), and a minimal `IMAGE_DOS_HEADER` shape;
- a 2/4/8-byte length slot at offsets `0`, `4`, `8`, `16` set to `0`, `1`, `N`, `N-1`,
  `N+1`, `0x7FFFFFFF`, `0xFFFFFFFF`;
- one byte `0x00` at every offset in turn (small buffers only).

Transforms, each taking one input and the generator:

| # | Transform |
|---|---|
| 1 | replace one integer with an interesting value (a `ptr` slot: half the time a mapped pointer — the scratch run or a buffer VA) |
| 2 | add or subtract `1`, `8`, `0x1000`, or the buffer length |
| 3 | flip one random bit of an integer |
| 4 | swap the low and high 32-bit lanes of an integer |
| 5 | write an interesting value at an aligned offset in a buffer |
| 6 | set one random buffer byte to `0x00`, `0xFF`, or an interesting low byte |
| 7 | truncate a buffer, or extend it with `0x00`/`0xFF` |
| 8 | insert a token (`"A"*8`, `"../"`, `"%s"`) at a random offset in a buffer |
| 9 | set a `len:` argument's delta to `-1`, `0`, or `+1` |
| 10 | set the whole of a buffer to a repeated interesting byte |

Independently, when a case already carries chase child buffers, with probability 0.35 a
transform instead mutates one of them (an aligned dword to an interesting value, or a single
byte) — this is how the data behind a learned pointer (a length, a count, a nested pointer) is
explored. `same:` and `str` terminators are re-established after every transform.

Each transform must keep the record valid: `buf` lengths stay inside the declared region,
`same:` arguments stay equal, `str` buffers keep their terminator. A transform that cannot
preserve these is skipped and the next one is drawn. This is the single most common source
of nondeterminism; enforce it in one place.

---

## 6. Fault classes and signatures

Extend the emulator to report enough to classify without parsing prose. Add to `SemRun`:

```cpp
uint64_t faultAddr = 0;    // the address of the access that faulted
```

and to `EmuOut`:

```cpp
enum class EmuEnd : uint8_t { None, Return, Halt, Timeout, Fault, Unsupported };
EmuEnd endKind = EmuEnd::None;
std::set<uint64_t> pcs;
uint64_t faultAddr = 0;
```

`Bridge.cpp` maps `r.end` to `EmuEnd`, then copies it with `r.pcs` and `r.faultAddr` into
`EmuOut`. Keep the `EmuEnd` enum in `Bridge.h` rather than using `dc::SemEnd` directly:
`Bridge.h` deliberately does not include `dc/Sem.h`, and adding that include would pull the
decompiler headers into every CLI translation unit. Parsing `out.why` is acceptable for a
first cut, but the fields above make the classifier stable.

### Strict memory mode

Add `bool strictMem = false` to `dc::SemOptions` and `dcbridge::EmuIn`, plus
`std::vector<std::pair<uint64_t, uint64_t>> strictRanges` (half-open `[lo, hi)`) to both.
`probe` sets `strictMem = true` by default and fills `strictRanges` with each buffer run and
its guard runs; `--mem` ranges and the fixed stack/TEB ranges are mapped by the emulator
itself. Without the ranges, the emulator cannot tell a caller-provided buffer from seeded
heap, which is the whole point of the mode.

In strict mode:

1. Before the run, map `[kStackLo, kStackTop + 0x1000)`, the TEB granule, each argument
   buffer's run plus its two guard granules, and every `--mem` range. The image is a special
   case: it stays lazily mappable anywhere inside `[imageBase, imageBase + imageSize)`, so a
   function reading its own globals still works, and pre-mapping a large DLL does not blow
   the 512-granule cap. The cap applies only to the non-image mapped set.
2. `mapPage` must not lazily map a new granule outside the image. If the address is not
   already mapped (and not in the image), the access is a fault.
3. `OnUnmapped` records `R.faultAddr = addr`, sets `R.end = SemEnd::Fault`, and puts the
   access width, address and `rip` in `R.why`. Do not return `true` (which resumes the
   instruction).
4. `memOp` (`memset`/`memcpy`/`memmove` modelling) must use the same check, **for any length**.
   If `dst`, `src` or `dst+len` leaves the mapped set, fault at the first bad byte instead of
   returning `false`. The reachability check is bounded — it steps across whole reachable
   intervals rather than scanning each byte — so a huge length (e.g. a 1 MiB copy into a
   64-byte buffer) faults at the first byte past the guard without a million-iteration loop; a
   large but reachable copy is modelled in ≤64 KiB chunks. Missing a `memcpy` overrun here
   would hide exactly the defect the verb exists to find.

A `ptr` argument is given a small mapped **scratch run** so a pointer seed dereferences real
memory; its seeds are the scratch VA and each buffer's `VA + {0,1,2,4,8,len-1,len}`, not the
global interesting table (whose `kHeap` values only fault). A fault there reads as region
`ptrscratch`.
5. Everything else stays as it is when `strictMem == false`, so `emulate`, `behavecmp` and
   `func --check` are unchanged.

Accesses in the same granule as a valid buffer are still invisible; that is why each buffer
has its own run with guard granules and an end/start placement alternated by case (section 3).

### Classes

| Class | Detection |
|---|---|
| `null.read` / `null.write` | access below `0x10000`; strict mode gives the exact address, otherwise `SemRun::nullPage`. |
| `oob.read` / `oob.write` | strict fault at an address outside every declared region, with `faultAddr` and `rip`. |
| `exec` | `UC_MEM_FETCH_UNMAPPED` at an address other than `SemWorld::kRetMagic`. |
| `pointer` | non-canonical or kernel-range address, or a call target outside the image/imports. |
| `div0` | the emulator reports a divide exception. If Unicorn folds it into "invalid instruction", report the raw `why` and let the class stay `fault`; do not guess. |
| `hang` | `SemEnd::Timeout`: `steps >= maxSteps`, or the same `pc` repeats for a full budget, or the call budget is exhausted. |
| `foreign.write` | a write outside the frame that is also outside every declared output buffer. A function scribbling on memory the caller did not provide is worth reporting even when it does not fault. |
| `unsupported` | `SemEnd::Unsupported` (an instruction or operand form the emulator does not model). Not a defect; count it separately and do not shrink it. |

A normal return is not a fault, but its input can still be retained for novelty.

### Fault facts

A case records what the faulting operation was doing, not only where it faulted:

- `primitive`: `read`, `write`, `copy`, `exec`, `null`, or `hang`.
- `value` / `value_reg`: the value a faulting store writes, and its source register
  (an empty register means an immediate).
- `copy`: `op`, `dst`, `src`, `len` for a faulting `memcpy` / `memmove` / `memset`.
- `controlled`: `dst`, `src`, `len`, `value`, `target` — true when the corresponding
  operand matches an input field exactly (see `OriginOf` / `OffsetOrigin`).
- `dst_origin`, `src_origin`, `len_origin`, `value_origin`, `offset_origin`,
  `target_origin`: the input field, when one matches.
- `return_slot`, `cookie_slot`, `cookie_protected`, `full_overwrite`: whether the write
  range covers a saved return address or the `/GS` cookie slot, and whether the function
  references `__security_check_cookie`.
- `rank`: a small ordering key for `--batch --rank=primitive` (default). A write or control
  transfer with an input-derived operand ranks above an OOB, a null, or a hang.
- `write_what_where` / `control_flow`: both operands of a write match input data, or a
  control-flow target matches input data.
- `cookie_bypass`: control flow is reached through a call/pointer target and does not cover
  the saved return address or the `/GS` cookie slot. This is the high-value class for a
  `/GS`-protected function; `probe poc --cookie-bypass` requires it.
- `seed_dependent`: the faulting pointer came from an unmodelled seeded register or a
  computed value, so the finding should be re-checked with the argument model filled in.
- `via`: `ret`, `jmp`, or `call` for a control-flow fault.

These are facts, not a severity judgement. They are additive: old cases still parse and
replay; the facts are recomputed from the stored input on replay.

### Signature

Deduplicate on `kind + ":" + name(rip) + ":" + region(faultAddr)`. `region` is `null`,
`image`, `stack`, `teb`, `argN` (the buffer of argument N), `chaseN`, `ptrscratch`,
`register`, or `unmapped`. The harness knows which guard run belongs to which argument, so a
fault in argument N's guard is reported as `argN` — **but only when provenance confirms it**:
the faulting instruction's base register is argN's register (`rcx`/`rdx`/`r8`/`r9`), or the
base value traces to a field of argN's buffer. A seeded, unmodelled register that merely lands
in a guard is reported as `register` (with the address-based label kept in the case's
`address_region`), not as an overrun of that buffer. Two lengths that both overrun by one byte
are one finding, not two. For `exec`, `pointer` and `foreign.write`, include the exact faulting
address rounded to 64 KiB. Keep the first case for a signature; later cases
increment its `hits` count.

Report the faulting instruction through the name provider:

```cpp
const rmnames::Provider& P = rmnames::For(moduleName, pePath, base);
uint32_t rva = (uint32_t)(rip - base);
auto e = P.find(rva);
std::string where = e ? rmnames::Shown(*e) : ("sub_" + hex(rip));
```

A report line should read like `oob.read  arg0  at MyParser+0x1A4  (0x200000001040)  7 hits`.

---

## 7. Shrinking

Shrinking is a greedy simplification that preserves the signature. It runs on each retained
fault case after the search, bounded by `--max-ms`.

1. For each integer argument, try `0`, `1`, `-1` (respecting `u32`); keep the first that
   reproduces the same signature.
2. For each buffer byte, try `0x00`, then `0xFF`; keep it when the signature is unchanged.
3. For each buffer, lower the **effective (mapped) length** — try `N-1`, `N/2`, `N/4` — moving
   the guard in. Keep a smaller length only when the signature is unchanged with the guard at
   its new position, so the stored case is the genuinely smallest buffer that reproduces (not a
   case that merely truncated the content while the mapped length stayed larger).
4. Repeat up to `--shrink-rounds` times, stopping when a full pass makes no change.

Record `before` and `after` effective-byte counts in the case file; each buffer argument also
stores its `eff` (effective length) and `declared` capacity. Shrinking must re-run the original
input first and cache its signature; a shrink pass that cannot reproduce the original is a
bug, not a smaller finding.

`--shrink-rounds 0` disables the pass and stores the original input.

---

## 8. Storage and output

Default directory:

```
<store>/probe/<sha16(module)>/<rva-hex>/
    run.json         options, module path/hash, tool version, date, counts
    manifest.jsonl   one line per retained case
    case-0001.json   the input, signature, fault facts, shrink result
    case-0002.json
```

`<store>` is the normal ReverseMe store (`.reverseme/`, `REVERSEME_ROOT` override). `--out`
replaces the directory. Write the manifest incrementally so a long run is inspectable while
it is still going.

Case file:

```json
{"case":7,"signature":"oob.read:MyParser+0x1a4:arg0","kind":"oob.read",
 "fault_addr":"0x200000001040","ip":"0x1800121a4","region":"arg0",
 "hits":7,"seed":1,"steps":3120,"null_page":false,
 "args":{"rcx":{"kind":"buf","va":"0x200000000000","len":64,"hex":"4141..."},
         "rdx":{"kind":"int","value":"0x41"},"r8":{"kind":"int","value":"0x0"},
         "r9":{"kind":"int","value":"0x0"}},
 "mem":[{"va":"0x184e2fe74","hex":"00"}],
 "shrink":{"before":64,"after":9},
 "repro":"reverseme probe replay mylib.dll .reverseme/probe/<sha16>/0x121a4/case-0007.json"}
```

Text report:

```
probe mylib.dll MyParser  rcx=buf:64 rdx=int r8=int r9=int
2000 cases, 173 retained, 54 new instructions, 4 distinct faults

kind       at                 fault addr        region  hits  repro
oob.read   MyParser+0x1A4     0x200000001040    arg0      7   case-0007.json
null.read  MyParser+0x220     0x18               null      2   case-0011.json
hang       MyParser+0x2F0     -                  -         1   case-0031.json
```

`--json` prints one object per case plus a final summary object, all on stdout. Diagnostics
(`[ReverseMe] store: ...`, timing) go to stderr, as everywhere else.

`reverseme probe list` prints the manifest table. `reverseme probe replay` loads one case,
reconstructs the exact `EmuIn` (registers, memory, seed, steps, strict flag), runs it once,
and prints the outcome. It must reproduce the stored signature; if it does not, print both
and exit `4`. Replay is the contract that makes a finding useful.

---

## 9. Implementation plan

Do these in order. Each step is independently testable.

1. **Expose run facts.** `src/dc/Bridge.h`: add `endKind`, `pcs`, `faultAddr` to `EmuOut`;
   add `strictMem`, `strictRanges` to `EmuIn`. `src/dc/Bridge.cpp` (`Emulate`, line 188):
   copy `r.end`, `r.pcs`, `r.faultAddr`; pass the new options. Add `faultAddr` to
   `dc::SemRun` in `src/dc/Sem.h`. Build and confirm `emulate --json` still behaves the
   same.
2. **Strict memory.** `src/dc/Sem.h`: add `strictMem`/`strictRanges` to `SemOptions`.
   `src/dc/SemEmu.cpp`: pre-map the fixed regions in `run()`, make `mapPage` refuse new
   granules in strict mode, and make `OnUnmapped`/`memOp` record `faultAddr` and stop.
   Keep the old path when the flag is off.
3. **Algorithm.** Add `src/dc/Sweep.h` and `src/dc/Sweep.cpp`: `ProbeOptions`,
   `ProbeInput`, `ProbeOutcome`, `ProbeCase`; the generator, transforms, classifier,
   novelty set, queue, shrinker, manifest writer. No CLI, no globals, no I/O outside the
   `--out` directory. Add `"$SRC/dc/Sweep.cpp"` to the source list in `build.sh` next to
   `SemEmu.cpp`.
4. **Verb.** Add `src/SweepVerb.h`, a header included into `Cli.cpp` in the same style as
   `EmulateVerb.h` (`ResolveModuleName`, `FindModulePath`, `ResolveFnArg`,
   `rmnames`, `JsonEsc` are already in scope). Parse the options in section 2, call the
   algorithm, print the text/JSON report, handle `replay` and `list`.
5. **Wire it.** `src/Cli.cpp`: `#include "SweepVerb.h"` after `EmulateVerb.h`, and
   `if ((cmd == "probe" || cmd == "sweep") && argc >= 3) return probeverb::Run(argc, argv);`
   next to the `emulate` dispatch. `src/help/HelpVerbsDecompile.cpp`: add a `VerbDoc`
   entry (name `probe`, aliases `sweep explore`, category `decompile`, summary, synopsis,
   args, options, description, output, examples, see_also `emulate func digest`, platforms
   `all (needs libunicorn)`).
6. **Docs.** This file; one line in `README.md`'s docs list. Regenerate
   `docs/COMMANDS.md` with `build/reverseme help --markdown` and `docs/reverseme.1` with
   `--man` if that is part of the release ritual.
7. **Tests.** `tests/probe.sh` (below) and a line in `tests/cli_regress.sh` if that script
   is the home for verb smoke tests. `tests/help_selfcheck.sh` must pass.

Performance note: `dcbridge::Emulate` calls `Get(pePath)` (cached decompiler) and then
`d->analyze(rva, fn, ...)` per case. For 2000 cases that may dominate. If it does, add
`EmulateMany(pePath, rva, const std::vector<EmuIn>&, std::vector<EmuOut>&, std::string&)`
that analyzes once and loops `SemEmuRun` over a fresh `SemWorld` per input. Do this only
after the simple version is correct; it changes no semantics.

`--follow` (now implemented, on by default, `--follow-depth` default 3): instead of enqueueing
callees as separate probe targets, probe steps *into* a direct in-image callee during the run —
it pushes the return address and jumps to the target, and the callee executes under the same
strict memory with its blocks decoded on demand (`Emu::followAdopt` / `decodeRun`). A per-call
follow stack (`(return address, caller rsp)`) bounds the depth and is popped when the callee
returns (`OnCode` detects the return address landing with rsp restored). Imports, indirect calls,
chkstk/cookie stubs and noreturn sites are still stubbed. This is how a parser's `Bitstream_*`
helper or `memcpy` wrapper gets checked without targeting it by hand. Because following executes
real callee code, a non-faulting case can run to the step budget through a callee loop, so when
`--max-steps` is not set probe lowers it to 40000 while following (section 2).

**Pointer-field chasing (`--chase`, implemented, on by default).** The emulator reports, for each fault, the
pointer register and its value, and `OriginOf` traces a value back to the exact field of an input buffer it came
from. When a fault is a pointer dereference whose pointer value is such a field, the search records that field and,
from then on, every input carries a mapped child buffer there (its VA patched into the parent field by `Place`);
the child's bytes are seeded and mutated like any buffer, and a field *inside* a child can be learned in turn, up
to `--chase-depth` hops. This is what lets probe reach a parser that walks `arg -> *(arg+0x10) -> ...`. It needs no
emulator support: chasing only adds mapped buffers and pointer bytes to the per-case `EmuIn`. Replayable: the child
buffers are stored in the case file. Related: an imported `memset`/`memcpy`/`memmove` reached by following its CRT
thunk is modelled (its copy bounds-checked) rather than appearing as a bad jump.

`--batch`: enumerate the module's functions (`funcs --json`), filter by name substring and
`.pdata` size range, and run the per-function probe on each with a reduced case budget, then rank
by distinct-fault count. Per-function cases live under `<store>/probe/<sha16>/batch/<rva>`, and a
`batch.jsonl` manifest records one object per function. The GUI exposes it as a "Batch…" tab.

---

## 10. Tests and acceptance

`probe --selftest` (no Unicorn needed):

- generator: the same seed and index produce the same input; golden first 16 values;
- transforms: every transform preserves the declared lengths, `same:` bindings and `str`
  terminators;
- classifier: synthetic `SemRun` values map to the expected class and signature;
- shrinker: a synthetic three-predicate outcome shrinks to the minimal input that keeps the
  signature.

`tests/probe.sh`:

1. Build; run `probe --selftest`.
2. Determinism: `probe reach_tag_test.exe sub_140002710 --args rcx=buf:256,rdx=len:rcx
   --cases 200 --seed 1 --json` twice; compare stdout byte for byte. That function has the
   `(void *a1, int a2)` shape and is large enough to branch.
3. Null pointer: `probe reach_tag_test.exe sub_140002710 --args rcx=0,rdx=8 --cases 64`;
   require at least one `null.read` or `null.write` case.
4. Replay: replay every case in the manifest; require exit 0 and an identical signature.
5. Help: `tests/help_selfcheck.sh` passes; `build/reverseme help probe` renders.
6. Regression: `tests/cli_regress.sh` still passes.

Acceptance criteria:

- `bash build.sh` succeeds on Linux.
- The verb is in the help registry and the selfcheck is green.
- Single-process runs are deterministic and replayable.
- Supplying a null buffer pointer to a real function produces a `null.*` finding.
- `--dry-run` runs without Unicorn and prints the argument model and seed table.
- Diagnostics stay on stderr; `--json` stdout is valid JSONL.
- No host execution, no network, no store writes outside `<store>/probe/` (or `--out`).

Non-goals for v1: symbolic execution, taint tracking, import modelling beyond `memOp`, parallel
workers, exploit generation, severity scoring. (Call-following, whole-module batch, and
pointer-field chasing — the data behind `*(arg+0x10)` is now seeded into a mapped child buffer and
fuzzed, see `--chase` — were listed as later work in v1 and are now implemented; see sections 2 and
9.) Still stubbed: imports (beyond `memOp`) and indirect calls.

---

## 11. Glossary

- **case** — one `ProbeInput` and one run.
- **retained** — added to the queue because it reached new code or a new signature.
- **novelty** — an instruction address executed by this case and no earlier case.
- **signature** — the deduplication key for a fault; two inputs with the same signature are
  one finding.
- **shrink** — reduce a case while preserving its signature.
- **replay** — reconstruct and re-run a stored case; the finding is valid only if it
  reproduces.
- **strict memory** — only the declared regions are mapped; any other access faults.
