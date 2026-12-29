# How emulator and port projects reverse-engineered their targets, and what ReverseMe lacks for GTA VI

This note studies how well-run emulator, decompilation, static-recompilation and RE-port projects did their
reverse engineering: the investigation process and the tooling they built for it, not their final engine designs.
It then checks ReverseMe against those techniques for one case, and closes the top gaps.

The case is **GTA VI** (`game_scarlett_master.exe`, a Windows x64 PE built for the Xbox GDK). VIctory runs it as an
HLE'd GDK title under Wine, where the title's code shows up as `victory-image-<hash>.dll`.

The research was done 2026-12-08. Code-level claims were checked in shallow clones under `~/.cache/re-<name>`:
Dolphin, PPSSPP, RPCS3, Ryubing (the Ryujinx fork), Cemu, shadPS4, Xenia, N64Recomp, XenonRecomp, splat, and the
last re3 mirror. Everything else is marked *(from memory)*.

Some projects can no longer be reached at their original home:
- yuzu and the original Ryujinx were taken down in 2024. Ryubing (`git.ryujinx.app`) carries the Ryujinx code.
- `github.com/halpz/re3` answers 403 (the 2025 Take-Two DMCA). Gitea and GitLab mirrors still have it.

§7 lists what was built from this note.

## 1. Techniques by project

Key: ● = a core part of how the project works, verified in code or docs. ○ = present or partial.
"(m)" = from memory.

| project | OS-call log with args | unknown-call log / logged stub | ground truth from hardware | differential (LLE vs HLE, emu vs emu, fuzz) | recorded corpus + replay | debugger / watchpoints | symbol sharing / signature DB | build-keyed patches | per-title compat DB | hang tool |
|---|---|---|---|---|---|---|---|---|---|---|
| Dolphin | ○ `OSReport` hooks (`HLE.cpp os_patches[]`) | ● unknown DSP ucode hash → panic + dump (`UCodes.cpp`); `IOCtlRequest::DumpUnknown` | ● `hwtests` homebrew | ● DSP LLE as reference for DSP HLE | ● FIFO logs, fifo.ci replays them per commit | ● memory breakpoints, **BranchWatch**, **CodeTrace**, GDB stub | ● `SignatureDB` (DSY/CSV/MEGA), Ghidra map import/export | ● `GameSettings/<ID>.ini` `[OnFrame]` patches | ● GameSettings | ○ OS thread view |
| PPSSPP | ● typed by `argmask`/`retmask` in `HLEFunction` | ● "Unknown syscall … NID … called from" (`HLE.cpp`); reports sent to a server | ● `pspautotests` with recorded `.expected` | ● CPU fuzzing across cores (`docs/cpu-equivalence.md`); kernel HLE reviewed against JPCSP | ● `.ppdmp` GE frame dumps vs reference images | ● WebSocket debugger API + `wsdbg` CLI; `cpu.nextHLE` | ● `knownfuncs.ini` function hashes; `.ppsym` keyed by module CRC | — | ● `compat.ini` (named behaviours, titles opt in) | ○ HLE kernel-object subscriber |
| RPCS3 | ○ per-module log channels | ● "Unregistered function called (LR=…)"; `UNIMPLEMENTED_FUNC` → `todo()` level | ○ test homebrew (m) | ● real firmware libraries (LLE) beside HLE, switchable per library | ● `rsx_capture` / `rsx_replay` | ● debugger, memory viewer, breakpoints | ● NID = SHA-1(name+suffix) + 1,821 known names | ● `patch.yml` keyed `PPU-<sha1>`: `code_alloc`, `jump`, `bp_exec` | ● wiki compat list (m) | ● **kernel explorer**: every lv2 object and its waiters |
| Ryujinx / yuzu | ● service calls with command id and name | ● "CMIF command ID … not implemented" (`ServiceDispatchTableBase.cs`); `Logger.Stub` (433 sites) | ○ switchbrew (m) | ○ firmware version diffs (m) | — | ● GDB stub, guest stack traces | ● switchbrew wiki = shared command tables | ● IPS/pchtxt keyed by **build ID** | ● GitHub issue labels | — |
| Cemu | ○ log category per export (`cafeExportRegister(…, LogType)`) | ● every unsupported import → trampoline that logs "Unsupported lib call" once (`rpl.cpp`) | — | ○ native RPLs where HLE is missing | — | ● breakpoints, memory, symbols | ○ RPL exports by name | ● graphic packs: `moduleMatches=<crc>`, `.origin = codecave`, **`import.coreinit.X` symbol-relative** patches | ● graphic packs repo | — |
| shadPS4 | ○ | ● logged stub per unresolved NID, with return address (`aerolib/stubs.cpp`); `UNREACHABLE` on unknown PM4 | — | — | ○ frame dumps (devtools) | ○ devtools overlay (memory map, modules, command lists) | ● `aerolib.inl` (171k NID → name) | ● XML patches with `AppVer`; **`mask` byte-pattern patches** survive version changes | ○ | — |
| Xenia | ● typed shims print every kernel call; per-export **call counter**; `kHighFrequency` suppressed | ● "Imported kernel function X is unimplemented!" at bind time; per-library coverage report (`user_module.cc`) | — | — | ● GPU trace writer + `xe-gpu-trace-viewer` | ○ `ITRACE`/`DTRACE`, `--break_on_instruction` | ● ordinal tables (`xboxkrnl_table.inc`) | ● Canary `<TitleID>.patch.toml` keyed by module hash | ● Canary game-patches | — |
| Vita3K, Citra (m) | ● IPC command logging; Citra's IPC recorder widget | ● unimplemented command 0x… with header dump | ● homebrew on hardware | ● LLE modules as fallback | ○ GPU command recorder | ● GDB stub | ● NID databases, 3dbrew | — | ● GitHub issue per title | — |
| PCSX2, DuckStation (m) | — | — | ● `ps1-tests`, hardware test suites | — | ● GS dumps; only differing frames reported | ● debugger, memory search | ○ ELF/`.sym` import | ● pnach keyed by CRC | ● `GameIndex.yaml` / `gamedb.yaml` traits | — |
| melonDS, mGBA (m) | — | — | ● test ROMs vs real units (`mgba-suite`) | — | — | ● watchpoints, Lua scripting, GDB stub | — | — | — | — |
| MAME (m) | — | — | ● the game's own test mode, PCB notes | — | — | ● `wpset addr,len,w,cond,{action}`, `trace`, `history`, `comadd` | ● `hash/*.xml` software lists | — | ● MAME Testers | — |
| sm64 / OoT / pret / decomp.me | — | — | — | ● **byte-matching**: the rebuilt ROM's SHA1 must equal the original's | — | — | ● `symbol_addrs.txt` (`type:func size:`), decomp.me shared scratches | — | — | — |
| N64Recomp / Zelda64Recomp | — | ○ `stubs`, `ignored` in config | — | ○ | — | — | ● ELF symbols from the decomp, `manual_funcs` | ● patches in C against decomp headers; first-definition-wins override | — | — |
| XenonRecomp / UnleashedRecomp | — | — | — | ● Xenia's PPC tests recompiled (`XenonTests`) | — | — | ○ byte-signature lookup of `__savegprlr_14` | ● `[[midasm_hook]]` (registers, return/jump); weak `__imp__name` override | — | — |
| re3 / reVC | — | — | — | ● **Ship of Theseus**: one function at a time injected into the original exe, switchable back to bisect | — | ○ in-game debug menu | ● mobile builds' symbols (m); `AddressByVersion` across 6 builds | ● `InjectHook` table (`patcher.h`) | — | — |
| OpenRCT2 (m) | — | — | — | ● `openrct2.dll` injected into `rct2.exe`; replays and desync checks against the original | ● replays | — | ○ `addresses.h` | — | — | — |

## 2. Lessons

### 2.1 What worked

1. **Make the boundary talk.** Every HLE emulator logs each OS, kernel or service call with its arguments, and
   logs each unknown or unimplemented one at least once with the caller's address.
   - Xenia gives every export a call counter and a "high frequency" flag, so a log stays readable.
   - Cemu and shadPS4 turn every unresolved import into a generated trampoline that names itself when called.
   - The result is a ranked to-do list that writes itself, and the first answer to "what was it doing before it hung".
2. **Classify the bindings and print coverage.** Xenia prints, per library, how many imports are known, implemented
   or stubbed.
   - It tags each export `kImplemented` / `kStub` / `kSketchy` / `kBlocking`.
   - "Which of the APIs this title uses are fake?" is answered before running anything.
3. **Get ground truth from the real thing, never from intuition.**
   - Test ROMs and homebrew run on hardware: `hwtests`, `pspautotests`, `mgba-suite`.
   - Real firmware libraries run beside the HLE versions: RPCS3 Libraries Control, Dolphin DSP LLE.
   - The original exe sits underneath the new code: re3, OpenRCT2.
   - Byte-matching decomps: the build must hash to the original.
4. **Find code by what it does at runtime, not by reading.**
   - Dolphin's BranchWatch keeps the branches hit during an in-game action and drops those that weren't.
   - CodeTrace follows a value forward: moved, used as pointer, overwritten.
   - MAME's `wpset` and Cheat Engine's "what writes this" are the watchpoint versions.
5. **Record once, replay forever.**
   - FIFO logs and fifo.ci, Xenia GPU traces, RPCS3 `rsx_capture`, PPSSPP `.ppdmp`, PCSX2 GS dumps.
   - A bug report becomes a small replayable artifact, and the corpus becomes a per-commit regression gate.
6. **Key everything to the exact build, with a fallback that survives a rebuild.**
   - Exact keys: RPCS3 `PPU-<sha1>`, Ryujinx build ID, Xenia module hash, PPSSPP `.ppsym` by CRC, re3
     `AddressByVersion`.
   - Fallbacks: shadPS4 `mask` byte patterns, Cemu `import.coreinit.X` symbol-relative addresses.
   - VIctory's own `title_writes.rs` does this by hand: RVAs plus expected entry bytes plus the BLAKE3 of the one
     build they are for.
7. **Pin recovered structs to the binary.** re3's `VALIDATE_SIZE` / `VALIDATE_OFFSET` (about 120 uses) turn a
   drifting layout into a compile error.
   - Its `CPool` layout is `{entries, flags, size, allocPtr}`. A flag byte holds `0x80` = free and `0x7f` = a
     generation, and a handle is `(index<<8)|gen`.
   - `CStreamingInfo` is a per-model-ID array of intrusive lists.
   - These are the shapes to look for in a RAGE title's memory too (`fwBasePool`, *from memory*).
8. **Share names, per function, in diffable files.** splat's `symbol_addrs.txt`, decomp.me scratches, switchbrew
   and 3dbrew tables, PPSSPP's `.ppsym`, Dolphin's map import/export. Names accumulate and attach only to the build
   they were made for.

### 2.2 What did not work

- **Stubs that return success.** This is the most expensive dead end in the survey.
  - Ryujinx's "Ignore Missing Services" and early shadPS4's return-0 stubs let titles get further, then hang or
    corrupt far downstream, where the cause was invisible.
  - The fix everywhere: make every stub's return value explicit and logged, and keep a switch that makes a missing
    call fatal.
- **HLE of something not yet understood.**
  - Dolphin's early DSP HLE was a pile of per-game hacks. The Zelda ucode HLE was rewritten once the microcode had
    been disassembled and understood.
  - RPCS3 dropped HLE SPURS and libsync for the real firmware, because the timing and threading semantics never
    converged.
- **Global speed hacks.** Dolphin, PCSX2 and RPCS3 all moved to accurate defaults plus per-game named behaviours
  (PPSSPP `compat.ini`).
- **Static pattern scans across compiler versions.** XenonRecomp's README says plainly that jump-table patterns vary
  and "there is no fully generic solution". Logging the observed targets at runtime works better.
- **Hash collisions in function recognition.** PPSSPP disables replacement for asinf/acosf and sinf/cosf/tanf
  because they share a hash.
- **Interactive debuggers left to rot.** Xenia's debugger UI went stale, and logs plus traces won. The tools that
  last are scriptable, like PPSSPP's WebSocket API and `wsdbg`.
- **Leaving the original behind too early.** re3's README notes that code-patching mods stopped working once it
  went standalone.

### 2.3 The per-game problem classes

1. **An API is missing, or stubbed and quietly wrong.** The title hangs or aborts later.
2. **Timing.** Fixed-rate assumptions, idle loops, and cycle-eating hacks (PPSSPP's `DrawSyncEatCycles`).
3. **Threading and synchronization.** Waits that are never signalled: RPCS3's main class of hang, found with the
   kernel explorer.
4. **GPU command semantics.** Unknown packets or registers, framebuffer and texture aliasing, readback heuristics,
   shader translation.
5. **Memory.** Address-space layout, write tracking of GPU memory (shadPS4 redesigned it several times), and cache
   behaviour the title assumes.
6. **CPU differences on a native-x86 port.** shadPS4 had to patch three kinds:
   - SSE4a `EXTRQ`/`INSERTQ` on Intel hosts (VIctory hit the same `insertq` race on 2026-11-30);
   - `rcpps`/`rsqrtps`, whose approximations differ bit for bit between vendors;
   - `fs:`/`gs:` thread-block access.
7. **Audio and video decoders,** such as XMA and Atrac.
8. **Online, account and store checks.**

### 2.4 What they hook, stub or patch

| class | examples |
|---|---|
| OS / kernel calls | threads, sync objects, memory mapping, files (path remap), time |
| system services / libraries | Switch IPC services, Wii IOS ioctls, PS3 firmware modules, GDK `XGameRuntime`, `xmem`, `XUser` |
| GPU | command stream (PM4, FIFO, RSX), shaders, framebuffer / EFB copies |
| audio / video | DSP microcode, XMA, Atrac, Bink |
| input | pads, keyboard |
| network | PSN / Live checks, sockets |
| title code | per-game patches keyed by build: FPS unlocks, crash skips, mid-function hooks with explicit registers (XenonRecomp `[[midasm_hook]]`), code caves (`code_alloc`, `.origin = codecave`) |
| CPU instructions | SSE4a, `rcpps`, TLS segment access (shadPS4 `cpu_patches.cpp`) |

## 3. ReverseMe against these techniques, for GTA VI under VIctory

The questions we keep asking, and how ReverseMe answers each one today:

| question | technique (who) | ReverseMe before this round | gap |
|---|---|---|---|
| What does this title function do? | decompile + name as you go (decomps, Dolphin symbol maps) | ● `func`, `explain`, `digest`, `emulate`, `probe`, `ask`/`locate`, name store + `tag` + `pool` | — |
| Which title code wrote this address? | watchpoints (MAME `wpset`, Dolphin MBP, CE) | ○ `bp <addr> write`: ptrace-stops the thread on each hit, one address, unusable on a hot path or under the title watchdog. ○ `fieldwrite` / `xrefdata` statically | **no non-stopping writer log** |
| What OS / GDK call sequence precedes a hang? | OS-call log with args (Xenia, PPSSPP, yuzu); kernel-object explorer (RPCS3) | ○ `profile --engine perf`: off-CPU waits with object, owner and PE stack, but only the state at the sampling instant, not the call history. ○ `trace`/`hook` stop a thread per call. ✗ VIctory's own log is per-module and opt-in | **no flight recorder of the title's import calls** |
| Which imports are HLE, host, or missing? | Xenia coverage report, Cemu / shadPS4 logged stubs | ○ `imports` lists the file's imports; ✗ nothing reads the live IAT VIctory bound | **no live binding / coverage map** |
| Which shader or pass is bad? | FIFO / GPU traces + replay (Dolphin, Xenia, RPCS3) | ✗ (VIctory owns the submit layer: `gpu-pass` attribution, `shader-names.txt`, card meter) | belongs in VIctory |
| Which title structure holds X (pools, streaming, descriptor heap)? | re3 `CPool` / `CStreamingInfo` + `VALIDATE_OFFSET`; CE structure dissect | ○ `classes`/`rtti`/`types`/`fieldio` statically; `read`/`chain`/`deref` live; ✗ no instance census from live memory | **no live object / pool census** |
| How does this build differ from another? | build-keyed symbols + signature fallback (RPCS3, shadPS4 mask, re3 `AddressByVersion`) | ● `builddiff`, `diffreach`, `pool`, `xdiff`; ○ `yara` rules from functions | small: no "patch/hook table keyed by build hash with byte-signature fallback" |
| Is this crash the same bug as yesterday's? | crash-signature DB (Socorro-style), compat DBs | ● `crash` with PDB inline frames, `symstore`; ✗ no signature / grouping | **crash signatures** (also PROFILER-LANDSCAPE.md #8) |
| What code runs only when I do X? | Dolphin BranchWatch, coverage A−B | ○ `profile diff` (statistical) | differential coverage |

## 4. Gaps, ranked by value for the GTA VI work

Value: ★★★ = changes the outcome of a hunt. Effort: S = under a day, M = a few days, L = a week or more.

| # | gap | from | value | effort | status |
|---|---|---|---|---|---|
| 1 | **Import-boundary flight recorder + live binding map** (`calllog`). Every import the title calls, with args, Wine thread, caller and time, in per-thread rings, with no thread ever stopped; plus where VIctory bound each slot (HLE function by PDB name, Wine export, runtime stub). The "what did it call before it hung" and "which APIs are fake" questions | Xenia shims + counters + coverage report; Cemu/shadPS4 logged stubs; PPSSPP typed HLE log | ★★★ | M | **done** (§7.1) |
| 2 | **Who-wrote-this-address without stopping a thread** (`whowrites`). perf hardware data breakpoint per thread; each hit is a kernel sample with registers + stack; writers grouped by decoded store, with the values written | MAME `wpset`, Dolphin memory breakpoints, CE "find out what writes", CodeWeavers' debug-register hunt; PROFILER-LANDSCAPE.md #4 | ★★★ | S–M | **done** (§7.2) |
| 3 | **Live object / pool census**: scan the title's writable memory for qwords that point at RTTI vtables, giving instance counts per class, address ranges, and fixed-stride runs (= pools). Then a pool-shape detector for `{storage, flags, size, itemSize}` with a free bit in the flags (re3 `CPool`, RAGE `fwBasePool`), and handle decode `(index<<8)\|gen` | re3, CE structure dissect | ★★★ | M | open |
| 4 | **Crash and hang signatures + corpus grouping**: `crash --signature` (top named frames minus allocator / std / drop_glue noise) and grouping of a dump folder by signature, with first-seen build | Socorro, compat DBs, fifo.ci corpus model | ★★ | S | open |
| 5 | **Return values in `calllog`** (failure HRESULTs, `E_NOTIMPL` from a stub). Needs a return trampoline with a per-thread shadow stack, and SEH unwinding through it must still work, or else per-import exit breakpoints | Ryujinx/shadPS4 "stubs returning success" lesson | ★★ | M–L | open |
| 6 | **Differential coverage (BranchWatch)**: function sets from perf samples, or from LBR call records (`PERF_SAMPLE_BRANCH_STACK`, no stop), for window A and window B, then A−B | Dolphin BranchWatch | ★★ | M | open |
| 7 | **Hang snapshot verb**: one command that joins `profile`'s wait objects and owners with `calllog`'s last calls per thread, like RPCS3's kernel explorer | RPCS3 kernel explorer | ★★ | S (both halves exist) | open |
| 8 | **Build-keyed hook/patch table with byte-signature fallback**: what `title_writes.rs` does by hand (RVA + expected bytes + build BLAKE3). `sigs make <fn>` (shortest unique masked pattern) and `sigs find` on another build | shadPS4 `mask`, Cemu `import.X`, re3 `AddressByVersion` | ★★ | S–M | open (`builddiff` covers names) |
| 9 | **String arguments in `calllog show`**: decode a pointer argument as UTF-16 / ASCII (file names, `GetProcAddress` names, `XGameRuntime` ids). Read at show time, so possibly stale | PPSSPP argmask typing | ★ | S | open |
| 10 | GPU command capture / replay | Dolphin FIFO, Xenia trace viewer | ★★ | L | VIctory's job (it owns the submit layer) |

## 5. The GTA VI specifics this note relies on

- **VIctory binds the title's IAT itself.** `victory-hle` `HleResolver::resolve` tries the HLE registry and then host
  pass-through. An import it cannot resolve gets a generated per-import thunk (`ThunkBlock`, `ImportSite` with a call
  counter). That is the Cemu / shadPS4 design, and `calllog map` shows those thunks as `(runtime stub: code outside
  any image)`.
- **VIctory's own title hooks key on build bytes.** `title_writes.rs` hooks five title functions by RVA with expected
  entry bytes for build BLAKE3 `b99f876b…`, ported from MiniXS. That is the hand-made form of gap 8.
- **The title has a 30 s watchdog** (`image+0x23cf683`). This is why everything new here avoids stopping threads,
  except for a few milliseconds during the IAT writes.

## 6. Method notes (for the next round)

- Read a project's **HLE dispatch table and its unknown-call branch first**. It is where the RE process shows. Next
  read its patch format, then its debugger.
  - Files read this round: `Core/HLE/HLE.cpp` (PPSSPP), `PPUFunction.cpp` (RPCS3), `ServiceDispatchTableBase.cs`
    (Ryubing), `rpl.cpp` (Cemu), `aerolib/stubs.cpp` (shadPS4), `export_resolver.h` + `shim_utils.h` (Xenia).
- Decomp and recompilation projects teach **gates**, not runtime tools: byte-match, `VALIDATE_OFFSET`, XenonTests.
  In ReverseMe that means checking every recovered struct offset against live memory before trusting it.

## 7. Implemented 2026-12-08

### 7.1 `calllog`: the title's import calls, as a flight recorder

```
reverseme calllog game_scarlett_master.exe map                   # bindings + per-DLL coverage, read-only
reverseme calllog game_scarlett_master.exe map --dll 'XGame*' --all
reverseme calllog game_scarlett_master.exe start --skip '*CriticalSection*,Tls*'
reverseme calllog game_scarlett_master.exe show                  # top imports, threads quiet longest first, last calls
reverseme calllog game_scarlett_master.exe show --thread main --last 50
reverseme calllog game_scarlett_master.exe stop
```

Source: `src/live/CallLog.{h,cpp}`, plus the shared `src/live/LiveTarget.{h,cpp}`.

**Which image is logged.** The default is VIctory's `victory-image-*.dll`, else the image named like the target,
else the main `.exe`. `--module` overrides it.

**`map` (read-only).** It reads the image's import directory from memory, and each IAT slot's current value. Each
target is named through the profiler's symbolizer: the GUID-checked `victory.pdb` for HLE functions, Wine DLL
exports, and content auto-match for the title. Two kinds of slot are flagged:
- data imports and runtime stubs;
- several differently named imports bound to one address (a catch-all stub).

**`start`.**
1. Stops every thread (`PTRACE_SEIZE` + `INTERRUPT`, rescanning for threads created meanwhile). The test target
   was stopped for 0.6–0.7 ms.
2. Has one stopped thread run two `mmap` calls (`liveinj::Syscall`):
   - code, `r-x`;
   - counters and rings, `rw-`. Everything the thunks write lives in a writable page; the installer's
     `/proc/<pid>/mem` writes ignore page protections, but the thunks' writes do not.

   It checks the protections in `/proc/<pid>/maps`.
3. Writes one 159-byte thunk per import, then the IAT slots. A slot is written only while it still holds the value
   that was read.
4. Records each thread's Wine thread id (`TEB+0x48`, with the TEB taken from the stopped thread's `gs` base).
5. Resumes the threads.

**What a thunk does.**
- It uses only `rax`, `r10`, `r11` and flags, which the Windows x64 ABI lets a callee clobber at a call.
- It reads the Wine thread id from `gs:[0x48]`, and picks the thread's slot: `(tid>>2)&1023`.
- It writes `{seq, tsc, import, wtid, return address, rcx, rdx, r8, r9}`, with `seq` last.
- It does `lock inc` on the import's counter, then `jmp [rip]` to the original.
- Nothing returns through our code, so unwinding, SEH and stack walks see the original stack.

**`show`.** It reads the counters and rings with `process_vm_readv`; the 1024 slot headers take one call. Ages come
from the TSC, calibrated against `CLOCK_MONOTONIC` from the install-time pair. It prints:
- TOP IMPORTS;
- THREADS, quiet longest first. `[quiet]` = silent more than 1 s while others call; the last call of a hung thread
  is usually the wait it is stuck in;
- the LAST CALLS of the selected or quietest threads, with arguments and the caller (`module!function+0xOFF`).

**`stop`.** It restores the slots that still point at our thunks, with threads stopped again. The regions stay mapped,
because a thread may be between a thunk's first instruction and its jump. `show` keeps working after `stop`.

**Limits.**
- A call through a pointer the title copied out of the IAT is not seen. The test target shows the common case: with
  `-O1`, a loop that calls `Sleep` loads `__imp_Sleep` into a callee-saved register once, before the loop. A thread
  already inside such a loop keeps calling the old target until it re-enters the function.
- `GetProcAddress` results and delay-load imports are not seen either.
- Two threads whose Wine ids collide modulo 4096 share a ring.
- Return values are not recorded (gap 5).
- Needs ptrace: `ptrace_scope` 0, or a target that allows it, and no other tracer.

### 7.2 `whowrites`: who writes an address, without stopping a thread

```
reverseme whowrites game_scarlett_master.exe 0x7f12a0041f30 8 --dur 5
reverseme whowrites 4242 'victory-image-b99f876b74d4a77f.dll+0x2b41c28' 4 --rw --json > hits.jsonl
```

Source: `src/live/WhoWrites.{h,cpp}`.

**How it watches.** One `PERF_TYPE_BREAKPOINT` event (`HW_BREAKPOINT_W`, or `RW` with `--rw`) per thread, with new
threads picked up every 250 ms. Each event samples `IP | TID | TIME | REGS_USER | STACK_USER`. When
`perf_event_paranoid` allows kernel events, writes the kernel makes on the thread's behalf are caught too.

**How a hit is analysed.**
- The stack is unwound with `.pdata`. When the trap landed in Wine's Unix side, it goes through Wine's syscall frame
  first.
- The store is decoded forward from its function's start. With no `.pdata`, it is decoded backwards from the trap and
  marked `?`.
- For a mov-like store, the value written comes from the sampled registers. For anything else, the value read right
  after the hit is shown.

**What it prints.** One block per (store, stack), with hits, rate, threads and values; then the first hits in order.

**Limits.**
- It needs one of each thread's four debug registers (ENOSPC otherwise).
- The address must be aligned to its length.
- A very hot address costs a trap per write. `--max-hits` caps that, and the kernel throttles past
  `perf_event_max_sample_rate`.

### 7.3 Verification

- `reverseme calllog --selftest` runs a thunk natively. It sets up a fake TEB through `arch_prctl(ARCH_SET_GS)`, with
  the code page `r-x` and the counters and rings `rw-`, then makes 40 calls with 4 register and 2 stack arguments.
  Checks:
  - the results equal the target's;
  - counter = 40;
  - slot owner and head;
  - the last 16 records in order, with their fields;
  - no other slot written.
- `tests/whowrites_calllog.sh build-dc/reverseme` (30 checks, all passing) runs against
  `tests/live_target/rwcalls.c` under wine 11.23. The
  test starts the target with `LD_PRELOAD=ptracer_any.so`, which interposes `prctl`: Wine itself calls
  `PR_SET_PTRACER <wineserver>` at start-up, and that replaced a one-time `PR_SET_PTRACER_ANY`. Checks:
  - `map` coverage and slots;
  - `start` (and refusal of a second start);
  - slots pointing at thunks;
  - `SetEvent` / `Sleep(1)` with arguments and caller on the `caller` thread;
  - the `hanger` thread flagged `[quiet]`, its last calls `Sleep(0x32)` then `WaitForSingleObject(h, 0xFFFFFFFF)`;
  - `--json`;
  - `stop` restoring the slots, and the target still alive;
  - `whowrites` on `g_slot`, two writers:
    - `writer_a`: `mov qword ptr [rip+…], rcx`, values `0xA….`;
    - `writer_b`: `mov …, 0xb0b0`, on thread `writer-b`;
  - stacks unwound to `RtlUserThreadStart`;
  - `reader` absent from the writers, and present with `--rw`;
  - misaligned addresses refused;
  - the target alive after the watch.
- Neither verb has been run on GTA VI yet: the game was not launched or attached in this round.

  On the game, `calllog map` is read-only and safe at any time. `start` and `stop` stop the title for a few
  milliseconds each, and the watchdog allows 30 s.
