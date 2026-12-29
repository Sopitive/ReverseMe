# ReverseMe verb parity: Windows build vs Linux build

Source of truth for "Windows": the `RunCli` dispatch in
`/mnt/windows/Users/<user>/source/repos/ReverseMe/ReverseMe/Cli.cpp`
(126 `cmd == "..."` names). The Linux `Cli.cpp` dispatches a superset (136 names; it adds
`callers`, `builddiff/bdiff`, `classify/jev`, `registrations/registry`, `tagdefs/tagdef/tagstruct`).

- **Before** = worktree `restore` at `027d044` (the commit this branch started from), built and run on 2026-10-09.
- **After** = this branch, same machine, same inputs.
- Test binaries: `reach_tag_test.exe` (store `bins/`), `haloreach.dll` (MCC Steam dir, `--dll`),
  `HaloCampaignEvolved.exe` (UE 5.5, `/path/to/CE_binary_baseline/build_24439566/`),
  `MCC-Win64-Shipping.exe` (UE4).
- Dumps: `/mnt/windows/CrashDumps/MCC-Win64-Shipping.exe.42680.dmp` (native Windows, 144 MB),
  40 UE4SS crash dumps under `/path/to/SteamLibrary/steamapps/common/Halo Campaign Evolved/Meteorite/Binaries/Win64/ue4ss/`,
  and a dump generated under Wine (`crasher.exe`, mingw + `MiniDumpWriteDump`, scratch `WINEPREFIX`; no game was launched).
- Runs used `REVERSEME_ROOT=~/repos/reverseme` and a scratch `REVERSEME_ANNOT_DIR`.

Status key: **OK** works natively; **NS** prints "not supported in this build" (rc 2); **OK\*** works with a caveat (see notes).

## Static / offline verbs

| verb (aliases) | Windows impl | Linux before | Linux after | notes |
|---|---|---|---|---|
| help (-h, --help) | Usage() | OK | OK | text now Linux-truthful: `reverseme` instead of `ReverseMe.exe`, no `run_bridge.bat`, Ghidra section rewritten as native, crash dirs = Proton/Wine, corpora path `/path/to/HaloSourceCorpora` |
| script (rms), repl | Script.h | OK | OK | |
| func (decomp, decompile, dec) | native decompiler | OK | OK | background neighbour **prefetch** restored (see `__prefetch`) |
| __prefetch (hidden) | detached worker, CreateProcess + named mutex | worker verb ran, but `func` never spawned it (no-op) | OK | POSIX port: fork/setsid/exec of `/proc/self/exe`, `nice(19)`, stdio→/dev/null, queue guarded by `flock` on `cache/queue.lock`, liveness = `kill(pid,0)`. `REVERSEME_NO_PREFETCH=1` disables. Verified: `func` spawned `rm __prefetch reach_tag_test.exe --dll …` (RSS ~150 MB) and the cache bucket filled |
| cachegc | native | OK | OK | |
| explain, digest | native | OK | OK | |
| callers | (Linux only) index | OK | OK | |
| callees, calltree, callpath | native index, Ghidra bridge fallback | OK | OK | fallback when the module isn't on disk now returns rc 2 with the error instead of "not supported" |
| index (reindex) | native | OK | OK | |
| funcwrites (funcstores) | native | OK | OK | |
| strsearch (strfind), strings (strdump), bytesearch (findbytes) | native | OK | OK | |
| readstatic (staticread, peek, sread) | native | OK | OK | |
| vcalls (vcall, vresolve) | native | OK\* | OK | two-token form with a bare RVA (`vcalls mod 0x13C390`) built RVA `0xC013C390` and failed; now RVA or VA accepted (same bug exists on Windows) |
| decompilegrep (decompgrep, dgrep), callchain (callgrep) | native | OK | OK | |
| ripxref (xrefcode), iatxref (xrefiat) | native | OK | OK | |
| reach, guards (whynot, guard), whyreached (whyhere, reachedwhen), callsites (callswith, argsites), cases (switch, arms), diffreach | native | OK | OK | `cases` rc 3 on a fn with no dispatch is by design |
| dataxref | native | OK | OK | |
| xrefdata | **Ghidra bridge** (XREFDATA) | OK\* (aliased to `dataxref` only: data-table pointers, no code sites) | OK | native: RIP-relative read/write/lea sites (capstone-confirmed) **+** the `dataxref` data-table pointer pass |
| rtti | native | OK | OK | |
| fieldwrite (xfieldw), fieldread (xfieldr), fieldio (xfieldio, fieldrw) | native | OK | OK | |
| sections (sect, secs), addr (convert, rva2file) | native | OK | OK | |
| tls (tlsdir), tlsslot (tlsindex), ptrchain (chainstatic) | native | OK | OK | |
| vtable `<module> <rva>` (static form) | native | OK | OK | the live form `vtable <addr> <count>` belongs to the live agent |
| tag, untag, tags, find, show, ask, autotag | annotation store | OK | OK | |
| registrations, tagdefs, builddiff, classify | (Linux additions) | OK | OK | |
| symbols (sym) | Symbols.cpp | **broken**: default dir `E:\HaloSourceCorpora` → "(none found)" | OK | Linux default now `/path/to/HaloSourceCorpora` (then `/path/to/...`); `REVERSEME_SYMBOL_DIRS` still overrides |
| ueclasses, ueclass, uestructs, uestruct, ueenums, ueenum, ueglobals | UnrealReflect.h | NS (`RM_NO_UNREAL`) | OK | pure static PE analysis; un-guarded, compiled clean with no source changes beyond the guard. Verified on UE 5.5 and UE4 binaries (below) |
| crash (analyze) | dbghelp + DbgEng (`AnalyzeCrashDump`) + native fallback | NS (`RM_NO_MINIDUMP`) | OK | new portable MDMP reader + x64 `.pdata` unwinder, `src/MiniDump.h` |
| dumpread | dbghelp streams | NS | OK | same reader; image bytes the dump didn't capture come from the verified on-disk module |
| xref | **Ghidra bridge** (XREF / XREFNAME) | NS | OK | native: callers of the containing function — every `call`/`jmp`/`jcc` rel32 site, capstone-confirmed, with the function each sits in. `--all` adds lea/mov address-taken sites; `--max N` |
| entry | **Ghidra bridge** (ENTRY / ENTRYNAME) | NS | OK | native: containing function (analyzer `.pdata` list, contiguous chained-unwind folded) → `// Function :` / `// Entry    :` (+ module+offset, size) |
| imports | native when module on disk, else bridge | NS (verb sat in the live tail) | OK | always the native IAT parser now |
| exports | **Ghidra bridge** (EXPORTS) | NS | OK | native PE export directory: VA, name, ordinal, forwarders; `[pattern]`, `--json` |
| findstr | native when on disk, else bridge | NS | OK | native, bridge semantics: matching strings (case-insensitive, ASCII+UTF-16) **with** up to `--refs 10` referencing instructions + containing function each; `--max 100`, `--min 3` |
| funcs | **Ghidra bridge** (FUNCS) | NS | OK | native: analyzer function list + named executable addresses outside `.pdata` (thunks), names from annotation store / exports, else `sub_<VA>`; `[pattern]`, `--max 500`, `--all`, `--json` |
| label | **Ghidra bridge** + `analyzeHeadless` fallback + GUI `.proj` mirror | NS | OK | native: writes the name into the annotation store (`by=label`) at the containing function's start (as the bridge renamed the containing function). Every verb's name lookup reads the store. The GUI `.proj` mirror is GUI-only (out of scope) |

All Ghidra-form arguments still parse: `verb module+0xRVA`, `verb module <addr|name>...` (several targets for
xref/entry), full VAs, bare RVAs, `sub_<VA>`, names from the store/exports, `--dll <path>`, and a stray `--ghidra` is ignored.

## Live verbs

| verb | Windows impl | Linux before | Linux now |
|---|---|---|---|
| attach, detach, status, read, write, deref, chain, vtable `<addr> <count>` | injector DLL + named pipe | NS | OK — /proc + process_vm_readv/writev (code writes via the agent's POKETEXT) |
| bp (sw/hw/write/access, auto, cond), bpclear, resume, getlogs, watch, hook, unhook | injector DLL + named pipe | NS | OK — persistent ptrace agent (`__rmagent`) over a unix socket; restores int3 bytes + debug registers on detach |
| callnow, call `<slot>`, calljson, setmax | injector DLL + named pipe | NS | OK — register-hijack calls (MS x64 ABI, shadow space, int3 return trap) |
| join | MCC SimpleNetworkLibrary helper, hardcoded offsets | NS | NS by design — use `calljson` with a buffer arg |

The "Windows impl" column (injector DLL + named pipe) has been **restored** in this
build: `win/ReverseMeDll` → `reverseme_agent.dll`, driven by `src/win/LiveWin.cpp`. It was
ported from the original Windows source and is NOT re-tested at runtime here; it builds and
links cleanly. So every live verb now runs on BOTH platforms (Windows via the agent DLL,
Linux via the ptrace agent). `join`/SimJoin is kept as a Windows-only extra.

Details, architecture and verified examples: [LIVE.md](LIVE.md) (Windows section included).

## Out of scope (documented, not ported)

- **GUI**: `ReverseMeRmGui` and the `.proj` label mirror (`WriteProjectLabel`). `LoadProjectLabels` still honours `REVERSEME_PROJECT_DIR` for reading.
- **Ghidra itself** (`GhidraBridge/`, `GhidraPlugin/`, `run_bridge.bat`, `run_export_fast.bat`, `analyzeHeadless`): every verb that needed it is now native; there is no `--ghidra` routing (the flag is accepted and ignored).
- **DbgEng-only crash extras**: symbolised frame names from PDBs (the Windows report printed a symbol only for exact matches). Linux prints module+offset; use `func`/`explain` on it.
- **Per-verb usage strings** printed on argument errors (e.g. `usage: ReverseMe.exe rtti ...`) still say `ReverseMe.exe`; only the main `help` text is rewritten (runtime substitution), to keep this branch's Cli.cpp diff small.

## Verification (commands + trimmed output)

### Bridge verbs (native)

```
$ reverseme xref reach_tag_test.exe+0x13C390
// Callers of: sub_14013C390 @ 0x14013C390   (reach_tag_test.exe+0x13C390)
  0x1401000CF  in  scenario_object_name_search (entry: 0x140100030)   [call  call 0x14013c390]  reach_tag_test.exe+0x1000CF
  0x1412387E2  in  custom_task_block_index_definition (entry: 0x141238720)   [call  call 0x14013c390]  reach_tag_test.exe+0x12387E2
// 2 direct call/jmp site(s).  Indirect dispatch (vtables, fn-pointer tables) is not an xref: see `reach`, `vcalls`, `dataxref`.
(400 ms; agrees with `ripxref` (2 sites, 5.9 s) and `callers` (2 edges))

$ reverseme xref reach_tag_test.exe 0x13C3A0 scenario_object_name_search      # multi-target, addr + name
// Callers of: sub_14013C390 @ 0x14013C390 (reach_tag_test.exe+0x13C390)   <- function containing reach_tag_test.exe+0x13C3A0
  ...
// Callers of: scenario_object_name_search @ 0x140100030   (reach_tag_test.exe+0x100030)
// 0 direct call/jmp site(s). ...        (it is reached through a registration table: see xrefdata below)

$ reverseme entry reach_tag_test.exe+0x13C3A0
// Function : sub_14013C390
// Entry    : 0x14013C390
// Module   : reach_tag_test.exe+0x13C390   (size 135 b, end 0x14013C417)   <- reach_tag_test.exe+0x13C3A0 is +0x10 into it

$ reverseme xrefdata reach_tag_test.exe 0x15AB490          # the string "scenario_object_name_search"
// xrefdata reach_tag_test.exe+0x15AB490  (0x1415AB490): 0 code reference(s) (RIP-relative read/write/lea)
// dataxref reach_tag_test.exe -> +0x15AB490 (VA 0x1415AB490): 1 genuine data reference(s)
  qword  @ RVA 0x1E0E768 (.data)
  reach_tag_test.exe+0x100C7F  in sub_140100C30+0x4F     cmp rax, qword ptr [rip + 0x1d0d922]  (near table entry 0x1E0E768)

$ reverseme exports haloreach.dll --dll ".../Halo The Master Chief Collection/haloreach/haloreach.dll"
// exports haloreach.dll: 3 export(s)
  0x1800103F4  SetLibrarySettings                        ord 3     haloreach.dll+0x103F4
  0x180010468  CreateGameEngine                          ord 2     haloreach.dll+0x10468
  0x180010558  CreateDataAccess                          ord 1     haloreach.dll+0x10558

$ reverseme findstr reach_tag_test.exe scenario_load --max 3
// findstr reach_tag_test.exe ~ "scenario_load": 15 string(s) (showing 3; --max N), 3 code reference(s)
  0x141583C48  "scenario_load"   [ascii reach_tag_test.exe+0x1583C48]
      <- 0x14008F186  in  sub_14008EBE0   [lea]
      <- 0x1401D03D7  in  sub_1401D0190   [lea]
      <- 0x1403365A2  in  sub_1403363E0   [lea]

$ reverseme funcs reach_tag_test.exe scenario_object
// funcs reach_tag_test.exe ~ "scenario_object": 66383 function(s) (.pdata + named), names from the annotation store / exports
  0x140100030  scenario_object_name_search                      reach_tag_test.exe+0x100030  208 b
// 1 match(es)

$ reverseme label reach_tag_test.exe+0x13C3A0 test_label_fn
labeled reach_tag_test.exe+0x13C390 (0x14013C390) -> test_label_fn
// note: reach_tag_test.exe+0x13C3A0 is inside the function at reach_tag_test.exe+0x13C390; the function start was labeled (as the Ghidra bridge did).
$ reverseme entry reach_tag_test.exe test_label_fn        -> // Function : test_label_fn / // Entry    : 0x14013C390
$ reverseme callers reach_tag_test.exe test_label_fn      -> // callers of reach_tag_test.exe+0x13C390   test_label_fn ... 2 caller(s)

$ reverseme imports reach_tag_test.exe
KERNEL32.dll  (201 imports)
  IAT +0x1567090 (VA 0x141567090)  CreateFiber
```

### Unreal reflection (UE 5.5 binary present on disk: Halo Campaign Evolved)

```
$ reverseme ueclasses HaloCampaignEvolved.exe --dll /path/to/CE_binary_baseline/build_24439566/HaloCampaignEvolved.exe --max 8
// engine generation: UE5   <- detected UE5 layout: 14347 FClassRegisterCompiledInInfo / ... rows
// 5912 UCLASS, 6402 USTRUCT, 2392 UENUM recovered from the image
// name cross-check (registration table vs StaticClass literal): 4794 agree, 0 DISAGREE
// size  cross-check (GetPrivateStaticClassBody vs FBoolPropertyParams.SizeOfOuter): 1249 classes have both, 1249 agree
  AActor                                                   2D8     88   146  UObject
(1.2 s for the 230 MB image)
$ reverseme ueclass ... AActor     -> size 0x2D8 (728) align 8, 88 properties, 0x28 PrimaryActorTick Struct<ActorTickFunction>, 0x58:01 bNetTemporary Bool, ...
$ reverseme uestruct ... FVector   -> size 0x18, X/Y/Z LWCReal at 0x0/0x8/0x10
$ reverseme ueenum ... ECollisionChannel -> 34 enumerators, ECC_WorldStatic = 0 ...
$ reverseme ueglobals ...          -> 4 of 4 anchors pinned: FNamePool/GNames +0xD40ED80 (high), GUObjectArray +0xD0B1770 (high), ...
$ reverseme ueclasses MCC-Win64-Shipping.exe --dll ".../MCC/Binaries/Win64/MCC-Win64-Shipping.exe"
// engine generation: UE4 ... 2028 UCLASS, 1288 USTRUCT, 695 UENUM recovered from the image
```

### crash / analyze / dumpread

```
$ reverseme crash /mnt/windows/CrashDumps/MCC-Win64-Shipping.exe.42680.dmp      (0.5 s)
Fault:   C0000005  ACCESS_VIOLATION  --  reading 0xFFFFFFFFFFFFFFFF
In:      haloreach.dll+0x4C0532
Module:  haloreach.dll  loaded @ 0x7FFCEABF0000  (size 0x4EDA000)
         file version 1.3528.0.0
Faulting instruction @ haloreach.dll+0x4C0532   (bytes from dump memory):
   cmp dword ptr [rcx + 0x300], r10d
   => WILD POINTER (fault address 0xFFFFFFFFFFFFFFFF is non-canonical / kernel-space -- the pointer is corrupted).
Call stack (17 frame(s), x64 unwind from .pdata):
  00  haloreach.dll+0x4C0532
  01  haloreach.dll+0x4F72EA
  ...
  14  haloreach.dll+0xDCBE
  15  kernel32.dll+0x1259D
  16  ntdll.dll+0x5AF78
  -- unwind stopped: return address 0 (end of stack)
  unwind data: ntdll.dll: .pdata from disk: /mnt/windows/Windows/System32/ntdll.dll; ...
Recently UNLOADED modules (16 unique ...): nvwgf2umx.dll, halo1.dll, halo2.dll, ...
$ reverseme crash <same> --threads      -> every other thread unwound too (e.g. CrBrowserMain: ntdll -> KERNELBASE -> MCC-Win64-Shipping.exe+0xD3CAB7 -> ...)

# Wine-generated dump, checked against the binary's symbols (x86_64-w64-mingw32-addr2line):
$ REVERSEME_CRASH_DIRS=<scratch WINEPREFIX>/drive_c/users/<user>/AppData/Local/CrashDumps reverseme crash     # newest dump, default-dir discovery
Fault:   C0000005  ACCESS_VIOLATION  --  reading 0x40
Faulting instruction @ crasher.exe+0x16C9   (bytes from on-disk module):
   mov eax, dword ptr [rcx + 0x40]
   => PROBABLE CAUSE: base register rcx = NULL; the dereference of [rcx+0x40] reads/writes a bad pointer.
Call stack (8 frame(s), x64 unwind from .pdata):
  00  crasher.exe+0x16C9      leaf     (addr2line: leaf  crasher.c:16)
  01  crasher.exe+0x16E0      middle   (crasher.c:17)
  02  crasher.exe+0x1711      outer    (crasher.c:18)
  03  crasher.exe+0x173E      main     (crasher.c:19)
  04  crasher.exe+0x10D9      __tmainCRTStartup
  05  crasher.exe+0x1456
  06  kernel32.dll+0x116B9
  07  ntdll.dll+0x110FB
  unwind data: ...; ntdll.dll: .pdata from disk: <prefix>/drive_c/windows/system32/ntdll.dll   (C: -> the dump's own prefix)
Runtime: Wine/Proton (Z:\ module paths / Wine-only modules present)

# UE4SS dumps (40 files): game-DLL stacks unwind when the matching build is found
$ reverseme crash <ue4ss crash .dmp> --modules /path/to/CE_binary_baseline/build_24439566
Call stack (12 frame(s), x64 unwind from .pdata):  00 HaloSimulation_tag_release.dll+0x3F805D  01 ...+0x3F8187 ...
# and refuses a different build honestly:
  -- unwind stopped: UNWIND_INFO of HaloSimulation_tag_release.dll is not in the dump and the module file is unusable
     (/path/to/CE_binary_baseline/build_24439566/HaloSimulation_tag_release.dll has TimeDateStamp 6A6413B4/SizeOfImage 2CE1000,
      dump recorded 6A3DEA7C/2CE2000 -- a different build, not used)
  -- scanned return addresses (heuristic: stack qwords that follow a call instruction) --
# a 0-byte dump: [ERROR] dump file is empty (0 bytes; the writer died before flushing)

$ reverseme dumpread <MCC dump> haloreach.dll+0x4C0520 32
// dump read 32 bytes @ va 0x7FFCEB0B0520  (haloreach.dll+0x4C0520)
0x7FFCEB0B0520  F6 C1 01 74 24 41 0F B7 C9 48 8D 04 49 49 8B 4C  |...t$A...H..II.L|
$ reverseme dumpread <wine dump> crasher.exe+0x16C0 16
// dump read 16 bytes @ va 0x1400016C0  (crasher.exe+0x16C0)  [not captured in the dump; bytes from on-disk .../crasher.exe]
```

`crash --list` on this machine: 0 dumps in the default dirs (no Proton prefix under any Steam library has
`AppData/Local/CrashDumps` content today); the real dumps above were passed by path.

### Crash-dump implementation notes (`src/MiniDump.h`)

- Streams: SystemInfo, Exception (+context), ThreadList (+contexts, stacks), ThreadNames, ModuleList
  (incl. VS_FIXEDFILEINFO → file versions without touching disk), UnloadedModuleList, MemoryList, Memory64List,
  MiscInfo (PID), CommentStreamA/W. The dump is `mmap`ed (size-agnostic).
- Unwinder: RtlVirtualUnwind semantics — UNWIND_INFO v1/v2, all GPR ops (PUSH_NONVOL, ALLOC_SMALL/LARGE,
  SET_FPREG, SAVE_NONVOL(_FAR), PUSH_MACHFRAME), prolog-offset awareness for frame 0, chained unwind info,
  leaf frames. Stops honestly (reason printed); falls back to a call-site-verified stack scan when <4 frames.
- Module bytes: dump memory first; else the on-disk file located via the recorded path with drive mapping
  (`Z:` → `/`, `C:` → the dump's own Wine prefix `drive_c`, every mounted volume under `/mnt`, `/run/media/<user>`,
  `/media`, `REVERSEME_DRIVE_MAP="C=/path;E=/path"`), `--modules <dir>`, `--dll <file>`, the module profile /
  `dllpaths.txt`, and the dump's directory; components resolve case-insensitively. A file is used only if its
  PE TimeDateStamp + SizeOfImage match the dump.
- Default dump dirs: `REVERSEME_CRASH_DIRS` (`:`/`;`-separated), every Steam library (from
  `libraryfolders.vdf`) `steamapps/compatdata/*/pfx/drive_c/users/*/AppData/Local/CrashDumps`, and
  `~/.wine/drive_c/users/*/AppData/Local/CrashDumps`.
