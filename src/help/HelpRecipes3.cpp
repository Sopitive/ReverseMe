// HelpRecipes3.cpp -- task recipes: live process, builds, batch, crash, whole binary, names.
// Every static command here was run against haloreach.dll / reach_tag_test.exe; the live
// steps follow docs/release/LIVE.md (they need a running process, so they were not run).
#include "help/HelpData.h"

namespace rmhelp {

void AddRecipes3(std::vector<Recipe>& v) {
    v.push_back({"live-pointer-chain", "Follow a pointer chain in a running process",
        "live memory read pointer chain deref offsets cheat engine game globals runtime value",
        R"RM(Goal: read a value that sits behind pointers (global -> object -> field) in a running
process, and know which hops the file itself can already answer.

1. Find the root global and the offsets statically (no process needed):
     reverseme ptrchain mylib.dll "[0xC1A238]+0x10"
   Look for: each hop is tagged [STATIC] (the file answers it) or [RUNTIME-ONLY] with a
   `why:` line. A BSS global ("0 on disk") is only filled at run time, so read it live.
   Grammar: [0xRVA] = load a qword at that RVA, +0xN = add, [+0xN] = add then load,
   gs:[0x58] = TEB TLS array, [idx@0xRVA] = TLS slot whose index lives at that RVA.
     reverseme ripxref mylib.dll 0xC1A238 --max 3
   Look for: `write in <fn>` sites -- the functions that store the pointer you will follow.
2. Attach (Linux: ptrace; the target keeps running):
     reverseme attach game.exe
   Look for: "Attached to PID <n>". Memory verbs below work even if the agent did not start.
3. Read the root global, then walk the chain:
     reverseme read mylib.dll+0xC1A238 8
     reverseme deref mylib.dll+0xC1A238 0x40
     reverseme chain mylib.dll+0xC1A238 0 0x20
     reverseme chain mylib.dll+0xC1A238 0,0x10 16
   Look for: `read` prints ADDR=, SIZE= and a hexdump. `chain` reads a pointer at
   (current + offset) for each offset, prints one line per hop ([i] +off  address -> value),
   then FINAL= and a hexdump of <size> bytes at the last pointer. So `0 0x20` dumps the
   object the global points to (field +0x10 is at dump offset 0x10), and `0,0x10`
   follows the pointer stored in that field. `module+offset` is resolved against the live
   module base each time (relocation-safe); a bare hex value is an absolute VA.
4. If the object has a vtable, name its class:
     reverseme vtable 0x1400030A0 4
   (live form: an object ADDRESS and a slot count; each slot shows module+offset). Then
   look the slots up statically with `reverseme entry mylib.dll <rva>`.
5. Detach when done (restores every patched byte, clears debug registers):
     reverseme detach

Worked example, static half (haloreach.dll, Halo: Reach)
     reverseme ptrchain haloreach.dll "[0xC1A238]+0x10"
       hop 0  [0xC1A238]              [RUNTIME-ONLY]
               *(u64*)(+0xC1A238) in .data = 0 on disk
     reverseme ripxref haloreach.dll 0xC1A238 --max 3
       haloreach.dll+0x14254  write in ResolveScenarioMapFile+0x94  mov qword ptr [..], rbx

If it does not work: `attach` needs ptrace permission (kernel.yama.ptrace_scope = 0, or a
Steam-launched game). Without a session the verbs print "Not attached (missing/invalid
session file: ...)". Values change while the game runs: re-read, do not trust an old dump.
See also: help ptrchain, help chain, help live, howto live-breakpoint
)RM"});

    v.push_back({"live-breakpoint", "Set a breakpoint in a running process and log the arguments",
        "debugger breakpoint watchpoint data breakpoint conditional log arguments registers pause int3 hardware",
        R"RM(Goal: stop (or just log) when a function runs or a variable is written, and see the
argument registers.

1. Find the address statically first:
     reverseme func mylib.dll CreateWidget
     reverseme addr mylib.dll 0x45814
   Look for: the prototype line tells how many arguments matter (Windows x64: arg1=rcx,
   arg2=rdx, arg3=r8, arg4=r9). Use module+0xRVA in live verbs; it survives relocation.
2. Attach:
     reverseme attach game.exe
3. A logging breakpoint (does not pause the game):
     reverseme bp mylib.dll+0x45814 hw auto
     reverseme watch
   Look for: one "Breakpoint Hit" block per call with tid, RIP (module+offset) and
   RAX/RCX/RDX/R8/R9 = the arguments. `watch` polls every 500 ms (Ctrl-C stops);
   `reverseme getlogs` drains the log once instead.
4. A conditional one: log only when an argument has a value (reg==value, reg is
   rcx/rdx/r8/r9/rax):
     reverseme bp mylib.dll+0x45814 sw auto rdx==0x10
5. A pausing breakpoint, then inspect and continue:
     reverseme bp mylib.dll+0x45814 hw
     reverseme status
     reverseme resume
   Look for: status says "agent: PAUSED tid=..." and prints the captured registers.
6. A data watchpoint (who writes this variable?):
     reverseme bp mylib.dll+0xC1A238 write 8
   Look for: RIP in the hit is the instruction AFTER the store; `reverseme entry mylib.dll
   <that rva>` names the writing function. `access` instead of `write` also catches reads.
7. Clean up:
     reverseme bpclear mylib.dll+0x45814
     reverseme detach

Safety: `detach` restores every int3 byte and clears debug registers. Prefer hw / write /
access breakpoints (debug registers, at most 4) for long sessions: they vanish if the agent
dies. A software (sw, int3) breakpoint left behind by a kill -9 of the agent crashes the
target on its next hit -- never kill the agent, always detach.
Worked example, static half (haloreach.dll, Halo: Reach)
     reverseme func haloreach.dll Player_SetUnit
       int __fastcall Player_SetUnit(int a1, int a2)       <- watch rcx and rdx
     reverseme addr haloreach.dll 0x45814
       RVA 0x45814   VA 0x180045814      -> bp haloreach.dll+0x45814 hw auto
If it does not work: "ERR no HW slots" = 4 hardware breakpoints already set (bpclear one).
"breakpoint/hook/call agent did NOT start" after attach = ptrace refused; memory verbs still
work.
See also: help bp, help watch, help status, help live, howto live-hook
)RM"});

    v.push_back({"live-hook", "Hook a function in a running process and log every call",
        "hook log calls trace arguments replay call function in process callnow calljson",
        R"RM(Goal: log each call of a function with its arguments, and optionally call it yourself.

1. Pick the function and read its prototype statically:
     reverseme func mylib.dll CreateWidget
     reverseme callers mylib.dll CreateWidget
   Look for: the argument count on the prototype line (arg1..4 = rcx, rdx, r8, r9), and in
   `callers` whether it runs often (a hot function floods the log).
2. Attach and hook (a software breakpoint at the entry that logs and continues):
     reverseme attach game.exe
     reverseme hook mylib.dll+0x45814
   Look for: OK.
3. Read the log:
     reverseme watch
     reverseme getlogs
   Look for: one block per call: RIP (module+offset), RCX/RDX/R8/R9 = arguments 1-4, plus
   dumps of the memory they point at. `watch` repeats every 500 ms (`watch 200` = faster),
   Ctrl-C stops it; `getlogs` prints new entries once.
4. Replay a captured call (slot 0 = the first recorded call; `setmax <n>` sets how many are
   kept), or call a function with no arguments:
     reverseme call mylib.dll+0x45814 0
     reverseme callnow mylib.dll+0x1598
   Look for: OK RET=0x... (the value in rax). For other arguments write a JSON spec and use
   `reverseme calljson <file.json>` (see `reverseme help calljson`). These run code inside
   the target: only call functions whose side effects you understand.
5. Remove the hook and detach (restores the patched bytes):
     reverseme unhook mylib.dll+0x45814
     reverseme detach

Worked example, static half (haloreach.dll, Halo: Reach)
     reverseme callers haloreach.dll Player_SetUnit
       // callers of haloreach.dll+0x45814  Player_SetUnit  698 b  11 caller(s) ...
         haloreach.dll+0x440A4    Player_ApplyLoadoutState   1190 b   4 caller(s)
     -> hook haloreach.dll+0x45814 ; watch
If it does not work: "Agent error (not attached, or agent not running)" = attach again (and
check ptrace_scope). `call <slot>` needs that address to have been hooked first. A hook is
an int3: never kill -9 the agent while it is set -- `detach` instead.
See also: help hook, help watch, help call, help calljson, howto live-breakpoint
)RM"});

    v.push_back({"compare-builds", "Compare two builds of a binary and carry names across",
        "builddiff diff two versions patch update new build old build port names match functions bindiff",
        R"RM(Goal: match the functions of an old and a new build, see what changed, and copy the
old build's names/tags onto the new one.

1. Match the two files (paths to each build; the module name says which store it is):
     reverseme builddiff mylib.dll --a /path/old/mylib.dll --b /path/new/mylib.dll
   Look for: "matched N (x% of A)" with how each match was found (names, strings, structure,
   propagated, callee-tuple, thunks), "N CHANGED structurally", and "only in A / only in B"
   (removed / added or unmatched functions).
2. List what changed between them:
     reverseme builddiff mylib.dll --a /path/old/mylib.dll --b /path/new/mylib.dll --changed
   Look for: the "CHANGED functions (A -> B), largest first" list; decompile both sides with
   `func` to see the difference.
3. Port the annotations (names, tags, notes) from A to B (writes B's store, by=builddiff):
     reverseme builddiff mylib.dll --a /path/old/mylib.dll --b /path/new/mylib.dll --port
   Look for: "ported N record(s) into build <sha>... (M left alone: B already had a verdict;
   K had no match)". Existing names in B are never overwritten.
4. Check that something still runs in the new build (names, or "0xA:0xB" RVA pairs):
     reverseme diffreach old.dll new.dll --batch-args CreateWidget,DestroyWidget
   Look for: the status column: STRIPPED-IN-B (reachable in A, not in B), ABSENT-IN-B
   (no such name in B), UNREFERENCED-IN-BOTH. Verify LIKELY-cut rows live before acting.

Worked example (Steam vs Xbox-store haloreach.dll, Halo: Reach)
     reverseme builddiff haloreach.dll --a <steam>/haloreach.dll --b <xbox>/haloreach.dll \
         --port
       // matched 30393 (90.6% of A): names 3, strings 1529, structure 24957, ...
       // ported 3327 record(s) into build f9f39cf058ff28c2... (... 27 had no match)
     reverseme diffreach reach_tag_test.exe haloreach.dll --batch-args player_reset
       player_reset      REACHABLE-DIRECT       ABSENT                 ABSENT-IN-B
If it does not work: builddiff's --a/--b and diffreach's --dll-a/--dll-b are one-shot
paths: they are analysed (and indexed on first use) but never recorded in
.reverseme/dllpaths.txt, so `mylib.dll` keeps meaning the file you work on. Check with
`reverseme names mylib.dll stats` (the `binary` line).
See also: help builddiff, help diffreach, help names, howto import-names
)RM"});

    v.push_back({"batch-script", "Run many queries in one process with script or repl",
        "batch many commands file automation rms variables stdin pipe json agent faster",
        R"RM(Goal: answer many questions about one binary without paying the start-up cost (load +
index, 0.1-1 s) for every command.

1. Write the commands to a file, one per line, exactly as on the command line minus
   `reverseme` and minus the module:
     # q.rms -- `#` and `//` start comments
     module mylib.dll
     $f = CreateWidget
     entry 0x45830
     callers $f
     fieldio 0x1CC --in $f
   Directives: `module <name>` (injected into every line), `dll <path>` (same as --dll),
   `$x = value` (then use $x). A line starting with `!` is passed through untouched.
2. Run it:
     reverseme script q.rms
   Look for: each command echoed as `$ <verb> <module> ...` (what really ran), its output,
   then `// [N ms]`; at the end "=== script summary: N command(s), N ok, N failed ...".
   A failing line is reported and the run continues (--stop-on-error stops instead).
3. Machine-readable: one JSON object per line, then a summary object:
     reverseme script q.rms --json
   Look for: {"line":4,"cmd":"entry ...","ok":true,"exit":0,"ms":307,"result":{"text":...},
   "error":"<stderr>"}.
4. From a pipe (`-` = stdin; the module can be given after the file):
     printf 'addr 0x45814\nentry 0x45830\n' | reverseme script - mylib.dll
5. Interactive / agent use: `repl` keeps the analysis warm and answers line by line
   (`quit` or end of input exits):
     reverseme repl mylib.dll

Worked example (haloreach.dll, Halo: Reach) -- the q.rms above with `module haloreach.dll`
and `$f = Player_SetUnit`:
     reverseme script q.rms
       $ entry haloreach.dll 0x45830
       // Function : Player_SetUnit ...   // [312 ms]
       $ callers haloreach.dll Player_SetUnit ...  // [226 ms]
If it does not work: a line whose first argument already names a module (x.dll / x.exe)
gets no injected module. Verbs without a module (symbols, help, status, ...) never get one.
See also: help script, help repl, help output
)RM"});

    v.push_back({"crash-dump", "Read a crash dump (.dmp): where it crashed and why",
        "minidump dmp crash access violation fault stack trace exception wer crashdumps",
        R"RM(Goal: find the faulting instruction, the probable cause and the call stack of a Windows
minidump, as module+offset you can decompile.

1. Find dumps (Linux: every Wine/Proton prefix's .../AppData/Local/CrashDumps,
   ~/.wine, and the folders in REVERSEME_CRASH_DIRS):
     reverseme crash --list
   Look for: one line per .dmp, newest first. `reverseme crash` alone analyses the newest.
2. Analyse one:
     reverseme crash game_crash.dmp
   Look for, top to bottom: "Fault:" (exception code and access), "Faulting instruction @
   module+0xRVA" with the disassembled instruction, PROBABLE CAUSE (null / -1 / freed /
   wild pointer, with the register that held it), "Registers:" (-> where each value
   points), "Call stack" (x64 unwind; frame 00 = the crash site), loaded modules.
   Useful options: --threads / --all-threads (every thread's stack), --frames N,
   --modules <dir> (where the matching .exe/.dll files are, for unwinding).
3. Read memory captured in the dump (a stack slot, the object a register pointed at):
     reverseme dumpread game_crash.dmp 0x7FFFC49050C0 32
     reverseme dumpread game_crash.dmp game.dll+0x3A77D34 16
     reverseme dumpread game_crash.dmp 0x1D2F0000 8 --chain 0x10,0x8
   Look for: a hexdump plus "qwords (resolved)" with -> module+offset for code pointers.
   Image bytes the dump lacks are read from the verified module file.
4. Then go static on the crash site:
     reverseme func game.dll+0x3A77D34
     reverseme whyreached game.dll 0x3A77D34

Worked example: no game dump existed here, so the verbs were checked on a Linux minidump:
     reverseme crash <crash.dmp>
       Faulting instruction @ libxul.so+0x3A77D34   (bytes from dump memory):
          mov qword ptr [r15], rax                <- R15 = 0: a null-pointer write
       Call stack (1 frame(s), x64 unwind from .pdata):
         -- unwind stopped: no .pdata for libxul.so (no PE header ...)
If it does not work: "unwind stopped: no .pdata" = the module file was not found or does not
match (TimeDateStamp + size are checked): pass --modules <dir>, or REVERSEME_DRIVE_MAP=
"C=/path/to/drive_c" so Windows paths in the dump map to your files.
See also: help crash, help dumpread, help whyreached
)RM"});

    v.push_back({"decompile-all", "Decompile a whole binary to C (and make it compile)",
        "dump everything all functions export source c files whole program emit compile clang folder",
        R"RM(Goal: one .c file per function for the whole module, or grouped source files that compile
with clang.

1. Try a sample first (every K-th function), into a scratch folder:
     reverseme decompile-all mylib.dll --sample 40 --out work/mylib --jobs 8
   Look for: "decompile-all mylib.dll: N functions  warm X s  total Y s" and the status
   counts (ok / fail / timeout / crash). Here --out is a DIRECTORY (not the usual stdout
   redirect). It holds fn/<RVA>.c (one function each, auto names like sub_ on purpose) and
   status.jsonl: {"rva":"0x6680","status":"ok","ms":219.0,"bugs":0,"asm":0,...}. "bugs" > 0
   means a `// [dc] ... (decompiler bug)` marker, "asm" counts `__asm { }` blocks.
2. The whole module (minutes on a big binary; --resume continues an interrupted run, a
   worker past --timeout S (default 120) is replaced and the function marked timeout):
     reverseme decompile-all mylib.dll --out work/mylib --jobs 8
   Other selections: --range 0x1000-0x50000, --list rvas.txt.
3. Turn it into source files with names, headers and globals, and compile-check them:
     reverseme emit mylib.dll --out work/mylib --compile --jobs 8
     reverseme emit mylib.dll --out work/mylib --fix --jobs 8
   Look for: "emit mylib.dll: N functions -> M files in .../src", the grouping counts, and
   "before fixes: N/N functions compile (x%)"; --fix repairs what does not compile (up to
   --fix-rounds 6). Per-function verdicts are in compile.jsonl. Needs clang on PATH (or
   --clang <path>).
4. Typed output: add --types to both commands (struct pointers and p->field_1CC instead of
   *(_DWORD *)(p + 0x1CC); also writes types.h). The first run builds the type database.
     reverseme decompile-all mylib.dll --sample 400 --types --out work/mylib-typed

Worked example (haloreach.dll, Halo: Reach)
     reverseme decompile-all haloreach.dll --sample 40 --out work/hr --jobs 8
       decompile-all haloreach.dll: 839 functions  warm 0.5 s  total 1.2 s
         ok       839
     reverseme emit haloreach.dll --out work/hr --compile --jobs 8
       emit haloreach.dll: 839 functions -> 103 files in work/hr/src  (0.6 s)
       before fixes: 839/839 functions compile (100.0%)
If it does not work: never point --out at a folder you care about (it is overwritten).
Generated code is evidence, not source: check important functions with `func --check`.
See also: help decompile-all, help emit, help decompiler, howto decompile-check
)RM"});

    v.push_back({"msvc-rebuild", "Rebuild a binary per function with MSVC",
        "msvc cl visual studio rebuild recompile byte match matching decompilation per function manifest probe chkstk gs0 ltcg custom convention callee registers tail jump flags region os ot",
        R"RM(The short way: one command for the whole loop, run again after every round of edits.
     reverseme rebuild mylib.dll work/mylib
     reverseme todo work/mylib
     (edit work/mylib/src/*.c)
     reverseme rebuild mylib.dll work/mylib
   Look for: "N of M compiled functions are right", the change since the last rebuild, and
   REGRESSION lines (functions that were right before). Only what changed compiles and runs.
   `todo` lists what to fix next. The steps below are the same thing by hand.

Goal: a source tree that MSVC compiles as written (C++ or C11), plus per-function facts a
rebuild needs: the stack probe, registers kept across calls (LTCG), tail jumps, the region's flags.

1. Decompile the whole module (see `howto decompile-all`), then emit for MSVC:
     reverseme decompile-all haloreach.dll --out work/hr --jobs 16
     reverseme emit haloreach.dll --out work/hr --target msvc --flags-map regions.csv
   (regions.csv: your compile-flag regions, see tools/msvc/regions.example.csv; optional.)
   Look for: "manifest.jsonl: 33550 functions, stack probe 2554, callee_regs 5079, ..." and
   "target msvc: 20 functions left out" (__asm and __int128 bodies; externs.h says why each).
2. Build: the tree's Makefile runs cl per file, C++ by default (MSVC 19.16 and later), C11
   with MSVC_LANG; per-file flags come from the regions map and the probes:
     make -C work/hr -j16 MSVC_CL=cl
     make -C work/hr -j16 MSVC_CL=cl MSVC_LANG="/TC /std:c11"
   Under Linux point MSVC_CL at a wrapper that runs cl.exe under wine. Not CL: cl.exe reads
   that variable as options. cl needs the compiler's whole include path: <intrin.h>,
   <stdarg.h>, <malloc.h> (the toolset's include folder) and the Windows SDK / UCRT headers
   (INCLUDE and LIB set, as a VS developer prompt does; a wrapper must export them). A
   toolchain folder with only cl.exe stops at `#include <intrin.h>`.
3. Per function, read work/hr/manifest.jsonl (one JSON line each):
     {"rva":"0x7E4500",...,"probe":48,"frame":48,"callee_regs":[],"opt":"/Ot /Gs0",
      "ret_type":"__int64","ret_width":8,"tail":null}
   probe N: the function opens with `mov eax, N; call __chkstk; sub rsp, rax`; N < 4096 only
   comes out with /Gs0. callee_regs: volatile registers it keeps across a direct call whose
   code does not write them (callee_sites names each call), the mark of /GL /LTCG. opt: the
   region's flags. tail: "direct" (tail_to) or "indirect" (`jmp [mem]`).
   eha: the prologue stores -2 into a frame slot (the unwind state of a /EHa build); the
   file gets /EHa. gs: the /GS cookie (gs_cookie, gs_check); /GS makes the cookie itself only
   when the C has a buffer local (the file says which; RM_NOGS keeps /GS from adding one where
   the original has none). lang / region_tag: the regions file's language and tag (a c region
   builds as C; MSVC_CL_<tag> picks its compiler). helpers: direct callees only this function
   calls. tls: the rm_tls_* variables the text uses (externs.h declares them; a typed block
   `*(t_tls **)(gs + idx * 8)` is the struct variable rm_tls_<cell>; --tls-index-global names
   the index global when no object carries its name).
   ret_void / ret_narrowed / params_narrowed: the prototype was changed on purpose (no caller
   reads the result; every caller reads eax at most) and why (docs/EMIT.md), so a test can
   tell that from a regression. The msvc sources also carry `/* RM:probe N */`, `/* RM:eha */`
   and `/* RM:gs cookie check */` lines (and empty RM_PROBE / RM_EHA / RM_GS macros a build
   can define to a __pragma).
4. Compare with the stock code: reverseme bytecmp <module> <tree> <obj dir> (docs/BYTECMP.md).
If it does not work: an error in externs.h stops every file; send that line. `--compile`
checks the clang tree only. Typed trees (--types, user types) compile too: emit adds the
pointer casts C++ needs.
See also: help emit, howto decompile-all (docs/EMIT.md, docs/BYTECMP.md)
)RM"});

    v.push_back({"emit-bytes", "Mix original bytes with decompiled C (a hybrid image)",
        "hybrid mix original bytes machine code decompiled c bytes.S emit bytes equiv ledger exception handling catch except unwind pdata xdata relink assembler fixup rebuild verify",
        R"RM(Goal: link a module from decompiled C where the translation is verified and from the ORIGINAL machine
code where it is not (functions that differ, cannot be checked, have catch/__except handlers, or are
not C at all).

1. Decompile, then emit with a selection (any one source, or several together):
     reverseme decompile-all mylib.dll --out work/m --jobs 16
     reverseme emit mylib.dll --out work/m --bytes-from-equiv rows.jsonl --bytes-class differs,fault \
         --bytes-eh catch --bytes 0x7E4500,object_new
   rows.jsonl: the rows of tools/emit/equiv.py (`rva`, `cls`); --bytes-class takes verdicts
   (differs, uncheckable, not-run, fault ...) or its raw classes. --bytes-ledger takes a ledger_v
   export (reverseme sql mylib.dll "SELECT rva,status,equivalent FROM ledger_v" > ledger.txt, csv or
   tsv with an rva column); --bytes all keeps everything as bytes (a check of the machinery).
   Any --bytes* option also keeps the functions emit leaves out today, and the callees the C side
   calls that nobody defines. Look for: "exception handling (N functions ...)" with the size of the
   fallback per policy, and "original bytes: N functions, B code bytes in bytes.S".
2. Assemble and link: bytes.S is plain COFF source for clang (ml64 cannot spell the fields):
     clang -c --target=x86_64-pc-windows-msvc work/m/bytes.S -o work/m/bytes.obj
   Link bytes.obj with the C objects (make -C work/m) and the data image globals.S (lld-link or
   MSVC link.exe). Each blob sits under the function's own symbol, so C callers and callees bind to
   it; .pdata/.xdata for the blobs come from bytes.obj and the linker sorts the table.
3. Read work/m/bytes.json: one entry per blob with every reason ("equiv:call-count", "eh:catch",
   "omitted", "no-c:...", "user", "dep:..."), its pieces, fixup counts and eh kind; "stayed_c" lists
   selected functions the byte copy could not keep valid (they stay C).
4. Check the link: reverseme bytesverify work/m mylib.dll linked.dll link.map
   (identical outside the fixed fields, every field points where the original's did, unwind data,
   base relocations). --map pieces.tsv lists original and linked addresses, for a test host that
   loads both images under Wine and compares calls, unwinding and exceptions.
If it does not work: "no symbol for 0x..." means the target is outside every data object or
function the tree knows (rerun with the function's owner in --bytes); an unknown language handler
or a short branch to non-adjacent code leaves the function C.
See also: help emit, howto msvc-rebuild, howto link-dll (docs/EMIT.md, "Original bytes")
)RM"});

    v.push_back({"link-dll", "Link the emitted tree into a DLL",
        "link dll relink lld-link link.exe relocation pointer vtable globals.S section iat import export delayload load wine rebuilt entry base reloc",
        R"RM(Goal: the emitted tree links into a DLL whose data is the image's, with every pointer in it (vtables,
function-pointer tables, pointers between objects) pointing at the rebuilt symbols, and that loads
like the original.

1. Decompile and emit (the data image and the recipe are always written; --link also applies the
   few C text fixes a linked DLL needs, docs/EMIT.md "Linking the tree"):
     reverseme decompile-all mylib.dll --out work/ml --jobs 16 --types
     reverseme emit mylib.dll --out work/ml --types --link
   Look for: "relocations: 73995 (0 in code, 73967 in data, ...): function 31430, ... unresolved 0",
   "link recipe: exports 3, import libraries 25, delay-loaded DLLs 6 ..., entry sub_1807888C4" and
   "globals.S: 3 sections ...". unresolved > 0 names the pointers no symbol covers.
2. Compile and link (clang + lld-link; needs llvm-dlltool and, for delay-loaded DLLs, delayimp.lib):
     make -C work/ml -j16                     # every src/*.c into obj/
     make -C work/ml dll MSVC_LIB=<dir with delayimp.lib>      # work/ml/rebuilt/mylib.dll
   `make dll` assembles globals.S (the data sections, in the image's order and spacing, with
   `.quad symbol+addend` for each relocated pointer), builds imports/<dll>.def into import
   libraries (llvm-dlltool; by name and by ordinal, any name), and runs `lld-link @link.rsp`:
   /DLL /NODEFAULTLIB /ENTRY:<the image's entry function> /DEF:exports.def (ordinals as in the
   image) /BASE /DYNAMICBASE /DELAYLOAD:<each delay-imported DLL> /OPT:NOREF /OPT:NOICF.
   For link.exe: emit --target msvc, then `make dll MSVC_LINK=link MSVC_LIBTOOL=lib CLANG=clang`
   (globals.S is assembled by clang either way), or reverseme msvcbuild <tree> <work> --link.
3. Check it without running it: reverseme relocverify mylib.dll work/ml
   work/ml/rebuilt/mylib.dll <map> (lld-link ... /lldmap:<map>): every relocated pointer of the
   original resolves to the same symbol + offset in the rebuilt data; sections are compared.
4. Load it in a throwaway host (tools/emit/loadhost.c, mingw-w64): LoadLibrary runs the static
   initialisers and DllMain, the exports are resolved but not called:
     x86_64-w64-mingw32-gcc -O1 -o loadhost.exe tools/emit/loadhost.c
     WINEPREFIX=<existing prefix> wine loadhost.exe 'Z:\path\mylib.dll' --unload
   A first-chance exception prints the registers and the image offsets of the stack; lld-link
   /lldmap names the function. `--dump file` writes the writable sections after attach; compare
   original and rebuilt with reverseme initcmp <orig> <tree> <map> a.dump b.dump:
   which objects the start-up changed, and which of those the rebuilt DLL changed the same way.
If it does not work: "undefined symbol: sub_X" is a call into the middle of a function (the tree
traps it, rm_support.S); GetLastError 998 is a crash in DllMain (read the offsets above); 126 a
missing import. docs/EMIT.md "Linking the tree" lists what the three known load blockers were.
See also: help emit, howto decompile-all, howto msvc-rebuild (docs/EMIT.md)
)RM"});

    v.push_back({"reuse-names", "Reuse names from another build (a symbol table, a CSV) in the emit",
        "names import csv another build symbol table pdb map reuse rename emit function names rva",
        R"RM(Goal: give the functions of an emitted tree real names taken from another build's symbol
table (a debug build, a PDB dump, a linker map), instead of sub_<VA>.

1. Write the names as CSV, one function per line: the RVA (or VA) in this build, then the name.
   A header line is fine; .txt (`rva name`) and .json work too:
     rva,name
     0x2D49B4,object_new_wrapper
     0x76A80,player_unit_notify
   Names for the same functions in another build come from `builddiff` / a bridge you made.
2. Import them into the annotation store (the store is keyed by this binary's SHA-256, so
   the names never leak onto another build). Try --dry-run first:
     reverseme names haloreach.dll import --from file names.csv --dry-run
     reverseme names haloreach.dll import --from file names.csv
   Look for: "3 new, 0 overwritten, 0 unchanged, 0 kept" and "wrote 3 record(s) (by=import)".
   An existing real name is kept unless --force; --confidence high|med|low sets the rating.
3. Decompile and emit as usual; the names are applied by decompile-all and emit:
     reverseme decompile-all haloreach.dll --out work/hr --jobs 16
     reverseme emit haloreach.dll --out work/hr --target msvc
   Look for: `__int64 __fastcall player_unit_notify(int a1, unsigned int a2)` in src/*.c,
   and "name":"player_unit_notify" in manifest.jsonl. After an import, `emit` alone also
   applies them to an old decompile-all folder (names and call sites; local variables keep
   the text they were decompiled with).
If it does not work: "skipped: N func names not in code" means the RVA is not a function
start of this build; `reverseme entry haloreach.dll <rva>` shows the function holding it.
See also: help names, howto msvc-rebuild (docs/EMIT.md)
)RM"});

    v.push_back({"export-names", "Export names to IDA or Ghidra (or JSON / CSV)",
        "ida ghidra script apply names rename database idapython java csv json share",
        R"RM(Goal: apply the names ReverseMe knows (store, project, exports) inside an IDA or Ghidra
database, or hand them to another tool.

1. IDA (File > Script file..., or exec() in idalib after open_database):
     reverseme names mylib.dll export --format ida-py --out apply_names.py
   Look for: "[ReverseMe] output -> apply_names.py (N bytes)". The script checks that the
   database was made from the same file (EXPECTED_SHA256) and refuses another build
   (FORCE_OTHER_BUILD = True overrides); names a user already set in IDA are kept unless
   OVERWRITE_USER_NAMES = True. Names are RVAs, rebased onto the database's image base.
2. Ghidra (save as ReverseMeApplyNames.java in a ghidra_scripts folder; the class name must
   match the file name), or PyGhidra:
     reverseme names mylib.dll export --format ghidra-java --out ReverseMeApplyNames.java
     reverseme names mylib.dll export --format ghidra-py --out rm_apply_names.py
3. Plain data for other tools:
     reverseme names mylib.dll export --format csv --no-guesses
     reverseme names mylib.dll export --format json
   Look for: CSV header rva,va,name,source,by; JSON {"module":...,"input_sha256":...,
   "image_base":...,"names":[{"rva":...,"va":...,"name":...,"source":...,"by":...}]}.
   --no-guesses leaves out low-confidence names (shown as name? elsewhere); --all adds PE
   exports; --source project|store|export picks one layer.

Worked example (haloreach.dll, Halo: Reach)
     reverseme names haloreach.dll export --format ida-py --out apply_names.py
       [ReverseMe] output -> apply_names.py (156416 bytes)
       # Applies 3354 name(s) to haloreach.dll (sha256 738dd2d2...).
     reverseme names haloreach.dll export --format csv --no-guesses
       rva,va,name,source,by
       0x1330,0x180001330,ComputeInterpolatedScreenPosition,store,proj
If it does not work: few names exported = the store holds few for THIS build: check
`reverseme names mylib.dll stats` (binary path and sha) -- names follow the file's SHA-256.
See also: help names, howto import-names, help annotations
)RM"});

    v.push_back({"first-steps", "Open a new binary for the first time",
        "start begin new file setup getting started dll path module not found where store",
        R"RM(Goal: point the tool at a new .exe/.dll and get oriented in a few commands.

1. Tell it where the file is. Modules are named, not pathed. Either pass the path once:
     reverseme funcs mylib.dll --dll /path/to/mylib.dll
   (--dll records "mylib.dll -> that path" in .reverseme/dllpaths.txt; every later run just
   says mylib.dll. Passing --dll again with another file REPLACES what mylib.dll means), or
   list the folders to search, which records nothing:
     REVERSEME_DLL_ROOTS=/path/to/folder reverseme funcs mylib.dll
   (folders are searched two levels deep; `:`-separated on Linux, `;` on Windows).
2. Read the two stderr lines every run prints:
     [ReverseMe] store: <dir>/.reverseme/annotations  (why this store was chosen)
     [ReverseMe] names: mylib.dll sha 61a0325ffbeec962  store=0 project=0 export=21
   They say which store your names go to and how many names this exact build has. The
   first run on a file also builds its analysis index (a progress line; normal).
3. Get oriented:
     reverseme sections mylib.dll
     reverseme exports mylib.dll
     reverseme funcs mylib.dll --max 20
     reverseme names mylib.dll stats
   Look for: sections = code (.text, R-X) and data ranges; exports = named entry points;
   funcs header = the module's TOTAL function count (the real number of matches is in the
   `// ... N more` trailer); names stats = the file path and SHA-256 actually used.
4. Next: strings are the fastest way in (howto find-by-string); name library code with
   `reverseme sigs mylib.dll match --list` (howto library-functions).

Worked example (a Wine vcruntime140.dll in a scratch folder, via REVERSEME_DLL_ROOTS)
     REVERSEME_DLL_ROOTS=<folder> reverseme funcs vcruntime140.dll --max 3
       [ReverseMe] names: vcruntime140.dll sha 61a0325ffbeec962  store=0 project=0 export=21
       // funcs vcruntime140.dll: 81 function(s) (.pdata + discovered + named), ...
         0x180001000  _NLG_Dispatch2         vcruntime140.dll+0x1000  23 b
       // ... 78 more (capped at 3; --max N or --all)
If it does not work: "couldn't find X on disk" = pass --dll once or set REVERSEME_DLL_ROOTS.
Names you added are missing = a different store (read the store line; set REVERSEME_ROOT=
<dir> to use one store everywhere) or a different build (the sha on the names line).
See also: help modules, help store, help addresses, help start, howto find-by-string
)RM"});

    v.push_back({"reachability", "Is this function dead? Why did nothing happen?",
        "dead code unreachable orphan stripped never called why not run preconditions conditions guard branch",
        R"RM(Goal: decide whether a function can run at all, and which branch conditions must hold
for it (or one instruction) to run.

1. Can it be reached? Three kinds of evidence are collected (direct calls, the address
   stored in a table that code loads, tail-jump/thunk aliases):
     reverseme reach mylib.dll CreateWidget
   Look for: the call/jmp sites, "address-taken in data" (table base, slot, the code that
   loads the table), then the VERDICT line. The exit code says it too:
   0 REACHABLE-DIRECT, 2 REACHABLE-INDIRECT, 3 ADDRESS-TAKEN-ONLY (inconclusive, not dead),
   4 NO-STATIC-REFERENCES (likely cut, still only likely), 1 error. Zero callers is NOT
   proof of death: vtable slots and dispatch tables have none.
2. It is reached but "nothing happens": the conditions on every call site, and the silent
   paths through the function that store nothing and call nothing:
     reverseme guards mylib.dll CreateWidget --max 2
   Look for: per call site, "requires:" lines -- `<address> <predicate>` with the compare /
   branch that enforces it ("jge TAKEN" / "je NOT taken") and the raw bytes. MUST-hold
   branches dominate the call; MAY-hold ones only lie on some path. `unknown` prints its
   reason. --from <ancestor> composes the conditions along call paths from an ancestor.
3. Why would ONE instruction run (e.g. the store you care about)?
     reverseme whyreached mylib.dll 0x4594C
   Look for: "owner:" (the containing function), the target instruction, then MUST-hold
   (outermost first) and MAY-hold predicates; "reads FIELD [rsi+rbp+0x28]" lines pivot to
   `fieldwrite mylib.dll 0x28`.

Worked example (haloreach.dll / reach_tag_test.exe, Halo: Reach)
     reverseme reach reach_tag_test.exe 0xBDDBE0
       direct call/jmp xrefs: 0
       qword @ +0x1982870 (.rdata)  table base +0x1982848 ..., slot vt+0x28 of 6 slot(s)
       VERDICT: REACHABLE-INDIRECT   (confidence: high)            [exit 2]
     reverseme guards haloreach.dll Player_SetUnit --max 2
       call site 0x4437C in Player_ApplyLoadoutState+0x2D8 (call) requires:
         0x180044248 ecx >= 0x2       (cmp ecx, r13d / jge TAKEN)
If it does not work: an indirect target reached only through heap fields or registration at
run time has no static evidence (verdict 3 or 4): confirm live (howto live-breakpoint).
See also: help reach, help guards, help whyreached, help diffreach, howto call-arguments
)RM"});

    v.push_back({"call-arguments", "What values are passed to a function, and by whom",
        "arguments parameters argument values constant passed caller histogram rcx rdx r8 r9 which caller",
        R"RM(Goal: for every direct call of a function, what each argument is: a constant, a global,
a field, a stack value -- and which callers pass a given value.

1. All call sites with their arguments traced backwards:
     reverseme callsites mylib.dll CreateWidget --limit 3
   Look for: the header (N direct call/jmp sites; how many arguments are traced -- the
   callee's own arity, override with --args N), then per site "arg N (reg) <kind> <value>":
   `immediate 0x...` is the ONLY kind that is a known constant; global / field / stack /
   retval name where a value is loaded from; computed / unresolved print "why not a
   constant". arg 1..4 = rcx, rdx, r8, r9; 5+ = [rsp+0x20], [rsp+0x28], ...
   40 sites are printed by default (--limit N, --all).
2. Which constant values occur, and how often:
     reverseme callsites mylib.dll CreateWidget --histogram
   Look for: "arg 1: N distinct value(s)" then "count x value" rows (four-character tags are
   also shown as text, e.g. 'weap').
3. Only the callers that pass a given value:
     reverseme callsites mylib.dll CreateWidget --arg 1=0x77656170 --limit 3
   Look for: "filter: arg 1 == ... -> M match, K carry a DIFFERENT constant, U UNDECIDABLE":
   UNDECIDABLE sites might pass the value at run time -- a filtered list never hides them.

Worked example (reach_tag_test.exe, Halo: Reach tool build)
     reverseme callsites reach_tag_test.exe 0xEE120 --histogram
       // 4882 direct call/jmp site(s); 4882 analysed
       arg 1: 189 distinct value(s)
              411 x  0x77656170  'weap'
              377 x  0x6F626A65  'obje'
     reverseme callsites reach_tag_test.exe 0xEE120 --arg 1=0x77656170 --limit 3
       // filter: arg 1 == 2003132784  ->  411 match, 4366 carry a DIFFERENT constant, ...
       call site +0x1A19CC in sub_1401A1880+0x14C   call 0x1400ee120
         arg 1 (rcx      ) immediate  0x77656170
If it does not work: only DIRECT calls are covered; calls through vtables or function
pointers are listed by `reverseme callers` (indirect section) -- trace those live
(howto live-hook). Exit 3 = resolved, but no direct call sites.
See also: help callsites, help callers, howto who-calls, howto reachability
)RM"});

    v.push_back({"import-names", "Import names from IDA, Ghidra, a GUI project or a CSV file",
        "ida ghidra i64 idb gpr csv json names import rename symbols load labels",
        R"RM(Goal: bring names you (or another tool) already have into the store, so every verb
prints them and accepts them as input.

1. Always try a dry run first -- it prints what would change and writes nothing:
     reverseme names mylib.dll import --from file names.csv --dry-run
   Look for: "N item(s)", then "new, overwritten, unchanged, kept (existing better name;
   --force to overwrite)" and the skipped counts (auto names like sub_ are never imported).
2. Import for real:
     reverseme names mylib.dll import --from file names.csv
   Look for: "wrote N record(s) (by=import) to <store>/<sha16>.jsonl".
   File formats: CSV/TSV `addr,name` (header row skipped); text `addr name`; JSON
   [{"rva":"0x...","name":...}] or {"0x678780":"object_create"}. An address at or above the
   image base is a VA, anything smaller an RVA.
3. From IDA (the .i64 / .idb is read natively: no IDA, idalib or Python needed; --idalib
   uses IDA's own exporter instead -- REVERSEME_IDA_PYTHON = a Python with the idapro
   package, and the .i64 is copied to $TMPDIR first):
     reverseme names mylib.dll import --from ida mylib.dll.i64 --dry-run
4. From Ghidra (headless, read-only; close the project in the GUI first;
   REVERSEME_GHIDRA_HOME if Ghidra is not in /opt/ghidra):
     reverseme names mylib.dll import --from ghidra /path/proj.gpr mylib.dll --dry-run
5. Check a name landed:
     reverseme names mylib.dll resolve CreateWidget 0x1A30
   Look for: "-> +0xRVA (VA ...)  name  [store:import conf=med]".
Rules: names attach to the SHA-256 of the file (another build never picks them up; use
howto compare-builds); IDA/Ghidra exports carry the input hash and a mismatch is refused;
a real existing name is kept unless --force; --funcs-only skips data labels; --by WHO and
--confidence high|med|low set the provenance.

Worked example (reach_tag_test.exe, Halo: Reach tool build)
     reverseme names reach_tag_test.exe import --from ida reach_tag_test.exe.i64 --dry-run
       // names import reach_tag_test.exe: 107474 item(s) from IDA database ...
       //   13762 new, 0 overwritten, 1225 unchanged, 294 kept (existing better name; ...)
       //   skipped: 5591 auto names, 86601 non-user data/labels, 1 outside the image, ...
     reverseme names reach_tag_test.exe resolve 0x1000
       0x1000    -> +0x1000 (VA 0x140001000)  my_first_function  [store:import conf=med]
See also: help names, help annotations, howto export-names, howto rename-and-tag
)RM"});

    v.push_back({"rename-and-tag", "Record what you learned: name, tag and find functions again",
        "rename label name function tag note annotate findings remember notes topic bookmark comment",
        R"RM(Goal: keep findings in the store so every later command (and every later session)
shows them, and so a whole topic can be pulled back up by tag.

1. Name a function (the CONTAINING function of the address; high confidence, by=label):
     reverseme label mylib.dll 0x1A30 widget_send_body
   Look for: "labeled mylib.dll+0x1A30 (...) -> widget_send_body". From now on func,
   callers, digest, ... print the name and accept it as input.
2. Tag it with what it is about, and say why you believe it:
     reverseme tag mylib.dll 0x1A30 network http --note "sends the POST body" \
         --confidence med --evidence "vtable slot 5, called from unit_test"
   Look for: "tagged ..." with tags, confidence, by and the build. Tags compose (a function
   can be network AND http); `untag` removes them (--all drops the record).
3. See everything recorded about one address, list the tag vocabulary, find by tag:
     reverseme show mylib.dll 0x1A30
     reverseme tags mylib.dll
     reverseme find mylib.dll --tag http
   Look for: show = name, tags, confidence, by, note, evidence + NEXT commands; tags = each
   tag with its count; find = every function carrying ALL the given tags (--any = OR,
   !tag = NOT, --name ~text, --confidence high).
4. One bundle for a whole topic: every function with the tag, the fields they read and
   write (rolled up), calls/strings and per-function conditions:
     reverseme ask mylib.dll --tag http --budget 1500

Worked example (reach_tag_test.exe, Halo: Reach tool build; c_http_post_stream::vf5)
     reverseme label reach_tag_test.exe 0xBDDBE0 http_post_stream_send_body
       labeled reach_tag_test.exe+0xBDDBE0 (0x140BDDBE0) -> http_post_stream_send_body
     reverseme find reach_tag_test.exe --tag http
       // find reach_tag_test.exe: 1 match(es)  [build cbdd8448a87a433b...]
       reach_tag_test.exe+0xBDDBE0   (VA 0x140BDDBE0)  http_post_stream_send_body
Notes: records live in .reverseme/annotations/<sha16>.jsonl (append-only, last write wins)
and belong to that exact build. A guessed name (confidence low, or *_PROP) prints as name?;
`label` replaces it with a confident one. Several people/agents can share one store.
See also: help label, help tag, help find, help ask, help annotations, howto import-names
)RM"});

    v.push_back({"table-handler", "Find who calls a handler that is stored in a table of function pointers",
        "callers data_ptr table handler event dispatch function pointer table callback vtable no callers dead",
R"RM(Goal: `callers` shows 0 direct callers for a handler the engine clearly runs: it is
reached through a table of function pointers in .rdata/.data.
1. Look at the indirect edges; a pointer in data is a data_ptr edge:
     reverseme callers mylib.dll Handler
   Look for: `data_ptr: table 0x<VA> [i] cell 0x<VA>` = slot i of a pointer run, and
   `run read by A B` (code that references the run) or `no code reads the table directly`.
   `--direct` hides these edges.
2. Decode the table, so you see the handler's neighbours and what each one does:
     reverseme table mylib.dll 0x<table VA>
   Look for: one line per slot (`returns 0xC`, `string '...'`, `calls X, Y`, `tail to Z`,
   `empty`), then `// referrers of the table`: code reading the base, functions linked to a
   cell, and pointers to the base stored elsewhere in data (a table of tables).
3. Follow the referrer: a data pointer to the base -> `table`/`xrefdata` on THAT address;
   a function -> `callers` on it. The dispatcher is the code that indexes the table.

Worked example (haloreach.dll, Halo: Reach MCC)
     reverseme callers haloreach.dll 0x466C14
       haloreach.dll+0xA50280  data_ptr: table 0x180A50248 [7] cell 0x180A50280
           [data_ptr; no code reads the table directly; `table haloreach.dll 0x180A50248`]
     reverseme table haloreach.dll 0x180A50248
       [  1] 0x1804651FC  sub_1804651FC   string 'game_engine_request_boot_player'
       [  2] 0x18006AE70  sub_18006AE70   returns 0xC
       [  7] 0x180466C14  sub_180466C14   string 'game engine request boot player'; calls ...
       0x180C0D4D0  data  haloreach.dll+0xC0D4D0   [a pointer to the table base]
Notes: the SQL `xrefs` table has the same edges (kind = 'data_ptr', aux = the run's first
cell, slot = index). A run is a maximal sequence of 8-byte code pointers, so neighbouring
tables (vtables without RTTI) can share one run: read the slot gists to find the borders.
See also: help callers, help table, help xrefdata, howto who-calls
)RM"});

    v.push_back({"global-writers", "Who writes a global, and with what value",
        "global write writer assigned qword dword g_ store initialised set who sets explain fieldio via",
R"RM(Goal: "who writes qword_1824FB710, and with what?" plus the object it points to.
1. Explain the global (an address, g_/qword_/dword_<VA>, or a data name):
     reverseme explain mylib.dll qword_180123450
   Look for: WRITES = every RIP-relative store to it, with the function and the decompiled
   statement at that site (a plain variable gets its defining statement as a // comment);
   READS = the reading functions; ADDRESS TAKEN = lea sites (passed by pointer).
2. A pointer global: the fields of the object it points to, through that pointer only:
     reverseme fieldio mylib.dll +0x40 --via qword_180123450
   Look for: hits tagged `[via *g_<VA> loaded at 0x...]` (the load that reaches the access).
3. Read a writer in full: `reverseme func mylib.dll <writer>`.

Worked example (haloreach.dll, Halo: Reach MCC)
     reverseme explain haloreach.dll qword_1824FB710
       WRITES (1 site(s) in 1 function(s))
         0x18000C4A0  in  EngineStartup (+0x110)
             qword_1824FB710 = v10;   // v10 = EngineAlloc(0, 0, 0x1380000, 0);
       READS (13 site(s) in 12 function(s)) ...
     reverseme fieldio haloreach.dll +0x1EC10 --via 0x1824FB728
       8 accesses, e.g. mov qword ptr [rbx + 0x1ec10], rax [via *g_1824FB728 loaded at ...]
Notes: stores through a pointer, at global+offset, or by memcpy are not "writes" of the exact
address; --via follows registers through copies and blocks, but not through memory.
See also: help explain, help fieldio, help xrefdata, howto field-access
)RM"});

    v.push_back({"stale-addresses", "Check source comments and notes for stale addresses",
        "comment address stale moved renamed update patch check-refs notes @0x sub_ wrong",
R"RM(Goal: comments say `player_spawn @0x3A4360`; after a game update that address is another
function. Find every such reference that no longer holds.
1. Scan a directory (or files) of sources/notes against the current build:
     reverseme names mylib.dll check-refs src/ notes.md
   Look for: one line per reference with OK / MOVED (the name lives elsewhere now; `-> now at`
   gives it) / WRONG (the address has a different name) / NOT-A-FUNCTION (mid-function or
   outside the image; `inside F+0xNN`) / UNKNOWN (nothing to check against). Exit 1 = stale.
2. Fix the comment, or rename in the store with `label` if the store is what is stale.
Forms recognised: `Name @0xRVA`, `Name @ 0xVA`, `// 0xRVA Name` (also # ; /* --),
`Name (0xRVA)` and `sub_<VA>`; binary files are skipped; --json for scripts/CI.

Worked example (haloreach.dll; tests/checkrefs/haloreach_refs.cpp)
     reverseme names haloreach.dll check-refs tests/checkrefs/haloreach_refs.cpp
       OK              ...:3  EngineStartup @0xC390
       WRONG           ...:8  ui_control_free @0x2D32B4  (the address is now UI_Control_Destroy)
       MOVED           ...:9  RunStartupChecks @0x16800  -> now at 0x16888
       NOT-A-FUNCTION  ...:10 Startup_Mid @0x1800168A0  (inside RunStartupChecks+0x18)
See also: help names, help label, howto compare-builds
)RM"});
    v.push_back({"pe-resources", "Read a binary's version, manifest, strings and build toolchain",
        "resources version manifest rich header toolchain compiler msvc icon stringtable file version company pe resource",
R"RM(Goal: which build is this, who made it, and with which compiler, without opening the analysis.

1. The resource tree and the VERSIONINFO:
     reverseme resources mylib.dll
     reverseme resources mylib.dll version        (FileVersion, ProductName, translations)
2. The manifest (requested execution level, side-by-side dependencies) and string tables:
     reverseme resources mylib.dll manifest
     reverseme resources mylib.dll strings --max 20
3. The toolchain: the Rich header lists (tool id, compiler build, object count) per input.
     reverseme resources mylib.dll rich
   prodid 260/261 = C/C++ compiler, 265 = C++ with /GL, 258 = linker; build 27050 =
   MSVC 14.16 (VS2017 15.9), 30729 = 14.29, 31104 = 14.31. Several builds of the same prodid
   mean libraries built by a different toolset were linked in.
4. Pull a blob out (an RCDATA payload, an icon, the manifest) for another tool:
     reverseme resources mylib.dll list --type rcdata
     reverseme resources mylib.dll extract 7 --out payload.bin
5. In SQL: tables resources(type, name, lang, rva, size, codepage) and rich_header(prodid,
   build, count, product, toolset):
     reverseme sql mylib.dll "SELECT product, build, sum(count) FROM rich_header
         GROUP BY prodid, build ORDER BY 3 DESC"

Worked example (haloreach.dll)
     reverseme resources haloreach.dll version
       fixed file info: FileVersion 1.3528.0.0, ProductVersion 1.3528.0.0, FileType APP
       string table 040904b0: ProductName "Halo: The Master Chief Collection",
         CompanyName "Microsoft Corporation", FileVersion 1.3528.0.0
     reverseme sql haloreach.dll "SELECT product, build, sum(count) c FROM rich_header
         GROUP BY prodid, build ORDER BY c DESC LIMIT 3"
       Utc LTCG C++  27050  2393      the game: MSVC 14.16, /GL
       Utc C         31104   494      the OpenSSL C objects
       Import0           0   475
See also: help resources, help sql, docs/BYTECMP.md (choosing the toolset to rebuild with)
)RM"});
}

} // namespace rmhelp
