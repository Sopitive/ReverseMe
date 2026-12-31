// HelpVerbsLive.cpp -- help entries (category: live): attach/detach/status, memory verbs,
// breakpoints, hooks and in-process calls. (`vtable` covers its live form in HelpVerbsClasses.)
#include "help/HelpData.h"

namespace rmhelp {

// Shared wording for the live verbs.
#define RM_LIVE_PLATFORMS "Linux (ptrace agent); Windows (injected agent DLL: ported, not re-tested)"
#define RM_LIVE_ADDR \
    "<addr>     <module>+<hex offset> (e.g. game.dll+0x1A30), resolved against the module's\n" \
    "           LIVE base in the attached process (re-read every command, so relocation is\n" \
    "           handled), or a bare hex VA (0x optional). Names are NOT accepted here: get\n" \
    "           the offset first with a static verb (funcs, entry, names resolve).\n"

void AddVerbsLive(std::vector<VerbDoc>& v) {
    v.push_back({"attach", "", "live",
        "attach to a running process (start of every live session)",
        "reverseme attach <process.exe | pid>\n",
        "<process.exe>  the file name of the main module (or any module) the process maps; the\n"
        "               first process found is used. A numeric pid also works.\n",
        "",
        "Records a session and (Linux) starts a background ptrace agent that holds the\n"
        "attachment for later commands. ReverseMe never attaches on its own: every live verb\n"
        "needs an `attach` first, and `detach` ends the session. Attaching again first tells\n"
        "the previous session's agent to quit.\n"
        "\n"
        "Linux: the process is found through /proc/<pid>/maps (Wine/Proton games are ordinary\n"
        "processes); the MZ header at the module base is checked. Requires ptrace permission:\n"
        "/proc/sys/kernel/yama/ptrace_scope = 0, root/CAP_SYS_PTRACE, or a game started by Steam\n"
        "(which grants it). If the agent cannot start, the memory verbs (read, write to data,\n"
        "deref, chain, vtable) still work; breakpoints, hooks and calls do not.\n"
        "Session file: $XDG_RUNTIME_DIR/reverseme/session.json (else /tmp/reverseme-<uid>/).\n"
        "Windows: injects reverseme_agent.dll (must sit next to reverseme.exe) and talks to it\n"
        "over a named pipe; session in %LOCALAPPDATA%\\ReverseMe\\live-session.txt.\n",
        "Attached to PID <pid> (<path of the module>)\n"
        "A following `note: ... agent did NOT start (check ptrace_scope)` line means only the\n"
        "memory verbs are available. Exit 1 when no process maps a module of that name.\n",
        "reverseme attach game.exe\n"
        "    Attached to PID 140251 (/.../game.exe)\n"
        "reverseme attach 140251\n"
        "    attach by pid\n",
        "detach status read topic:live howto:live-pointer-chain",
        RM_LIVE_PLATFORMS});

    v.push_back({"detach", "", "live",
        "end the live session and leave the process as it was",
        "reverseme detach\n",
        "", "",
        "Tells the agent to remove every breakpoint and hook (software int3 bytes restored,\n"
        "debug registers cleared), then detaches; the process keeps running, unmodified (bytes\n"
        "you changed yourself with `write` stay changed). Always detach before closing the\n"
        "game or killing the agent: if the agent is killed hard (kill -9) while a SOFTWARE\n"
        "breakpoint is set, the 0xCC byte stays in the target and the next hit crashes it.\n"
        "Hardware breakpoints (hw/write/access) are cleared by the kernel in that case.\n"
        "\n"
        "A stuck agent cannot hang detach: when it does not answer within\n"
        "REVERSEME_AGENT_TIMEOUT seconds (default 30), detach kills it and puts the int3 bytes\n"
        "back from its patch journal. Every other agent command fails after the same timeout.\n",
        "Detached   (exit 0), or `Not attached.` (exit 1) when there is no session.\n",
        "reverseme detach\n",
        "attach status topic:live",
        RM_LIVE_PLATFORMS});

    v.push_back({"status", "", "live",
        "show the session: pid, live modules, agent state, breakpoints",
        "reverseme status\n",
        "", "",
        "Prints what the session is attached to and what the agent is doing. When a breakpoint\n"
        "without `auto` has fired, the thread is parked and status shows its registers; run\n"
        "`resume` to let it go.\n",
        "Attached to PID <pid>, `exe:` path, then `modules:` one line per mapped .exe/.dll:\n"
        "  <name>   <base VA> - <end VA>      (use these bases to turn VAs into module+offset)\n"
        "`agent:` is one of\n"
        "  RUNNING  pid=.. threads=.. breakpoints=N, then one line per breakpoint:\n"
        "           <VA>  sw|hw|write|access [hook] [auto]  [if <cond>]\n"
        "  PAUSED tid=<tid>  followed by a Breakpoint Hit block (see `help bp`)\n"
        "  (not running)  the ptrace agent is not up: memory verbs only\n"
        "Exit 1 when not attached.\n",
        "reverseme status\n",
        "attach bp resume",
        RM_LIVE_PLATFORMS});

    v.push_back({"read", "", "live",
        "read memory of the attached process",
        "reverseme read <addr> <size>\n",
        RM_LIVE_ADDR
        "<size>     bytes to read: decimal (64) or hex with 0x (0x40)\n",
        "",
        "Reads LIVE memory without stopping the process (Linux: process_vm_readv). Both\n"
        "arguments are required. For bytes of the file on disk, no attach needed, use\n"
        "`readstatic`.\n",
        "ADDR=<resolved VA>\n"
        "SIZE=0x<bytes read>\n"
        "then a hex dump, 16 bytes per line: <offset from ADDR>  <hex bytes>  <ASCII>\n"
        "Values are little-endian: bytes `8f 00 00 00` are the dword 0x8F.\n"
        "`ERR bad address` = the module is not loaded in the process (check `status`);\n"
        "`ERR read failed` = unmapped memory.\n",
        "reverseme read game.dll+0x80a0 16\n"
        "    ADDR=0x1400080A0 / SIZE=0x10 / 000000  8f 00 00 00 ...\n"
        "reverseme read 0x7FF6A2B40000 0x40\n",
        "write deref chain readstatic howto:live-pointer-chain",
        RM_LIVE_PLATFORMS});

    v.push_back({"write", "", "live",
        "write bytes into the attached process (data or code)",
        "reverseme write <addr> <hex bytes>\n",
        RM_LIVE_ADDR
        "<hex bytes>  the bytes to write, as one hex string: 90 or 4889C3 (one argument; quote\n"
        "             it if it has spaces)\n",
        "",
        "Writes data pages directly (process_vm_writev). Read-only and code pages fall back to\n"
        "the agent, which patches through ptrace, so code can be patched while the game runs.\n"
        "Nothing restores these bytes on `detach`: write the original bytes back yourself (read\n"
        "them first).\n",
        "OK wrote <n> bytes   (exit 0); `ERR write failed (...)` with the reason (exit 1).\n",
        "reverseme read game.exe+0x1599 1\n"
        "    save the original byte first\n"
        "reverseme write game.exe+0x1599 63\n"
        "    OK wrote 1 bytes\n",
        "read attach topic:live",
        RM_LIVE_PLATFORMS});

    v.push_back({"deref", "", "live",
        "read a pointer, then dump what it points to",
        "reverseme deref <addr> <size>\n",
        RM_LIVE_ADDR
        "<size>     bytes to dump at the pointed-to address (decimal or 0x hex)\n",
        "",
        "Reads the 8-byte pointer stored at <addr> and dumps <size> bytes at that pointer: the\n"
        "one-step form of `chain`, e.g. a global that holds a pointer to an object.\n",
        "BASE=<VA of the pointer>\n"
        "PTR =<pointer value read there>\n"
        "SIZE=0x<bytes>\n"
        "then a hex dump of the bytes at PTR (offsets are relative to PTR).\n",
        "reverseme deref game.dll+0x3010 32\n",
        "chain read",
        RM_LIVE_PLATFORMS});

    v.push_back({"chain", "", "live",
        "follow a pointer chain in the live process and dump the end",
        "reverseme chain <addr> <off1,off2,...> <size>\n",
        RM_LIVE_ADDR
        "<offsets>  comma-separated offsets (0x hex or decimal). For each offset: read the\n"
        "           8-byte pointer at (current + offset) and continue from it. A first offset\n"
        "           of 0 dereferences <addr> itself.\n"
        "<size>     bytes to dump at the final address\n",
        "",
        "The live equivalent of the C expression *(*(*(addr + o1) + o2) ...). Use the static\n"
        "verbs to find the chain (`ptrchain`, `fieldread`, `explain` on the code that walks\n"
        "it), then check it here.\n",
        "CHAIN start=<VA>\n"
        "  [i] +<off>  <address read> -> <pointer found there>     one line per hop\n"
        "FINAL=<last pointer>\n"
        "SIZE =0x<bytes>, then a hex dump of the bytes at FINAL.\n"
        "`ERR chain step N at <VA> failed` = that hop read unmapped memory (a null/stale\n"
        "pointer, or a wrong offset).\n",
        "reverseme chain game.exe+0x3010 0,8 16\n"
        "    [0] +0  0x140003010 -> 0x140003020\n"
        "    [1] +8  0x140003028 -> 0x140003030\n"
        "    FINAL=0x140003030 ...\n",
        "deref read ptrchain howto:live-pointer-chain",
        RM_LIVE_PLATFORMS});

    v.push_back({"bp", "", "live",
        "set a breakpoint or data watchpoint in the attached process",
        "reverseme bp <addr> [sw|hw|write|access] [size] [auto] [cond]\n",
        RM_LIVE_ADDR
        "sw         software breakpoint: an int3 byte patched over the instruction\n"
        "           (Linux default; any number of them)\n"
        "hw         hardware execute breakpoint in a debug register (Windows default)\n"
        "write      hardware data watchpoint: fires after an instruction WRITES <addr>\n"
        "access     hardware data watchpoint: fires on a read or write of <addr>\n"
        "size       watched bytes for write/access: 1, 2, 4 or 8 (default 1)\n"
        "auto       log the hit and continue; without it the hitting thread is PAUSED\n"
        "cond       only fire when <reg>==<value>, reg one of rcx rdx r8 r9 rax, e.g.\n"
        "           rcx==0x10 (written as one word, no spaces)\n",
        "",
        "Breakpoints go through the agent (needs a working `attach`). There are 4 hardware\n"
        "slots (hw/write/access share them; `ERR no HW slots` when full). A paused thread waits\n"
        "for `resume`; read its registers with `status`. Remove with `bpclear`.\n"
        "\n"
        "Safety: prefer hw/write/access for long sessions. A software breakpoint left behind by\n"
        "a killed agent (kill -9) keeps its 0xCC byte and crashes the target on the next hit;\n"
        "`detach` always restores everything. Registers shown are the Windows x64 argument\n"
        "registers (rcx, rdx, r8, r9 = arguments 1-4), because the target is a Windows PE.\n",
        "OK when set (`ERR exists` if one is already at that address).\n"
        "Each hit produces a block (in `getlogs`/`watch` for auto, in `status` when paused):\n"
        "  ---- Breakpoint Hit ----\n"
        "    tid: <thread>\n"
        "    RIP: <VA> (<module>+<offset>)   for write/access: the instruction AFTER the access\n"
        "    RAX: ..  RCX: ..                RCX = argument 1 at a function entry\n"
        "    RDX: ..  R8: ..  R9: ..         arguments 2, 3, 4\n"
        "    <reg> -> <VA> + hex dump        64 bytes at each argument that looks like a pointer\n",
        "reverseme bp game.exe+0x158d sw\n"
        "    pause at the function; then: status, resume\n"
        "reverseme bp game.exe+0x158d sw auto rdx==0x10\n"
        "    log (no pause) only calls whose 2nd argument is 0x10; read with getlogs\n"
        "reverseme bp game.exe+0x80a0 write 8\n"
        "    who writes this qword? RIP in the hit = the instruction after the store\n",
        "bpclear resume status getlogs hook howto:live-breakpoint topic:live",
        "Linux (default sw); Windows (default hw; agent DLL, not re-tested)"});

    v.push_back({"bpclear", "", "live",
        "remove a breakpoint or watchpoint",
        "reverseme bpclear <addr>\n",
        RM_LIVE_ADDR,
        "",
        "Restores the original byte (sw) or frees the debug register (hw/write/access). Use the\n"
        "same address you gave `bp`; `status` lists what is set.\n",
        "OK, or an ERR line from the agent when nothing is set there.\n",
        "reverseme bpclear game.exe+0x80a0\n",
        "bp status",
        RM_LIVE_PLATFORMS});

    v.push_back({"resume", "", "live",
        "continue the thread parked by a pausing breakpoint",
        "reverseme resume\n",
        "", "",
        "A `bp` without `auto` parks the thread that hit it (the rest of the process keeps\n"
        "running). `resume` steps it over the breakpoint and lets it continue; the breakpoint\n"
        "stays set and can fire again.\n",
        "OK, or `OK (not paused)` when no thread is parked.\n",
        "reverseme resume\n",
        "bp status",
        RM_LIVE_PLATFORMS});

    v.push_back({"getlogs", "", "live",
        "print and clear the hook / auto-breakpoint log once",
        "reverseme getlogs\n",
        "", "",
        "Hooks and `auto` breakpoints append one Breakpoint Hit block per hit to a buffer in the\n"
        "agent (1000 entries; older entries are dropped and counted). getlogs drains it.\n",
        "The Breakpoint Hit blocks since the last getlogs/watch (format: `help bp`); nothing\n"
        "when there are no new entries. `[agent] N entries dropped (buffer full)` = poll\n"
        "more often (watch) or hook something that runs less.\n",
        "reverseme getlogs\n",
        "watch hook bp",
        RM_LIVE_PLATFORMS});

    v.push_back({"watch", "", "live",
        "poll the hook / auto-breakpoint log until Ctrl+C",
        "reverseme watch [intervalMs]\n",
        "intervalMs  polling interval in milliseconds (default 500)\n",
        "",
        "`getlogs` in a loop: prints each new Breakpoint Hit block as it arrives. Stop with\n"
        "Ctrl+C; hooks and breakpoints stay set.\n",
        "Same blocks as getlogs (see `help bp`); a `[watch] Polling ...` line on stderr first.\n",
        "reverseme hook game.dll+0x1A30\n"
        "reverseme watch\n"
        "reverseme watch 100\n",
        "getlogs hook howto:live-hook",
        RM_LIVE_PLATFORMS});

    v.push_back({"hook", "", "live",
        "log every call to a function (arguments, then continue)",
        "reverseme hook <addr>\n",
        RM_LIVE_ADDR
        "           Use the function's ENTRY address (from `entry` or `funcs`).\n",
        "",
        "Linux: an `auto` software breakpoint at the entry that records rcx/rdx/r8/r9 (Windows\n"
        "x64 arguments 1-4), dumps what they point at, and continues, so the game keeps\n"
        "running. Each call is also kept in a ring (default 128 per hook, see `setmax`) that\n"
        "`call <addr> <slot>` can replay. Windows: a MinHook trampoline in the agent DLL.\n"
        "Read the log with getlogs or watch; remove with unhook.\n"
        "Linux: every call stops the calling thread for a round trip through the agent (tens of\n"
        "microseconds at best), so a hook on a function called thousands of times a second stalls\n"
        "the program. Over 5000 calls in one second the hook disarms itself: status lists it as\n"
        "DISARMED and getlogs says why. Hook a less frequent caller, add a condition\n"
        "(`bp <addr> if rcx==<value>`), or use `instrument` for hot functions.\n"
        "Where the compiler or the linker pasted the function into its callers there is no call to log: for\n"
        "module.dll+0x<RVA> a note says how many such places are likely (`callers` lists them).\n",
        "OK when installed. Each call adds a Breakpoint Hit block to the log (`help bp`):\n"
        "RCX/RDX/R8/R9 are arguments 1-4; `<reg> -> <VA>` lines dump 64 bytes at arguments that\n"
        "look like pointers (often a struct or a string).\n",
        "reverseme hook game.exe+0x158d\n"
        "reverseme getlogs\n"
        "    RCX: 0xDD8  RDX: 0x10  R8: 0x20  R9: 0x30  -> add4(i, 0x10, 0x20, 0x30)\n"
        "reverseme unhook game.exe+0x158d\n",
        "unhook getlogs watch call bp howto:live-hook",
        RM_LIVE_PLATFORMS});

    v.push_back({"clr", "", "live",
        "managed (.NET) threads, stacks, held locks and deadlock cycles of a live Wine/Proton process",
        "reverseme clr <Prog.exe | pid> [--json] [--frames N] [--keep-dump] [--live [--no-suspend]] [--timeout S]\n",
        "    <Prog.exe | pid>  the Windows exe name (its Wine process) or the Linux pid\n"
        "    --json            rmclr's JSON instead of the report\n"
        "    --frames N        stack frames per thread in the report (default 12)\n"
        "    --keep-dump       keep the minidump (~/.cache/reverseme/clr/<pid>.dmp)\n"
        "    --live            attach inside the target's own Wine instead of dumping (needs its\n"
        "                      wineserver alive; Proton targets go through protontricks-launch)\n",
        "",
        "What native tools cannot see under Wine: the CoreCLR runtime's own view. Default: a\n"
        "full-memory Windows minidump written natively (`dump`: memory by process_vm_readv,\n"
        "registers by ptrace, each blocked thread's program registers from Wine's syscall\n"
        "frame), then tools/clrinspect/bin/rmclr.exe (ClrMD + the target's own mscordaccore.dll)\n"
        "reads it under reverseme's PRIVATE Wine prefix (~/.cache/reverseme/clr-prefix, or\n"
        "RM_CLR_WINEPREFIX): nothing runs in the target's prefix, and it works when the\n"
        "target's wineserver is gone (a program protontricks started inside a game's Proton\n"
        "session outlives the game: every server call then blocks forever).\n"
        "Reported: lock cycles (a thread blocked entering a monitor -> the held monitor on its\n"
        "stack -> its owner), each held monitor (sync block or thin lock: owner, recursion,\n"
        "waiters), every managed thread (name, state, what it is blocked in: monitor-enter /\n"
        "monitor-wait / semaphoreslim / task-wait / waithandle / thread-join / sleep /\n"
        "ui-message-loop) and its managed stack. Threads stop while the dump is copied.\n"
        "Build the helper once from the source tree: build.sh in the clrinspect tool (needs the dotnet SDK).\n",
        "`DEADLOCK:` cycles first (or `no lock cycle among managed monitors`), then waits, held\n"
        "monitors, and threads with their stacks.\n",
        "reverseme clr ZeroHourPublicCS.exe\n"
        "    DEADLOCK:\n"
        "      cycle 1:\n"
        "        #4 \"transfer-AB\" (os 244) waits for #5 \"transfer-BA\" (os 248)  -- lock Account ...\n"
        "reverseme clr 2914338 --json > clr.json\n",
        "dump attach status",
        "Linux"});

    v.push_back({"dump", "", "live",
        "write a full-memory Windows minidump of a Wine/Proton process, natively",
        "reverseme dump <Prog.exe | pid> [file.dmp]\n",
        "    <Prog.exe | pid>  the Windows exe name (its Wine process) or the Linux pid\n"
        "    file.dmp          output (default <pid>.dmp; positional: --out is the global redirect)\n",
        "",
        "A standard MDMP (SystemInfo, ModuleList with version info, ThreadList with Windows\n"
        "thread ids + CONTEXT + stack copies, MiscInfo, Memory64List of every readable mapping\n"
        "but devices) built from the Linux side: no dbghelp / createdump / wineserver needed, so\n"
        "it works on a process whose Wine session is broken. A thread blocked in a system call\n"
        "gets the program's registers from Wine's syscall frame (rip, rsp, rbp, rbx, rsi, rdi,\n"
        "r12-r15). Readers: `crash` / `dumpread`, WinDbg, ClrMD (`clr` uses it). Needs ptrace on\n"
        "the target (Steam-started games allow it; else ptrace_scope=0) and no other tracer.\n",
        "`wrote <file>: N Windows threads (k from Wine's syscall frame, ...), M modules, R\n"
        "regions, S MB; Windows pid P`\n",
        "reverseme dump ZeroHourPublicCS.exe zh.dmp\n",
        "clr crash dumpread",
        "Linux"});

    v.push_back({"profile", "", "live",
        "sample where time goes in a running process (on-CPU + off-CPU, per thread, per frame, wait chains)",
        "reverseme profile <exe | pid> [options]\n"
        "reverseme profile <exe> [options] --launch <command...>\n"
        "reverseme profile report <session-dir> [--budget N] [--trace]\n"
        "reverseme profile diff <A[,A2..]> <B[,B2..]> [--budget N] [--gate [--min-delta C] [--z Z] [--allow-env-diff]]\n"
        "reverseme profile --selftest\n",
        "<exe | pid>   the Windows exe name (its Wine process) or the Linux pid; or `report <dir>`\n"
        "              to re-run the analyses on a stored capture, or `diff <A> <B>` to compare two\n",
        // Flags at column 0 so `profile` OWNS --out (else the global output redirect steals it; the
        // redirect is then spelled --out-file). See rmhelp::VerbOwnsFlag / DeclaredFlags.
        "--engine E      ptrace (default) or perf. perf is the one for games: no thread is ever\n"
        "                stopped (in-kernel sampling + a /proc off-CPU poll), works on any process\n"
        "                perf_event_paranoid allows, and adds context switches + frame marks\n"
        "--hz N          on-CPU samples per second per thread (default 1000; 200-500 for a big game)\n"
        "--dur S         sample for S seconds (default: until Ctrl-C)\n"
        "--off-hz N      perf: off-CPU poll rate (default 50). Blocked threads are read from /proc\n"
        "                (syscall + args + the stable stack), never stopped; each wait is classified\n"
        "                (ntsync object + mutex owner, futex address, wineserver round trip, GPU\n"
        "                ioctl/poll, sleep, ...) and its PE stack recovered through Wine's syscall frame\n"
        "--no-off-cpu    only count on-CPU time\n"
        "--no-switches   perf: skip context-switch records (exact busy/runq per thread and per frame,\n"
        "                and the inferred 'woken by' wait-chain edges come from them)\n"
        "--frame-fn F    perf: mark frames with a HW execute breakpoint on F (MODULE!name from the PDB,\n"
        "                name store or exports; MODULE+0xRVA; 0xADDR; or `auto` =\n"
        "                winevulkan.dll!vkQueuePresentKHR). Adds frame-time percentiles, a histogram,\n"
        "                hitches, the worst frames' busy threads + stacks, per-thread busy ms per frame,\n"
        "                and the slow-frame signature. Code is not modified\n"
        "--frame-thread T  perf: only thread T (name substring or tid) gets the frame breakpoint\n"
        "--budget N      size of the compact report printed to stdout, in tokens (default 2500)\n"
        "--trace         also write trace.json (Chrome / Perfetto timeline)\n"
        "--threads L     all (default) or a comma list of tids\n"
        "--max-frames N  unwind depth cap (default 64)\n"
        "--min-percent P prune rows below P%% in top.txt (default 0.5)\n"
        "--event E       perf: cpu-clock (default, time), cycles, instructions, cache-misses,\n"
        "                branch-misses (a HW counter weights the graph by where they happen; implies perf)\n"
        "--stack-bytes N perf: stack bytes captured per sample for the .pdata unwind (default 16384)\n"
        "--pdb M=FILE    load real function names for module M from a PDB (e.g. your own Rust/MSVC\n"
        "                code: --pdb victory.exe=target/.../victory.pdb); repeatable, takes precedence.\n"
        "                Usually unneeded: a module's PDB is auto-found next to it (and on\n"
        "                REVERSEME_PDB_PATH) and loaded when its GUID matches the build\n"
        "--map LOADED=KNOWN  force a loaded image's names from another known module's store, for a\n"
        "                game a loader maps under an internal name (--map victory-image-<hash>.dll=\n"
        "                game_scarlett_master.exe); repeatable. Usually unneeded: an image whose own\n"
        "                store is empty is matched to a known module BY CONTENT automatically (same\n"
        "                size, near-identical bytes -- a lightly patched copy), so its names resolve.\n"
        "--out DIR       session directory (default ./reverseme-profile-<timestamp>)\n"
        "--launch CMD... start the target ourselves (rest of the line is the command); traceable\n"
        "                even under ptrace_scope=1\n"
        "diff --gate     exit 1 when an on-CPU site / thread group or the frame time grew significantly\n"
        "                (|delta| >= --min-delta core%, default 1, and |Welch z| >= --z, default 3; error =\n"
        "                max(within-run over ~0.5 s blocks, between-run when a side lists 2+ runs));\n"
        "                exit 2 when the runs used different Wine builds (--allow-env-diff overrides)\n",
        "A statistical sampling profiler. Engine ptrace interrupts each thread at --hz; engine perf\n"
        "samples in the kernel (perf_event_open: registers + a stack copy) and polls blocked threads\n"
        "from /proc, so no thread is ever stopped. Stacks unwind with Windows x64 .pdata, through\n"
        "Wine's syscall frame for threads inside Wine's Unix side; native frames (libc, the GPU\n"
        "driver, winevulkan.so) are named from ELF symbols. Names: the name store, exports, PDBs\n"
        "(auto-found, GUID-checked), content auto-match for loader-renamed images. Symbolization runs\n"
        "after the window. The analyses: per-thread busy/runq (exact, schedstat + context switches),\n"
        "nice and affinity, top work and waits per thread and per thread group; hot wait objects\n"
        "with their holder and what it was doing; wait chains (definite ntsync mutex owners, and\n"
        "'woken by' edges inferred from context switches); wineserver round trips by NT call and\n"
        "caller; frames (with --frame-fn). Run hygiene: the Wine build, the command line and image\n"
        "sizes tag the run (diff warns when they differ); other CPU hogs and swap growth are flagged.\n",
        "stdout: a compact report sized to --budget tokens (for a person or an LLM agent). The session\n"
        "dir has the full data: summary.txt threads.txt waits.txt frames.txt top.txt collapsed.txt\n"
        "flame.svg (warm=on-CPU, cool=off-CPU) samples.jsonl threads.tsv switches.bin marks.tsv\n"
        "capture.json env.txt run.json [trace.json]. `report` and `diff` re-run from these files.\n",
        "reverseme profile game_scarlett_master.exe --engine perf --hz 250 --dur 15 --frame-fn auto\n"
        "reverseme profile report ./reverseme-profile-20261208-120000 --budget 1500\n"
        "reverseme profile diff ./run-A ./run-B\n"
        "reverseme profile diff ./A1,./A2 ./B1,./B2 --gate\n"
        "reverseme profile rmtarget.exe --dur 3 --launch wine rmtarget.exe\n",
        "attach hook trace bp",
        "Linux"});

    v.push_back({"whowrites", "", "live",
        "find the code that writes (or reads) an address in a running process, without stopping a thread",
        "reverseme whowrites <exe | pid> <address> [len] [options]\n",
        "<exe | pid>   the Windows exe name (its Wine process) or the Linux pid\n"
        "<address>     0xADDR, MODULE+0xRVA or MODULE!name (PDB, name store, exports); a bare hex number is an address\n"
        "len           1, 2, 4 or 8 bytes (default 8); the address must be aligned to it (x86 debug registers)\n",
        "--dur S         watch for S seconds (default 10; 500ms, 2m also work); Ctrl-C ends early\n"
        "--rw            report reads too (x86 has no read-only watch: this is read+write)\n"
        "--max-hits N    stop after N hits (default 200000)\n"
        "--threads L     only these Linux tids (comma list); default every thread, new ones every 250 ms\n"
        "--frames N      stack depth per writer (default 8)\n"
        "--stack-bytes N stack bytes copied per hit for the .pdata unwind (default 8192)\n"
        "--log N         also list the first N hits in time order (default 12)\n"
        "--json          one JSON object per hit (time, thread, instruction, value, stack)\n",
        "A hardware data breakpoint on every thread through perf_event_open (PERF_TYPE_BREAKPOINT), not\n"
        "ptrace: each hit is a kernel sample with the user registers and a copy of the stack, so the\n"
        "thread never stops and a title watchdog does not fire. Stacks unwind with .pdata (through Wine's\n"
        "syscall frame when the write happened in Wine's Unix side or, when perf_event_paranoid allows\n"
        "kernel events, in the kernel on the thread's behalf). Hits are grouped by writing instruction and\n"
        "stack; the instruction is decoded from its function start, and for a mov-like store the value\n"
        "written comes from the sampled registers. Uses one of the thread's four debug registers (ENOSPC\n"
        "when a debugger or `bp write` holds them all). Cheat Engine's \"find out what writes to this\n"
        "address\", for a heap-corruption hunt or a stale field: the reader that crashes is not the writer.\n",
        "One block per writer: hit count and rate, threads, the decoded instruction, the values written\n"
        "(or the value after the hit, for other instructions), then its stack (at / <- callers). Then the\n"
        "first hits in time order. A trailing `?` on an instruction = decoded backwards from the trap (no\n"
        ".pdata for its function): a guess.\n",
        "reverseme whowrites game.exe game.exe+0x2b41c28 8 --dur 5\n"
        "reverseme whowrites 4242 0x7f12a0041f30 4 --rw --dur 2s --json > hits.jsonl\n",
        "bp profile calllog fieldwrite",
        "Linux"});

    v.push_back({"calllog", "", "live",
        "record every import (OS / GDK / Win32) call a running title makes, with arguments, per thread, without stopping it",
        "reverseme calllog <exe | pid> map   [--module M] [--all] [--dll GLOB] [--find TEXT]\n"
        "reverseme calllog <exe | pid> start [--module M] [--only GLOB,..] [--skip GLOB,..] [--per-thread N]\n"
        "reverseme calllog <exe | pid> show  [--thread T] [--last N] [--top N] [--threads N] [--json]\n"
        "reverseme calllog <exe | pid> stop\n"
        "reverseme calllog --selftest\n",
        "<exe | pid>   the Windows exe name (its Wine process) or the Linux pid\n"
        "map           where each import of the image is bound now (no change to the process)\n"
        "start/show/stop  install the recorder, read it, take it out\n",
        "--module M      the image whose imports to log: a loaded name, its content-matched name, or a glob.\n"
        "                Default: VIctory's victory-image-*.dll, else the image named like <exe>, else the main .exe\n"
        "--all           map: list every slot (default: the per-DLL summary only)\n"
        "--dll GLOB      map: only the slots of matching DLLs\n"
        "--find TEXT     map: only slots whose import or target contains TEXT\n"
        "--only GLOB,..  start: hook only matching imports (DLL!name, name or DLL; * and ?)\n"
        "--skip GLOB,..  start: leave matching imports alone (very hot ones: *CriticalSection*, Tls*)\n"
        "--per-thread N  start: calls kept per thread, a power of two 16..4096 (default 256)\n"
        "--thread T      show: this thread's last calls (Wine tid 0x.., Linux tid, or a name substring)\n"
        "--last N        show: calls listed per thread (default 20)\n"
        "--top N         show: imports in the top table (default 25)\n"
        "--threads N     show: without --thread, the last calls of the N quietest threads (default 3)\n"
        "--json          show: one JSON object per recorded call\n",
        "Emulators find what a title needs by logging every OS call it makes (Xenia, PPSSPP, yuzu). Under an\n"
        "HLE runtime on Wine (GTA VI in VIctory) that boundary is the title image's import address table.\n"
        "`map` reads it: each import with the function it is bound to now (the runtime's HLE function by its\n"
        "PDB name, a Wine DLL's export, a data import, an unbound slot) and a per-DLL coverage summary.\n"
        "`start` stops every thread for a few ms, maps two regions in the process (code r-x; counters and\n"
        "rings rw-), writes one thunk per import, points the IAT slots at them, and lets the threads go.\n"
        "A thunk records {tsc, import, Wine thread id, return address, rcx, rdx, r8, r9} in the calling\n"
        "thread's ring, counts the call, and jumps on to the original target: no thread stops again,\n"
        "nothing returns through our code (unwinding and exceptions see the original stack), and only\n"
        "rax/r10/r11/flags are used, which the Windows x64 ABI lets a callee clobber. `stop` restores the\n"
        "slots (threads stopped again); the regions stay mapped. Calls through pointers the title copied\n"
        "out of the IAT (or got from GetProcAddress) are not seen. Data imports, __chkstk and unbound slots\n"
        "are never hooked. Needs ptrace (no other tracer attached: `detach` the agent first).\n",
        "show: TOP IMPORTS (calls, calls/s, bound to); THREADS quiet longest first, with the age and caller\n"
        "of their last import call ([quiet] = silent >1 s while others call; a hung thread's last call is\n"
        "usually the wait it is stuck in); LAST CALLS of the selected or quietest threads: age, import,\n"
        "rcx/rdx/r8/r9, caller (module!function+0xOFF).\n",
        "reverseme calllog game_scarlett_master.exe map\n"
        "reverseme calllog game_scarlett_master.exe map --dll 'XGame*' --all\n"
        "reverseme calllog game_scarlett_master.exe start --skip '*CriticalSection*,Tls*'\n"
        "reverseme calllog game_scarlett_master.exe show --thread main --last 50\n"
        "reverseme calllog game_scarlett_master.exe stop\n",
        "imports iatxref trace profile whowrites",
        "Linux"});

    v.push_back({"unhook", "", "live",
        "remove a hook",
        "reverseme unhook <addr>\n",
        RM_LIVE_ADDR,
        "",
        "Removes the hook set by `hook <addr>` and restores the original byte.\n",
        "OK, or an ERR line from the agent when no hook is there.\n",
        "reverseme unhook game.exe+0x158d\n",
        "hook status",
        RM_LIVE_PLATFORMS});

    v.push_back({"callnow", "", "live",
        "call a function in the process with no arguments",
        "reverseme callnow <addr>\n",
        RM_LIVE_ADDR,
        "",
        "Runs <addr>() on a thread of the target (Linux: the agent hijacks a thread's registers,\n"
        "calls with a temporary return trap, then restores the thread exactly). The call runs\n"
        "for real: anything the function does to the game happens. Arguments: `calljson`.\n",
        "OK RET=<rax as hex>   the return value. `ERR call faulted: signal N at rip=...` when the\n"
        "function crashed (the thread is restored; the process may still be unstable).\n",
        "reverseme callnow game.exe+0x1598\n"
        "    OK RET=0x2A\n",
        "call calljson",
        RM_LIVE_PLATFORMS});

    v.push_back({"call", "", "live",
        "replay a call captured by a hook, with the same arguments",
        "reverseme call <addr> <slot>\n",
        RM_LIVE_ADDR
        "<slot>     index into the calls recorded by `hook <addr>`: 0 = oldest kept\n",
        "",
        "Calls <addr> again with the rcx/rdx/r8/r9 of a call the hook recorded. The address must\n"
        "have been hooked first and the hook must have seen calls. Pointer arguments are reused\n"
        "as they were, so they must still be valid.\n",
        "OK RET=<rax as hex>, or `ERR slot not found (hook it first and let it capture calls)`.\n",
        "reverseme hook game.exe+0x158d\n"
        "reverseme call game.exe+0x158d 0\n"
        "    OK RET=0xE08\n",
        "hook calljson setmax",
        RM_LIVE_PLATFORMS});

    v.push_back({"calljson", "", "live",
        "call a function with arguments described in a JSON file",
        "reverseme calljson <file.json>\n"
        "reverseme calljson <addr> <file.json>\n",
        RM_LIVE_ADDR
        "           Optional: without it the JSON's \"target\" is used.\n"
        "<file.json>  the call spec:\n"
        "  { \"target\": \"game.exe+0x158d\", \"signature\": \"u64\",\n"
        "    \"args\": [ {\"type\":\"value\",\"val\":1}, {\"val\":\"game.exe+0x3010\"},\n"
        "              {\"type\":\"buffer\",\"val\":\"01020304\"} ] }\n",
        "",
        "\"signature\": \"u64\" (print the return value, default) or \"void\". Each argument is\n"
        "{\"type\": \"value\"|\"buffer\", \"val\": ...}; type defaults to value. A value is a number\n"
        "or a module+offset / hex string (resolved to a VA). A buffer's val is hex bytes; they\n"
        "are copied onto the target's stack and a pointer to them is passed, valid only during\n"
        "the call (fine for synchronous use, not for pointers the function keeps). Windows x64\n"
        "convention: args 1-4 in rcx/rdx/r8/r9, the rest on the stack above 32 bytes of shadow\n"
        "space. The call runs for real inside the game.\n",
        "OK RET=<rax as hex> (\"u64\") or OK (\"void\"); ERR lines say what failed (bad target,\n"
        "cannot open the file, call faulted).\n",
        "reverseme calljson add4.json\n"
        "    OK RET=0xA\n"
        "reverseme calljson game.exe+0x15b3 strsum.json\n",
        "callnow call",
        RM_LIVE_PLATFORMS});

    v.push_back({"setmax", "", "live",
        "set how many hooked calls are kept for `call <slot>`",
        "reverseme setmax <n>\n",
        "<n>        calls kept per hooked address (1..100000; default 128). Oldest dropped first.\n",
        "",
        "Bounds the ring of recorded hook calls that `call <addr> <slot>` replays. (On Windows\n"
        "it bounds the on-disk call cache of the agent DLL.)\n",
        "OK\n",
        "reverseme setmax 1000\n",
        "hook call",
        RM_LIVE_PLATFORMS});

    v.push_back({"instrument", "", "live",
        "run a JavaScript (Frida-compatible subset) against a live process",
        "reverseme instrument <exe|pid> <script.js> [--timeout <seconds>] [--json]\n"
        "reverseme instrument <exe|pid> --eval '<javascript>' [--timeout <seconds>] [--json]\n",
        "<exe|pid>      the process: a pid, or the name of a PE module it has mapped (game.exe)\n"
        "<script.js>    a classic (non-module) script; --eval runs the argument as the script\n",
        "--timeout S    stop after S seconds (default: run until the script calls RM.exit() or Ctrl-C)\n"
        "--json         send() and console.log() print one JSON object per line\n",
        "The script runs in this process (QuickJS), never inside the target; breakpoints are the\n"
        "same visible ptrace breakpoints as `bp`/`hook`. Interceptor.attach(addr, {onEnter, onLeave})\n"
        "stops the thread, runs your callback with the registers, then resumes it; arguments, the\n"
        "return value, registers and memory can be changed. The Frida API subset: Interceptor,\n"
        "NativePointer (ptr()), Memory (read/write/scan/alloc), Module, Process, NativeFunction,\n"
        "Thread.backtrace, DebugSymbol, hexdump, send, console, timers. ReverseMe's own namespace RM\n"
        "adds the static side: RM.name(addr), RM.resolve(name), RM.func(addr) (the decompile),\n"
        "RM.proto(addr), RM.struct(ptr, 'type') (fields by name from imported user types), RM.args()\n"
        "(the hit's arguments decoded by the static prototype), RM.setName(addr, name), RM.exit().\n"
        "`reverseme docs instrument` is the full list and the differences from Frida.\n"
        "On exit, error and Ctrl-C every breakpoint is removed and the code bytes restored.\n",
        "Whatever the script prints. Script errors in a hook go to stderr, the target keeps running.\n"
        "Exit: 0 (or RM.exit(n)), 1 script error at load, 2 cannot attach.\n",
        "reverseme instrument game.exe hooks.js\n"
        "    attaches to the running game.exe and runs hooks.js\n"
        "reverseme instrument 4242 --eval 'Interceptor.attach(RM.resolve(\"object_create\"), {onEnter(a){ console.log(RM.args()) }})'\n"
        "    prints the decoded arguments of every object_create call\n",
        "trace hook bp call howto:trace-calls howto:change-return-value howto:port-frida-script",
        "Linux (Proton/Wine games); not yet on Windows"});

    v.push_back({"trace", "", "live",
        "log calls to named functions with decoded arguments and return values (like frida-trace)",
        "reverseme trace <exe|pid> <pattern>... [--max-hits N] [--backtrace] [--no-proto] [--force] [--timeout <seconds>] [--json]\n",
        "<exe|pid>      the process (see `help instrument`)\n"
        "<pattern>      a name, a glob (Boot*, *_update), /regex/, module!pattern, or an address (0x...)\n",
        "--max-hits N   stop after N calls\n"
        "--backtrace    print the (symbolized) return addresses under each call\n"
        "--no-proto     do not read the static prototypes first (arguments print as raw registers)\n"
        "--force        also hook names that are not function starts (a data label, the middle of a function)\n"
        "--max-hooks N  refuse more than N functions (default 300)\n"
        "--timeout S    stop after S seconds\n"
        "--json         one JSON object per call event\n",
        "Names come from the name store and the module's exports; without module! the patterns look\n"
        "in the main program. Each call prints its arguments decoded by the function's static\n"
        "prototype (the first line of `func`, so applied user types count: a `struct s_x *` argument\n"
        "prints the struct's fields; char pointers print the string), indented by call depth, and\n"
        "its return value. A name on several addresses is refused, as everywhere else.\n",
        "  <ms>  [<thread>] <indent>name(arg, ...)   then   <indent>name => value\n"
        "--json: {t, thread, depth, event: enter|leave, fn, address, args|ret, backtrace}.\n",
        "reverseme trace game.exe 'unit_*' --max-hits 50\n"
        "reverseme trace game.exe object_create physics!hk_* --backtrace\n",
        "instrument hook names howto:trace-calls",
        "Linux (Proton/Wine games); not yet on Windows"});

    v.push_back({"join", "", "live",
        "MCC-only network join helper (Windows only; not ported)",
        "reverseme join <targetId> <localId> <xuid> <gamertag>\n",
        "<targetId> <localId> <xuid> <gamertag>   the session identifiers the helper sends\n",
        "",
        "A helper tied to one build of one game (it hooks fixed offsets in MCC's network library\n"
        "and injects join packets). It has no generic meaning: on Linux it prints why it is not\n"
        "ported and exits 2; on Windows it runs the original helper, a no-op against anything\n"
        "else. For calling a function with a byte-buffer argument, use `calljson`.\n",
        "Linux: an explanation on stderr, exit 2. Windows: the agent's reply.\n",
        "reverseme join 1 2 0x0009000000000000 Player\n"
        "    (example of the syntax only; Windows + MCC)\n",
        "calljson",
        "Windows only (agent DLL); Linux prints `not ported`"});
}

#undef RM_LIVE_PLATFORMS
#undef RM_LIVE_ADDR

} // namespace rmhelp
