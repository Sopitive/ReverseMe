# ReverseMe — Live-process verbs on Linux

The live verbs (`attach`, `read`, `write`, breakpoints, hooks, in-process calls)
were dropped in the first Linux port (`RM_NO_LIVE`) because the Windows
implementation used DLL injection + a named pipe into an injected
`ReverseMeDll`. This document describes the Linux re-implementation, which needs
no injection: a Wine/Proton game is an ordinary Linux process, so we drive it
with `/proc`, `process_vm_readv`/`writev`, and `ptrace`.

Source: `src/LiveLinux.h` / `src/LiveLinux.cpp`. Enabled by `RM_LIVE_LINUX`
(set in `rm_config.h`; the old Windows path stays off under `RM_NO_LIVE`).

## Architecture

```
  reverseme attach <exe>                 one-shot CLI
        │  writes $XDG_RUNTIME_DIR/reverseme/session.json  {pid, exe, sock}
        │  fork()s a detached background agent:
        ▼
  reverseme __rmagent <pid> <sock>       persistent ptrace agent (daemon)
        │  PTRACE_SEIZE every /proc/<pid>/task/*  (TRACECLONE for new threads)
        │  listens on a unix socket
        ▼
  later one-shot commands connect to the socket and send a line:
        BP / HOOK / CALLNOW / CALLV / RESUME / STATUS / GETLOGS / WRITE / QUIT
```

Two classes of verb:

* **No agent, no stop** — `read / write(data) / deref / chain / vtable` run
  straight from the one-shot CLI against the recorded pid via
  `process_vm_readv` / `process_vm_writev`. They never stop the target. This is
  why they keep working even if the ptrace agent could not start.

* **Agent-backed** — `bp / bpclear / resume / status(paused) / getlogs / watch /
  hook / unhook / callnow / call / calljson / setmax` need `ptrace`, whose
  attachment dies with the tracer. So they go through the persistent agent,
  mirroring the Windows pipe-server. The CLI resolves `module+offset` to an
  absolute VA against the **live** module bases before sending, so the agent
  only ever deals in absolute addresses.

Why a daemon: `ptrace` is per-tracer-thread and detaches when the tracer exits.
A one-shot CLI that set a breakpoint and exited would immediately release it. The
agent holds the attachment for the life of the session and is the single thread
that issues every `ptrace` call (it is a single-threaded `poll`+`waitpid(WNOHANG)`
loop, so there is no cross-thread `ptrace` violation).

### Addressing

`module+offset` (e.g. `haloreach.dll+0x43ab88`) resolves against
`/proc/<pid>/maps`: the image base is the lowest mapped address of that file,
re-read on every command so Wine relocation is always reflected. A bare hex
value is treated as an absolute VA. The **live** `vtable <addr> <count>` form
takes a raw VA (the `vtable <module> <rva>` form is the static on-disk dumper).

### Safety / leaving the target clean

* The agent restores **every** software `int3` byte and clears **every** debug
  register before detaching, on `detach` (`QUIT`) and when the target exits.
  Teardown first stops all threads, then restores, then `PTRACE_DETACH`
  (detach resumes them) — the target is left byte-for-byte pristine and running.
* `attach` tells any previous session's agent to `QUIT` first, so re-attaching
  never orphans an agent or races the socket.
* **Hooks on hot functions** (2026-11-20). Every hook hit stops the calling thread for a round trip through
  the agent. A function called thousands of times a second (per frame, per object) stalled its callers, and the
  game looked frozen. Three fixes in `LiveLinux.cpp`:
  - `CaptureState` resolves `rip` through a module list cached for 2 s (`VaToModuleCached`). Before, it re-read
    `/proc/<pid>/maps` and every module's PE header on each hit, which costs milliseconds on MCC.
  - The agent drains at most 512 stops per loop round and then serves the command socket, so `unhook` /
    `detach` / `status` are answered under a flood of hits. Before, the drain never ended.
  - A hook (or `auto` breakpoint) firing more than 5000 times in one second disarms itself: its int3 is
    restored, `status` lists it as `DISARMED`, and `getlogs` explains. Test target `hot.exe`: 8 threads
    calling `hookme()` went from about 100M calls/s to about 10k/s under the hook, then returned to full
    speed within a second of the guard tripping. A once-per-frame function stays hooked and logs every call.
* Debug-register (hardware) breakpoints are auto-cleared by the kernel on
  detach, so they survive an agent **crash** cleanly. Software (`int3`)
  breakpoints do **not**: if the agent is `kill -9`'d while a software
  breakpoint is installed, the `0xCC` stays in the target's memory and the next
  hit will crash it. Prefer `detach` (clean) and prefer `hw`/`write`/`access`
  breakpoints for long-lived sessions. This is the same exposure the Windows
  injected-DLL design had.
* `POKETEXT`/`POKEUSER` require the tracee to be in a ptrace-stop; the agent
  briefly `PTRACE_INTERRUPT`s the relevant thread(s) around every memory/DR
  patch and continues them again, so breakpoint insertion does not pause the
  game.

## Requirements

* `ptrace` must be permitted. `/proc/sys/kernel/yama/ptrace_scope` = 0 (or the
  agent running as root / with `CAP_SYS_PTRACE`) attaches to any same-user
  process. Steam grants ptrace to games it launches. If seize fails, `attach`
  still records the session and the memory verbs work; it prints a note that the
  breakpoint/hook/call agent did not start.

## Verb reference

All output formats match the Windows verbs.

| verb | agent? | notes |
|------|--------|-------|
| `attach <exe\|pid>` | spawns it | finds the pid whose maps contain a module named `<exe>`, confirms the `MZ` header, writes the session, starts the agent |
| `detach` | QUIT | agent restores everything and detaches; session cleared |
| `status` | queries | prints pid, exe, live module table, and agent state (RUNNING + breakpoint list, or PAUSED + captured registers) |
| `read <addr> <size>` | no | `process_vm_readv`; `ADDR=/SIZE=/hexdump` |
| `write <addr> <hex>` | fallback | `process_vm_writev` for data; falls back to the agent's `POKETEXT` for read-only / executable (code) pages |
| `deref <addr> <size>` | no | reads a pointer at `<addr>` then dumps `<size>` at the target |
| `chain <addr> <off,off,…> <size>` | no | follows a pointer chain; offset `0` first dereferences `<addr>` itself |
| `vtable <addr> <count>` | no | reads the vtable pointer at `<addr>`, resolves each slot to `module+off` |
| `bp <addr> [sw\|hw\|write\|access] [size] [auto] [cond]` | yes | `sw`=int3 (default), `hw`=exec debug-reg, `write`/`access`=data watchpoint; `auto` logs+continues, otherwise it pauses; `cond` = `reg==value` (`rcx/rdx/r8/r9/rax`) |
| `bpclear <addr>` | yes | removes a breakpoint, restores the byte / frees the DR slot |
| `resume` | yes | continues the thread parked by a non-`auto` breakpoint |
| `status` (paused) | yes | shows the captured CPU state |
| `getlogs` | yes | drains the hook/auto-breakpoint log buffer once |
| `watch [ms]` | yes | polls `getlogs` every `ms` (default 500), Ctrl-C to stop |
| `hook <addr>` | yes | = a software breakpoint in `auto` mode at a function entry that logs the MS x64 ABI arg registers (`rcx/rdx/r8/r9`), dumps what they point at, records the call, and continues |
| `unhook <addr>` | yes | removes the hook |
| `callnow <addr>` | yes | calls `<addr>()` with no args via register hijack, prints `RET=` |
| `call <addr> <slot>` | yes | replays a call captured by `hook <addr>` (slot = index into the ring of recorded `rcx/rdx/r8/r9`) |
| `calljson [<addr>] <file.json>` | yes | calls `<addr>` (or the json's `"target"`) with args from a json spec; see below |
| `setmax <n>` | yes | ring size for recorded hook calls (bounds `call <slot>`) |
| `join …` | — | **not ported**; see below |

### How breakpoints / hooks work under the hood

* **Software (`sw`, and `hook`)**: `int3` (`0xCC`) patched over the first byte via
  `PTRACE_POKETEXT`. On hit, the agent reads the registers, backs `rip` up over
  the byte, restores the original byte, single-steps, re-inserts `0xCC`, then
  either logs+continues (`auto`/`hook`) or parks the thread for `resume`.
* **Hardware (`hw`/`write`/`access`)**: `DR0-3` + `DR7` via `PTRACE_POKEUSER` on
  every thread (and on each new thread via the clone event). `write`/`access`
  are data watchpoints (`size` 1/2/4/8). Execute hardware breakpoints step past
  themselves with the `RF` eflag so they don't re-trigger.
* **Logged registers are the MS x64 ABI arg registers** (`rcx, rdx, r8, r9`),
  because the target is a Windows PE — the calling convention is the PE's, not
  the host's.

### `calljson` spec

Same shape as the Windows `JsonLite` spec:

```json
{ "target": "rmtarget.exe+0x158d", "signature": "u64",
  "args": [ {"type":"value","val":1}, {"val":2}, {"val":3}, {"val":4} ] }
```

* `"signature"`: `"u64"` (print `RET=`) or `"void"` (print `OK`).
* each arg is `{"type":"value"|"buffer", "val": …}`. A `value` is a number or a
  `module+offset`/hex string (resolved to a VA). A `buffer`'s `val` is a hex
  string; the bytes are placed on the target's (frozen) scratch stack and a
  pointer to them is passed. Buffers are valid **for the duration of the call**
  only (synchronous use) — they are not heap-allocated.
* The call uses the MS x64 ABI: args 1-4 in `rcx/rdx/r8/r9`, args 5+ on the stack
  above a 32-byte shadow space, 16-byte aligned. The hijack sets `orig_rax=-1`
  so the kernel does not restart a syscall the thread was parked in, runs the
  function with a return address pointing at a temporary `int3`, reads `rax` on
  the return trap, and restores the thread's registers and bytes exactly.

## `join` / `setmax` — Windows-specific helpers

* **`setmax`** is ported: it bounds the ring of recorded hook calls that
  `call <slot>` replays (the Windows version bounded `calls_*` slot files on
  disk; here the ring is in the agent).
* **`join`** is **not ported**. On Windows it was an MCC-specific network-join
  helper (`ReverseMeDll/SimJoin.cpp`): it hooked `SimpleNetworkLibrary` at
  hard-coded offsets inside a specific MCC build and injected handshake/connect
  packets into a live session. It is tied to that one binary's memory layout and
  has no generic meaning, so the Linux `join` prints an explanation and exits 2.
  The generic primitive it would need (call an arbitrary in-process function with
  a byte-buffer argument) **is** available as `calljson` with a `buffer` arg.

## Worked examples (verified against the test target)

Test target: `tests/live_target/rmtarget.c` — a tiny Windows x64 program
(built with `x86_64-w64-mingw32-gcc`, run under `wine`) that prints the RVAs it
exposes and loops calling `add4(i, 0x10, 0x20, 0x30)`. Build + run:

```
x86_64-w64-mingw32-gcc -O1 -o tests/live_target/rmtarget.exe tests/live_target/rmtarget.c
WINEDEBUG=-all wine tests/live_target/rmtarget.exe &
# prints: base=140000000 add4=+158d ret42=+1598 sum6=+159e strsum=+15b3
#         counter=+80a0 obj=+3050 root=+3010
```

Attach and read/deref/chain/vtable:

```
$ reverseme attach rmtarget.exe
Attached to PID 140251 (/.../rmtarget.exe)

$ reverseme read rmtarget.exe+0x80a0 16          # g_counter
ADDR=0x1400080A0
SIZE=0x10
000000  8f 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................

$ reverseme chain rmtarget.exe+0x3010 0,8 16     # g_root ->(+0) Mid ->(+8) Inner
CHAIN start=0x140003010
  [0] +0  0x140003010 -> 0x140003020
  [1] +8  0x140003028 -> 0x140003030
FINAL=0x140003030
SIZE =0x10
000000  49 4e 4e 45 52 2d 4f 4b 00 00 00 00 00 00 00 00  INNER-OK........

$ reverseme vtable 140003050 2                    # g_obj's vtable
---- VTable Explorer ----------------------
Object : 140003050 (0x140003050)
VTable : 0x1400040B0
  [ 0] +0 : 0x140001580  (rmtarget.exe+0x1580)   # obj_get
  [ 1] +8 : 0x140001585  (rmtarget.exe+0x1585)   # obj_twice
```

Hook a function and read its arguments:

```
$ reverseme hook rmtarget.exe+0x158d        # add4
OK
$ reverseme getlogs
━━━━ Breakpoint Hit ━━━━━━━━━━━━━━━━━━━━━━
  tid: 140251
  RIP: 0x14000158E (rmtarget.exe+0x158E)
  RAX: 0x0  RCX: 0xDD8          # arg1 = i
  RDX: 0x10  R8:  0x20  R9:  0x30   # args 2,3,4
  …
$ reverseme call rmtarget.exe+0x158d 0       # replay a captured call
OK RET=0xE08
$ reverseme unhook rmtarget.exe+0x158d
OK
```

Breakpoints (pause, conditional, data watchpoint):

```
$ reverseme bp rmtarget.exe+0x158d sw        # pause at add4
OK
$ reverseme status                           # … agent: PAUSED tid=140251 + registers
$ reverseme resume
OK

$ reverseme bp rmtarget.exe+0x158d sw auto rdx==0x10   # log only when rdx==0x10
OK                                                     # (rdx==0x99 logs nothing)

$ reverseme bp rmtarget.exe+0x80a0 write 8   # data watchpoint on g_counter
OK
$ reverseme status
  agent: PAUSED tid=140251
━━━━ Breakpoint Hit ━━━━━━━━━━━━━━━━━━━━━━
  RIP: 0x1400016A9 (rmtarget.exe+0x16A9)   # instruction after the store
  RAX: 0xE75  …                            # the value being written
$ reverseme resume ; reverseme bpclear rmtarget.exe+0x80a0
```

Calls (no-arg, value args, stack args, buffer arg):

```
$ reverseme callnow rmtarget.exe+0x1598      # ret42()
OK RET=0x2A

# add4(1,2,3,4)=0xA ; sum6(1..6)=0x15 (exercises stack args 5,6) ;
# strsum([01 02 03 04],4)=0xA (exercises a buffer arg)
$ reverseme calljson add4.json   ->  OK RET=0xA
$ reverseme calljson sum6.json   ->  OK RET=0x15
$ reverseme calljson strsum.json ->  OK RET=0xA
```

Code patching (the `write` verb falls back to `POKETEXT` for executable pages):

```
$ reverseme write rmtarget.exe+0x1599 63     # ret42: mov eax,0x2a -> 0x63
OK wrote 1 bytes
$ reverseme callnow rmtarget.exe+0x1598
OK RET=0x63
$ reverseme write rmtarget.exe+0x1599 2a      # restore
```

Detach leaves the target pristine and running:

```
$ reverseme detach
Detached
# the int3 bytes are restored, debug registers cleared, process still alive.
```

## Status summary

Working and verified against the test target: `attach`, `detach`, `status`,
`read`, `write` (data + code), `deref`, `chain`, `vtable` (live), `bp`
(`sw`/`hw`/`write`/`access`, `auto`, `cond`), `bpclear`, `resume`, `getlogs`,
`watch`, `hook`, `unhook`, `callnow`, `call <slot>`, `calljson` (value + stack +
buffer args), `setmax`.

Not ported: `join` (MCC-specific, documented above). Ghidra-bridge verbs
(`xref/entry/imports/exports/callees/findstr/funcs/calltree/callpath/label`) are
not part of the live set — the native offline verbs cover them and the bridge
has no Linux target.

Known limitations:
* A hard `kill -9` of the agent while a **software** breakpoint is set leaves the
  `int3` in the target (hardware breakpoints are safe). Use `detach`.
* `call <slot>` requires the address to have been `hook`ed first so calls were
  captured.
* `calljson` buffers live on the stack for the call's duration only (fine for
  synchronous calls; not for pointers the callee stashes for later async use).

## Managed (.NET) processes: `clr` and `dump` (2026-11-20)

Native tools (gdb, the ptrace agent) see a .NET program under Wine as futex waits in `coreclr.dll`.
A `lock` deadlock, a UI thread stuck on `Task.Result`, or a SemaphoreSlim nobody releases needs the
runtime's own bookkeeping. `reverseme clr <Prog.exe|pid>` reports it:
- managed threads, with names, states, what each is blocked in, and its managed stack
- held monitors (sync blocks and thin locks), with owner, recursion and waiters
- wait-for edges and **deadlock cycles**

How it works:
1. `reverseme dump` writes a full-memory Windows minidump from Linux (`src/LiveDump.cpp`). Memory comes
   from `process_vm_readv` and registers from ptrace. A thread blocked in a system call gets the program's
   registers from Wine's `struct syscall_frame`: it is found by its machine-frame shape near TEB+0x2F0,
   rip is at +0x70, and the non-volatiles are at fixed offsets. On `clr_deadlock` and on ZeroHourPublicCS,
   every thread was recovered this way (7 of 7 and 74 of 74).
2. `tools/clrinspect/bin/rmclr.exe` (C#, ClrMD 4.2, built by `tools/clrinspect/build.sh`) reads the dump
   with the target's own `mscordaccore.dll`. It runs under reverseme's **private** prefix,
   `~/.cache/reverseme/clr-prefix`, with system Wine. Nothing runs in the target's prefix, which matters
   for Proton prefixes, where a foreign Wine rewrites Proton's DLLs.
3. `--live` instead attaches inside the target's own Wine (Proton targets via `protontricks-launch
   --appid`). This needs the target's wineserver alive and in reach.

Test target: `tests/clr_deadlock` (two threads with opposite lock order plus a SemaphoreSlim waiter).
The report names the cycle `"transfer-AB"` ⇄ `"transfer-BA"`.

**A Proton-hosted tool can outlive its wineserver.** A program started with `protontricks-launch`
while a game runs enters that game's container. When the game exits, Steam tears the session down
and the program keeps running with a dead server socket (`ss -xp`: peer `* 0`). No socket remains in
`/tmp/.wine-<uid>/server-<dev>-<inode of the prefix>/`. From then on every server call blocks: window
messages, file I/O, most sync. All threads wait with no holder, and it looks like a deadlock.
ZeroHourPublicCS 2026-11-20 showed exactly this:
- the UI thread was idle in `GetMessageW` (WPF dispatcher)
- no managed lock was held
- the program started 17:22 inside MCC's session, and MCC exited right after

Restart the tool after the game, or start it in its own session.

## Verbs that never stop a thread: `whowrites` and `calllog` (2026-12-08)

For a title with a watchdog (GTA VI under VIctory), these two do the work of `bp ... write` and `hook` without
parking threads. Both are explained in docs/RE-LESSONS-EMULATORS.md §7.

* **`whowrites <exe|pid> <addr> [len]`** is "find out what writes to this address".
  - It puts a perf hardware data breakpoint on each thread (`PERF_TYPE_BREAKPOINT`). Each hit is a kernel sample
    with the registers and a stack copy.
  - Writers are grouped by their decoded store, with the values written and a `.pdata`-unwound stack.
  - `--rw` reports reads too. `--json` writes one line per hit.
* **`calllog <exe|pid> map|start|show|stop`** records the title's import calls.
  - `map` lists where each IAT slot of the title image is bound: the HLE function by its PDB name, a Wine export, or
    a runtime stub.
  - `start` points the IAT slots at small thunks. Threads stop for about a millisecond while the slots are written.
  - Each thunk logs `{tsc, import, Wine tid, caller, rcx..r9}` into a per-thread ring and jumps on.
  - `show` lists the top imports, the threads that have been quiet longest, and their last calls.
  - `stop` restores the slots.
