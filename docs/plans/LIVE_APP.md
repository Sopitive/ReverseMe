# ReverseMe Live: Cheat Engine + x64dbg for running processes (plan, 2026-11-14)

Kept **separate** from the static GUI: running a target is not always wanted, so the live tools are their own app
(`reverseme-live`) that the static GUI never opens or links to a process. User decisions (2026-11-14): Rust/egui app in
the `gui` crate (second program, shared theme/widgets) over a persistent C++ live server; Linux + Wine/Proton first,
Windows (agent DLL) second; asmjit + asmtk (zlib) for assembling; Cheat Engine tables and core Lua, no CE form
designer; **the features of both Cheat Engine and x64dbg** in one app.

## Architecture

```
reverseme-live (egui)  ──JSON lines over stdio──>  reverseme live-server   (one per attached process)
                                                       ├─ memory: /proc/<pid>/maps, process_vm_readv/writev (no stop)
                                                       ├─ scanner: first/next scans, results kept server-side, paged
                                                       ├─ freezer: a thread rewriting frozen entries (CE "active")
                                                       ├─ debugger: ptrace (stop / step / registers / threads /
                                                       │   breakpoints with conditions), via the existing agent code
                                                       ├─ assembler: asmjit/asmtk; auto-assembler; patch journal
                                                       └─ Lua 5.4 + CE API subset
```

The server owns everything that must be fast or stateful. The app is a view. The module's static knowledge (names,
comments, types from the ReverseMe store) labels the live disassembly, and labels / comments made while debugging go
back into the same store, so both programs show them; nothing in the static GUI ever runs or attaches.

## The two tools, merged

| Area | Cheat Engine | x64dbg | ReverseMe Live |
|---|---|---|---|
| Find a value | first / next scans, all types | — | CE's scanner (done) |
| Keep values | address list, freeze, pointers, groups, hotkeys | — | CE's address list (done: freeze, pointers, edit) + groups, hotkeys |
| CPU view | memory view (hex + disasm) | disassembly with jump arrows, registers, stack, dumps, info line | x64dbg's CPU view: disassembly (names and comments from the store), registers (editable, flags), stack (return addresses / strings annotated), several dumps |
| Run control | break / continue | run, pause, step into / over / out, run to cursor, run to user code, set RIP, skip | x64dbg's |
| Breakpoints | set, **then** edit to add a condition | software / hardware / memory; condition, log text, command, hit count, singleshot | x64dbg's kinds and fields, **all written before the breakpoint is armed** (a breakpoint is never live with a half-written condition); expressions over registers and memory (`rcx == 0x10 && [rdx+8] > 5`) |
| Who touches this | find what writes / accesses an address (instruction list with counts) | — | CE's, on hardware watchpoints, with the registers at each hit |
| Patching | auto assembler scripts ([ENABLE]/[DISABLE]), assemble at cursor | assemble, patches window, export the patched file | both: assemble at cursor, AA scripts, a patch list that can undo everything (on detach too) and write a patched copy of the file |
| Process views | memory regions | memory map, modules, threads, call stack, handles, SEH | x64dbg's (memory map with protections, modules, threads with suspend / resume, call stack) |
| Search live memory | AOB scan | references: strings, constants, intermodular calls | both |
| Tracing | break-and-trace | trace into / over with conditions, trace log, coverage | x64dbg's, plus the existing `trace` / `instrument` hooks (log calls with arguments without stopping) |
| Labels / comments | (in tables) | labels, comments, bookmarks | x64dbg's, stored in the ReverseMe store (shared with the static GUI) |
| Scripting | Lua, AA | x64dbg script, expressions | Lua (CE API subset) + AA; an expression / command bar |
| Pointer scan | pointer scanner | — | CE's (later) |
| Tables | .CT | .dd64 database | .CT import / export; our own .rmlt |

## Phases

1. **Done (2026-11-14):** live server, value scanner, address list with freezing, memory view, Launch / Open process,
   tables (.rmlt). Self-tests on `tests/live_target/rmtarget.exe` under a scratch Wine prefix (never the user's games,
   never system wine on a Proton prefix).
2. **Done (2026-11-14): debugger core (x64dbg CPU view):** pause / continue, threads, registers (read / write), step into / over / out,
   run to cursor; disassembly of live memory with the store's names and jump arrows; stack and dump panes;
   breakpoints (software / hardware / memory) with condition, log text, hit count and action defined before arming;
   CE's "find out what writes / accesses this address".
2b. **Done (2026-11-14): the C view** (user request): the decompiled function beside the disassembly; breakpoints set and
   shown on C lines; the current line and, inside it, the piece the current instruction computes (expression-level
   provenance in the decompiler: Expr::ip + line-map spans); step line.
3. **Done (2026-11-14): assembler and patches** (asmjit/asmtk; assemble at cursor; patch list with undo; save patched
   file); auto-assembler scripts as address-list entries (CE [ENABLE]/[DISABLE], alloc via a ptrace-run mmap,
   label, define, aobscan*, registersymbol, assert, readmem; Check by line; AOB / code injection templates). Under Wine
   nothing is free within 2 GB of an image: far memory, bridged by the assembler (absolute jmp/call, far [address]
   through a scratch register).
4. **Done (2026-11-14): process views:** labels / comments / bookmarks in the store (`:` `;` Ctrl+D, names in the
   disassembly, Bookmarks tab); memory map (sections, stacks, set protection), modules, threads (suspend / resume);
   call stack (x64 unwind from .pdata / .xdata, through Wine's syscall frame); references (strings, intermodular
   calls by export name, constant / address). **Next: phase 5.**
5. **Debugging depth** (2026-11-14 direction: this app is a debugger first; finding pointers, crawling functions and
   hooking are done better from the decompile, so no pointer scanner and no CE-style hook authoring beyond what
   exists):
   a. **Done (2026-11-15): exceptions and crashes:** break on first-chance exceptions (access violation, illegal instruction, divide,
      int3 the program did not get from us), with the faulting address / access, the call stack and the C line;
      per-kind break / pass settings; a crash is never silently passed on.
   b. **Done (2026-11-15): startup and sessions:** launch with a break at the program's entry point; break when a module loads;
      breakpoints (and their conditions / logs) saved per module file in the store and re-armed when the module is
      mapped again, so a restart keeps the debugging session.
   c. **C-level values:** while stopped, the value of the current piece of the C line and of the function's
      arguments (from the decompiled prototype and the calling convention); a watch list re-evaluated at every stop;
      the return value after step out.
      **Done (2026-12-31):** the function's parameters by name with the values of this call (at its first instruction, or
      anywhere in it when the way there was recorded), and its local variables: the line map carries which register or
      stack slot holds each one at each instruction (src/dc/VarLoc.cpp).
   d. **Log a function without writing a hook:** "Log calls to this function" from the CPU / C view -- a log
      breakpoint whose text comes from the decompiled prototype (arguments by name), plus the return value, with
      hit counts; the existing `trace` / `instrument` verbs for the cases that need more.
   e. **What ran:** coverage of a function or module as executed lines in the C view (one-shot breakpoints on the
      static basic blocks: near full speed), and "run until a condition holds".
   f. **Done (2026-12-31): recording and stepping backwards:** every step of the thread is kept (registers, memory with the
      bytes from before); back by instruction, over calls, by C line, to a breakpoint; Record goes on by itself;
      where a value came from, through copies, with C lines; the Trace tab. What people ask of debuggers and why this
      came first: docs/DEBUGGER_RESEARCH.md. Open: recording into other modules, several threads.
6. **Later / only if needed:** .CT import (address entries and AA scripts, no Lua) for shared Cheat Engine tables;
   References served from the static index when the module matches its file.
7. **Windows backend:** the agent DLL behind the same server protocol.
