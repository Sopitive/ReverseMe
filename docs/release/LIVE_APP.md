# ReverseMe Live (`reverseme-live`)

A Cheat Engine–style app for a **running** program: find values in memory, watch and freeze them, browse and edit
memory. It is a separate program from the static GUI (`reverseme-gui`) on purpose: the static tools never touch a
running process, and you open this one only when you want to.

It brings together what Cheat Engine and x64dbg are each good at: Cheat Engine's value scanner, address list and
"find out what writes this address"; x64dbg's CPU view, run control and breakpoints. Status: Linux (native programs
and Windows programs under Wine / Proton) and Windows (64-bit programs). Here now: scanning, the address list, freezing, the memory view, the debugger (CPU view,
stepping, breakpoints with conditions and log text, what writes / accesses), the C view (breakpoints on decompiled
lines, stepping through the pieces of a line), assembling and patching. Auto-assembler scripts, Cheat Engine tables,
Lua and the process views follow.

## Getting a process

* **Launch...** starts a program as a child of the app (with wine for a Windows program, in the WINEPREFIX you give)
  and attaches when it is up. This always works.
* **Open process** attaches to something already running. Linux only allows reading another program's memory when
  you are its parent (kernel.yama.ptrace_scope = 1, the usual default) or have permission; if it is refused the app
  says so and how to allow it: `sudo setcap cap_sys_ptrace=eip <path to reverseme>` (lasting) or
  `sudo sysctl kernel.yama.ptrace_scope=0` (until reboot). Steam / Proton grant this to tools started inside the
  game's own environment.
* Do not start a Proton / Steam game with the system `wine` against its prefix; launch it the normal way and use
  Open process.

## Scanning (Cheat Engine's workflow)

1. Pick the **value type** (1/2/4/8 bytes, float, double, string, UTF-16 string, array of bytes) and a **scan type**:
   exact value, bigger / smaller than, between, or unknown initial value. Enter scans.
2. Change the value in the program, then **Next Scan** with: exact, bigger, smaller, between, increased, increased
   by, decreased, decreased by, changed, unchanged. Repeat until few results remain. **Undo Scan** steps back once.
3. Double-click a result to put it in the address list.

Floats match the way Cheat Engine rounds: `100` finds 99.5 up to 100.5, `1.25` finds 1.245 up to 1.255. Array of
bytes takes hex pairs with `??` for any byte (`48 8B ?? 05`). *Writable memory only* and *Fast scan* (aligned to the
value's size) are on by default, as in Cheat Engine. Results inside a module image are shown as `module+offset`, which
stays valid the next time the program starts.

## The address list

Double-click a cell to edit it: the description, the address (any expression: `0x1400080A0`, `game.exe+80A0`,
`[[game.exe+10]+8]+4` follows pointers), the type, or the value (writes it). **Active** freezes the value: the app
keeps writing it ten times a second. **Browse this memory** opens the memory view there. File > Save table / Open
table keep the list (`.rmlt`, JSON); loading a table with active entries freezes them again.

## Pointers: finding a value again after a restart

Right-click an entry > **Find pointers to this** (or type an address in the **Pointers** tab), then **Find paths**. The
list shows ways to the address that start at a fixed place, `game.exe+80E0 -> +18 -> +48 -> +2C`, short ones first.
Many lead there by accident. Start the program again, find the value again, type its new address and press **Keep paths
that lead here**; the list survives the restart, or use **Save list** / **Load list**. Steps, largest offset, number of
paths, memory and time are limited by the boxes; when a limit ended the search, the tab says which. The program runs on
all the time. Only 8-byte pointers and offsets forward from a pointer are followed.

## Structure: memory as named fields

The **Structure** tab shows an address as a tree: arrows open structs, arrays and what pointers lead to, changed values
are red for a moment, a double-click on a value writes another. Without a type each row is 8 bytes, read as integer, two
floats, a double, text and pointer: readings, not facts. Select a row to name it and give it a type below. These are the
module's user types (`reverseme types <module>`), so the decompiler prints the same names. **Keep this type for the
global** is `types <module> set-global`.

## Memory view

Hex and text, 512 bytes from the address you go to, refreshed live; the wheel goes on through memory at either end; bytes that changed in the last second are red.
Click a byte, type a hex value, Enter writes it.

## The debugger (x64dbg's CPU view)

**Attach debugger** (the toolbar) stops and steps the program; the scanner does not need it. Tabs: **Scanner**, **CPU**,
**Breakpoints**, **Log**.

* **Run control** (x64dbg keys): Run F9, Pause F12, Step into F7, Step over F8 (a call runs to its return), Step out
  Ctrl+F9 (runs until the function returns), Run to cursor F4. A breakpoint that breaks stops **every** thread; the CPU
  view then shows where.
* **CPU tab**: opens at the program's entry point as soon as a process is opened, with or without the debugger, and
  scrolls through all of the code (and the dump through all of memory) in both directions. The disassembly (module+offset addresses, call / jump targets named, the current instruction marked, red
  dots for breakpoints; click a dot to remove it, double-click a call / jump to follow it, right-click: breakpoint, run
  to here, set RIP here), the registers (changed ones red; double-click to set one to an expression; double-click a
  flag to flip it; XMM below), the stack (each value named when it points into a module or at a string) and a dump.
  *Go to* takes any expression.
* **Breakpoints are written completely before they are armed** (Cheat Engine makes you set one, then edit it to add a
  condition): Shift+F2 / right-click > Breakpoint... / Breakpoints > New breakpoint... opens one dialog with the kind
  (software, hardware execute, on write, on access with a size), the address, a **condition**, a **log text**, what to
  do on a hit (**break** and stop every thread, **log and go on**, **count and go on**), *only once* and *enabled*. The
  condition and the log text are checked first; a mistake is refused with the reason and nothing is armed. F2 sets a
  plain breakpoint. The Breakpoints tab lists them with their hit counts; edit, disable, remove.
* **Find out what writes / accesses this** (the address list, Cheat Engine): a hardware breakpoint that only counts;
  its window lists each instruction that touched the address with a count and the registers of its last hit.
  Double-click one to see it in the CPU view.
* **Expressions** (conditions, log text `{...}`, Go to, register edits, the Log tab's expression bar) follow x64dbg:
  numbers are hex (`10` = 0x10; `.10` is decimal), registers (`rcx`, `eax`, `al`, `rip`, flags `zf`...), modules
  (`game.exe+1234`), memory `[x]` (8 bytes) or `byte:[x]` `word:[x]` `dword:[x]` `qword:[x]`, and the C operators
  (`== != < > <= >= && || ! + - * / % & | ^ << >>`; comparisons are signed).
* **Detach debugger** removes every breakpoint and lets the program run on. Memory views always show the program's
  own bytes, not the breakpoint instructions.

## The C view: breakpoints and stepping in decompiled code

The CPU tab shows the decompiled function beside the disassembly (the **C** checkbox hides it); it follows the current
instruction, or the one you select, and works without the debugger too.

* **Breakpoints on C lines.** Click a line's gutter to set a breakpoint on the line's instruction (the one the line is
  mainly made of); click again to remove the line's breakpoints. Breakpoints set on instructions show on their C line
  too (a red dot), so either view shows every breakpoint. Right-click a line: a breakpoint with a condition (the full
  breakpoint dialog), run to this line, show it in the disassembly.
* **Where you are, down to the piece of the line.** The arrow marks the current line; inside it a box marks the part
  the current instruction computes. One line of C is often several instructions: in
  `a1 = a1 >> 8 ^ table[(unsigned __int8)(*(_BYTE *)a2 ^ (unsigned __int8)a1)];` stepping with F7 / F8 moves the box
  from `*(_BYTE *)a2 ^ (unsigned __int8)a1` to `a1 >> 8`, the byte index, and finally the whole statement, instead of
  jumping a line at a time. **Step line** (Shift+F8) runs until execution leaves the line (calls run to their return).
* **Linked.** Clicking a C line selects its instruction in the disassembly; selecting an instruction shows its line.

How it is known: the decompiler records, for every node of its expression trees, the instruction it was lifted from,
and for each printed line where each instruction's part of it is (the line map's spans; `func --linemap` prints them
as `"sp":[[first column, end column, instruction], ...]`). Where a piece cannot be placed (an expression the decompiler
folded away, a line made by its structuring), the whole line is marked instead.

## Variables with their values

Under the registers, **Variables** lists the decompiled function's parameters and local variables with their values at
the moment shown: numbers in decimal and hex, floats as floats, pointers with what they point to. What the last step
changed is red. Hovering a variable in the C view shows its value too. It works in recorded moments the same way.

There is no debug information behind this. The decompiler works out, for every instruction, which register or stack slot
holds which variable. Compiled code keeps a value only while it is still needed, so a variable can have no value at some
instructions: it is not set yet, or its register was reused. It is then left out and counted at the end of the list,
rather than shown with whatever the register holds now. An object whose address the function passes on (an array, a struct
on the stack) is always in memory and always shown; before the program first writes it, that is old stack contents.

## Stepping backwards, and where a value came from

While the debugger is attached, every step you make is recorded, with nothing to set up: the registers before it and
the memory it read and wrote. **Shift+F7** steps back, **Ctrl+F8** steps back over a call, **Ctrl+Shift+F8** steps back
a C line, **Shift+F9** runs back to a breakpoint (its condition is tested with the values of that moment; a breakpoint
*on write* stops just after the write), **Shift+F4** goes back to the selected instruction, **Ctrl+Shift+F9** to the
call of this function. The slider in the bar under the toolbar goes to any moment.

A recorded moment is shown in the same panes: registers, stack, dump, call stack, watches and the C view are what they
were then. The program itself stays where it stopped, so nothing can be changed from there; the forward steps and F9
move inside the recording, up to now. **Back to now** returns at once.

**Record** (Ctrl+F7: until this function returns; Ctrl+Shift+F7: until a breakpoint or Pause) goes on by itself.
Breakpoints break, log and count while it does. Code of the module you are in is recorded instruction by instruction;
calls into other modules run at full speed to their return. The newest 500 000 to 1 000 000 steps are kept, in memory.
The **Trace** tab lists the steps with what each changed; click one to see that moment.

**Where did this value come from?** (right-click a register, a stack slot or a row of the dump; `from rax` or
`from [address],4` in the command line) follows the value back through every instruction that only handed it on, through
registers and memory, to the one that computed it, with the C line of each. Click a row to go there. At the end it says
whether the value was computed (its inputs are buttons that follow each further), written as a constant, there before
the recording began, or changed by code that was not recorded.

**What this function was called with.** The pane under the registers shows the parameters of the decompiled signature
(`a1`, `a2`, ... or your names) with the values of this call, at the function's first instruction and anywhere in it
as long as the steps from there were recorded. Otherwise it shows the argument registers as they are now, as before.

What it cannot know: only the thread shown is recorded. A call into another module, a system call, other threads and
everything between *Run* and the next stop can change memory unseen. When that is possible for
the stack or the dump shown, the bar says so (`unsure` in the engine's `read` answer), and a value's way ends there with that reason instead of a guess. Of the vector
registers the low 16 bytes are kept.

Speed is that of single stepping, far below normal: about 170 000 instructions a second with the Linux build on a
Windows program under Wine, about 6 000 with the Windows build under Wine (Windows itself was not measured). Record
from a point near what you look for, not a whole program.

## Assembling and patches

**Space** on an instruction (or right-click > Assemble...) opens the assembler, x64dbg / Cheat Engine syntax: numbers are
hex (`#100` is decimal), names and expressions work in any operand (`jmp game.exe+1234`, `mov eax, [label+8]`), an
absolute address beyond 32 bits becomes RIP-relative, `db 90 90 'text'`, `nop 3`, `;` separates instructions. The
bytes show as you type, with how much of the existing code they overwrite; *Fill with NOPs* pads the rest of the last
overwritten instruction so no half instruction is left. It works without the debugger. Patched bytes show red in the
disassembly. The **Patches** tab lists every patch with its original bytes: undo one, undo all, or **Save patched
file...** writes a copy of the module's file with the patches at their file offsets (the running program is not
touched). A patch over a breakpoint is refused (remove the breakpoint first).

## Auto-assembler scripts (Cheat Engine)

**Add script** in the address list (or right-click an instruction in the CPU view > **AOB injection here...** /
**Code injection here...**) opens the script editor: Cheat Engine's auto-assembler language, `[ENABLE]` and
`[DISABLE]` sections, `alloc(name,size[,near])`, `globalalloc`, `dealloc`, `label`, `define`, `aobscan` /
`aobscanmodule` / `aobscanregion` (`48 8B ?? 05` or `488B??05`), `registersymbol` / `unregistersymbol`, `assert`,
`readmem`, `fullaccess`, `name:` and `game.exe+1234:` address lines, and the assembler above (`$1000` is hex too).
Labels can be used before the line that places them.

**Check** assembles both sections against the process -- addresses resolved, AOBs found, allocations placed -- and
writes and allocates nothing: errors come back by line (the line turns red in the editor). OK checks too; a script
with errors is saved only on a second OK (*Save with errors*). The script is a row of the address list: its checkbox
runs `[ENABLE]` (if that fails nothing stays written or allocated, and the error says which line) and unticking runs
`[DISABLE]`. A script without sections puts back every byte it wrote, frees its memory and unregisters its symbols
when disabled. Registered symbols work in every expression of the app (address list, memory view, breakpoints,
assembler). Tables keep scripts; loading a table, attaching to another process or detaching never enables one.

The templates (from the editor's *Template at* field too) hook the instruction at the address: a jump to new memory
that runs the replaced instructions and jumps back. *AOB injection* finds the code by a byte pattern that is unique in
its module, so the script survives a rebuild that moves the code; *code injection* uses module+offset.

**Memory under Wine.** `alloc(...,near)` asks for memory within 2 GB of `near` first, but Wine reserves all of the
address space around a 64-bit program's images, so under Wine the memory is wherever the kernel puts it. The
assembler bridges the distance itself: a `jmp` / `call` to a target more than 2 GB away becomes the 14 / 16-byte
absolute form (`jmp [rip+0]; dq target`), and an `[address]` operand that RIP-relative addressing cannot reach is
loaded through a scratch register the instruction does not use (`push`, `mov reg, address`, the instruction on
`[reg]`, `pop`; flags untouched; `lea` becomes a `mov`). The templates make the hook 14 bytes in that case. A
conditional jump to far memory, or `push`/`pop`/`call`/`jmp` of a far `[address]`, is an error with the reason.
The memory itself comes from an `mmap` run inside the process through ptrace: the registers of a stopped thread point
at a `syscall` instruction already in its code, one step runs it, the registers go back (no code is written).
`dealloc` unmaps two seconds after `[DISABLE]` put the original bytes back, in case a thread was still inside.

Not yet: `{$lua}` sections, `createthread`, `loadlibrary` (errors, never skipped silently).

## Addresses: in and out, in every form

Every address field (Go to, the dump, the memory view, breakpoints, the address list, script templates) takes:
`game.exe+1234` (or `"game.exe"+1234`), a live address (`7FF6A0001234`), a **static VA** -- the address IDA and the
static ReverseMe show, the module file's image base + rva (when the module was loaded somewhere else, a static VA
that is not mapped in the process is translated to its live address) --, a registered symbol, and while stopped
registers and memory (`rcx+8`, `[rsp]`). Right-click any address (disassembly, registers, stack, dump, address list,
memory map, modules, symbols, references, call stack, bookmarks) > **Copy address**: module+offset, live address,
static VA, RVA, or all of them. The picker beside Go to sets how the views write addresses (module+offset, live, or
static VA). The line under Go to shows the selected instruction's address in every form and, stopped at it, what
its memory operands point at and hold (x64dbg's info line). Registers and stack slots: right-click > Follow in
disassembler / dump / memory view.

Modules are their whole image (SizeOfImage from the header in memory): Wine copies the sections it cannot map from
the file -- the usual case for MSVC / mingw programs -- into anonymous memory, so the file's path shows on only a
few of a module's pages.

## Tables: Cheat Engine .CT, groups, scripts

**Table** menu: New, Open (`.rmlt` or a Cheat Engine `.CT`), **Import a Cheat Engine table into this one**, Save,
Save as, **Export as a Cheat Engine table (.CT)**, Add address / script / group. A `.CT` brings its entries (CE value
types), pointers (address + offsets become `[[game.exe+100]+48]+1C`), group headers with their nested entries, and
auto-assembler scripts; a table's Lua script is kept and exported again, not run (no Lua here). Nothing is enabled
or frozen by loading a table. In the address list: groups collapse / expand and their box toggles every entry in
them, Tab / Shift+Tab (or right-click) moves an entry into / out of the group above, right-click > Show as hex.

## Symbols

Per module: its exports, its imports (the address-table slot, the DLL, where the loader pointed it) and the names
the ReverseMe store has for it (yours, IDA / Ghidra imports, PDB, Jev). Double-click: the code (an import: the
function it calls). Right-click: breakpoint, references (an import: every call through it), copy.

## Exceptions and crashes

With the debugger attached, every exception the program gets is caught before the program's own handlers see it
(first chance), and a crash nobody handles stops the program before it dies:

- **Faults** (access violation, illegal instruction, divide by zero, the program's own `int3`, ...) stop **at the
  faulting instruction with the registers it had** (what Windows debuggers show): the bar says what happened
  ("access violation, reading 0x0 at game.exe+165C"), the CPU view and the C view are on the line. **F9** runs the
  instruction again and the exception goes to the program; **Skip the instruction** goes on after it, so the
  program never sees it; or fix a register first and run.
- **Raised exceptions** (RaiseException, C++ `throw`) stop where they are raised (`ntdll!RtlRaiseException`); the
  call stack shows who raised it.
- **Unhandled** (the program is about to crash) stops with a red bar, the view at the faulting instruction and the
  call stack from where it happened -- whatever the per-code rule says (can be turned off).
- **Exceptions...** (toolbar): break / log / ignore per exception code. Defaults: faults and errors break, C++
  exceptions and informational codes are logged. Kept in the app's settings and applied whenever the debugger
  attaches. `OutputDebugString` text always goes to the Log tab, and thread names set with SetThreadName show in
  Threads.

How (Wine): faults reach the program at `ntdll!KiUserExceptionDispatcher` with the saved CONTEXT and
EXCEPTION_RECORD; software exceptions are dispatched in user mode from `ntdll!RtlRaiseException` (Wine takes the
kernel path only when `PEB.BeingDebugged` is set, which this debugger leaves alone so the program's
IsDebuggerPresent stays false); the unhandled ones end in `UnhandledExceptionFilter`. Hidden breakpoints on the
three, found in the export tables in memory.

## Starting under the debugger, module loads, saved breakpoints

- **Launch... > Debug it from the start**: the debugger is attached before the program's first instruction (the
  launched process stops itself before it runs wine; the debugger follows wine's own `exec`s). **Stop at the entry
  point** stops it at its PE entry point (preferred image base + AddressOfEntryPoint from the file, as a hardware
  breakpoint that is armed before the image is mapped) with the program and its imports mapped: set breakpoints
  there, before any of its code ran.
- **Breakpoints are saved per module file** (module + offset, with their condition, log text, action, enabled)
  in the ReverseMe store, every time one changes, and restored when that module is there again: when the debugger
  attaches, at the entry point of a program started under the debugger (before its code runs), and after each
  module the program loads. A restart keeps the debugging session; a different build of the file starts clean.
- **Break when a module loads** (Exceptions and events dialog): any module, or one whose name contains a text;
  stops right after `LoadLibrary` mapped it (`ntdll!LdrLoadDll`, hidden breakpoints at its entry and return), so its
  code can get breakpoints before it runs. Modules mapped at startup are there at the entry-point stop.

## Labels, comments, bookmarks

In the CPU view (no debugger needed): **`:`** gives the selected instruction a label, **`;`** a comment, **Ctrl+D**
bookmarks it (also in the right-click menu). They are kept in the ReverseMe store for the module's file -- the same
records `reverseme tag --name` / `comment` and the static GUI use -- so they are there next time and in the static
tools too. A labelled address shows its name in the address column, calls to it read `call <name>`, the C view
re-decompiles with the name, comments sit in the comment column, a bookmark marks the row's edge. The disassembly
also names call targets and data from every source the store knows (exports, PDB, imports from IDA / Ghidra, Jev).
The **Bookmarks** tab lists bookmarks, comments or labels of every module of the process (filter, double-click).

## Process views

- **Memory map**: every mapping with its protection, the module and PE section it belongs to (read from the headers
  in memory), whose stack it is, the C heap. Double-click: code in the CPU view, data in the memory view.
  Right-click > **Set protection...** changes a page's rights (`mprotect` inside the process; Wine keeps its own
  record, so the program's own VirtualProtect may set it back).
- **Modules**: base, image size, entry point, path; double-click the entry in the CPU view.
- **Threads**: state and where each thread is (without the debugger too). With the debugger attached, **Suspend**
  keeps a thread stopped while the program runs (and through stepping the others); **Resume** lets it go.
  Double-click shows the thread in the CPU view (its registers while the program is stopped).
- **Call stack**: the stopped thread's frames, unwound the way Windows does it -- each function's unwind codes
  (`.pdata` / `.xdata`, read from the process) undo its prolog -- with function names from the store. A thread
  stopped inside Wine's own Unix code (any system call: Sleep, waits, file I/O) continues from the registers Wine
  saved for the program in the thread's syscall frame, so the stack reads `libc.so.6` > `ntdll!NtDelayExecution` >
  `kernelbase!Sleep` > your code > `ntdll!RtlUserThreadStart`. Frames found by scanning the stack for return
  addresses (code without unwind data) are marked *scan*.
- **References** (x64dbg's *Search for*): in one module, decoded as it is in memory -- **string references**
  (operands pointing at ASCII / UTF-16 text), **calls to other modules** (direct, or through the import table,
  named by the target's exports), or every use of a **constant / address** (immediates, displacements,
  RIP-relative targets, branch targets). The CPU view's right-click > **Find references to this address** runs the
  last one. It runs in the background with a progress bar; double-click a result for the CPU view.

## Checking it

`reverseme-live --self-test --target <rmtarget.exe> --prefix <scratch WINEPREFIX>` runs the app's own code offscreen
against the test program from the source tree (`tests/live_target/rmtarget.c`): it launches it, finds its loop counter
with an unknown-value scan and five "increased" scans, adds it, freezes it, edits it, opens the memory view and
saves / loads a table, then the debugger: what writes, a conditional breakpoint (a broken one refused first), the CPU
view, the C view (its line and the piece of it, the piece moving on a step, a breakpoint from the gutter, step line),
stepping, run to cursor, a recording (where a result came from, going there, a C line back, the Trace tab), the expression bar, detach, then assembling a patch and undoing it, then scripts: an AOB
injection from the CPU view, Check, OK, enabling it changes what the program computes, disabling restores it, a broken
script's error by line, a table round trip that leaves scripts off; then a label / comment / bookmark (and
`reverseme comments` reading it back), the memory map (sections, stacks, a protection change), modules, suspending
a thread, the call stack paused inside Sleep, the three reference searches; then exceptions: an access violation
stopping at its instruction, skip, a raised exception passed to the program's handler, the settings set to log, a
crash stopping as unhandled with its call stack; then Launch under the debugger stopping at the entry point, a
breakpoint set there hitting, and a relaunch where the saved breakpoint stops the program before it runs on. With `--data-target <chain>` (`tests/live_target/chain.c`)
it also checks the pointer scan over a restart and the structure view; `--only-data` does only that. `reverseme live-server --self-test` checks the scanner
(it scans its own memory) and the recording (random steps against a plain copy of every state); `tests/live_target/engine_test.py <reverseme>` checks the server's debugger directly.
