# What people like and dislike about debuggers, and what this one does about it

Collected in December 2026 for the live debugger (`reverseme-live`, `reverseme live-server`). Counts are reactions / comments on the issue on the day it was read.

How strong is the evidence:

- **strong**: a study, or an issue many people backed
- **some**: several independent people, or an issue with a few votes
- **weak**: one person, or someone who works on the product

The sources lean towards people who write on issue trackers and Hacker News. Nothing here says how many users want something, only that some asked and how loudly.

## Praised features

| Feature | Where it is praised | Evidence | Here |
|---|---|---|---|
| Run backwards to where a value was written (rr, Time Travel Debugging) | rr with a data watchpoint and reverse-continue: [1](https://news.ycombinator.com/item?id=41024644), [2](https://news.ycombinator.com/item?id=31618485); [3](https://news.ycombinator.com/item?id=28263637) and [4](https://news.ycombinator.com/item?id=39217109) are by people who work on such tools. WinDbg TTD: [1](https://news.ycombinator.com/item?id=44246516), [2](https://news.ycombinator.com/item?id=43893353), [3](https://news.ycombinator.com/item?id=42560559) | some to strong: the most consistent praise found | was missing, **built in this round** (one thread) |
| Click a register, go to its last write in a trace | [Tenet](https://github.com/gaasedelen/tenet), about 1.6k stars; reads traces, does not record them | some | was missing, **built in this round** |
| Stepping in decompiled code | IDA: [source-level debugging of pseudocode](https://hex-rays.com/blog/igors-tip-of-the-week-85-source-level-debugging) (the vendor's own text) | weak as praise; the wish below is stronger | have |
| Values of decompiled variables while stepping | Binary Ninja [#72](https://github.com/Vector35/debugger/issues/72) (6): without them, stepping the decompiled code is "significantly less useful"; [#106](https://github.com/Vector35/debugger/issues/106) (5), [#322](https://github.com/Vector35/debugger/issues/322) (3) | some | **built in this round** |
| "Find out what writes to this address" (Cheat Engine) | [HN](https://news.ycombinator.com/item?id=27983430) | weak (one comment), but it is what the tool is known for | have |
| The OllyDbg / x64dbg layout | [one author's comparison](https://www.hexacorn.com/blog/?p=5513) | weak | have |
| Everything about a register at a glance (what it points at, "telescoping") | rizin [#497](https://github.com/rizinorg/rizin/issues/497); GEF and pwndbg do it by default | weak | partly: one level, strings and module addresses |
| Conditional and logging breakpoints | x64dbg [#314](https://github.com/x64dbg/x64dbg/issues/314) (49 comments, since added), Binary Ninja [#93](https://github.com/Vector35/debugger/issues/93) (7), pwndbg [#3243](https://github.com/pwndbg/pwndbg/issues/3243) (3) | some | have |

## Common complaints

| Complaint | Where | Evidence | Here |
|---|---|---|---|
| Recording is heavy: 10 to 20 times slower, gigabytes within minutes, administrator rights | [Microsoft's own page on TTD](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/time-travel-debugging-overview) | strong | only the shown thread is recorded, only from where you ask, in memory; the rest of the program is not slowed down |
| Tracing asks for a file each time, feels clunky, uses much memory | x64dbg [#3041](https://github.com/x64dbg/x64dbg/issues/3041), [#1845](https://github.com/x64dbg/x64dbg/issues/1845), [#3114](https://github.com/x64dbg/x64dbg/issues/3114) | some | no file, no dialog, bounded |
| A trace shows registers but not the stack and memory of that moment | x64dbg [#2378](https://github.com/x64dbg/x64dbg/issues/2378) | weak | every pane shows the recorded moment |
| Reverse debugging needs special hardware or one system | rr: AMD [#2034](https://github.com/rr-debugger/rr/issues/2034) (35 / 275, solved), hybrid CPUs [#3338](https://github.com/rr-debugger/rr/issues/3338) (10); Linux only | strong | plain single stepping: any CPU, Linux and Windows. The price is speed |
| Static and dynamic work do not meet | [study of 16 reverse engineers, USENIX Security 2020](https://arxiv.org/pdf/1912.00317): show input and output in the context of code, let data pass between static and dynamic views | strong | one program, one name store, one decompiler for both |
| Stops on every exception, windows in the way | Ghidra [#3049](https://github.com/NationalSecurityAgency/ghidra/issues/3049) (93 comments); x64dbg and rizin [#823](https://github.com/rizinorg/rizin/issues/823) for choosing exceptions | strong for Ghidra | rules per exception code; C++ exceptions and debug output only logged |
| Slow, freezes, shows a wrong state | Ghidra: [1](https://news.ycombinator.com/item?id=44113825), [2](https://news.ycombinator.com/item?id=44114050) (on a microcontroller); "getting better": [3](https://news.ycombinator.com/item?id=30789674) | some | tested against running programs; what is not certain is marked |
| Only one system | x64dbg [#606](https://github.com/x64dbg/x64dbg/issues/606) (42); Cheat Engine on Linux [#3216](https://github.com/cheat-engine/cheat-engine/issues/3216) (35), Proton [#2725](https://github.com/cheat-engine/cheat-engine/issues/2725) (17 / 26) | strong | Linux, Windows, and Windows programs under Wine |
| Changes made while debugging get lost | Binary Ninja [#213](https://github.com/Vector35/debugger/issues/213) (11), patches put back at launch [#691](https://github.com/Vector35/debugger/issues/691) (3) | some | names, comments and breakpoints are kept; patches are not |
| Adware in the installer | Cheat Engine [#176](https://github.com/cheat-engine/cheat-engine/issues/176), [#1258](https://github.com/cheat-engine/cheat-engine/issues/1258) | some | none |
| Is the branch taken? Show flags | Binary Ninja [#83](https://github.com/Vector35/debugger/issues/83) (5), [#466](https://github.com/Vector35/debugger/issues/466) | some | have |
| Remote debugging, crash dumps, calling DLL exports | x64dbg [#791](https://github.com/x64dbg/x64dbg/issues/791) (20), [#861](https://github.com/x64dbg/x64dbg/issues/861) (10), [#1908](https://github.com/x64dbg/x64dbg/issues/1908) (23) | some to strong | missing here |

Searched for and **not found**: useful public discussion of LLDB for reverse engineering, of radare2's usability, of Frida's Stalker as a tracer, or of Cheat Engine's tracer. A complaint that IDA shows wrong live values for pseudocode variables was looked for and not found either, although its blog explains that [stack slots are reused](https://hex-rays.com/blog/igors-tip-of-the-week-176-handling-stack-reuse-in-the-decompiler).

## Gaps nobody fills well

1. **Going backwards without setting anything up.** rr and TTD need the run to be recorded from outside, before you know that you need it (rr [#2089](https://github.com/rr-debugger/rr/issues/2089), open since 2017, asks to go straight from recording to reverse debugging). Trace viewers start from a file. Nobody offers "I am stopped here, let me look at how this happened from now on" as part of normal stepping.
2. **"Where did this value come from" answered on decompiled code.** Tenet answers it per instruction, IDA and Ghidra show C but no history. The study above asks for exactly this meeting of the two.
3. **Being open about what is not known.** Trace tools may miss writes from the kernel or other threads and mostly do not mark the values this affects.
4. **Values of decompiled variables that are right or absent.** Binary Ninja's documentation lists stack variables only; its users ask for the rest.

## Plan

| # | What | Value | Effort | Risk | State |
|---|---|---|---|---|---|
| 1 | Every step is recorded; a Record button goes on by itself; step back, run back to a breakpoint, look at any moment | high | medium | speed, calls out of the module are not seen | built |
| 2 | Where a value came from, as a chain of instructions with their C lines | high | medium | stops at code that was not recorded, and says so | built |
| 3 | Stepping back a C line | medium | small | low | built |
| 4 | The parameters of the decompiled function with the values of this call | medium | small, given 1 | shown only where they are known | built |
| 5 | Local variables with their values | high | high: which register holds a variable at a point is known only inside the decompiler | a wrong value is worse than none | done: `func --linemap` says where each variable is, the Variables pane and hovering in C show it. Open: conditions and log text written on variable names |
| 6 | Return value after stepping out, what changed between two stops in the C view | medium | small | low | later |
| 7 | Patches kept with the project and offered again at the next start | medium | medium | wrong version of the file | later |
| 8 | Recording several threads, or calls into system DLLs with their memory effects | medium | high | slow, dead locks when only one thread runs | later |
| 9 | Remote debugging, crash dumps | medium | high | low | later |

Out of scope: hiding the debugger from protection or anti-cheat software. It is asked for, and will not be added.
