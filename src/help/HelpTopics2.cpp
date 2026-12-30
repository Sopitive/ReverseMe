// HelpTopics2.cpp -- concept topics (part 2): decompiler, output, markers, live, platforms,
// environment (whose variable table is rendered from HelpEnv.cpp).
#include "help/HelpData.h"

namespace rmhelp {

void AddTopics2(std::vector<Topic>& v) {
    v.push_back({"decompiler", "Decompiler engines, checking output, --types", R"~(`func` decompiles one function to Hex-Rays style C. Two engines:
  dc (default)  IR pipeline: SSA, callee summaries, devirtualisation, switch recovery,
                structuring. Best output (composite 92.4 vs IDA on a 342-function corpus;
                Ghidra scores 89.0 on the same measure). Every printed function compiles
                with clang.
  legacy        text pipeline over annotated disassembly. Selected by --engine legacy or
                by any instruction-level flag: --raw --asm --annotate --from/--to --around
                --full --bytes. Use it to see the instructions (`func m fn --raw`).
explain and digest still use the legacy engine internally.

Checking that a decompile is right
  func m fn --check      run the machine code (Unicorn emulator) and dc's IR on the same
                         seeded inputs; prints ok / MISMATCH (with the first difference:
                         which call, argument or bytes) / uncheckable. Needs libunicorn 2
                         (REVERSEME_UNICORN=<path>). --seeds N (default 8).
  func m fn --verify     lift audit: every decoded instruction is in exactly one block;
                         non-zero exit otherwise.
  func m fn --ir         the SSA IR instead of C.
  compare m+rva --side-by-side   ours next to IDA's and Ghidra's pseudocode (when cached).
  The --check gate does not see the printer (a wrong cast in the text) and trusts callee
  summaries; read casts against `--raw` when it matters.

What dc never does silently
  // [dc] ... (decompiler bug)   a block it could not place: code is NOT hidden.
  __asm { ... }                  an instruction it does not model.
  // [dc] uninit: ...            (REVERSEME_DC_UNINIT_NOTES=1) a read of an unset variable.

Reading dc output
  * Prototype line: return type, calling convention, name, parameters a1..aN.
  * Fields print as *(_DWORD *)(a1 + 0x1CC) unless --types is given.
  * --types uses the whole-program type DB (help types): struct-pointer parameters,
    p->field_1CC, typed locals. First use on a big binary extracts facts (minutes), then
    it is cached.
  * Calls show names from the name provider; vtable calls with a known class print as
    direct calls to the slot's function.
  * Strings are inlined as "literals"; globals as names or g_<VA>/dword_<VA>.

Speed: a function is decompiled once and cached (help store); callee summaries are cached
in <cache>/<sha16>.dcsum. Whole binaries: decompile-all / emit (howto decompile-all).
)~"});
    v.push_back({"output", "Output conventions: stdout/stderr, --json, --out, caps, exit codes", R"~(stdout vs stderr
  stdout carries the answer. stderr carries progress ("building index..."), warnings, and
  the context lines `[ReverseMe] store: ...` and `[ReverseMe] names: ...` (help naming).
  So `reverseme ... > file` and `--json` stay clean. REVERSEME_QUIET_NAMES=1 hides the
  names line.

Comment lines
  Lines starting with `//` are headers, notes and footers about the answer (counts, what
  was searched, what was capped); the other lines are the answer itself.

--out <file>  (alias -o), --out-file <file>
  Writes stdout to <file> and prints `[ReverseMe] output -> <file> (N bytes)` on stderr.
  --out-file works on every verb. --out / -o do the same EXCEPT on a verb whose OPTIONS
  declare its own --out / -o (listed at the end of this topic): there the verb keeps it --
  calltree's and `symbols tree`'s --out is a direction (callees), decompile-all's and
  emit's --out is a directory -- so save their stdout with --out-file.
  If the command FAILS, a marker is appended to the file:
      // !! ReverseMe COMMAND FAILED (exit N).
      // !! The ... byte(s) above are PARTIAL OUTPUT, not a result. ...
  so a file can never be mistaken for a complete (or empty-because-nothing-matched) answer.

--full-names  (any verb, any position)
  Template names print compact by default (std::string, std::vector<T>, no class/struct words;
  `help templates`). --full-names, or REVERSEME_FULL_NAMES=1, prints them as stored.

--json
  One machine-readable JSON document instead of text, on the analysis verbs whose OPTIONS
  list --json (the list is printed at the end of this topic). `help <verb>` describes the
  top-level keys. --json output is never
  capped. In `script`/`repl`, --json gives one JSON object per line.

Caps and footers
  Long answers are capped by default and say so in a footer such as
      // ... 120 more (--limit N / --all)
  Defaults include: xref 200 sites, callers/callees 200, ripxref 200, fieldwrite 300,
  fieldio/fieldread 100, callsites 40, funcs 500. Raise with --limit N / --max N, or
  --all (`help <verb>` lists which flag that verb uses). Absence of a footer means you saw
  everything.

Crashes
  If reverseme itself crashes, it writes
      // !! ReverseMe ABORTED: fatal signal N (...).
      // !! THIS OUTPUT IS TRUNCATED AND INCOMPLETE ...
  into the output and exits 3. Never read such output as a complete answer.

Exit codes (the common meaning; `help <verb>` lists verb-specific ones)
  0  success
  1  failure: target not found, name did not resolve, analysis error
  2  usage error: missing/wrong arguments or unknown verb (the synopsis and
     "see `reverseme help <verb>`" are printed on stderr)
  3  resolved, but nothing of the kind exists (e.g. cases: no jump table; guards: no call
     sites; reach: address-taken only) -- also used by a crash (see above)
  4  reach: no static references at all
  5  a self-check failed (--selftest), or an import refused a different build
reach's exit code is its verdict (0 direct, 2 indirect, 3 address-taken only, 4 none).
)~"});
    v.push_back({"markers", "Markers: what the symbols and tags in the output mean", R"~(A glossary of the short markers that appear across verbs. `help <verb>` explains the
ones specific to that verb in its OUTPUT section.

Names
  sub_180045814    unnamed function at VA 0x180045814 (help naming)
  name?            low-confidence (guessed) name; verify before trusting
  shared_stub_<VA> one handler shared by many registered names
  g_<VA>, dword_<VA>, qword_<VA>, unk_<VA>   unnamed globals (by access size)
  C::vfN           virtual slot N of RTTI class C
  [hub]            (callers/callees/calltree) a utility with 200+ callers (assert, alloc,
                   memset); usually skip it

Addresses
  mylib.dll+0x45814   module + RVA (the form every verb accepts back)
  0x180045814         a VA
  Fn+0x95             offset 0x95 into function Fn
  file:0x44C14        a file offset (addr)

Cross-references (xref, callers, callees, findstr, xrefdata, dataxref)
  <-               an instruction that references the target directly
  <~               an INDIRECT reference: through a data record (an assert's
                   {expr, file, line}, a registration row) or a table pointing at one
  [call] [jmp]     the kind of direct reference (jmp = tail call)
  [data: vtable]   the function's address sits in a vtable (no calling instruction)
  vtable C::vfN                     slot N of class C's vtable holds it
  vcall slot 0xK via C              `call [reg+K]` whose vtable (class C) is known there
  vcall slot 0xK candidate: C::vfN (this-typed)   a possible target of a virtual call made
                                    through `this` (one edge per derived class)
  fnptr table 0x... [i]             entry i of a table of function pointers
  address taken                     `lea reg, fn` / `mov reg, imm64` of the function

Data and fields (fieldwrite, fieldread, fieldio, funcwrites, readstatic)
  [r] [w] [rw]     read, write, read-modify-write of the field
  [frame local]    the access is to the stack frame, not a struct
  [materialised]   the offset arrived in a register (mov eax,0x30; mov [rdi+rax],...)
  -> branch / -> arg N of call F / -> stored to X / -> returned / -> unknown
                   what happens to a value that was read (fieldread)
  -> .rdata ...    (readstatic qwords) where a pointer in the data points

Control flow (reach, guards, whyreached, cases)
  VERDICT: REACHABLE-DIRECT / -INDIRECT / ADDRESS-TAKEN-ONLY / NO-STATIC-REFERENCES
  MUST-hold        a condition true on EVERY path to the point
  MAY-hold         a condition on SOME paths only
  raw: 41 3B CD | 7D 0D   the compare and branch bytes, so polarity can be checked
  UNVERIFIED       (cases) a case count not backed by a range check
  UNRESOLVED       something the analysis could not determine; it is listed, never dropped
  unknown          a value that cannot be determined statically (with the reason)

Decompiler (func)
  // [dc] ... (decompiler bug)   a block the structurer could not place
  __asm { ... }                  an instruction not modelled
  /* args: rcx=... */            (legacy --annotate) evidence comments

Comment lines `// ...` are headers/footers; `// ... N more` means output was capped
(help output).
)~"});
    v.push_back({"live", "Live processes: attaching safely", R"~(The live verbs read and change a RUNNING process. reverseme never attaches on its own:
you run `attach` yourself, and everything after it talks to that process until `detach`.

Flow
  reverseme attach game.exe            find the process (by module name or pid), start the
                                       agent; the session is remembered between commands
  reverseme status                     pid, live module bases, agent state, breakpoints
  reverseme read game.dll+0x80A0 16    memory (module+offset is resolved against the LIVE
                                       module base, so ASLR/Wine relocation is handled)
  reverseme hook game.dll+0x158D       log every call's rcx/rdx/r8/r9 (MS x64 ABI)
  reverseme watch                      stream the logs (Ctrl-C stops)
  reverseme detach                     restore every patched byte, clear debug registers

Two kinds of verb
  * Memory verbs (read, write, deref, chain, vtable <addr> <count>) never stop the target.
    On Linux they use process_vm_readv/writev directly.
  * Agent verbs (bp, bpclear, resume, getlogs, watch, hook, unhook, callnow, call,
    calljson, setmax) go through a background agent that holds the debugger attachment.
    Linux: a ptrace agent (`reverseme __rmagent`); Windows: an injected
    reverseme_agent.dll driven over a named pipe (ported; not re-tested).

Safety
  * ALWAYS finish with `detach`: it restores int3 bytes and clears debug registers, and
    leaves the process running.
  * Software breakpoints (`sw`, and `hook`) patch 0xCC into code. If the agent is killed
    (kill -9) while one is set, the byte stays and the next hit crashes the target.
    Prefer `hw` / `write` / `access` breakpoints for long sessions (the kernel clears them).
  * A non-`auto` breakpoint PAUSES the thread that hits it until `resume`. A paused game
    thread can stall or crash the game (watchdogs, network timeouts); use `auto` to log
    and continue.
  * `write`, `callnow`, `call`, `calljson` change the program's state. Calling a function
    at the wrong time can crash it.
  * Anti-cheat / anti-tamper protected games may detect or punish attaching. Only attach
    to processes you are allowed to debug.
  * Linux needs ptrace permission: /proc/sys/kernel/yama/ptrace_scope = 0 (any process of
    the same user), or root / CAP_SYS_PTRACE; games started by Steam usually allow it. If
    the agent cannot start, `attach` says so and the memory verbs still work.

Session file: Linux $XDG_RUNTIME_DIR/reverseme/session.json (else /tmp/reverseme-<uid>/);
Windows
%LOCALAPPDATA%\ReverseMe\live-session.txt. Static work needs none of this: every other
verb reads the file on disk.
)~"});
    v.push_back({"platforms", "Platforms: Linux and Windows builds", R"~(Both builds compile the same sources and print byte-identical output for the static verbs
(except paths, timestamps and memory figures). Every verb's entry says where it works
(`platforms:` in its NAME block).

Requirements
  Linux    x86-64, glibc 2.27+ (Ubuntu 18.04+, Debian 10+, RHEL 8+, ...). No other runtime.
  Windows  Windows 10/11 x64. No VC++ redistributable (static CRT).
Optional, one verb each:
  classify, ask, locate   network + OpenSSL 3 or 1.1 on Linux (WinHTTP on Windows) and a
                      classifier (`reverseme classifier`): a TypeSafe or Anthropic key, or a model
                      server, which may be on this computer.
  compare --semantic, func --check   Unicorn 2 (libunicorn.so.2 / unicorn.dll, or
                      REVERSEME_UNICORN=<path>)
  emit --compile/--fix   clang on PATH (or --clang <path>)
  names import --from ida --idalib / --from ghidra   IDA's idalib python / Ghidra (headless);
                      plain --from ida reads the .i64 natively

Differences
  live verbs      Linux: ptrace agent, works on native and Wine/Proton processes.
                  Windows: injected reverseme_agent.dll + named pipe (ported, not
                  re-tested). bp defaults to sw (int3) on Linux, hw on Windows.
  join            Windows only (an MCC-specific helper); Linux prints why it is absent.
  decompile-all --jobs, types   Linux forks workers; Windows re-runs the exe as workers
                  (types runs serially; same results, slower).
  compare --jobs  parallel on Linux; serial on Windows (accepted, ignored with a note).
  crash (no args) Linux searches Wine/Proton prefixes' CrashDumps + REVERSEME_CRASH_DIRS;
                  Windows only REVERSEME_CRASH_DIRS (pass the .dmp path).
  prefetch        Linux: background worker at nice 19; Windows: idle priority.

Paths
  Lists of folders in one variable (REVERSEME_DLL_ROOTS, REVERSEME_SIGDIR) use ':' on Linux
  and ';' on Windows; REVERSEME_SYMBOL_DIRS uses ';' on both.
  Per-user caches: Linux $XDG_CACHE_HOME/ReverseMe (else ~/.cache/ReverseMe), Windows
  %LOCALAPPDATA%\ReverseMe. Projects (.proj): $XDG_DATA_HOME/ReverseMe/projects (else
  ~/.local/share/ReverseMe/projects), Windows %LOCALAPPDATA%\ReverseMe\projects.
  The program is `reverseme` on Linux and `reverseme.exe` on Windows; output files use LF
  line endings on both.
)~"});
    v.push_back({"mcp-clients", "MCP: using reverseme from AI agents (Claude Desktop, Claude Code, ...)", R"~(`reverseme mcp` is a Model Context Protocol server built into the binary: an agent that
cannot run commands (Claude Desktop, IDE assistants, other MCP clients) gets the static
analysis as ~23 typed tools (decompile, xrefs, callers, sql, ...). Full guide: docs/MCP.md,
also `reverseme docs mcp`.

Claude Code
  claude mcp add reverseme -- /path/to/reverseme mcp
  (add `--root /path/to/project` after `mcp` to use the store in that folder)

Claude Desktop (claude_desktop_config.json)
  {"mcpServers": {"reverseme": {"command": "/path/to/reverseme", "args": ["mcp"],
                                "env": {"REVERSEME_DLL_ROOTS": "/path/to/binaries"}}}}
  On Windows: "command": "C:\\tools\\reverseme\\reverseme.exe".

Any other client: run `reverseme mcp` as a stdio server, or `reverseme mcp --http
127.0.0.1:8765` and point it at http://127.0.0.1:8765/mcp.

What the agent may do
  Read-only by default. --allow-write adds names_set / types_apply (and store-writing verbs
  through `run`); --allow-live adds attach/read/write/bp/hook/call/status/detach. Binaries
  are found as on the command line (help modules): the profile, dllpaths.txt,
  REVERSEME_DLL_ROOTS -- the list_modules tool shows them.
)~"});
    v.push_back({"instrument-api", "Scripted instrumentation: the Frida-compatible API subset", R"~(`reverseme instrument <exe|pid> script.js` runs JavaScript against a live process (QuickJS in
this process; ptrace breakpoints in the target, all removed on exit). Full guide: docs/INSTRUMENT.md,
also `reverseme docs instrument`.

  Interceptor.attach(addr, { onEnter(args){ ... }, onLeave(retval){ ... } })
      args[i] reads / assigns argument i; retval.replace(v); this.context.rax / xmm0 / ...;
      this.threadId, this.returnAddress, this.depth; `this.x = ...` carries from enter to leave
  ptr(v), NativePointer: add sub and or shl shr equals toInt32 toString; readS8..readU64
      readFloat readDouble readPointer readCString readUtf8String readUtf16String readByteArray
      and the write* forms (readU64 returns a BigInt)
  Memory.scanSync(addr, size, "48 8b ?? 05"), Memory.alloc*, Module.findExportByName,
  Process.enumerateModules, NativeFunction(addr, 'int64', ['int64', 'pointer']), Thread.backtrace,
  DebugSymbol.fromAddress, hexdump, send, console.log, setTimeout, setInterval
  RM.name RM.resolve RM.symbolize RM.func RM.proto RM.struct RM.args RM.ret RM.setName RM.exit
      the static side: your names, the decompile, prototypes, imported struct types

Not supported (they say so): Interceptor.replace, NativeCallback, Stalker, Memory.protect,
Process.enumerateThreads, modules/require, file and socket access. Linux/Proton processes only for now.
)~"});
    v.push_back({"environment", "Environment variables", R"~(None of these is needed for normal use. Every variable the code reads is listed below
(`reverseme help --selfcheck` fails if one is missing). Set them in the shell, e.g.
    REVERSEME_ROOT=~/work reverseme funcs mylib.dll
Folder lists use ':' on Linux and ';' on Windows unless noted.
)~"});
}

} // namespace rmhelp
