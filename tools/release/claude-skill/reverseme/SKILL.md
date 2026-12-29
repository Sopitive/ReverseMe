---
name: reverseme
description: Reverse-engineer Windows x64 PE binaries (and Xbox 360 .xex, .NET, Lua, Wasm, Hermes, Unreal Engine executables) with the ReverseMe CLI - decompile offline to C, trace xrefs / call graphs / struct fields / reachability, query the whole analysis as SQL, recompile a DLL from its decompiled C and check it behaves like the original, read Windows app packages and WinRT metadata, or attach to a live process (read/hook/breakpoint). Use whenever the user mentions ReverseMe or the `reverseme` binary, asks what a function in a binary does, wants a field's readers/writers, a vtable, a crash dump explained, or a rebuilt function compared with the original.
---

# ReverseMe

Native static + live reverse-engineering CLI for Windows x64 PE binaries. It works offline against the file on
disk (no IDA/Ghidra needed), keeps a read-only mmap cache, and is safe to run in parallel (fan out with subagents).

**Binary:** `reverseme` (Linux) / `reverseme.exe` (Windows), in the folder this package was extracted to. Put that
folder on PATH or call it by full path. `reverseme version` prints the version. `reverseme gui [file]` opens the
graphical front-end (`reverseme-gui` sits next to the CLI).

**Docs:** the `docs/` folder of the package (`USAGE.md` first: setup, addressing, recipes, gotchas;
`COMMANDS.md`: every verb). The same guides are compiled in: `reverseme docs`, `reverseme docs <name>`.
Per-verb reference: `reverseme help <verb>` (or `<verb> --help`).

## Addressing

A module is named by its file name once it is findable (`--dll <path>` the first time; the path is remembered),
or by full path. A function is a name, an RVA (`0x172ACC`), a VA (`0x180172ACC`), `sub_<VA>`, or `module+rva`.
Names ending `?` are guesses. stderr shows `[ReverseMe] store: ...` and `names: ... store=N`; if the output has only
`sub_` names, check those two lines.

## Pick the cheapest entry point (keeps tokens low)

- **Don't know the verb?** `reverseme apropos <words>` or `reverseme howto <query>`.
- **Don't know the function?** `findstr <m> "<text>"` (strings + the code using them), `funcs <m> <name part>`,
  or `locate <m> "<what it does>"` (crawls the call graph with the Jev model; needs a key and network).
- **First look at a function:** `explain` (one page: calls, callers, strings, fields) or `digest` (compact facts).
  Use `func` (full pseudo-C) only once you need the C; `func --raw` is the disassembly.
- **Many facts at once:** `sql <m> "SELECT ..."` answers in one query what would take dozens of commands
  (`db <m>` builds the database; `reverseme help sql` lists the tables).
- **Many queries:** `script <file.rms>` or `repl` keep the image parsed once.
- **Agent mode:** `reverseme mcp` (or `mcp --lean` for small-context models) serves the analysis as MCP tools.

## Quick reference

```
reverseme func     <m> <fn>                     # pseudo-C (dc engine); --raw asm; --compilable C that builds
reverseme explain  <m> <fn>                     # best first call
reverseme digest   <m> <fn> [--callees --depth 2]
reverseme decompilegrep|callchain <m> <fn> <pattern>
reverseme funcs|findstr|strings|bytesearch|strsearch|imports|exports|resources <m> <arg>
reverseme addr|sections|entry|readstatic <m> <addr>
reverseme callers|callees|calltree|callpath|xref|table <m> <fn>
reverseme xrefdata|ripxref|dataxref|iatxref <m> <addr>
reverseme reach|guards|whyreached|callsites|cases <m> <fn>
reverseme fieldio <m> 0x1CC --in <fn>   ·   fieldread|fieldwrite|funcwrites|ptrchain
reverseme classes|class|vtable|vcalls|devirt|rtti <m> <arg>
reverseme types <m>                             # whole-program struct types and prototypes
reverseme names <m> stats|list|import|export   ·   label|tag|untag|tags|find|show
reverseme sigs <m> match                        # name statically linked CRT/STL functions
reverseme import <m> --from ida|ghidra|file ...  # bring names/types over from another tool (`pdb` verb for PDBs)
reverseme pool <m> push | pool <other> pull [--fuzzy] [--apply]   # shared names: code-hash keys, a folder pool
reverseme emulate <m> <fn> --args A,B,C,D [--mem VA=HEX] [--str VA=TEXT]  # run it: return value, calls, writes
reverseme crash <dump.dmp>   ·   dumpread       # minidumps
```

## Whole binary: decompile, recompile, verify

```
reverseme decompile-all <m> --out <dir> --jobs 8
reverseme emit <m> --out <tree> --target msvc         # C that compiles from that folder (see docs/EMIT.md)
reverseme msvcbuild <tree> <objdir> [--link]          # MSVC (native or under Wine), drops functions it rejects
reverseme bytecmp <m> <tree> <objdir>                 # byte-exact / registers-only / similarity per function
reverseme behavecmp <m> <tree> <objdir> --jobs 8      # emulate rebuilt vs original on seeded inputs: what differs
```

`behavecmp` reports per function: behaves the same, partial (ran less than half of the original), differs (with
the first specific deviation: memory bytes, a call argument, rax/xmm0, call count/target, a fault), or not
checkable. Treat "differs" as a lead to read in `func` + `func --raw`, not as proof by itself.

## Other formats and stacks

- Windows app stack: `appx` (MSIX/APPX/package folders/MicrosoftGame.config; `--triage` reports which EXE/DLLs are
  plain, encrypted, placeholders or packed; follows `.GamingRoot` and broken WindowsApps links on Linux mounts),
  `uwp gaps <package>` (WinRT classes a game activates vs what a Wine prefix registers and implements, ranked),
  `winmd`, `cil`, `com`, `reg`, `rpc`, `etw`, `inventory`, `pdb`, `driver`.
- Other code: `xex` / `ppc` (Xbox 360), `hermes` (React Native), `lua`, `wasm`, `elf` (Linux / Android / firmware:
  reader + ARM/AArch64/MIPS/x86/PPC disassembly), `go` (Go binaries: every function name from the runtime's
  pclntab, even stripped; `--apply` stores them for a PE), Unreal Engine reflection (`ueclasses`, `ueclass`,
  `uestruct`, `ueenum`, `ueglobals`, `uesdk`).

## Names from elsewhere

- `pool`: names travel between builds and binaries as code-hash keys (no code leaves the machine). `pool <m> push`
  adds a build's names; `pool <other> pull --list` shows what fits, `--apply` stores them (exact = confidence med,
  `--fuzzy` IR-fingerprint matches = guesses, printed with `?`); never over an existing name. A pool is a folder
  (`--pool DIR`, `REVERSEME_POOL`). Before pulling from a pool someone else made, check `pull --conflicts`.
- `sigs <m> match --apply`: statically linked CRT/STL by signature. `go <file> --apply`: Go symbol table.
- Live (Windows; on Linux under Wine/Proton): `attach`, `read`, `write`, `bp`, `hook`, `trace`, `instrument`,
  `call`; see `docs/LIVE.md`. Live verbs touch a running process: confirm with the user before attaching.

## Reading the decompiler output

- `func` is Hex-Rays-style C from the dc engine. Struct fields print as `*(T *)(a1 + 0x10)` unless types are
  known (`types`, `--types`, or imported from IDA/Ghidra/PDB). `// inlined: sub_X` marks a region that repeats a
  small function of the module.
- Indirect calls get their argument count from what the call site sets up; a register only used to reach the
  target (`mov r8, [rcx]; call [r8]`) or left over from an earlier call is not counted.
- `--compilable` / `emit` output is meant to build and behave the same; readable `func` output is meant to be read.
- When an exact answer matters (a constant, a field offset, a branch condition), confirm it in `func --raw`.

## LLM-assisted verbs (optional)

`ask`, `locate` and `classify` call the Jev model over the network and need an API key (see `docs/ASK.md`).
Add `--dry-run` to `ask` to price a pass without sending anything.
