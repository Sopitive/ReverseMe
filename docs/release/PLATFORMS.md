# ReverseMe — Linux and Windows builds

Both builds compile the same sources and give byte-identical output for the static verbs (checked
verb by verb on the same input files; the only differences are file paths in messages,
timestamps and memory figures). What differs is listed here.

## Requirements

| | Linux (`reverseme`) | Windows (`reverseme.exe`) |
|---|---|---|
| OS | x86-64, glibc 2.27 or newer (Ubuntu 18.04+, Debian 10+, RHEL/Alma/Rocky 8+, Fedora 28+, Arch, …) | Windows 10 / 11 x64 (older versions untested) |
| Runtime libraries | none beyond glibc (C++ runtime is linked in) | none (static CRT; no VC++ redistributable) |
| `classify` | OpenSSL 3 or 1.1 (`libssl.so.3` / `libssl.so.1.1`), loaded only when the verb runs | built in (WinHTTP) |
| `compare --semantic` | Unicorn 2 (`libunicorn.so.2`, or `REVERSEME_UNICORN=<path>`) | `unicorn.dll` next to the exe, or `REVERSEME_UNICORN` |
| `emit --compile/--fix` | clang on `PATH` (or `--clang <path>`) | clang on `PATH` (or `--clang <path>`) |

## Verbs that differ

Every verb not in this table works the same on both builds.

| Verb | Linux | Windows |
|---|---|---|
| `attach`, `detach`, `status`, `read`, `write`, `deref`, `chain`, live `vtable <addr>`, `bp`, `bpclear`, `resume`, `getlogs`, `watch`, `hook`, `unhook`, `callnow`, `call`, `calljson`, `setmax` | yes — ptrace agent, works on native and Wine/Proton processes ([LIVE.md](LIVE.md)) | yes — DLL injection + named pipe (`reverseme_agent.dll`). See [LIVE.md](LIVE.md) (Windows section) for what is tested |
| the live app (`reverseme-live`): scanning, debugger, profiler | yes, native and Wine/Proton programs | yes, 64-bit programs. Under Wine the Windows build can hang on a hardware execute breakpoint that many threads hit; use the Linux build there |
| `calllog`, `clr`, `instrument` / `trace` hook sessions, `profile` waits / frame marks / report / diff | yes | not yet |
| `join` | not ported (prints why) | available — the original SimJoin helper (MCC-specific, hardcoded offsets); a no-op elsewhere |
| `decompile-all --jobs N` | forked worker processes | worker processes (the exe re-run as a hidden `__emitworker`); same output, a little more start-up cost |
| `compare --jobs N`, `compare --semantic --jobs N` | parallel worker processes | runs serially (`--jobs` accepted, ignored with a note) |
| `types …` (fact extraction) | parallel worker processes | serial (same result, slower on very large binaries) |
| `types … stats` | peak RSS of this process | peak working set of this process (numbers differ) |
| background decompile prefetch after `func` | detached `__prefetch` worker at nice 19 | detached `__prefetch` worker at idle priority |
| `crash` with no argument | searches Wine/Proton prefixes' `CrashDumps` + `REVERSEME_CRASH_DIRS` | searches `REVERSEME_CRASH_DIRS` (pass the `.dmp` path explicitly) |

## Paths

- Environment variables that hold several folders (`REVERSEME_DLL_ROOTS`, `REVERSEME_SIGDIR`) use
  `:` on Linux and `;` on Windows. `REVERSEME_SYMBOL_DIRS` uses `;` on both.
- Per-user caches: Linux `$XDG_CACHE_HOME/ReverseMe` (else `~/.cache/ReverseMe`); Windows
  `%LOCALAPPDATA%\ReverseMe`. Projects (`.proj` name files): `$XDG_DATA_HOME/ReverseMe/projects`
  (else `~/.local/share/ReverseMe/projects`) and `%LOCALAPPDATA%\ReverseMe\projects`.
- The Windows build writes files in binary mode (LF line endings), exactly like Linux, and
  switches the console to UTF-8 so the tool's box-drawing characters display correctly.
