# Releasing ReverseMe (Linux + Windows packages)

```
tools/package.sh                 # both: dist/reverseme-<ver>-linux-x64.tar.gz, -windows-x64.zip (+ .sha256)
tools/package.sh linux           # just one
RM_PRIVATE_PATTERNS='name1|name2' tools/package.sh   # extra strings that must never ship (checked case-insensitively)
```

The version is `VERSION` (bump it before a release). `reverseme --version` prints
`reverseme <VERSION> (git <sha>, <commit date>) <platform>-x64`. The script refuses an
uncommitted tree unless `RM_ALLOW_DIRTY=1` (the sha then ends in `-dirty`).

## What it does

1. Exports the committed tree (`git archive HEAD`) and capstone at a pinned revision
   (`RM_CAPSTONE_REV`, from `RM_CAPSTONE_SRC` = the main checkout's `vendor/capstone`, or a fresh
   clone) into `~/.cache/reverseme-pkg/work` (`RM_PKG_WORK`). Every build is from scratch.
2. **Linux**: builds `tools/release/Containerfile.linux` (AlmaLinux 8, glibc 2.28, clang + the
   gcc-toolset-14 libstdc++) with podman — images live in `~/.cache/reverseme-pkg/containers`
   (`RM_PODMAN_ROOT`), not in /tmp — and runs `build.sh` inside it with no network:
   `RM_RELEASE=1` = `-static-libstdc++ -static-libgcc`, no debug info, stripped,
   `-ffile-prefix-map` so no build path is embedded.
3. **Windows**: `RM_TARGET=windows build.sh` on the host — `clang-cl` + `lld-link` against MSVC 14.29
   and the Windows SDK (`RM_MSVC_DIR`, default `~/tools/msvc`, layout `14.29/{include,lib/x64}`,
   `sdk/{Include,Lib}/{ucrt,um,shared}`), `/MT` static CRT, `/STACK` 64 MiB, `/Brepro`.
   `tools/build-capstone.sh` builds capstone (x86 + PowerPC only) for each target.
4. Builds the GUI (`gui/`, a separate Rust crate - the CLI stays Rust-free) for the same
   target: natively for Linux, cross-compiled for Windows via the `x86_64-pc-windows-gnu`
   rustup target + the `x86_64-w64-mingw32-gcc` toolchain (mingw-w64; no MSVC/clang-cl
   needed for the GUI specifically). `RM_SKIP_GUI=1` packages the CLI alone if no Rust
   toolchain is set up; otherwise a GUI build failure aborts packaging - the point of
   shipping it is that people can run it, so a release the GUI can't be built for is
   not silently published without it.
5. Stages each package: the executable, `docs/release/*.md` as `docs/`, the committed
   `sigs/msvc*.sig` sets, the Claude Code skill (`tools/release/claude-skill/reverseme/SKILL.md` as
   `claude-skill/reverseme/SKILL.md`), `LICENSE`, `THIRD_PARTY_LICENSES.txt` (header in
   `tools/release/THIRD_PARTY_HEADER.txt` + capstone's licence files; on Windows also
   MinHook's), and `README.txt` generated from `tools/release/QUICKSTART.txt` (plus
   `tools/release/GUI_SECTION_{LINUX,WINDOWS}.txt` when the GUI is included). The
   Windows package additionally includes `reverseme_agent.dll` (the live-verb agent),
   placed next to `reverseme.exe`. `reverseme-gui`/`reverseme-gui.exe` sits in the same
   folder as the CLI on both platforms, so `reverseme gui` (or a double-click) finds it
   with no install step.
6. Checks, and archives only if all pass:
   - Linux: newest glibc symbol version ≤ 2.28; `NEEDED` only libc/libm/libdl/libpthread/ld-linux.
     The GUI binary is checked separately (`check_gui_linux_binary`): same dependency
     discipline (only libc/libm/libgcc_s/libdl/libpthread/ld-linux, nothing else), but NO
     upper glibc ceiling is enforced - egui/eframe's native stack genuinely needs a newer
     glibc than the CLI's careful 2.27 floor, and there is no realistic way to build it
     against an old one from this host today (musl needs `musl-gcc`, not installed here,
     and wasn't pursued further rather than guess at an unverified toolchain change).
     This is documented honestly in the shipped README rather than hidden: the GUI needs
     a 2022-or-later Linux (glibc 2.35+), the CLI itself is unaffected and still runs
     everywhere `docs/PLATFORMS.md` says it does.
   - Windows: imports only OS DLLs (no VC++ redistributable). The GUI binary is allowed a
     few more standard OS DLLs a windowed app legitimately needs (GDI32, dwmapi, uxtheme,
     imm32, opengl32, combase, bcryptprimitives, ntdll) - still no redistributable, just a
     wider slice of the OS itself.
   - Privacy: every staged file and the `strings` (ASCII + UTF-16) of both executables are
     searched for home/user paths, `/run/media`, private keys, API-key assignments, e-mail
     addresses (third-party allowlist) and `RM_PRIVATE_PATTERNS`; `/mnt/` and the public handle
     are printed for review.
7. Writes deterministic archives (sorted, owner 0, mtime = commit time) and `sha256sum` files.

## Never shipped

Game binaries, IDA/Ghidra databases, `bins/`, `.reverseme/` (caches, names store, tagdefs, emit
output, refs), `.refcache/`, `tools/` (Python helpers, corpora, `.uvenv`; the exception is the short list in
`tools/release/shipped_tools.txt`, shipped as `tools/...`: the guides and the help text point to those files, and
`tests/help_paths.sh` fails when the help names a docs/ or tools/ file the package lacks), Unicorn, MSVC files,
the development docs in `docs/*.md` (they describe private targets; the user guides are `docs/release/*.md`: USAGE, LIVE, PLATFORMS, EMIT, TYPES, BYTECMP, SQL), and `sigs/reach-crt.sig`
(its byte patterns were extracted from a game binary).

## Smoke test before sending

```
P="podman --root ~/.cache/reverseme-pkg/containers/storage --runroot ~/.cache/reverseme-pkg/containers/run"
# extract the tarball, then in clean old distros (no network):
$P run --rm --network none -v <extracted>:/pkg:ro -v <dir with a small PE + smoke.sh>:/pe:ro \
   --tmpfs /w:exec docker.io/library/ubuntu:18.04 sh /pe/smoke.sh
```

`tools/release/smoke.sh` (copy it next to the test PE) runs `--version`, `funcs`, `func`, `sigs … match`, `types … stats`,
`decompile-all … --jobs 4` and `classify` (prints the "OpenSSL … is not installed" message on
a minimal image). For Windows, run the same verbs with `wine reverseme.exe` from the extracted
zip and diff against the Linux output (only paths, timestamps and RSS figures may differ).

## The Windows port in one paragraph

The Windows build compiles the same portable sources. `src/compat/win/rm_win_posix.h` is
force-included and supplies the POSIX surface (`unistd.h`, `dirent.h`, `dlfcn.h`, `pthread.h`,
`sys/mman.h`, … shims in the same folder; 64-bit `strtoul`/`stat`, binary file modes, a
replacing `rename`). `win_posix.cpp` and `win_process.cpp` are the only TUs that include
`<windows.h>`. Fork-based workers: `decompile-all` re-runs the exe as `__emitworker`
(CreateProcess + pipes); `compare --jobs`/`--semantic` and the types fact extractor run serially.
Live verbs are available via an injected agent DLL (`win/ReverseMeDll` →
`reverseme_agent.dll`, shipped next to the exe): `reverseme attach` injects it and the
verbs drive it over a named pipe (`src/win/LiveWin.cpp`). `build.sh` builds the DLL after
the exe (clang-cl + lld-link, static CRT; MASM via `llvm-ml64`, or `ml64.exe` under wine
with `RM_MSVC_TOOL=ml64.exe` + `tools/msvc/cl.sh`); it vendors MinHook under
`win/ReverseMeDll/thirdparty/minhook` (BSD-2-Clause, added to `THIRD_PARTY_LICENSES.txt`).
The backend was ported from the original Windows source and is **not re-tested in this
build**. See `docs/release/PLATFORMS.md` and `docs/release/LIVE.md`.
