#!/usr/bin/env bash
# tools/package.sh -- build redistributable ReverseMe releases from scratch.
#
#   tools/package.sh [linux] [windows]        (default: both)
#
# Output (dist/, gitignored):
#   reverseme-<ver>-linux-x64.tar.gz   + .sha256
#   reverseme-<ver>-windows-x64.zip    + .sha256
# See docs/RELEASING.md for requirements, knobs and what is checked.
#
# Knobs (environment):
#   RM_PKG_WORK        scratch dir (default ~/.cache/reverseme-pkg/work); container
#                      images go to ~/.cache/reverseme-pkg/containers (RM_PODMAN_ROOT)
#   RM_CAPSTONE_SRC    a capstone git checkout (default: vendor/capstone of the main checkout)
#   RM_CAPSTONE_REV    capstone revision to build (default pinned below)
#   RM_MSVC_DIR        MSVC 14.29 + Windows SDK tree for the Windows build (default ~/tools/msvc)
#   RM_ALLOW_DIRTY=1   package an uncommitted tree (version string gets "-dirty")
#   RM_PRIVATE_PATTERNS  extra '|'-separated regexes that must not occur in any packaged file
#                        or executable (e.g. a real name); checked case-insensitively
#   RM_SKIP_GUI=1        package the CLI alone (no gui/, e.g. no Rust toolchain set up here);
#                        otherwise a GUI build failure aborts packaging rather than shipping
#                        without it silently. Windows GUI needs `rustup target add
#                        x86_64-pc-windows-gnu` + the mingw-w64 gcc package.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGETS=("$@"); [ ${#TARGETS[@]} -eq 0 ] && TARGETS=(linux windows)
WORK="${RM_PKG_WORK:-$HOME/.cache/reverseme-pkg/work}"
PODMAN_ROOT="${RM_PODMAN_ROOT:-$HOME/.cache/reverseme-pkg/containers}"
CAPSTONE_REV="${RM_CAPSTONE_REV:-26d632ecf83967ad3981d65ca28f87ce0e393ec6}"
IMAGE=localhost/reverseme-builder-el8
DIST="$ROOT/dist"

say() { printf '\n=== %s\n' "$*"; }
die() { printf '[package] ERROR: %s\n' "$*" >&2; exit 1; }
pm() { mkdir -p "$PODMAN_ROOT/tmp"; TMPDIR="$PODMAN_ROOT/tmp" podman --root "$PODMAN_ROOT/storage" --runroot "$PODMAN_ROOT/run" "$@"; }

# ---- version -------------------------------------------------------------------
VERSION="$(tr -d ' \n\r' < "$ROOT/VERSION")"
GIT="$(git -C "$ROOT" rev-parse --short=10 HEAD)"
if [ -n "$(git -C "$ROOT" status --porcelain --untracked-files=no)" ]; then
  [ -n "${RM_ALLOW_DIRTY:-}" ] || die "uncommitted changes (commit first, or RM_ALLOW_DIRTY=1)"
  GIT="$GIT-dirty"
fi
DATE="$(git -C "$ROOT" log -1 --format=%cd --date=format:%Y-%m-%d)"
EPOCH="$(git -C "$ROOT" log -1 --format=%ct)"
say "ReverseMe $VERSION (git $GIT, $DATE) -> $DIST"

# ---- fresh scratch + capstone source ----------------------------------------------
mkdir -p "$WORK"
WORK="$(cd "$WORK" && pwd)"
for d in src cs-linux cs-windows build-linux build-windows stage; do
  [ -e "$WORK/$d" ] && find "$WORK/$d" -mindepth 1 -delete
  mkdir -p "$WORK/$d"
done
if [ -z "${RM_CAPSTONE_SRC:-}" ]; then
  COMMON="$(git -C "$ROOT" rev-parse --path-format=absolute --git-common-dir)"
  RM_CAPSTONE_SRC="$(dirname "$COMMON")/vendor/capstone"
fi
mkdir -p "$WORK/src/capstone"
if git -C "$RM_CAPSTONE_SRC" cat-file -e "$CAPSTONE_REV^{commit}" 2>/dev/null; then
  git -C "$RM_CAPSTONE_SRC" archive "$CAPSTONE_REV" | tar -x -C "$WORK/src/capstone"
else
  say "capstone $CAPSTONE_REV not in $RM_CAPSTONE_SRC -- cloning from GitHub"
  git clone -q https://github.com/capstone-engine/capstone.git "$WORK/src/capstone-git"
  git -C "$WORK/src/capstone-git" archive "$CAPSTONE_REV" | tar -x -C "$WORK/src/capstone"
fi
# the ReverseMe sources, exactly as committed (plus the working tree when RM_ALLOW_DIRTY)
mkdir -p "$WORK/src/reverseme"
if [ -n "${RM_ALLOW_DIRTY:-}" ]; then
  git -C "$ROOT" ls-files -z | (cd "$ROOT" && xargs -0 tar -c) | tar -x -C "$WORK/src/reverseme"
else
  git -C "$ROOT" archive HEAD | tar -x -C "$WORK/src/reverseme"
fi
SRCTREE="$WORK/src/reverseme"

# ---- builds --------------------------------------------------------------------
build_linux() {
  say "Linux: builder image ($IMAGE, AlmaLinux 8 / glibc 2.28)"
  pm image exists "$IMAGE" || pm build -q -t "$IMAGE" -f "$ROOT/tools/release/Containerfile.linux" "$ROOT/tools/release"
  say "Linux: capstone + reverseme (static libstdc++/libgcc) in the container"
  pm run --rm --network none \
    -v "$SRCTREE:/src:ro" -v "$WORK/src/capstone:/cs-src:ro" \
    -v "$WORK/cs-linux:/cs" -v "$WORK/build-linux:/out" \
    -e RM_GIT="$GIT" -e RM_DATE="$DATE" \
    "$IMAGE" bash -c '
      set -e
      CC=clang bash /src/tools/build-capstone.sh /cs-src /cs linux
      RM_FULL=1 RM_RELEASE=1 RM_CAPSTONE_DIR=/cs RM_BUILD_DIR=/out CXX=clang++ CC=clang \
        RM_EXTRA_FLAGS=--gcc-toolchain=/opt/rh/gcc-toolset-14/root/usr bash /src/build.sh > /out/build.log 2>&1 \
        || { tail -40 /out/build.log; exit 1; }
      tail -1 /out/build.log'
  [ -x "$WORK/build-linux/reverseme" ] || die "Linux build produced no binary"
}

build_windows() {
  say "Windows: capstone + reverseme (clang-cl + lld-link, MSVC 14.29, /MT)"
  export RM_MSVC_DIR="${RM_MSVC_DIR:-$HOME/tools/msvc}"
  [ -d "$RM_MSVC_DIR/14.29/include" ] || die "no MSVC 14.29 tree at $RM_MSVC_DIR (see docs/RELEASING.md)"
  bash "$SRCTREE/tools/build-capstone.sh" "$WORK/src/capstone" "$WORK/cs-windows" windows
  RM_FULL=1 RM_RELEASE=1 RM_TARGET=windows RM_GIT="$GIT" RM_DATE="$DATE" RM_CAPSTONE_DIR="$WORK/cs-windows" \
    RM_BUILD_DIR="$WORK/build-windows" bash "$SRCTREE/build.sh" > "$WORK/build-windows/build.log" 2>&1 \
    || { tail -40 "$WORK/build-windows/build.log"; die "Windows build failed"; }
  tail -1 "$WORK/build-windows/build.log"
  [ -f "$WORK/build-windows/reverseme.exe" ] || die "Windows build produced no exe"
}

# The GUI (gui/, a Rust crate) is built separately from the CLI on purpose - the CLI itself stays
# free of Rust (docs/release/GUI.md). RM_SKIP_GUI=1 packages the CLI alone (e.g. no Rust toolchain
# available); a GUI build failure otherwise aborts packaging rather than silently shipping without it,
# since the whole point of this pass is "people should be able to run the GUI easily from the package".
build_gui_linux() {
  [ -n "${RM_SKIP_GUI:-}" ] && { say "GUI: RM_SKIP_GUI set, skipping"; return 1; }
  say "GUI: building for Linux (native)"
  # Rust embeds source paths (panic!/#[track_caller] sites, cargo registry sources) into the
  # binary even stripped; $SRCTREE and ~/.cargo both sit under $HOME, so remap it to a generic
  # placeholder rather than ship the build machine's home directory in the strings.
  ( cd "$SRCTREE/gui" && CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR="$WORK/gui-target-linux" \
      RUSTFLAGS="--remap-path-prefix=$HOME=/build" \
      cargo build --release > "$WORK/gui-linux-build.log" 2>&1 ) \
    || { tail -40 "$WORK/gui-linux-build.log"; die "Linux GUI build failed"; }
  [ -x "$WORK/gui-target-linux/release/reverseme-gui" ] || die "Linux GUI build produced no binary"
}

build_gui_windows() {
  [ -n "${RM_SKIP_GUI:-}" ] && { say "GUI: RM_SKIP_GUI set, skipping"; return 1; }
  say "GUI: cross-compiling for Windows (x86_64-pc-windows-gnu)"
  rustup target list --installed 2>/dev/null | grep -qx x86_64-pc-windows-gnu \
    || die "rustup target x86_64-pc-windows-gnu is not installed (rustup target add x86_64-pc-windows-gnu)"
  ( cd "$SRCTREE/gui" && CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR="$WORK/gui-target-windows" \
      RUSTFLAGS="--remap-path-prefix=$HOME=/build" \
      cargo build --release --target x86_64-pc-windows-gnu > "$WORK/gui-windows-build.log" 2>&1 ) \
    || { tail -40 "$WORK/gui-windows-build.log"; die "Windows GUI cross-build failed"; }
  [ -f "$WORK/gui-target-windows/x86_64-pc-windows-gnu/release/reverseme-gui.exe" ] || die "Windows GUI build produced no exe"
}

# ---- staging -------------------------------------------------------------------
# docs: the release set (docs/release/*.md + docs/MCP.md); the repo's other docs are development notes
# about specific private targets and are not shipped. sigs: committed library sets only,
# minus sets derived from a game binary (reach-crt).
stage() {   # stage <platform> <exe-src> <exe-name> [gui-exe-src] [gui-exe-name]
  local plat="$1" exe="$2" name="$3" guiexe="${4:-}" guiname="${5:-}"
  local dir="$WORK/stage/reverseme-$VERSION-$plat-x64"
  mkdir -p "$dir/docs" "$dir/sigs"
  if [ -n "$guiexe" ]; then
    install -m 755 "$guiexe" "$dir/$guiname"   # same folder as the CLI: `reverseme gui` finds it next to itself, no install step
    # reverseme-live: running processes, a separate program (docs/plans/LIVE_APP.md)
    local live=reverseme-live; [ "$plat" = windows ] && live=reverseme-live.exe
    [ -f "$(dirname "$guiexe")/$live" ] || die "the GUI build produced no $live"
    install -m 755 "$(dirname "$guiexe")/$live" "$dir/$live"
  fi
  install -m 755 "$exe" "$dir/$name"
  # Windows live backend: ship the injected agent DLL next to the exe.
  if [ "$plat" = windows ]; then
    [ -f "$WORK/build-windows/reverseme_agent.dll" ] || die "Windows build produced no reverseme_agent.dll"
    install -m 644 "$WORK/build-windows/reverseme_agent.dll" "$dir/reverseme_agent.dll"
  fi
  cp "$SRCTREE"/docs/release/*.md "$dir/docs/"
  # the Claude Code skill (README: "Using it from Claude Code")
  mkdir -p "$dir/claude-skill/reverseme"
  install -m 644 "$SRCTREE/tools/release/claude-skill/reverseme/SKILL.md" "$dir/claude-skill/reverseme/SKILL.md"
  # helper scripts the guides and the help text point to (tools/release/shipped_tools.txt; tests/help_paths.sh
  # checks that every docs/ and tools/ file the help names is either here or in docs/release)
  local tool
  while IFS= read -r tool; do
    [ -z "$tool" ] && continue
    [ -f "$SRCTREE/$tool" ] || die "tools/release/shipped_tools.txt names $tool, which does not exist"
    mkdir -p "$dir/$(dirname "$tool")"; install -m 644 "$SRCTREE/$tool" "$dir/$tool"
  done < "$SRCTREE/tools/release/shipped_tools.txt"
  cp "$SRCTREE/docs/MCP.md" "$dir/docs/MCP.md"     # `reverseme mcp` setup (also built in: docs mcp)
  cp "$SRCTREE/docs/INSTRUMENT.md" "$dir/docs/INSTRUMENT.md"   # `instrument` / `trace` guide (also built in: docs instrument)
  # The command reference, generated from the help registry (src/help): docs/COMMANDS.md is
  # committed (= `reverseme help --markdown`); reverseme.1 (= `reverseme help --man`) comes from
  # the Linux binary just built when there is one (the help text is the same on Windows), else
  # the committed docs/reverseme.1. A stale committed COMMANDS.md fails the package.
  cp "$SRCTREE/docs/COMMANDS.md" "$dir/docs/COMMANDS.md"
  if [ -x "$WORK/build-linux/reverseme" ]; then
    "$WORK/build-linux/reverseme" help --markdown | cmp -s - "$SRCTREE/docs/COMMANDS.md" \
      || die "docs/COMMANDS.md is stale: run \`build/reverseme help --markdown > docs/COMMANDS.md\` and commit"
    "$WORK/build-linux/reverseme" help --man > "$dir/reverseme.1"
  else
    cp "$SRCTREE/docs/reverseme.1" "$dir/reverseme.1"
  fi
  for s in "$SRCTREE"/sigs/msvc*.sig; do cp "$s" "$dir/sigs/"; done
  mkdir -p "$dir/sigs/pool"; cp "$SRCTREE"/sigs/pool/*.rmpool "$dir/sigs/pool/"   # names `pool pull` finds without any setup
  cp "$SRCTREE/LICENSE" "$dir/LICENSE"
  cp "$SRCTREE/NOTICE" "$dir/NOTICE"
  { sed "s/@CAPSTONE_REV@/$CAPSTONE_REV/" "$SRCTREE/tools/release/THIRD_PARTY_HEADER.txt"
    for f in LICENSE.TXT LICENSE_BSD_3_CLAUSE.txt LICENSE_LLVM.TXT; do
      printf '\n\n---------------------------------------------------------------------------\n'
      printf 'Capstone: LICENSES/%s\n---------------------------------------------------------------------------\n\n' "$f"
      cat "$WORK/src/capstone/LICENSES/$f"
    done
    printf '\n\n---------------------------------------------------------------------------\n'
    printf 'QuickJS-ng: third_party/quickjs/LICENSE\n---------------------------------------------------------------------------\n\n'
    cat "$SRCTREE/third_party/quickjs/LICENSE"
    printf '\n\n---------------------------------------------------------------------------\n'
    printf 'AsmJit / AsmTK: third_party/asmjit/LICENSE.md\n---------------------------------------------------------------------------\n\n'
    cat "$SRCTREE/third_party/asmjit/LICENSE.md"
    printf '\n\n---------------------------------------------------------------------------\n'
    printf 'YARA: third_party/yara/LICENSE\n---------------------------------------------------------------------------\n\n'
    cat "$SRCTREE/third_party/yara/LICENSE"; } > "$dir/THIRD_PARTY_LICENSES.txt"
  # The GUI's Rust crates (egui, eframe, rfd, ...): name, version, SPDX expression and each crate's own license files.
  if [ -n "$guiexe" ]; then
    local triple=x86_64-unknown-linux-gnu; [ "$plat" = windows ] && triple=x86_64-pc-windows-gnu
    python3 "$SRCTREE/tools/release/rust_licenses.py" "$SRCTREE/gui" "$triple" >> "$dir/THIRD_PARTY_LICENSES.txt" \
      || die "could not list the GUI's Rust crate licenses (tools/release/rust_licenses.py)"
    # the interface font compiled into the GUI (src/ui/theme.rs install_fonts)
    { printf '\n\nNoto Sans (GUI interface font, embedded): gui/assets/fonts/NotoSans-LICENSE.txt\n---------------------------------------------------------------------------\n\n'
      cat "$SRCTREE/gui/assets/fonts/NotoSans-LICENSE.txt"; } >> "$dir/THIRD_PARTY_LICENSES.txt" || die "missing gui/assets/fonts/NotoSans-LICENSE.txt"
  fi
  # MinHook is linked into reverseme_agent.dll (Windows live backend only).
  if [ "$plat" = windows ]; then
    { printf '\n\n---------------------------------------------------------------------------\n'
      printf 'MinHook (reverseme_agent.dll): thirdparty/minhook/LICENSE.txt\n---------------------------------------------------------------------------\n\n'
      cat "$SRCTREE/win/ReverseMeDll/thirdparty/minhook/LICENSE.txt"; } >> "$dir/THIRD_PARTY_LICENSES.txt"
  fi
  local run sep cache uni req
  if [ "$plat" = linux ]; then
    run='  ./reverseme <verb> ...        (or put this folder on PATH)'; sep=':'
    cache='~/.cache/ReverseMe ($XDG_CACHE_HOME)'; uni='libunicorn.so.2 / pip install unicorn'
    req='x86-64 Linux with glibc 2.27+ (Ubuntu 18.04+, Debian 10+, RHEL 8+, ...).'
  else
    run='  reverseme.exe <verb> ...     (from cmd or PowerShell; or put this folder on PATH)'; sep=';'
    cache='%LOCALAPPDATA%\\ReverseMe'; uni='unicorn.dll next to reverseme.exe'
    req='64-bit Windows 10 or 11. No runtime installers needed.'
  fi
  local readme_tmp="$WORK/readme-$plat.tmp"   # package.sh's own scratch, outside the shipped dir
  sed -e "s/@VERSION@/$VERSION/" -e "s/@PLATFORM@/$plat-x64/" -e "s/@EXE@/$name/" \
      -e "s|@RUN_HINT@|$run|" -e "s/@ROOTS_SEP@/$sep/" -e "s|@CACHE_HINT@|$cache|" \
      -e "s|@UNICORN_HINT@|$uni|" -e "s|@REQUIREMENTS@|$req|" \
      "$SRCTREE/tools/release/QUICKSTART.txt" > "$readme_tmp"
  if [ -n "$guiexe" ]; then
    sed -e "/@GUI_SECTION@/r $SRCTREE/tools/release/GUI_SECTION_$(printf '%s' "$plat" | tr a-z A-Z).txt" \
        -e '/@GUI_SECTION@/d' "$readme_tmp" > "$dir/README.txt"
  else
    sed '/@GUI_SECTION@/d' "$readme_tmp" > "$dir/README.txt"
  fi
  if [ "$plat" = windows ]; then   # CRLF for Notepad users; .md stays as is
    for f in README.txt LICENSE THIRD_PARTY_LICENSES.txt; do sed -i 's/\r*$/\r/' "$dir/$f"; done
  fi
  find "$dir" -exec touch -h -d "@$EPOCH" {} +
}

# ---- checks --------------------------------------------------------------------
FAILS=0
fail() { printf '[check] FAIL: %s\n' "$*"; FAILS=$((FAILS + 1)); }
check_linux_binary() {   # glibc floor + dynamic deps
  local b="$1" max needed
  max="$(objdump -T "$b" | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -1 || true)"
  needed="$(objdump -p "$b" | awk '/NEEDED/ {print $2}' | tr '\n' ' ')"
  printf '[check] linux: newest glibc symbol %s; NEEDED: %s\n' "$max" "$needed"
  [ "$(printf '%s\nGLIBC_2.28\n' "$max" | sort -V | tail -1)" = GLIBC_2.28 ] || fail "needs $max (> GLIBC_2.28)"
  for n in $needed; do case "$n" in libc.so.6|libm.so.6|libdl.so.2|libpthread.so.0|ld-linux-x86-64.so.2) ;; *) fail "unexpected dependency $n";; esac; done
}
check_windows_binary() {   # only OS DLLs, no VC++ redistributable; $2=1 allows the extra ones a windowed/GUI exe needs
  local dlls allow_gui="${2:-}"
  dlls="$(llvm-readobj --coff-imports "$1" | awk '/Name: .*\.dll/ {print tolower($2)}' | sort -u | tr '\n' ' ')"
  printf '[check] windows: %s imports %s\n' "$(basename "$1")" "$dlls"
  # OS DLLs only (no VC++ redistributable); ws2_32 = the `mcp --http` listener. The live agent DLL may also pull in
  # shell32/shlwapi/user32 (directory + path helpers, message-mode pipes).
  for d in $dlls; do case "$d" in kernel32.dll|advapi32.dll|psapi.dll|winhttp.dll|ws2_32.dll|shell32.dll|shlwapi.dll|user32.dll|ole32.dll|api-ms-win-*) ;;
    # egui/eframe's windowing + software-rendered-fallback OpenGL surface: all standard, present on every
    # Windows 10/11 install, nothing redistributed. combase/bcryptprimitives are themselves OS components
    # (WinRT activation, CNG), not a bundled crypto/runtime library. oleaut32 = winit's OLE clipboard/
    # drag-drop; uiautomationcore = AccessKit's UI Automation accessibility provider -- both OS components.
    gdi32.dll|dwmapi.dll|uxtheme.dll|imm32.dll|opengl32.dll|combase.dll|bcryptprimitives.dll|ntdll.dll|oleaut32.dll|uiautomationcore.dll) [ -n "$allow_gui" ] || fail "unexpected DLL import $d";;
    *) fail "unexpected DLL import $d";; esac; done
}
check_gui_linux_binary() {   # the GUI's own, higher, documented glibc floor - NOT the CLI's 2.27 floor
  local b="$1" max needed
  max="$(objdump -T "$b" | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -1 || true)"
  needed="$(objdump -p "$b" | awk '/NEEDED/ {print $2}' | tr '\n' ' ')"
  printf '[check] gui linux: newest glibc symbol %s; NEEDED: %s\n' "$max" "$needed"
  for n in $needed; do case "$n" in libc.so.6|libm.so.6|libgcc_s.so.1|libdl.so.2|libpthread.so.0|ld-linux-x86-64.so.2) ;; *) fail "gui: unexpected dependency $n";; esac; done
  printf 'gui-glibc-floor=%s\n' "$max" >> "$WORK/gui-floor.env"   # read back below to word the README honestly
}
# Privacy: nothing that identifies the build machine or its owner. FAIL patterns are fatal;
# WARN patterns are printed for review (e.g. the optional legacy symbol-corpus probe paths).
privacy_scan() {   # privacy_scan <dir>
  local dir="$1" fails='(/home/[a-z]|/run/media/|/Users/[A-Za-z]|C:\\Users\\|users\.noreply|BEGIN [A-Z ]*PRIVATE KEY|api_key=[A-Za-z0-9]|sk-[A-Za-z0-9][A-Za-z0-9_-]{19})'
  local warns='(/mnt/|sopitive)' extra="${RM_PRIVATE_PATTERNS:-}" f hits
  [ -n "$extra" ] && fails="($fails|$extra)"
  while IFS= read -r -d '' f; do
    # (xboxlive.com's real REST path .../users/me/networks/... is a third-party API route documented
    # in HERMES.md, not a macOS home directory -- excluded so it doesn't masquerade as one)
    hits="$( { cat "$f"; strings -a -n 5 "$f"; strings -a -n 5 -e l "$f"; } 2>/dev/null | grep -aoiE "$fails" | grep -vixE '/users/m' | sort -u | head -5 | tr '\n' ' ' || true)"
    [ -n "$hits" ] && fail "${f#$dir/}: $hits"
    hits="$( { cat "$f"; strings -a -n 5 "$f"; } 2>/dev/null | tr -d '\000' | grep -aiE "$warns" | sort -u | head -5 || true)"
    [ -n "$hits" ] && printf '[check] review %s:\n%s\n' "${f#$dir/}" "$(printf '%s\n' "$hits" | sed 's/^/          /' | cut -c1-140)"
    # e-mail addresses: only the known third-party ones (capstone's author, in its licence) may appear
    # (the appx/winmd analysis code embeds WinRT manifest category strings like "...Service@StartAcc"
    # butted up against "windows.protocolface..." by `strings`, which is not an e-mail address;
    # the GUI's Windows import table produces the same kind of glued-together false positive,
    # e.g. "qu@quGDI32.dll..." -- a domain ending in .dll is never a real e-mail address)
    # THIRD_PARTY_LICENSES.txt is third-party license text: the crate / library authors' own addresses belong there
    # (the path / key patterns above still apply to it). A match starting with '.' is no address either: `strings`
    # glues assembler directives in emit's templates into `.seh_endproc@feat.00.globl`; nor is a local part ending
    # in '.' or '-' (binary bytes: `QQ-@QQ.QQ` in reverseme.exe), nor `link.exe@link.rsp` (two string constants
    # glued once the NULs are dropped: the linker's response-file argument, `link.exe @link.rsp`).
    [ "${f##*/}" = THIRD_PARTY_LICENSES.txt ] && continue
    hits="$( { cat "$f"; strings -a -n 5 "$f"; } 2>/dev/null | tr -d '\000' | LC_ALL=C grep -aoE '[A-Za-z0-9._%+-]{2,}@[A-Za-z0-9-]{2,}(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}' \
            | grep -vE '^\.|[.-]@' | grep -vxE 'aquynh@gmail\.com' | grep -viE 'windows\.(protocolface|activatableclass|comserver|cominterface|service|filetypeassociation)' \
            | grep -viE '\.(dll|rsp)$' | sort -u | head -5 | tr '\n' ' ' || true)"
    [ -n "$hits" ] && fail "${f#$dir/}: e-mail address(es): $hits"
  done < <(find "$dir" -type f -print0)
  return 0
}

# ---- archives ------------------------------------------------------------------
archive() {   # archive <platform>
  local plat="$1" base="reverseme-$VERSION-$1-x64" out
  ( cd "$WORK/stage"
    if [ "$plat" = linux ]; then
      out="$DIST/$base.tar.gz"
      tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$EPOCH" -cf - "$base" | gzip -n -9 > "$out"
    else
      out="$DIST/$base.zip"; [ -e "$out" ] && find "$out" -delete
      find "$base" | LC_ALL=C sort | zip -q -X -9 "$out" -@
    fi
    cd "$DIST" && sha256sum "$(basename "$out")" > "$(basename "$out").sha256"
    printf '[package] %s  %s bytes  sha256 %s\n' "$out" "$(stat -c %s "$out")" "$(cut -d' ' -f1 "$(basename "$out").sha256")" )
}

mkdir -p "$DIST"
: > "$WORK/gui-floor.env"   # truncate this run's scratch note (never `rm`)
for t in "${TARGETS[@]}"; do
  case "$t" in
    linux)
      build_linux
      gui="" ; build_gui_linux && gui="$WORK/gui-target-linux/release/reverseme-gui"
      stage linux "$WORK/build-linux/reverseme" reverseme "$gui" reverseme-gui
      check_linux_binary "$WORK/stage/reverseme-$VERSION-linux-x64/reverseme"
      [ -n "$gui" ] && check_gui_linux_binary "$WORK/stage/reverseme-$VERSION-linux-x64/reverseme-gui"
      ;;
    windows)
      build_windows
      gui="" ; build_gui_windows && gui="$WORK/gui-target-windows/x86_64-pc-windows-gnu/release/reverseme-gui.exe"
      stage windows "$WORK/build-windows/reverseme.exe" reverseme.exe "$gui" reverseme-gui.exe
      check_windows_binary "$WORK/stage/reverseme-$VERSION-windows-x64/reverseme.exe"
      check_windows_binary "$WORK/stage/reverseme-$VERSION-windows-x64/reverseme_agent.dll"
      [ -n "$gui" ] && check_windows_binary "$WORK/stage/reverseme-$VERSION-windows-x64/reverseme-gui.exe" 1 \
        && check_windows_binary "$WORK/stage/reverseme-$VERSION-windows-x64/reverseme-live.exe" 1
      ;;
    *) die "unknown target $t (linux|windows)";;
  esac
  privacy_scan "$WORK/stage/reverseme-$VERSION-$t-x64"
done
[ "$FAILS" -eq 0 ] || die "$FAILS check(s) failed -- nothing archived"
say "archives"
for t in "${TARGETS[@]}"; do archive "$t"; done
say "done. Smoke-test before sending: see docs/RELEASING.md"
