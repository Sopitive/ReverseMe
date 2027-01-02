#!/usr/bin/env bash
# tests/dwarf.sh [path/to/reverseme] -- `dwarf` against llvm-dwarfdump: C, C++ and Rust built by gcc, clang, rustc and mingw with DWARF 2 to
# 5 at several levels, whole, packed (zlib, zstd), split (.dwo, .dwp, build-id folder, .gnu_debuglink, dSYM) and damaged; then what
# `import --from dwarf` stores, and `symstore fetch` against a server on this machine. CORE=1: only the reading part.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; B="$(realpath "${1:-$ROOT/build/reverseme}")"; T="$ROOT/tests/dwarf"
W="$(mktemp -d)"; if [ -z "${KEEP:-}" ]; then trap 'rm -rf "$W"' EXIT; else echo "kept in $W"; fi
export REVERSEME_ANNOT_DIR="$W/annot" REVERSEME_CACHE_DIR="$W/cache" REVERSEME_ROOT="$W" REVERSEME_SYMSTORE="$W/store" REVERSEME_NO_PREFETCH=1 TMPDIR="$W"; mkdir -p "$W/cache" "$W/store"; cd "$W"
tool() { command -v "$1" || ls /usr/lib/llvm-*/bin/"$1" 2>/dev/null | tail -1; }
DD="$(tool llvm-dwarfdump)"; OC="$(tool llvm-objcopy)"; for t in "$DD" "$OC" "$(tool llvm-readobj)"; do [ -n "$t" ] || { echo "SKIP  LLVM's tools are not installed"; exit 0; }; done
export PATH="$PATH:$(dirname "$DD")"; bad=0; L=(); have() { command -v "$1" >/dev/null; }
add() { [ -f "${1%%,*}" ] && L+=("$1"); }
for cc in gcc clang; do have $cc || continue; xx=g++; [ $cc = clang ] && xx=clang++
  for v in 2 3 4 5; do for o in 0 2; do
    $cc -std=gnu17 -w -gdwarf-$v -O$o "$T/a.c" "$T/b.c" -o a-$cc-$v-$o && add a-$cc-$v-$o
    [ $o$v = 03 ] || [ $o$v = 22 ] || { $xx -w -gdwarf-$v -O$o "$T/c.cpp" -o c-$cc-$v-$o && add c-$cc-$v-$o; }
  done; done
  $xx -w -g -O1 -fdebug-types-section "$T/c.cpp" -o types-$cc && add types-$cc
  $xx -w -gdwarf-4 -O1 -fdebug-types-section "$T/c.cpp" -o types4-$cc && add types4-$cc
  $cc -std=gnu17 -w -g -O2 -flto "$T/a.c" "$T/b.c" -o lto-$cc 2>/dev/null && add lto-$cc
  $cc -std=gnu17 -w -g -O1 -no-pie "$T/a.c" "$T/b.c" -o fixed-$cc && add fixed-$cc,base=0x400000
  $cc -std=gnu17 -w -g -gdwarf64 -O1 "$T/a.c" "$T/b.c" -o wide-$cc 2>/dev/null && add wide-$cc
done
have gcc && gcc -std=gnu17 -w -g -O2 "$T/part.c" -o split-func && add split-func
for c in gcc clang; do have $c && $c -std=gnu17 -w -g1 -O1 "$T/a.c" "$T/b.c" -o g1-$c; done
have rustc && { rustc -g -O "$T/d.rs" -o rust-O 2>/dev/null && add rust-O,skip=1; }
if have x86_64-w64-mingw32-gcc; then x86_64-w64-mingw32-gcc -std=gnu17 -w -g -O1 "$T/a.c" "$T/b.c" -o win.exe && add win.exe,base=0x140000000; fi
# packed
for z in zlib zstd; do "$OC" --compress-debug-sections=$z c-gcc-5-0 z-$z 2>/dev/null && add z-$z; done
# moved to another file: found by build-id or .gnu_debuglink, and never taken from another build
cp a-gcc-5-2 whole; objcopy --only-keep-debug whole part.debug; objcopy --strip-all --add-gnu-debuglink=part.debug whole part; add "part,dump=part.debug"
# split
for cc in gcc clang; do have $cc || continue; for v in 4 5; do mkdir -p s$cc$v; (cd s$cc$v; $cc -std=gnu17 -w -gdwarf-$v -gsplit-dwarf -O1 -c "$T/a.c" "$T/b.c" && $cc a.o b.o -o split-$cc-$v)
  cp s$cc$v/split-$cc-$v whole-$cc-$v; $cc -std=gnu17 -w -gdwarf-$v -O1 "$T/a.c" "$T/b.c" -o nosplit-$cc-$v; done; done
# Mac
if have ld64.lld && have dsymutil; then
  printf -- '--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos ]\ninstall-name: /usr/lib/libSystem.B.dylib\nexports:\n  - targets: [ x86_64-macos ]\n    symbols: [ dyld_stub_binder, _memset, __tlv_bootstrap ]\n...\n' > libSystem.tbd
  clang --target=x86_64-apple-macos11 -ffreestanding -nostdinc -isystem "$(clang -print-resource-dir)/include" -std=gnu17 -w -g -O1 -c "$T/a.c" -o m1.o && clang --target=x86_64-apple-macos11 -std=gnu17 -w -g -O1 -c "$T/b.c" -o m2.o &&
  ld64.lld -arch x86_64 -platform_version macos 11 11 m1.o m2.o libSystem.tbd -o mac 2>/dev/null && dsymutil mac 2>/dev/null && add "mac,dump=mac.dSYM/Contents/Resources/DWARF/mac,base=0x100000000"
fi
python3 -I "$ROOT/tests/dwarf.py" "$B" "$W" "$DD" "${L[@]}" || bad=1
python3 -I "$ROOT/tests/dwarf_more.py" "$B" "$W" || bad=1
[ $bad = 0 ]
