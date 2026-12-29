#!/usr/bin/env bash
# tools/pool/seed.sh -- build the names that ship in sigs/pool from code whose names we know for certain.
#
#   bash tools/pool/seed.sh [--out DIR] [--vers "14.29 14.16"] [--crt "MT MD"] [--opts "O2 O1"]
#
# For every MSVC toolset x CRT x optimisation level: compile open-source libraries (Lua, zlib, cJSON from the
# truthbench corpus; SQLite and Monocypher from third_party) plus a TU that instantiates the common C++ standard
# library templates, link one PE with a full PDB, import the PDB's names (names of the library AND of the static
# CRT / STL code the linker pulled in), and write a pool file. tools/pool/bundle.py then merges
# them into sigs/pool/msvc-oss.rmpool. Everything runs in DIR with its own store (REVERSEME_ROOT), so the
# person's own store is never touched. MSVC runs in its own wine prefix (~/tools/msvc/cl.sh).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; root="$(cd "$here/../.." && pwd)"
rm_bin="$root/build/reverseme"; cl="${RM_MSVC:-$HOME/tools/msvc/cl.sh}"
out="$HOME/.cache/reverseme-poolseed"; vers="14.29 14.16"; crts="MT MD"; opts="O2 O1"
while [ $# -gt 0 ]; do case "$1" in
  --out) out="$2"; shift 2;; --vers) vers="$2"; shift 2;; --crt) crts="$2"; shift 2;; --opts) opts="$2"; shift 2;;
  -h|--help) sed -n '2,13p' "$0"; exit 0;; *) echo "seed.sh: unknown arg $1" >&2; exit 2;; esac; done
tb="$root/tools/truthbench/src"
units=( "$tb"/lua/*.c "$tb"/zlib/*.c "$tb"/cjson/*.c "$root/third_party/sqlite/sqlite3.c" "$root/third_party/monocypher/monocypher.c" "$here/stl_common.cpp" )
winpath() { echo "Z:${1//\//\\}"; }
mkdir -p "$out/pools" "$out/root/.reverseme"
export REVERSEME_ROOT="$out/root"
build_one() {   # $1 = toolset, $2 = CRT, $3 = opt
  local v="$1" crt="$2" o="$3" tag="msvc$1-$2-$3"; local d="$out/build/$tag"; mkdir -p "$d/obj"
  local objs=() f rel obj extra
  for f in "${units[@]}"; do
    rel="$(basename "$(dirname "$f")")_$(basename "$f")"; obj="$d/obj/$rel.obj"; objs+=("$(winpath "$obj")")
    [ "$obj" -nt "$f" ] && continue
    case "$f" in *.cpp) extra=(/EHsc /TP /std:c++17);; *) extra=(/TC);; esac
    RM_MSVC_VER="$v" "$cl" /nologo /Brepro /c "/$o" /Zi "/$crt" /GS /W0 /DNDEBUG /D_CRT_SECURE_NO_WARNINGS /DCJSON_HIDE_SYMBOLS \
      /DSQLITE_OMIT_LOAD_EXTENSION /DSQLITE_THREADSAFE=0 "${extra[@]}" "/I$(winpath "$tb")" "/I$(winpath "$tb/lua")" \
      "/Fd$(winpath "$d/obj/vc.pdb")" "/Fo$(winpath "$obj")" "$(winpath "$f")" > "$d/obj/$rel.log" 2>&1 || { echo "FAIL $tag $f"; tail -5 "$d/obj/$rel.log"; return 1; }
  done
  local exe="$d/rmseed_$tag.exe"
  RM_MSVC_VER="$v" RM_MSVC_TOOL=link.exe "$cl" /nologo /Brepro /DEBUG:FULL /INCREMENTAL:NO /OPT:NOREF /OPT:NOICF /SUBSYSTEM:CONSOLE \
    "/OUT:$(winpath "$exe")" "/PDB:$(winpath "$d/rmseed_$tag.pdb")" "${objs[@]}" > "$d/link.log" 2>&1 || { echo "FAIL link $tag"; tail -5 "$d/link.log"; return 1; }
  # names from the PDB into the private store, then the pool file
  "$rm_bin" import "rmseed_$tag.exe" --dll "$exe" --from pdb "$d/rmseed_$tag.pdb" --only names --force > "$d/import.log" 2>&1 || { echo "FAIL import $tag"; tail -5 "$d/import.log"; return 1; }
  "$rm_bin" pool "rmseed_$tag.exe" push --pool "$out/pools" --as "seed:$tag" > "$d/push.log" 2>&1 || { echo "FAIL push $tag"; tail -5 "$d/push.log"; return 1; }
  echo "ok   $tag: $(grep -o '[0-9]* entr[a-z]*' "$d/push.log" | head -1)"
}
pids=()
for v in $vers; do for c in $crts; do for o in $opts; do build_one "$v" "$c" "$o" & pids+=($!); done; done; done
fail=0; for p in "${pids[@]}"; do wait "$p" || fail=1; done
ls -la "$out/pools"
exit $fail
