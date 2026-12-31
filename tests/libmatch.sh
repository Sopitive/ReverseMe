#!/bin/bash
# tests/libmatch.sh [path/to/reverseme] -- `sdk match` on a small DLL built here from "our own" library: finds its functions,
# names them right, claims nothing for a changed function, and nothing in a DLL without the library. Needs clang and lld-link.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; B="${1:-${RM:-$ROOT/build/reverseme}}"; W="$(mktemp -d)"; trap 'rm -r "$W"' EXIT; export REVERSEME_ANNOT_DIR="$W/annot"
pass=0; fail=0; ok() { echo "ok    $1"; pass=$((pass+1)); }; bad() { echo "FAIL  $1"; fail=$((fail+1)); }
command -v clang > /dev/null && command -v lld-link > /dev/null || { echo "skip  libmatch: no clang / lld-link"; exit 0; }
lib() { cat << C
int g1, g2; int sink(int*, int);
int mix(int a, int b) { for (int i = 0; i < b; i++) a = (a ^ i) * 16777619 + (a >> 7) + sink(&g1, i); return a; }
int one(int a) { return mix(a, 11) + sink(&g1, a) * 3; }
int two(int a) { return mix(a, 11) + sink(&g2, a) * 3; }
int changed(int a, int b) { for (int i = 1; i < b; i++) a = a * 31 + sink(&g2, i) $1 5; return a ^ b; }
C
}
obj() { clang --target=x86_64-pc-windows-msvc -O2 -fno-inline -ffunction-sections -c -w "$W/$1.c" -o "$W/$1.obj"; }
dll() { local n=$1; shift; lld-link /dll /noentry /nodefaultlib /debug:symtab /opt:noicf "/map:$W/$n.map" "/out:$W/$n.dll" "$@" || exit 2
  mkdir -p "$W/$n"; awk '$4 == "f" || $3 ~ /^0000000180001/ { print substr($3, 10) }' "$W/$n.map" | sort -u | while read -r a; do printf '{"rva":"0x%X"}\n' $((16#$a)); done > "$W/$n/manifest.jsonl"; }   # the function starts, as an emit folder lists them
mkdir "$W/own"; lib + > "$W/lib.c"; lib - > "$W/shipped.c"
echo 'int sink(int *p, int v) { *p += v * 7; return *p; } int _fltused; __declspec(dllexport) int app(int a, int b) { for (int i = 0; i < b; i++) a = a * 33 + sink(&a, i); return a; }' > "$W/main.c"
echo 'int mix(int,int),one(int),two(int),changed(int,int); __declspec(dllexport) int e(int a, int b) { return mix(a, b) + one(a) + two(b) + changed(a, b); }' > "$W/e.c"
for o in lib shipped main e; do obj $o || exit 2; done
llvm-lib "/out:$W/own/mine.lib" "$W/lib.obj" 2>/dev/null || lld-link /lib "/out:$W/own/mine.lib" "$W/lib.obj" || exit 2
dll with "$W/main.obj" "$W/shipped.obj" "$W/e.obj"; dll without "$W/main.obj"
[ -s "$W/with/manifest.jsonl" ] && ok "sample built ($(wc -l < "$W/with/manifest.jsonl") functions)" || bad "sample has no function list"
run() { "$B" sdk match "$W/$1.dll" --tree "$W/$1" --no-public --own "Mine=$2" > "$W/$1.log" 2>&1; }
cat > "$W/check.py" << 'P'
import json, re, sys
truth = {m[1]: int(m[2], 16) for m in re.finditer(r'\s(\w+)\s+([0-9a-f]{16})\s', open(sys.argv[2]).read())}
rows = [json.loads(l) for l in open(sys.argv[1])]; same = {r['symbol']: int(r['va'], 16) for r in rows if r['exact']}
assert sorted(same) == ['mix', 'one', 'two'], same
assert all(truth[n] == a for n, a in same.items()), (same, truth)
assert all(r['symbol'] == 'changed' for r in rows if not r['exact']), rows
P
run with "$W/own" && python3 -I "$W/check.py" "$W/with/library/matches.jsonl" "$W/with.map" && ok "a folder with a .lib: right functions, right places, the changed one not claimed" || { bad "folder"; cat "$W/with.log"; }
run with "$W/own/mine.lib" && python3 -I "$W/check.py" "$W/with/library/matches.jsonl" "$W/with.map" && ok "the .lib itself" || { bad ".lib"; cat "$W/with.log"; }
run without "$W/own"; grep -q '"exact":true\|"exact": true' "$W/without/library/matches.jsonl" 2>/dev/null && bad "claimed a function in a DLL without the library" || ok "nothing claimed in a DLL without the library"
[ "$("$B" sdk match "$W/without.dll" --list --json)" = "[]" ] && ok "--list --json: nothing recognised" || bad "--list --json"
"$B" sdk match "$W/nosuch.dll" --list > /dev/null 2>&1 && bad "a missing file must fail" || ok "a missing file fails"
"$B" sdk match "$W/with.dll" > /dev/null 2>&1 && bad "no --tree must fail" || ok "without --tree or --list it fails"
echo "libmatch: $pass passed, $fail failed"; [ $fail = 0 ]
