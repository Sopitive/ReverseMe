#!/usr/bin/env bash
# tests/rebuild_loop.sh [path/to/reverseme]
# The whole-binary loop (`rebuild`, `todo`, src/emit/EmitWork.cpp) on the small committed fixture: a first run, a run with nothing
# changed (nothing compiles, nothing is run again), an edit that breaks one function (one file compiles, REGRESSION, exit 4), C the
# compiler rejects, and the way back. Also: reused verdicts equal fresh ones. Skips without MSVC's cl or libunicorn.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="${1:-$ROOT/build/reverseme}"
[ -n "${RM_MSVC_CL:-}" ] || [ -x "$HOME/tools/msvc/cl.sh" ] || command -v cl >/dev/null || { echo "SKIP  no MSVC cl"; exit 0; }
T="$(mktemp -d "${TMPDIR:-$HOME/.cache}/rm-rebuild.XXXXXX")"; trap 'rm -rf "$T"' EXIT
export REVERSEME_CACHE_DIR="$T/cache" REVERSEME_ANNOT_DIR="$T/annot" REVERSEME_ROOT="${REVERSEME_ROOT:-$ROOT}" REVERSEME_QUIET_NAMES=1
M=tpl_fixture.dll; DLL="$ROOT/tests/templ/fixture/$M"; D="$T/p"; P=0; F=0
ok() { P=$((P + 1)); echo "ok    $1"; }
bad() { F=$((F + 1)); echo "FAIL  $1"; tail -25 "$T/log" | sed 's/^/        /'; }
has() { if grep -qE -- "$2" "$T/log"; then ok "$1"; else bad "$1 (missing /$2/)"; fi; }
hasnt() { if grep -qE -- "$2" "$T/log"; then bad "$1 (found /$2/)"; else ok "$1"; fi; }
run() { "$B" rebuild $M "$D" --dll "$DLL" --jobs 4 "$@" > "$T/log" 2>&1; rc=$?; }
want() { if [ "$rc" = "$2" ]; then ok "$1: exit $2"; else bad "$1: exit $rc, want $2"; fi; }

run
if grep -q 'libunicorn' "$T/log" && [ $rc = 3 ]; then echo "SKIP  no libunicorn"; exit 0; fi
want "first run" 0
has "first run: every step" '^\[rebuild\] 5/5 check the behaviour: done'
has "first run: totals" '^[0-9]+ of 247 compiled functions are right'
cp "$D/build/rows.json" "$T/first.json"

run; want "nothing changed" 0
has "nothing changed: no file compiles" '2 of 2 source files unchanged'
hasnt "nothing changed: no compile" 'round 0: [0-9]+/'
has "nothing changed: nothing is run" ', 0 to run'
hasnt "nothing changed: same totals" '\([+-][0-9]+'
if cmp -s "$T/first.json" "$D/build/rows.json"; then ok "reused verdicts equal the first ones"; else bad "reused verdicts differ from the first ones"; fi
"$B" behavecmp $M "$D" "$D/build/obj" --dll "$DLL" --fresh > "$T/log" 2>&1
hasnt "--fresh reuses nothing" 'result reused'
if cmp -s "$T/first.json" "$D/build/rows.json"; then ok "--fresh verdicts equal the reused ones"; else bad "--fresh verdicts differ from the reused ones"; fi

# an edit: a function that behaved the same now returns something else
python3 -I - "$D" > "$T/pick" <<'PY'
import json, re, sys, pathlib
d = pathlib.Path(sys.argv[1])
good = {r['va'] for r in json.load(open(d / 'build/rows.json')) if r.get('behave') == 'ok' or r['exact_reloc']}
for f in sorted((d / 'src').glob('*.c')):
    L = f.read_text().split('\n')
    for i, l in enumerate(L):
        m = re.search(r'/\* 0x([0-9A-Fa-f]+)', l)
        if not m or int(m[1], 16) not in good: continue
        for j in range(i + 1, min(i + 14, len(L))):
            if L[j].startswith('}'): break
            r = re.match(r'(\s*)return (.+);$', L[j])
            if r and j + 1 < len(L) and L[j + 1].startswith('}'):
                (d.parent / 'keep.c').write_text('\n'.join(L))
                (d.parent / 'broken.c').write_text('\n'.join(L[:j] + [f'{r[1]}return ({r[2]}) + 1;'] + L[j + 1:]))
                (d.parent / 'syntax.c').write_text('\n'.join(L[:j] + [f'{r[1]}return ({r[2]}) + no_such_name;'] + L[j + 1:]))
                print(f.name, m[1]); sys.exit()
PY
read -r FILE VA < "$T/pick"
[ -n "${VA:-}" ] || { echo "FAIL  no function to edit found"; exit 1; }
cp "$T/broken.c" "$D/src/$FILE"; run; want "a broken edit" 4
has "a broken edit: one file compiles" '1 of 2 source files unchanged'
has "a broken edit: only that function runs" ', 1 to run'
has "a broken edit: named" "REGRESSION .*$VA"
"$B" todo "$D" --kind differs --limit 100 > "$T/log" 2>&1; has "todo lists it" "0x0*$VA"

cp "$T/syntax.c" "$D/src/$FILE"; run
has "C that does not compile: dropped" '1 functions dropped'
has "C that does not compile: counted" 'rejected by the compiler +1'
"$B" todo "$D" > "$T/log" 2>&1; has "todo shows the compiler's error" 'no_such_name'
run; has "rejected C is not tried again unchanged" '2 of 2 source files unchanged'
has "rejected C stays counted" 'rejected by the compiler +1'

cp "$T/keep.c" "$D/src/$FILE"; run; want "the edit undone" 0
has "the edit undone: already known" ', 0 to run'
if cmp -s "$T/first.json" "$D/build/rows.json"; then ok "back to the first results"; else bad "not back to the first results"; fi
"$B" todo "$D" --json > "$T/log" 2>&1; has "todo --json" '^\{"kind":"differs","va":"0x'
echo "$P passed, $F failed"; [ $F = 0 ]
