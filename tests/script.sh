#!/usr/bin/env bash
# tests/script.sh [path/to/reverseme] -- `script --json`'s per-line "result" wrapping.
# Regression test for a bug where a verb whose own --json output is itself multiple
# JSON objects (one per line, e.g. `func --raw --json`) had its "result" field left
# as several JSON objects concatenated with no separator -- invalid JSON for the
# overall script line. Fixed in Script.h's EmitJsonLine: JSON-Lines output is now
# wrapped as a JSON array.
# NEVER touches the real store: scratch REVERSEME_ROOT under $RM_TEST_SCRATCH.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$(cd "$(dirname "${1:-$ROOT/build/reverseme}")" && pwd)/$(basename "${1:-$ROOT/build/reverseme}")"
FAIL=0; PASS=0
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; PASS=$((PASS + 1)); }

SRC="${RM_SRC_ROOT:-${REVERSEME_ROOT:-}}"
for c in "$SRC" "$ROOT" "$HOME/repos/reverseme"; do
  [ -n "$c" ] && [ -d "$c/.reverseme/annotations" ] && { SRC="$c"; break; }
done
RTT="${RM_TEST_RTT:-}"
[ -f "$RTT" ] || RTT="$(awk -F'\t' '$1=="reach_tag_test.exe"{print $2}' "$SRC/.reverseme/dllpaths.txt" 2>/dev/null | head -1)"
[ -f "$RTT" ] || { echo "reach_tag_test.exe not found (set RM_TEST_RTT)"; exit 2; }

W="${RM_TEST_SCRATCH:-$HOME/.cache/reverseme-scripttest/test}"
mkdir -p "$W/.reverseme"
printf 'reach_tag_test.exe\t%s\n' "$RTT" > "$W/.reverseme/dllpaths.txt"
export REVERSEME_ROOT="$W"

OUT="$("$B" script - reach_tag_test.exe --json <<'EOF'
func 0x1D20 --raw --json
cases 0x1D20 --json
names stats
EOF
)"

LINE1="$(printf '%s\n' "$OUT" | sed -n '1p')"
LINE2="$(printf '%s\n' "$OUT" | sed -n '2p')"
LINE3="$(printf '%s\n' "$OUT" | sed -n '3p')"

# Line 1: func --raw --json is JSON-Lines (one object per line) -- "result" must be
# a JSON ARRAY of objects, and the whole line must be valid JSON.
python3 -c "
import json, sys
rec = json.loads(sys.argv[1])
assert isinstance(rec['result'], list), f'result is {type(rec[\"result\"])}, not list'
assert len(rec['result']) > 1, f'only {len(rec[\"result\"])} element(s)'
assert rec['result'][0]['t'] == 'fn'
assert any(e.get('t') == 'insn' for e in rec['result']), 'no insn records'
print('OK', len(rec['result']), 'elements')
" "$LINE1" && ok "func --raw --json wraps as a JSON array through script" \
           || fail "func --raw --json result malformed"

# Line 2: cases --json is already a single JSON object -- must stay a plain object,
# not get wrapped in an array.
python3 -c "
import json, sys
rec = json.loads(sys.argv[1])
assert isinstance(rec['result'], dict), f'result is {type(rec[\"result\"])}, not dict'
assert 'dispatches' in rec['result']
" "$LINE2" && ok "single-JSON-object verb (cases) stays unwrapped" \
           || fail "cases --json result malformed"

# Line 3: names stats with no --json is plain text -- must fall back to {"text":...}.
python3 -c "
import json, sys
rec = json.loads(sys.argv[1])
assert isinstance(rec['result'], dict) and 'text' in rec['result'], rec['result']
" "$LINE3" && ok "non-JSON verb output falls back to {text:...}" \
           || fail "names stats (no --json) result malformed"

printf '\n=== script.sh: %d ok, %d failed ===\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
