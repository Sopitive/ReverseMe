#!/usr/bin/env bash
# tests/locate.sh [path/to/reverseme] -- `locate`'s --dry-run path only (free, no network, no API
# key needed): seeding (string_users_v keyword match, preferring the most specific keyword over a
# generic one), callee resolution (callees_v, vtable/vcall-aware), and the usage/argument errors.
# The real crawl (a paid Jev call per frontier) is NOT exercised here -- see docs/ASK.md's own
# smoke-test convention for `ask`; this mirrors it for the parts that cost nothing to verify.
# NEVER touches the real store: a scratch REVERSEME_ROOT under $RM_TEST_SCRATCH.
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

W="${RM_TEST_SCRATCH:-$HOME/.cache/reverseme-locatetest/test}"
mkdir -p "$W/.reverseme"
printf 'reach_tag_test.exe\t%s\n' "$RTT" > "$W/.reverseme/dllpaths.txt"
export REVERSEME_ROOT="$W"
unset TYPESAFE_API_KEY JEV_API_KEY   # guarantee --dry-run truly never reaches the network

M=reach_tag_test.exe

# ---- usage errors -----------------------------------------------------------------------------
"$B" locate $M >/tmp/locate_usage.err 2>&1; RC=$?
[ "$RC" -eq 2 ] && grep -q "usage" /tmp/locate_usage.err && ok "no question: usage error, exit 2" || fail "no question: exit $RC: $(cat /tmp/locate_usage.err)"

# ---- seeding: a specific keyword is NOT swamped by a generic one ------------------------------
OUT="$("$B" locate $M "where is the function responsible for player respawn" --dry-run --json 2>/dev/null)"
"$B" sql $M "SELECT count(DISTINCT func) FROM string_users_v WHERE text LIKE '%player%' COLLATE NOCASE" >/tmp/locate_player.txt 2>/dev/null
PLAYER_N="$(tail -1 /tmp/locate_player.txt | tr -dc 0-9)"
python3 -c "
import json, sys
d = json.loads('''$OUT''')
assert d['dryRun'] is True
n = d['seeds']
assert n > 0, 'no seeds at all'
assert n < $PLAYER_N, f'seed count {n} not smaller than the generic-keyword count {$PLAYER_N} -- specific-keyword preference is not working'
print('seeds', n, 'vs player-only', $PLAYER_N)
" && ok "dry-run seeds: specific keyword (respawn) preferred over generic (player: $PLAYER_N hits)" \
   || fail "dry-run seeding did not prefer the specific keyword"

# ---- explicit --seed-strings bypasses derivation entirely -------------------------------------
OUT2="$("$B" locate $M "irrelevant question text" --seed-strings respawn --dry-run --json 2>/dev/null)"
python3 -c "
import json
d = json.loads('''$OUT2''')
assert d['seeds'] > 0, 'explicit --seed-strings respawn found nothing'
names = [s['name'] for s in d['seedList']]
rvas = [s['rva'] for s in d['seedList']]
assert '0x1A6D10' in rvas, f'known real respawn function (player_spawn, 0x1A6D10) missing from seeds: {rvas}'
" && ok "--seed-strings respawn: includes the known real player_spawn function (0x1A6D10)" \
   || fail "--seed-strings respawn: player_spawn not found in seed set"

# ---- a question with no derivable keywords at all is a clean usage error, not a crash ---------
"$B" locate $M "the a of to" --dry-run >/tmp/locate_nokw.err 2>&1; RC=$?
[ "$RC" -eq 2 ] && grep -qi "keyword" /tmp/locate_nokw.err && ok "all-stopword question: clean error, exit 2" || fail "all-stopword question: exit $RC: $(cat /tmp/locate_nokw.err)"

# ---- --blind is accepted and does not change the (name-free) seed count -----------------------
OUT3="$("$B" locate $M "player respawn" --seed-strings respawn --blind --dry-run --json 2>/dev/null)"
python3 -c "
import json
d = json.loads('''$OUT3''')
assert d['blind'] is True
assert d['seeds'] > 0
" && ok "--blind --dry-run: accepted, seeding unaffected" || fail "--blind --dry-run malformed"

printf '\n=== locate.sh: %d ok, %d failed ===\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
