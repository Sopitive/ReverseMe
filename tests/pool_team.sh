#!/usr/bin/env bash
# tests/pool_team.sh [reverseme] -- the team's private name pool: push --team uploads a pool file to a local
# team-server, pull --team on another build names its functions from it, a viewer can pull but not push.
# Scratch everything under build/test-pool-team (team-server data, configs, pool folders). Needs halo3.dll +
# halo3odst.dll (MCC); SKIP otherwise.
set -u
R="$(cd "$(dirname "${1:-build/reverseme}")" && pwd)/$(basename "${1:-build/reverseme}")"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; T="$ROOT/build/test-pool-team"; mkdir -p "$T"
"$R" funcs halo3odst.dll >/dev/null 2>&1 || { echo "SKIP: halo3odst.dll not known"; exit 0; }
fail=0; ok() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
PORT=17978
TOK_E=$("$R" team-server --data "$T/server" add-user alice --role editor 2>/dev/null | grep -o 'rmt_[0-9a-f]*' | head -1)
TOK_V=$("$R" team-server --data "$T/server" add-user bob --role viewer 2>/dev/null | grep -o 'rmt_[0-9a-f]*' | head -1)
"$R" team-server --data "$T/server" --listen 127.0.0.1:$PORT >"$T/server.log" 2>&1 & SP=$!; sleep 1
A=(env XDG_CONFIG_HOME="$T/alice-cfg"); B=(env XDG_CONFIG_HOME="$T/bob-cfg")
"${A[@]}" "$R" team connect --server http://127.0.0.1:$PORT --user alice --token "$TOK_E" >/dev/null 2>&1
"${B[@]}" "$R" team connect --server http://127.0.0.1:$PORT --user bob --token "$TOK_V" >/dev/null 2>&1
ok "editor pushes halo3.dll's names to the team pool" '"${A[@]}" "$R" pool halo3.dll push --pool "$T/alice-pool" --team 2>/dev/null | grep -q "shared with the team"'
ok "the pool file is on the server" '[ "$(ls "$T/server/pool" | grep -c rmpool)" = 1 ]'
mkdir -p "$T/bob-empty"
out="$("${B[@]}" "$R" pool halo3odst.dll pull --pool "$T/bob-empty" --team 2>&1)"
n=$(echo "$out" | grep -o 'exact: [0-9]* key hit(s); [0-9]* named' | grep -o '[0-9]* named' | grep -o '[0-9]*')
ok "a viewer pulls from it: ODST gets names ($n)" '[ "${n:-0}" -gt 5000 ]'
ok "a viewer cannot push" '! "${B[@]}" "$R" pool halo3.dll push --pool "$T/bob-pool" --team >/dev/null 2>&1'
kill $SP 2>/dev/null; wait $SP 2>/dev/null
exit $fail
