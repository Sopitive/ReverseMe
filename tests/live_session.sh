#!/usr/bin/env bash
# tests/live_session.sh [path/to/reverseme] -- the live hook-session API (src/LiveSession.h)
# and the existing live verbs, against tests/instrument_target/itarget.exe ONLY.
#
#   1. `reverseme __livetest <pid>` (src/LiveSessionTest.cpp): entry/exit counts on the
#      recursive it_fact and the two-thread it_work, argument read/change, integer and xmm0
#      return change, memory read/write (data + a code byte under a breakpoint), calls with
#      int and float arguments, removing a breakpoint inside its own callback, code == file
#      after close, kill -9 of the agent -> the next open restores the journal. Prints the
#      breakpoint round trip (us).
#   2. the CLI verbs on the same target: attach, hook + getlogs, call, bp + status + resume,
#      bpclear, detach; it_add's bytes are the same before and after.
#
# Scratch: $RM_INSTR_SCRATCH (default ~/.cache/reverseme-instr): t/itarget.exe (built from
# tests/instrument_target/itarget.c with mingw-w64), wineprefix/, run/ (XDG_RUNTIME_DIR for
# the session files). The target is started there when it is not running, and only that
# process (pgrep -x itarget.exe) is ever attached to.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$(cd "$(dirname "${1:-$ROOT/build/reverseme}")" && pwd)/$(basename "${1:-$ROOT/build/reverseme}")"
S="${RM_INSTR_SCRATCH:-$HOME/.cache/reverseme-instr}"
export WINEPREFIX="$S/wineprefix" WINEDEBUG=-all XDG_RUNTIME_DIR="$S/run"
mkdir -p "$S/run"
FAIL=0; PASS=0
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; PASS=$((PASS + 1)); }

[ -x "$S/t/itarget.exe" ] || [ -f "$S/t/itarget.exe" ] || { echo "SKIP: $S/t/itarget.exe not built"; exit 0; }
P="$(pgrep -x itarget.exe | head -1)"
if [ -z "$P" ]; then
  # under ptrace_scope=1 the target itself has to allow the debugger (tests/live_target/ptracer_any.c)
  gcc -shared -fPIC -O1 -o "$S/run/ptracer_any.so" "$ROOT/tests/live_target/ptracer_any.c" || { echo "FAIL  build ptracer_any.so"; exit 1; }
  (cd "$S/t" && LD_PRELOAD="$S/run/ptracer_any.so" setsid wine ./itarget.exe 50 > itarget.out 2>&1 < /dev/null &) > /dev/null 2>&1
  for _ in $(seq 1 50); do sleep 0.2; P="$(pgrep -x itarget.exe | head -1)"; [ -n "$P" ] && break; done
  sleep 2
fi
[ -n "$P" ] || { echo "FAIL  itarget.exe did not start"; exit 1; }
echo "target pid $P"
"$B" detach >/dev/null 2>&1

# 1. the API self-test
OUT="$(timeout 120 "$B" __livetest "$P" 2>&1)"; RC=$?
printf '%s\n' "$OUT"
[ $RC -eq 0 ] && ok "__livetest: all checks passed" || fail "__livetest exit $RC"

# 2. the existing CLI verbs (unchanged behaviour) on the same target
ADD="itarget.exe+0x1580"                       # it_add (lea rax,[rcx+rdx]; ret)
"$B" attach itarget.exe | grep -q "Attached to PID $P" && ok "attach itarget.exe" || fail "attach"
BEFORE="$("$B" read "$ADD" 5 2>&1 | tail -1)"
case "$BEFORE" in "000000  48 8d 04 11 c3"*) ok "read it_add before: the file's bytes";; *) fail "read it_add before: '$BEFORE'";; esac
[ "$("$B" hook "$ADD")" = OK ] && ok "hook it_add" || fail "hook"
sleep 0.5
LOGS="$("$B" getlogs)"
echo "$LOGS" | grep -q 'RDX: 0x7 ' && ok "getlogs shows it_add(round, 7) hits" || fail "getlogs: $(echo "$LOGS" | head -5)"
"$B" status | grep -q 'sw hook auto  \[displaced\]' && ok "status lists the displaced hook" || fail "status"
"$B" call "$ADD" 0 | grep -q '^OK RET=0x' && ok "call it_add with a captured argument slot" || fail "call"
[ "$("$B" unhook "$ADD")" = OK ] && ok "unhook" || fail "unhook"
[ "$("$B" bp "$ADD")" = OK ] && ok "bp it_add" || fail "bp"
sleep 0.3
"$B" status | grep -q '^  agent: PAUSED' && ok "status: paused at the breakpoint" || fail "status (paused)"
[ "$("$B" resume)" = OK ] && ok "resume" || fail "resume"
[ "$("$B" bpclear "$ADD")" = OK ] && ok "bpclear" || fail "bpclear"
AFTER="$("$B" read "$ADD" 5 2>&1 | tail -1)"
[ "$BEFORE" = "$AFTER" ] && ok "it_add bytes unchanged after bpclear" || fail "it_add bytes: '$BEFORE' vs '$AFTER'"
"$B" detach | grep -q Detached && ok "detach" || fail "detach"
R1="$(pgrep -x itarget.exe)"; [ "$R1" = "$P" ] && ok "the target is still running" || fail "target gone"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
