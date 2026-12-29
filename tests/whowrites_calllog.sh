#!/usr/bin/env bash
# tests/whowrites_calllog.sh [path/to/reverseme] -- the two non-stopping live verbs against a Wine target with a
# known answer (tests/live_target/rwcalls.c):
#   1. calllog --selftest: a thunk run natively (fake TEB behind gs; code r-x, counters + rings rw-)
#   2. whowrites on the exported g_slot: two writers, writer_a (0xA0000+i, ~1 kHz) and writer_b (0xB0B0), each with
#      its decoded store, its thread, its values; reader() never shows up as a writer; with --rw it does
#   3. calllog map / start / show / stop: the hot imports of "caller" with their arguments and caller, the "hanger"
#      thread flagged quiet with WaitForSingleObject as its last call, the IAT restored, the target still alive
# Needs wine + x86_64-w64-mingw32-gcc + gcc and perf_event_paranoid <= 2 (else SKIP). The target runs with
# LD_PRELOAD=ptracer_any.so so ptrace works under ptrace_scope=1. Only the test's own target is ever stopped.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$(cd "$(dirname "${1:-$ROOT/build/reverseme}")" && pwd)/$(basename "${1:-$ROOT/build/reverseme}")"
FAIL=0; PASS=0
fail() { printf 'FAIL  %s\n' "$1"; [ $# -gt 1 ] && printf '%s\n' "$2" | head -40 | sed 's/^/      /'; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; PASS=$((PASS + 1)); }
has()  { local what="$1" pat="$2" out="$3"; if printf '%s\n' "$out" | grep -qE -- "$pat"; then ok "$what"; else fail "$what" "$out"; fi; }
hasnt(){ local what="$1" pat="$2" out="$3"; if printf '%s\n' "$out" | grep -qE -- "$pat"; then fail "$what" "$out"; else ok "$what"; fi; }

out="$("$B" calllog --selftest 2>&1)"
has "calllog selftest" "ALL CALLLOG SELFTESTS PASSED" "$out"

LT="$ROOT/tests/live_target"
command -v wine >/dev/null && command -v x86_64-w64-mingw32-gcc >/dev/null && command -v gcc >/dev/null \
  || { echo "SKIP: needs wine, x86_64-w64-mingw32-gcc and gcc for the live part"; echo "$PASS passed, $FAIL failed"; [ $FAIL -eq 0 ]; exit; }
[ "$(cat /proc/sys/kernel/perf_event_paranoid 2>/dev/null || echo 3)" -le 2 ] \
  || { echo "SKIP: perf_event_paranoid > 2 (whowrites needs perf breakpoints)"; echo "$PASS passed, $FAIL failed"; [ $FAIL -eq 0 ]; exit; }
x86_64-w64-mingw32-gcc -O1 -o "$LT/rwcalls.exe" "$LT/rwcalls.c" || { fail "build rwcalls.exe"; exit 1; }
gcc -shared -fPIC -O1 -o "$LT/ptracer_any.so" "$LT/ptracer_any.c" || { fail "build ptracer_any.so"; exit 1; }

LOG="${RM_TEST_SCRATCH:-$HOME/.cache/reverseme-live-test}"; mkdir -p "$LOG"
( cd "$LT" && LD_PRELOAD="$LT/ptracer_any.so" WINEDEBUG=-all setsid wine ./rwcalls.exe > "$LOG/rwcalls.out" 2>&1 & )
for _ in $(seq 1 300); do grep -q ready "$LOG/rwcalls.out" 2>/dev/null && break; sleep 0.1; done
PID="$(pgrep -n -f 'rwcalls.exe$')"
[ -n "$PID" ] || { fail "rwcalls.exe did not start" "$(tail -5 "$LOG/rwcalls.out")"; exit 1; }
cleanup() { kill "$PID" 2>/dev/null; }
trap cleanup EXIT

# Wine names the Linux threads shortly after SetThreadDescription: wait for the names
for _ in $(seq 1 50); do grep -qx hanger /proc/"$PID"/task/*/comm 2>/dev/null && grep -qx caller /proc/"$PID"/task/*/comm 2>/dev/null && break; sleep 0.1; done

# ---- calllog first: the hanger thread blocks ~12 s after it starts, so start right away ----
out="$("$B" calllog "$PID" map --find WaitForSingleObject 2>/dev/null)"
has "map --find: the slot and its target" "KERNEL32.dll!WaitForSingleObject -> kernel32.dll!WaitForSingleObject" "$out"
out="$("$B" calllog "$PID" start 2>/dev/null)"; [ -n "${RM_TEST_VERBOSE:-}" ] && { for t in /proc/"$PID"/task/*; do printf "%s=%s(%s) " "${t##*/}" "$(cat $t/comm)" "$(cat $t/wchan)"; done; echo; }
has "start: imports logged, threads stopped briefly" "logging [0-9]+ imports of rwcalls.exe .* stopped [0-9.]+ ms" "$out"
out="$("$B" calllog "$PID" start 2>&1)"
has "start twice is refused" "already running" "$out"
out="$("$B" calllog "$PID" map 2>/dev/null)"
has "map: the image and its import count" "calllog map: rwcalls.exe at 0x[0-9A-F]+, [0-9]+ imports" "$out"
has "map: per-DLL coverage (KERNEL32 bound to our thunks while running)" "KERNEL32.dll +[0-9]+ +[0-9]+ calllog thunk" "$out"
out="$("$B" calllog "$PID" map --find Sleep 2>/dev/null)"
has "map while running: the slot points at our thunk" "KERNEL32.dll!Sleep -> calllog thunk -> kernel32.dll!Sleep" "$out"
sleep 1.5
out="$("$B" calllog "$PID" show --thread caller --last 8 2>/dev/null)"
has "show: SetEvent counted" "KERNEL32.dll!SetEvent +[0-9]{3,}" "$out"
has "show: caller thread named" "tid [0-9]+ caller" "$out"
has "show: Sleep(1) with its argument and caller" "KERNEL32.dll!Sleep\(0x1, .*<- rwcalls.exe!" "$out"
has "show: SetEvent(handle) from the caller" "KERNEL32.dll!SetEvent\(0x[0-9A-F]+, " "$out"
# wait until the hanger has blocked (12 s after it started), then it must be the quiet one
for _ in $(seq 1 40); do
    out="$("$B" calllog "$PID" show --thread hanger --last 3 2>/dev/null)"
    printf '%s\n' "$out" | grep -q 'hanger.*WaitForSingleObject.*\[quiet\]' && break; sleep 0.25
done
has "show: hanger is quiet, last call WaitForSingleObject(handle, INFINITE)" "hanger\).*WaitForSingleObject.*\[quiet\]" "$out"
has "show: hanger's last calls end with the wait" "WaitForSingleObject\(0x[0-9A-F]+, 0xFFFFFFFF" "$out"
has "show: hanger called Sleep(50) before it" "KERNEL32.dll!Sleep\(0x32, " "$out"
out="$("$B" calllog "$PID" show --json 2>/dev/null | head -3)"
has "show --json: one object per call" '^\{"wtid":[0-9]+,"tid":[0-9]+,"seq":' "$out"
out="$("$B" calllog "$PID" stop 2>/dev/null)"
has "stop: slots restored" "restored [0-9]+ IAT slots" "$out"
out="$("$B" calllog "$PID" map 2>/dev/null)"
has "after stop: KERNEL32 bound to kernel32 again" "KERNEL32.dll +[0-9]+ +[0-9]+ kernel32.dll" "$out"
out="$("$B" calllog "$PID" map --find Sleep 2>/dev/null)"
has "after stop: the slot is the original target again" "KERNEL32.dll!Sleep -> kernel32.dll!Sleep" "$out"
sleep 0.5
kill -0 "$PID" 2>/dev/null && ok "the target is alive after start/stop" || fail "the target died"

# ---- whowrites ----
out="$("$B" whowrites "$PID" 'rwcalls.exe!g_slot' 8 --dur 1.5 2>/dev/null)"
has "whowrites: writes counted" "whowrites 0x[0-9A-F]+ \(rwcalls.exe!g_slot\) len 8: [0-9]+ writes .* by 2 distinct writers" "$out"
has "whowrites: writer_a's store decoded" "rwcalls.exe!writer_a\+0x[0-9A-F]+ +mov qword ptr \[rip \+ 0x[0-9a-f]+\], r" "$out"
has "whowrites: writer_b's immediate store, value 0xB0B0" "wrote: 0xB0B0 x[0-9]+" "$out"
has "whowrites: writer_a's values are 0xA....." "wrote: 0xA[0-9A-F]{4}" "$out"
has "whowrites: writer_b on its thread" "threads: [0-9]+\(writer-b\)" "$out"
has "whowrites: stacks unwind to the thread start" "<- ntdll.dll!RtlUserThreadStart" "$out"
hasnt "whowrites: the reader is not a writer" "reader" "$out"
out="$("$B" whowrites "$PID" 'rwcalls.exe!g_slot' 8 --dur 1 --rw 2>/dev/null)"
has "whowrites --rw: the reader shows up" "rwcalls.exe!reader" "$out"
out="$("$B" whowrites "$PID" 'rwcalls.exe!g_slot' 8 --dur 0.5 --json 2>/dev/null | head -2)"
has "whowrites --json" '^\{"t":[0-9.]+,"tid":[0-9]+,"thread":".*","rip":"0x[0-9A-F]+","insn":"mov' "$out"
out="$("$B" whowrites "$PID" 0x7 8 2>&1)"
has "whowrites: a misaligned address is refused" "not aligned" "$out"
kill -0 "$PID" 2>/dev/null && ok "the target is alive after whowrites" || fail "the target died"

echo "$PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
