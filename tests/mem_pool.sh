#!/usr/bin/env bash
# tests/mem_pool.sh -- the memory limit's worker pool (src/mem): all work is done exactly once with room, without room, and in a small box of memory.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT; BAD=0
"${CXX:-g++}" -std=c++20 -O1 -pthread -I"$ROOT/src" "$ROOT/tests/mem_pool.cpp" -o "$W/t" || { echo "FAIL  does not compile"; exit 1; }
say() { if [ "$1" = 0 ]; then echo "ok    $2: $(cat "$W/o")"; else echo "FAIL  $2: $(cat "$W/o")"; BAD=1; fi; }
REVERSEME_KEEP_FREE=0 "$W/t" 2000 8 1 8 1 > "$W/o" 2>/dev/null; r=$?; grep -q ' 8 workers started' "$W/o" || r=1; say $r "limit off, all workers"
# more to keep free than any computer has: one worker does it all
REVERSEME_KEEP_FREE=100000000 "$W/t" 300 8 1 8 1 > "$W/o" 2> "$W/e"; r=$?; grep -q ' 1 workers started' "$W/o" && grep -q '^\[memory\]' "$W/e" || r=1; say $r "no room, one worker and a message"
# the real thing, where a box of memory can be made. It holds all the workers could ever take (12 x 200 MB of 3.5 GB), so nothing is killed when the
# limit fails; what counts is how much they took: with 2.5 GB to keep free they must stay near 1 GB, and without the limit go far beyond.
box() { systemd-run --user --scope --quiet -p MemoryMax=3500M -p MemorySwapMax=0 "$@"; }
used() { box env REVERSEME_KEEP_FREE="$1" timeout 60 bash -c '"$0" '"$2"' 2>/dev/null; r=$?; echo "peak $(($(cat "/sys/fs/cgroup$(sed -n s/^0:://p /proc/self/cgroup)/memory.peak") >> 20)) MB"; exit $r' "$W/t" > "$W/o"; }
if box true 2>/dev/null; then
  used 2500 "600 12 5 200 15"; r=$?; p=$(sed -n 's/^peak \([0-9]*\) MB/\1/p' "$W/o"); [ "${p:-9999}" -lt 1500 ] || r=1; say $r "room for 1 GB, 12 workers that want 2.4"
  used 0 "600 12 5 200 15"; r=$?; p=$(sed -n 's/^peak \([0-9]*\) MB/\1/p' "$W/o"); [ "${p:-0}" -gt 1800 ] || r=1; say $r "the same without the limit takes more"
  used 2500 "24 12 5 200 15 inside"; r=$?; p=$(sed -n 's/^peak \([0-9]*\) MB/\1/p' "$W/o"); [ "${p:-9999}" -lt 1500 ] || r=1; say $r "the same, growing in the middle of a piece"
  used 0 "24 12 5 200 15 inside"; r=$?; p=$(sed -n 's/^peak \([0-9]*\) MB/\1/p' "$W/o"); [ "${p:-0}" -gt 1800 ] || r=1; say $r "and without the limit"
else echo "skip  no box of memory can be made here"; fi
exit $BAD
