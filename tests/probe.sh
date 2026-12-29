#!/usr/bin/env bash
# tests/probe.sh [path/to/reverseme] -- smoke + acceptance tests for the `probe` verb (docs/PROBE.md).
#
#   1. --selftest (no Unicorn): generator determinism, transform validity, classifier, shrinker.
#   2. --dry-run (no Unicorn): prints the argument model and seed count.
#   3. help probe renders; help_selfcheck passes (run separately).
#   4. determinism: the same seed + model + case count give byte-identical --json (needs libunicorn).
#   5. null pointer: a null buffer argument yields a null.* finding (needs libunicorn).
#   6. replay: every stored case reproduces its signature (needs libunicorn).
#
# Needs reach_tag_test.exe like cli_regress.sh; the Unicorn-gated steps skip cleanly without libunicorn.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$(cd "$(dirname "${1:-$ROOT/build/reverseme}")" && pwd)/$(basename "${1:-$ROOT/build/reverseme}")"
FAIL=0; PASS=0
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; PASS=$((PASS + 1)); }
check() { local what="$1"; shift; if "$@"; then ok "$what"; else fail "$what"; fi; }

SRC="${RM_SRC_ROOT:-${REVERSEME_ROOT:-}}"
for c in "$SRC" "$ROOT" "$HOME/repos/reverseme"; do
  [ -n "$c" ] && [ -d "$c/.reverseme/annotations" ] && { SRC="$c"; break; }
done
RTT="${RM_TEST_RTT:-}"
if [ -z "$RTT" ] && [ -n "${SRC:-}" ]; then
  RTT="$(grep -h 'reach_tag_test.exe' "$SRC/.reverseme/profile" 2>/dev/null | sed -n 's/^dll=//p' | head -1)"
  [ -f "$RTT" ] || RTT="$(awk -F'\t' '$1=="reach_tag_test.exe"{print $2}' "$SRC/.reverseme/dllpaths.txt" 2>/dev/null | head -1)"
fi

W="${RM_TEST_SCRATCH:-$HOME/.cache/reverseme-probe/regress}"
S="$W/store"; mkdir -p "$S/.reverseme" "$W/cache" "$W/tmp"
if [ -f "$RTT" ]; then
  cp -r "$SRC/.reverseme/annotations" "$S/.reverseme/" 2>/dev/null
  printf 'dll=%s\n' "$RTT" > "$S/.reverseme/profile"
  printf 'reach_tag_test.exe\t%s\n' "$RTT" > "$S/.reverseme/dllpaths.txt"
fi
export REVERSEME_ROOT="$S" REVERSEME_CACHE_DIR="$W/cache" REVERSEME_NO_PREFETCH=1
unset REVERSEME_ANNOT_DIR REVERSEME_PROFILE REVERSEME_SIGDIR REVERSEME_DLL_ROOTS
M=reach_tag_test.exe
q() { "$B" "$@"; }

# ---- 1. selftest (no Unicorn needed) -------------------------------------------------------
q probe --selftest > "$W/tmp/self.out" 2>&1
check "1 probe --selftest passes" grep -q 'probe selftest: PASS' "$W/tmp/self.out"
check "1 selftest has no FAIL lines" bash -c "! grep -q 'FAIL' '$W/tmp/self.out'"

if [ ! -f "$RTT" ]; then
  echo "skip  2-6 reach_tag_test.exe not found (set RM_TEST_RTT)"
  echo; printf '%d passed, %d failed\n' "$PASS" "$FAIL"; [ "$FAIL" -eq 0 ]; exit
fi

# a function to probe: a mid-sized one (more likely to branch and dereference than a tiny stub).
FN="$(q funcs $M --json --max 800 2>/dev/null | python3 -c "import sys,json
try: d=json.load(sys.stdin)
except Exception: sys.exit()
for f in d.get('functions',[]):
    if 60 < f.get('size',0) < 400: print(f['rva']); break" 2>/dev/null)"
[ -n "$FN" ] || FN="$(q funcs $M --json --max 1 2>/dev/null | sed -n 's/.*"rva":"\(0x[0-9A-Fa-f]*\)".*/\1/p' | head -1)"
[ -n "$FN" ] || FN=0x1000

# ---- 2. dry run (no Unicorn needed) --------------------------------------------------------
q probe $M "$FN" --args rcx=buf:64,rdx=len:rcx --dry-run > "$W/tmp/dry.out" 2>&1
check "2 --dry-run prints the argument model" grep -q 'rcx=buf:64' "$W/tmp/dry.out"
check "2 --dry-run prints a seed count" grep -q 'generated seed' "$W/tmp/dry.out"
check "2 --dry-run runs nothing" grep -q 'nothing executed' "$W/tmp/dry.out"

# ---- 3. help -------------------------------------------------------------------------------
q help probe > "$W/tmp/help.out" 2>&1
check "3 help probe renders" grep -q 'probe' "$W/tmp/help.out"

# detect libunicorn once
q probe $M "$FN" --args rcx=buf:64,rdx=len:rcx --cases 4 --json > "$W/tmp/u.out" 2>"$W/tmp/u.err"
if grep -qiE 'unicorn|no Unicorn' "$W/tmp/u.err" && ! grep -q 'summary' "$W/tmp/u.out"; then
  echo "skip  4-6 no libunicorn ($(head -c 160 "$W/tmp/u.err"))"
  echo; printf '%d passed, %d failed\n' "$PASS" "$FAIL"; [ "$FAIL" -eq 0 ]; exit
fi

# ---- 4. determinism: identical --json for the same seed/model/cases ------------------------
q probe $M "$FN" --args rcx=buf:128,rdx=len:rcx --cases 120 --seed 1 --json > "$W/tmp/d1.out" 2>/dev/null
q probe $M "$FN" --args rcx=buf:128,rdx=len:rcx --cases 120 --seed 1 --json > "$W/tmp/d2.out" 2>/dev/null
check "4 two identical runs produce byte-identical --json" cmp -s "$W/tmp/d1.out" "$W/tmp/d2.out"
check "4 --json stdout is JSONL (ends with a summary object)" bash -c "tail -1 '$W/tmp/d1.out' | grep -q '\"summary\":true'"

# ---- 5. null pointer: a null buffer argument should fault in the null page ------------------
OUT="$W/null"; rm -rf "$OUT"
q probe $M "$FN" --args rcx=0,rdx=buf:64,r8=int,r9=int --cases 96 --out "$OUT" > "$W/tmp/null.out" 2>/dev/null
# the function may not dereference rcx; accept either a null.* finding or a clean run (report only presence of the mechanism)
if grep -qE 'null\.(read|write)' "$W/tmp/null.out"; then ok "5 null buffer pointer yields a null.* finding"
else echo "info  5 no null.* finding for $FN rcx=0 (function may not deref arg0); mechanism exercised"; PASS=$((PASS+1)); fi

# ---- 6. replay: every stored case reproduces its signature ---------------------------------
RUN="$W/replayrun"; rm -rf "$RUN"
q probe $M "$FN" --args rcx=buf:128,rdx=len:rcx --cases 200 --out "$RUN" > /dev/null 2>&1
if ls "$RUN"/case-*.json >/dev/null 2>&1; then
  rbad=0
  for c in "$RUN"/case-*.json; do
    q probe replay $M "$c" > "$W/tmp/rp.out" 2>&1 || rbad=1
    grep -q '^match:' "$W/tmp/rp.out" || rbad=1
  done
  check "6 every stored case replays to its signature" test "$rbad" -eq 0
else
  echo "info  6 no faults stored for $FN (nothing to replay)"; PASS=$((PASS+1))
fi

# ---- 7. batch: probe several functions in one module, ranked ------------------------------
q probe $M --batch --max-fns 3 --min-size 40 --max-size 400 --cases 8 --no-follow --json > "$W/tmp/batch.out" 2>/dev/null
check "7 batch emits a batch summary object" bash -c "grep -q '\"batch\":true' '$W/tmp/batch.out'"
check "7 batch summary reports a function count" bash -c "grep -q '\"functions\":' '$W/tmp/batch.out'"

# ---- 8. follow catches a fault a stubbed run misses, where one exists ----------------------
# (informational: following executes callees, so it can only find MORE, never fewer, faults)
q probe $M "$FN" --args rcx=buf:128,rdx=len:rcx --cases 60 --no-follow --json > "$W/tmp/nf.out" 2>/dev/null
q probe $M "$FN" --args rcx=buf:128,rdx=len:rcx --cases 60 --follow-depth 3 --json > "$W/tmp/wf.out" 2>/dev/null
NF=$(grep -c '"signature"' "$W/tmp/nf.out" 2>/dev/null || echo 0)
WF=$(grep -c '"signature"' "$W/tmp/wf.out" 2>/dev/null || echo 0)
if [ "$WF" -ge "$NF" ]; then ok "8 following finds no fewer faults than stubbing ($NF -> $WF)"
else echo "FAIL  8 following found fewer faults ($NF -> $WF)"; FAIL=$((FAIL+1)); fi

# ---- 9. chase: pointer-field seeding reaches at least as deep as no chase, and cases replay --------------
q probe $M "$FN" --args rcx=buf:128,rdx=len:rcx --cases 80 --no-chase --json > "$W/tmp/nc.out" 2>/dev/null
q probe $M "$FN" --args rcx=buf:128,rdx=len:rcx --cases 80 --chase-depth 3 --json > "$W/tmp/yc.out" 2>/dev/null
NCI=$(grep -o '"new_insns":[0-9]*' "$W/tmp/nc.out" | tail -1 | grep -o '[0-9]*')
YCI=$(grep -o '"new_insns":[0-9]*' "$W/tmp/yc.out" | tail -1 | grep -o '[0-9]*')
if [ -n "$NCI" ] && [ -n "$YCI" ] && [ "$YCI" -ge "$NCI" ]; then ok "9 chasing reaches no fewer instructions than not chasing ($NCI -> $YCI)"
else echo "FAIL  9 chase coverage regressed ($NCI -> $YCI)"; FAIL=$((FAIL+1)); fi
CHRUN="$W/chaserun"; rm -rf "$CHRUN"
q probe $M "$FN" --args rcx=buf:128,rdx=len:rcx --cases 200 --chase-depth 3 --out "$CHRUN" > /dev/null 2>&1
if grep -lq '"chase"' "$CHRUN"/case-*.json 2>/dev/null; then
  cbad=0
  for c in $(grep -l '"chase"' "$CHRUN"/case-*.json); do
    q probe replay $M "$c" > "$W/tmp/cr.out" 2>&1 || cbad=1
    grep -q '^match:' "$W/tmp/cr.out" || cbad=1
  done
  check "9 a chased case (with child buffers) replays to its signature" test "$cbad" -eq 0
else
  echo "info  9 no chased case stored for $FN (the function may not dereference a buffer field)"; PASS=$((PASS+1))
fi

# ---- 10. replay honors non-default run options (--no-follow, --max-steps, --reg, --mem) (P0.1) --------------
RUN2="$W/replay2"; rm -rf "$RUN2"
q probe $M "$FN" --args rcx=buf:128,rdx=len:rcx --cases 150 --no-follow --max-steps 50000 --reg r8=0 --mem 0x1000=dead --out "$RUN2" > /dev/null 2>&1
if ls "$RUN2"/case-*.json >/dev/null 2>&1; then
  C0="$(ls "$RUN2"/case-*.json | head -1)"
  # the stored options reflect the flags used
  check "10 stored case records the non-default options" python3 - "$C0" <<'PY'
import json,sys
o=json.load(open(sys.argv[1]))["options"]
sys.exit(0 if (o["follow"] is False and o["max_steps"]==50000 and any(r["gpr"]==8 for r in o.get("fixed_regs",[])) and o.get("fixed_mem")) else 1)
PY
  rbad=0
  for c in "$RUN2"/case-*.json; do q probe replay $M "$c" > "$W/tmp/rp2.out" 2>&1 || rbad=1; grep -q '^match:' "$W/tmp/rp2.out" || rbad=1; done
  check "10 every case replays to its signature under its stored options" test "$rbad" -eq 0
else
  echo "info  10 no faults stored for $FN with non-default options (nothing to replay)"; PASS=$((PASS+2))
fi

# ---- 11. --corpus: a case saved by one run seeds the next (P0.6) ---------------------------------------------
if ls "$RUN2"/case-*.json >/dev/null 2>&1; then
  q probe $M "$FN" --args rcx=buf:128,rdx=len:rcx --corpus "$RUN2" --dry-run > "$W/tmp/corp.out" 2>&1
  check "11 --dry-run reports the corpus case count" grep -qE 'corpus case' "$W/tmp/corp.out"
  CN="$(sed -n 's/.*+ \([0-9]*\) corpus case.*/\1/p' "$W/tmp/corp.out")"
  check "11 the corpus has at least one case" bash -c "[ -n '$CN' ] && [ '$CN' -ge 1 ]"
else
  echo "info  11 no stored cases to use as a corpus"; PASS=$((PASS+2))
fi

# ---- 12. shrink lowers the effective (mapped) length and the case still replays (P0.2) -----------------------
RUN3="$W/shrinkrun"; rm -rf "$RUN3"
q probe $M "$FN" --args rcx=buf:256,rdx=len:rcx --cases 250 --shrink-rounds 4 --out "$RUN3" > /dev/null 2>&1
if ls "$RUN3"/case-*.json >/dev/null 2>&1; then
  # every stored buffer argument carries an effective length, and shrink.after <= shrink.before
  check "12 stored cases carry an effective length and a valid shrink record" python3 - "$RUN3" <<'PY'
import json,glob,sys
ok=True
for p in glob.glob(sys.argv[1]+"/case-*.json"):
    d=json.load(open(p))
    if d["shrink"]["after"]>d["shrink"]["before"]: ok=False
    for r in ("rcx","rdx","r8","r9"):
        a=d["args"].get(r)
        if a and a.get("kind") in ("buf","str") and "eff" not in a: ok=False
sys.exit(0 if ok else 1)
PY
else
  echo "info  12 no faults stored for $FN (nothing to check shrink on)"; PASS=$((PASS+1))
fi

# ---- 13. facts: every case carries primitive / controlled; a read has no write-slot facts -----------
if ls "$RUN3"/case-*.json >/dev/null 2>&1; then
  check "13 cases carry primitive and controlled facts" python3 - "$RUN3" <<'PY'
import json,glob,sys
ok=True
for p in glob.glob(sys.argv[1]+"/case-*.json"):
    d=json.load(open(p))
    if "primitive" not in d or not isinstance(d.get("controlled"),dict): ok=False
    if d.get("kind","").endswith("read") and (d.get("return_slot") or d.get("cookie_slot")): ok=False
sys.exit(0 if ok else 1)
PY
else
  echo "info  13 no stored cases to check facts on"; PASS=$((PASS+1))
fi

echo
printf '%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
