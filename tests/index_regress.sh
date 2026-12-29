#!/usr/bin/env bash
# index_regress.sh -- regression checks for the BENCHMARK R2/R3/R4 fixes (index + query layer).
#
#   tests/index_regress.sh [reverseme-binary] [module]
#
# 1. R2: `digest --where calls:<name>` for names that START WITH a-f resolves the NAME
#    (the header echoes `name -> +0xRVA`, equal to `names resolve`), never a hex prefix.
# 2. R3: for a few offsets, the functions `fieldwrite X` lists (frame locals excluded)
#    are a subset of `digest --where writes:X`.
# 3. R4: every RIP site `xrefdata` prints starts an instruction of its function's
#    linear decode (checked with `func --raw` of the containing function).
# Uses a SCRATCH annotation store if REVERSEME_ANNOT_DIR is unset (never the real one).
set -u
RM="${1:-$(dirname "$0")/../build/reverseme}"
MOD="${2:-reach_tag_test.exe}"
export REVERSEME_QUIET_NAMES=1
fail=0

echo "== R2: names starting with a-f =="
names=$("$RM" names "$MOD" list --no-guesses --max 4000 2>/dev/null | awk '{print $3}' | grep -E '^[a-f][a-z_]+$' | head -8)
for n in $names; do
  want=$("$RM" names "$MOD" resolve "$n" 2>/dev/null | grep -oE '\+0x[0-9A-F]+' | head -1)
  got=$("$RM" digest "$MOD" --where "calls:$n" --list 2>/dev/null | grep -oE "calls $n -> \+0x[0-9A-F]+" | grep -oE '\+0x[0-9A-F]+')
  if [ "$want" = "$got" ] && [ -n "$got" ]; then echo "  ok   $n -> $got"; else echo "  FAIL $n: resolve=$want digest=$got"; fail=1; fi
done

echo "== R3: writes:X contains fieldwrite X =="
for off in 0x1CC 0x2D0 0x1A4 0x300; do
  fw=$("$RM" fieldwrite "$MOD" $off --json 2>/dev/null | python3 -c '
import json,sys; d=json.load(sys.stdin)
print("\n".join(sorted({s["in_rva"].upper().replace("0X","") for s in d["sites"] if s.get("in_rva") and s["in_how"]!="nearest" and not s.get("frame_local")})))')
  dg=$("$RM" digest "$MOD" --where "writes:$off" --list 2>/dev/null | grep -oE '\+0x[0-9A-F]+ ' | sed 's/+0x//;s/ //' | sort -u)
  miss=$(comm -23 <(echo "$fw" | sort -u) <(echo "$dg") | grep -c . || true)
  echo "  $off fieldwrite_fns=$(echo "$fw" | grep -c .) digest=$(echo "$dg" | grep -c .) missing=$miss"
  # a miss can be a fieldwrite desync decode (garbage `add byte ptr [..]`): list them, fail only on mov/movss
  for f in $(comm -23 <(echo "$fw" | sort -u) <(echo "$dg")); do
    if "$RM" fieldwrite "$MOD" $off --in 0x$f 2>/dev/null | grep -qE '\bmov'; then echo "    FAIL +0x$f"; fail=1; fi
  done
done

echo "== R4: xref sites on instruction starts =="
for g in 0x161D228 0x402B60C 0x1E372A0; do
  while read -r site _ _ _ entry; do
    entry=${entry%)}
    off=$(printf '0x%04X' $(( site - entry )))
    if "$RM" func "$MOD" "$entry" --raw 2>/dev/null | grep -qiE "^\s+\+${off}\s"; then echo "  ok   $site"; else echo "  FAIL $site (+$off not an insn start)"; fail=1; fi
  done < <("$RM" xrefdata "$MOD" $g 2>/dev/null | grep -oE '^  0x[0-9A-F]+  in  [^ ]+ \(entry: 0x[0-9A-F]+\)')
done
exit $fail
