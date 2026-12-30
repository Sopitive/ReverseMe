#!/usr/bin/env bash
# tests/ppc.sh [path/to/reverseme]
# Xbox 360 (PowerPC) support, docs/release/PPC.md.
#   1. decoder: every hand-encoded instruction word (tests/ppc/ppcenc.py, an independent encoder) prints the exact text;
#   2. a synthetic PowerPC PE built by script (no XEX, no game data): function discovery, disassembly, xrefs, strings,
#      jump table, vtable, import thunk, funclet-free .pdata, exact output;
#   3. the real image checks (decoder coverage, Capstone oracle, discovery against the linker map) run only when
#      ~/.cache/reverseme-ppc/pe/halo3_tag_play.pe (+ beta/halo3_tag_play.map) exist and skip cleanly otherwise;
#   4. x64 output unchanged: with REVERSEME_PPC_BASE=<binary built before this branch>, a few x64 verbs must match byte for byte.
# Everything is written under $WORK (default ~/.cache/reverseme-ppc/test), never into the repo, /tmp or a game folder.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="${1:-$ROOT/build/reverseme}"
WORK="${PPC_TEST_WORK:-$HOME/.cache/reverseme-ppc/test}"
mkdir -p "$WORK"
export REVERSEME_CACHE_DIR="$WORK/cache" REVERSEME_ANNOT_DIR="$WORK/annot" REVERSEME_ROOT="$WORK/root" REVERSEME_QUIET_NAMES=1
if [ -z "${REVERSEME_UNICORN:-}" ]; then   # libunicorn for `ppc semtest`: this checkout's venv, else the main checkout's
  for d in "$ROOT" "$HOME/repos/reverseme"; do
    f="$(ls "$d"/tools/.uvenv/lib/python3*/site-packages/unicorn/lib/libunicorn.so.2 2>/dev/null | head -1)"
    [ -n "$f" ] && { export REVERSEME_UNICORN="$f"; break; }
  done
fi
mkdir -p "$WORK/cache" "$WORK/annot" "$WORK/root/.reverseme"
PASS=0; FAIL=0
ok()   { PASS=$((PASS + 1)); }
bad()  { FAIL=$((FAIL + 1)); echo "FAIL  $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -${3:-12} | sed 's/^/        /'; }
eq()   { if [ "$2" == "$3" ]; then ok; else bad "$1" "want: $2
got:  $3"; fi; }
has()  { if printf '%s\n' "$3" | grep -qF -- "$2"; then ok; else bad "$1  (missing: $2)" "$3" 14; fi; }
hasre(){ if printf '%s\n' "$3" | grep -qE -- "$2"; then ok; else bad "$1  (missing /$2/)" "$3" 14; fi; }
gone() { if printf '%s\n' "$3" | grep -qF -- "$2"; then bad "$1  (unexpected: $2)" "$3" 14; else ok; fi; }

[ -x "$B" ] || { echo "no binary at $B"; exit 2; }

# ---- 1. decoder vectors ------------------------------------------------------------------------------------------
python3 -I "$ROOT/tests/ppc/ppcenc.py" vectors > "$WORK/vectors.tsv"
n=0; badv=""
while IFS=$'\t' read -r w exp; do
  n=$((n + 1))
  got="$("$B" ppc decode "$w" 2>&1 | sed -E 's/^0x[0-9A-F]+  [0-9A-F]+  //')"
  if [ "$got" == "$exp" ]; then PASS=$((PASS + 1)); else badv="$badv
$w: want [$exp] got [$got]"; FAIL=$((FAIL + 1)); fi
done < "$WORK/vectors.tsv"
[ -z "$badv" ] || echo "FAIL  decoder vectors:$badv"
echo "      decoder: $n hand-encoded words checked"
# raw mode keeps the encoded operands
eq "raw: li" "0x82000000  38600000  addi r3, r0, 0" "$("$B" ppc decode 38600000 --raw)"
eq "raw: blr" "0x82000000  4E800020  bclr 0x14, 4*cr0+lt, 0" "$("$B" ppc decode 4E800020 --raw)"
# an unknown word prints as data
eq "invalid word" "0x82000000  00000000  .long 0x00000000" "$("$B" ppc decode 00000000)"
# branch targets follow --addr
eq "bl target" "0x82530000  48000011  bl 0x82530010" "$("$B" ppc decode 48000011 --addr 0x82530000)"

# ---- 2. synthetic image ----------------------------------------------------------------------------------------
F="$WORK/fixture.pe"
python3 -I "$ROOT/tests/ppc/ppcenc.py" pe "$F"
info="$("$B" ppc info "$F" 2>&1)"
has "info: functions" "functions 10, thunks 1" "$info"
has "info: jump table" "jump tables 1" "$info"
has "info: pdata" ".pdata entries 2" "$info"
fl="$("$B" funcs "$F" 2>&1)"
has "funcs: leaf by bl target" "0x82003000  sub_82003000" "$fl"
has "funcs: pdata function" "0x82003010  sub_82003010" "$fl"
has "funcs: leaf found by gap sweep with its inline table" "0x82003060  sub_82003060                                     fixture.pe+0x3060  76 b" "$fl"
has "funcs: tail-call stub" "0x820030C0  sub_820030C0" "$fl"
has "funcs: import thunk is named by ordinal" "0x82003100  Ordinal_42" "$fl"
has "funcs: second pdata function" "0x82003120  sub_82003120" "$fl"
has "funcs: count" "10 function(s)" "$fl"
dis="$("$B" func "$F" 0x82003010 --asm 2>&1)"
has "asm: prologue" "0x82003010  7D8802A6  mflr r12" "$dis"
has "asm: stwu" "0x82003018  9421FFA0  stwu r1, -0x60(r1)" "$dis"
has "asm: lis+addi pair annotated with the string" '0x82003020  386B1000  addi r3, r11, 0x1000   ; 0x82001000 "hello"' "$dis"
has "asm: bl symbolised" "0x82003024  4BFFFFDD  bl sub_82003000" "$dis"
has "asm: epilogue blr" "0x82003034  4E800020  blr" "$dis"
sw="$("$B" func "$F" 0x82003060 --asm 2>&1)"
has "asm: switch detected" "bctr   ; switch, 3 cases, table 0x82003080" "$sw"
has "asm: table words are data" "0x82003080  8200308C  .long 0x8200308C   ; case -> loc_8200308C" "$sw"
has "asm: case labels" "loc_82003094:" "$sw"
has "asm: bounds check target" "bgt cr6, loc_820030A4" "$sw"
gone "asm: table not decoded as code" "lwz r16" "$sw"
eq "dis: exact range" "$(printf '0x82003000  38600000  li r3, 0\n0x82003004  4E800020  blr')" "$("$B" ppc dis "$F" 0x82003000 2 2>&1 | grep '^0x')"
cs="$("$B" callers "$F" sub_82003000 2>&1)"
has "callers: framed" "sub_82003010" "$cs"
has "callers: tail call" "sub_820030C0" "$cs"
has "callers: count" "2 function(s)" "$cs"
ce="$("$B" callees "$F" 0x82003120 2>&1)"
has "callees: thunk" "Ordinal_42" "$ce"
has "callees: framed" "sub_82003010" "$ce"
xr="$("$B" xref "$F" 0x82003000 2>&1)"
has "xref: direct call" "0x82003024  call  in sub_82003010" "$xr"
has "xref: tail" "0x820030C0  tail" "$xr"
has "xref: data pointer (vtable)" "0x82005000  data" "$xr"
fs="$("$B" findstr "$F" hello 2>&1)"
has "findstr: string" '0x82001000  "hello"' "$fs"
has "findstr: code reference" "<- 0x82003020  in  sub_82003010" "$fs"
fw="$("$B" findstr "$F" wide 2>&1)"
has "findstr: UTF-16BE string" '0x82001020  "wide!"' "$fw"
has "findstr: utf16be tag" "utf16be" "$fw"
st="$("$B" strings "$F" 2>&1)"
has "strings: ascii" 'ascii RVA 0x1000' "$st"
has "strings: wide" 'wide  RVA 0x1020' "$st"
vt="$("$B" vtable "$F" 0x82005000 2>&1)"
has "vtable: 3 slots" "3 slot(s)" "$vt"
has "vtable: slot 2" "2  +0x08  0x82003010" "$vt"
im="$("$B" imports "$F" 2>&1)"
has "imports: thunk ordinal" "lib #0 ordinal 42" "$im"
has "imports: call site" "1 call site(s)" "$im"
en="$("$B" entry "$F" 0x82003010 2>&1)"
has "entry: size" "size 40 b" "$en"
has "entry: frame" "stack 96 bytes, saves LR" "$en"
has "entry: found by" "Found by : pdata,data-pointer" "$en"
has "entry: prolog" "Prolog   : 3 instruction(s) per .pdata" "$en"
rs="$("$B" readstatic "$F" 0x82005000 12 2>&1)"
has "readstatic: big-endian bytes" "82 00 30 00 82 00 30 C0  82 00 30 10" "$rs"
has "readstatic: pointer decode" "0x82003010 sub_82003010" "$rs"
sc="$("$B" sections fixture.pe --dll "$F" 2>&1)"
has "sections: text" ".text" "$sc"
ct="$("$B" calltree "$F" 0x82003120 --depth 2 2>&1)"
has "calltree: root" "sub_82003120" "$ct"
has "calltree: child" "Ordinal_42" "$ct"
cp="$("$B" callpath "$F" 0x82003120 0x82003000 2>&1)"
has "callpath: two hops" "2 hop(s)" "$cp"

# decompiler (the dc pipeline with the PowerPC front end): exact text
dcf() { "$B" func fixture.pe "$1" --dll "$F" 2>&1 | grep -v '^\['; }
eq "dc: leaf returning a constant" "$(printf '__int64 sub_82003000(void)\n{\n  return 0;\n}')" "$(dcf 0x82003000)"
eq "dc: switch from the inline jump table" "$(printf '__int64 sub_82003060(int a1)\n{\n  switch ( a1 )\n  {\n    case 0:\n      return 0xA;\n    case 1:\n      return 0xB;\n    case 2:\n      return 0xC;\n    default:\n      return -1;\n  }\n}')" "$(dcf 0x82003060)"
eq "dc: compare + branch" "$(printf '__int64 sub_820031A0(int a1)\n{\n  if ( a1 == 0 )\n    return 2;\n  return 1;\n}')" "$(dcf 0x820031A0)"
eq "dc: bdnz loop" "$(printf '__int64 sub_820031D0(__int64 a1)\n{\n  __int64 v1;\n\n  v1 = 0;\n  do\n  {\n    v1 += 3;\n    --a1;\n  }\n  while ( a1 != 0 );\n  return v1;\n}')" "$(dcf 0x820031D0)"
eq "dc: rotate-mask idioms" "$(printf 'int sub_82003180(int a1, int a2)\n{\n  return (unsigned __int8)((char)a1 + (char)a2 << 2);\n}')" "$(dcf 0x82003180)"
eq "dc: tail call through the import thunk" "$(printf '__int64 sub_82003120(void)\n{\n  Ordinal_42();\n  return sub_82003010();\n}')" "$(dcf 0x82003120)"
has "dc: single-precision add" "(float)a1 + (float)a2" "$(dcf 0x82003200)"
dir="$("$B" func fixture.pe 0x82003180 --ir --dll "$F" 2>&1)"
has "dc: --ir prints PowerPC register names" "r3" "$dir"

# ---- 3. the real image (skipped when absent) ------------------------------------------------------------------------
PE="${PPC_REAL_PE:-$HOME/.cache/reverseme-ppc/pe/halo3_tag_play.pe}"
MAP="${PPC_REAL_MAP:-$HOME/.cache/reverseme-ppc/beta/halo3_tag_play.map}"
if [ -f "$PE" ]; then
  bench="$("$B" ppc bench "$PE" --map "$MAP" 2>&1)"
  hasre "real: no undecodable word inside a function" "0 undecodable inside functions, 0 undecodable outside" "$bench"
  hasre "real: every bl lands on a function start" "to no function" "$bench"
  if printf '%s\n' "$bench" | grep -q " 0 into the middle of a function, 0 to no function"; then ok; else bad "real: bl targets are function starts" "$bench"; fi
  if [ -f "$MAP" ]; then
    prec="$(printf '%s\n' "$bench" | sed -nE 's/^  discovered  : precision ([0-9.]+)%.*/\1/p')"
    rec="$(printf '%s\n' "$bench" | sed -nE 's/^  discovered  : precision [0-9.]+%  recall ([0-9.]+)%.*/\1/p')"
    awk -v p="$prec" 'BEGIN{exit !(p >= 99.0)}' && ok || bad "real: discovery precision >= 99.0 (got $prec)"
    awk -v r="$rec"  'BEGIN{exit !(r >= 99.5)}' && ok || bad "real: discovery recall >= 99.5 (got $rec)"
  fi
  orc="$("$B" ppc oracle "$PE" --fuzz 200000 2>&1)"
  if printf '%s\n' "$orc" | grep -q "has no PowerPC arch"; then
    echo "skip  real: Capstone cross-check (this build's Capstone has no PPC arch; see docs/PPC.md RM_CAPSTONE_DIR)"
  else
    hasre "real: Capstone decodes nothing we do not (image)" "image .text: .* only Capstone 0, .* name mismatches 0, operand mismatches 0" "$orc"
    hasre "real: oracle on random words" "random fuzz: 200000 words" "$orc"
  fi
  if command -v llvm-mc >/dev/null 2>&1; then
    rt="$(python3 -I "$ROOT/tools/ppc/roundtrip.py" "$B" "$PE" 30000 2>&1 | tail -3)"
    hasre "real: text round-trips through llvm-mc (30000 sampled words)" "roundtrip: [0-9]+ checked, 0 mismatched" "$rt"
  else echo "skip  llvm-mc round trip (llvm-mc not installed)"; fi
  # lifter vs Unicorn, per instruction (skipped without libunicorn; see docs/PPC_DECOMPILER.md)
  sem="$("$B" ppc semtest "$PE" 2>&1 | grep "^// ppc semtest")"
  case "$sem" in *"semtest: skipped ("*) echo "skip  ppc semtest (no libunicorn)";; *" 0 mismatch"*) ok;; *) bad "ppc semtest" "$("$B" ppc semtest "$PE" 2>&1 | head -20)";; esac
else
  echo "skip  real image checks (no $PE)"
fi

# ---- 4. x64 unchanged -----------------------------------------------------------------------------------------------
BASE="${REVERSEME_PPC_BASE:-}"
X64="${PPC_X64_PE:-$ROOT/../../repos/reverseme/bins/reach_tag_test.exe}"
[ -f "$X64" ] || X64="$HOME/repos/reverseme/bins/reach_tag_test.exe"
if [ -n "$BASE" ] && [ -x "$BASE" ] && [ -f "$X64" ]; then
  for v in "sections" "funcs --max 50" "strings --max 60" "readstatic 0x14000d3a0 64" "entry 0x14000d3a0" "func 0x14000d3a0"; do
    a="$("$BASE" $(echo $v | cut -d' ' -f1) reach_tag_test.exe $(echo $v | cut -s -d' ' -f2-) --dll "$X64" 2>&1 | grep -v '^\[ReverseMe\]')"
    b="$("$B"    $(echo $v | cut -d' ' -f1) reach_tag_test.exe $(echo $v | cut -s -d' ' -f2-) --dll "$X64" 2>&1 | grep -v '^\[ReverseMe\]')"
    if [ "$a" == "$b" ] && [ -n "$a" ]; then ok; else bad "x64 output changed: $v"; fi
  done
else
  echo "skip  x64 identity (set REVERSEME_PPC_BASE to a binary built before the ppc branch)"
fi

echo "ppc: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
