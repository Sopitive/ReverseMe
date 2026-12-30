#!/usr/bin/env bash
# tests/patch.sh [reverseme] -- `patch` / `patches` in a scratch annotation store: asm with NOP padding, bytes, nop,
# overlap refusal, apply (checksum recomputed, signature stripped, original untouched), undo. Needs reach_tag_test.exe.
set -u
R="${1:-build/reverseme}"; M=reach_tag_test.exe; ORIG=bins/reach_tag_test.exe
[ -f "$ORIG" ] || { echo "SKIP: $ORIG missing"; exit 0; }
T=build/test-patch; mkdir -p "$T"; export REVERSEME_ANNOT_DIR="$T/annot"; fail=0   # fixed dir: p.exe is overwritten each run
ok() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
"$R" patch $M undo --all >/dev/null 2>&1   # start clean (fixed store dir)
before="$(sha256sum "$ORIG" | cut -c1-64)"
out="$("$R" patch $M 0x140001000 asm "xor eax, eax" 2>/dev/null)"
ok "asm pads to the instruction boundary" '[[ "$out" == *"31 C0 90 90 90"* ]]'
"$R" patch $M 0x140001005 bytes CC >/dev/null 2>&1
ok "overlap is refused" '! "$R" patch $M 0x140001003 nop >/dev/null 2>&1'
n="$("$R" patches $M --json 2>/dev/null | python3 -c 'import json,sys;print(len(json.load(sys.stdin)["patches"]))')"
ok "two patches listed" '[ "$n" = 2 ]'
ok "apply refuses the analysed file" '! "$R" patch $M apply --out "$ORIG" >/dev/null 2>&1'
"$R" patch $M apply --out "$T/p.exe" --strip-signature --force >/dev/null 2>&1
tri="$("$R" triage "$T/p.exe" --json 2>/dev/null)"
ok "patched copy: checksum correct" '[[ "$(echo "$tri" | python3 -c "import json,sys;print(json.load(sys.stdin)[\"checksum_ok\"])")" == True ]]'
ok "patched copy: unsigned" '[[ "$(echo "$tri" | python3 -c "import json,sys;print(json.load(sys.stdin)[\"signature\"][\"present\"])")" == False ]]'
ok "patched bytes in the copy" '[ "$(xxd -s 0x400 -l 6 -p "$T/p.exe")" = "31c0909090cc" ]'
ok "original untouched" '[ "$(sha256sum "$ORIG" | cut -c1-64)" = "$before" ]'
"$R" patch $M undo --all >/dev/null 2>&1
n="$("$R" patches $M --json 2>/dev/null | python3 -c 'import json,sys;print(len(json.load(sys.stdin)["patches"]))')"
ok "undo --all" '[ "$n" = 0 ]'
exit $fail
