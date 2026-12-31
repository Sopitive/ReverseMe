#!/usr/bin/env bash
# A jump table without a bound check and with zero entries inside: the cases after the gap must not be lost.
#   tests/switch_gap.sh [reverseme]      needs clang, lld-link
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
rm_bin=$(realpath "${1:-$root/build/reverseme}")
work=$(mktemp -d "${TMPDIR:-/tmp}/rmswitchgap.XXXXXX")
trap 'rm -rf "$work"' EXIT
cd "$work"
cat > t.s <<'S'
  .intel_syntax noprefix
  .text
  .globl gap, tail
# void gap(int v, int *out): 10..12, nothing for 13..15 (`default: __assume(0)`), 16..17
  .p2align 4
gap:
  lea r11, [rip+__ImageBase]
  lea eax, [rcx-10]
  mov eax, dword ptr [r11+rax*4+gaptab@IMGREL]
  add rax, r11
  jmp rax
g0: mov dword ptr [rdx], 101
  ret
g1: mov dword ptr [rdx], 202
  ret
g2: mov dword ptr [rdx], 303
  ret
g3: mov dword ptr [rdx], 404
  ret
g4: mov dword ptr [rdx], 505
  ret
  .p2align 2
gaptab:
  .long g0@IMGREL, g1@IMGREL, g2@IMGREL, 0, 0, 0, g3@IMGREL, g4@IMGREL
  .long 0x57565540
# void tail(int v, int *out): zeros after the last case are not cases
  .p2align 4
tail:
  lea r11, [rip+__ImageBase]
  mov eax, ecx
  mov eax, dword ptr [r11+rax*4+tailtab@IMGREL]
  add rax, r11
  jmp rax
t0: mov dword ptr [rdx], 11
  ret
t1: mov dword ptr [rdx], 22
  ret
t2: mov dword ptr [rdx], 33
  ret
  .p2align 2
tailtab:
  .long t0@IMGREL, t1@IMGREL, t2@IMGREL, 0, 0, 0, 0x57565540
S
clang --target=x86_64-pc-windows-msvc -c t.s -o t.obj
lld-link /nologo /dll /noentry /nodefaultlib /export:gap /export:tail /out:t.dll t.obj
mkdir -p .reverseme/annotations
printf 't.dll\t%s\n' "$work/t.dll" > .reverseme/dllpaths.txt
export REVERSEME_ROOT="$work" REVERSEME_ANNOT_DIR="$work/.reverseme/annotations" REVERSEME_QUIET_NAMES=1
"$rm_bin" decompile-all t.dll --out tree > dc.log 2>&1
fail=0
body() { local rva; rva=$(llvm-readobj --coff-exports t.dll | awk -v n="$1" '$1 == "Name:" { f = $2 == n } f && $1 == "RVA:" { print $2 }'); cat "tree/fn/$(printf '%08X' "$rva").c"; }
check() {   # name, function, the case labels expected, in order, counted from the first (`switch (v)` or `switch (v - 10)`)
  local b got; b=$(body "$2"); got=$({ grep -oE 'case [0-9A-Fa-fx]+' <<< "$b" || true; } | awk '{ print $2 }' | while read -r v; do echo $((v)); done | sort -n | awk 'NR == 1 { f = $1 } { printf "%d ", $1 - f }')
  if [ "$got" = "$3 " ]; then echo "ok    $1"; else echo "FAIL  $1 (cases: $got)"; sed 's/^/      /' <<< "$b"; fail=$((fail + 1)); fi
}
check "cases after a gap are kept, the gap is none" gap "0 1 2 6 7"
check "zeros after the last case end the table"     tail "0 1 2"
for v in 404 505; do
  if body gap | grep -qiE "$v|$(printf '0x%X' "$v")"; then echo "ok    the code behind case value $v is there"; else echo "FAIL  the code for $v is missing"; fail=$((fail + 1)); fi
done
[ "$fail" = 0 ] && echo "ALL PASS" || echo "$fail FAILED"
exit "$fail"
