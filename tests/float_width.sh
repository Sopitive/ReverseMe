#!/usr/bin/env bash
# Floats in xmm registers: a parameter nothing uses as a double is a float (C converts a float handed to a double), and a result
# the callers take from xmm0 exists even when it looks like a copy.
#   tests/float_width.sh [reverseme]      needs clang, lld-link
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
rm_bin=$(realpath "${1:-$root/build/reverseme}")
work=$(mktemp -d "${TMPDIR:-/tmp}/rmfloatwidth.XXXXXX")
trap 'rm -rf "$work"' EXIT
cd "$work"
cat > t.s <<'S'
  .intel_syntax noprefix
  .text
  .globl half, choose, pass, real, wide, usehome, four, fourstub, usefour, virt, usetick
# float half(float x)
  .p2align 4
half:
  mulss xmm0, dword ptr [rip+k]
  ret
# float choose(int c, float x): x or a constant, only moved: nothing here says how wide it is
  .p2align 4
choose:
  movaps xmm0, xmm1
  test ecx, ecx
  je 1f
  xorps xmm0, xmm0
1: ret
# float pass(float x): hands a call's result on (`movaps xmm1, xmm0`)
  .p2align 4
pass:
.seh_proc pass
  sub rsp, 40
  .seh_stackalloc 40
  .seh_endprologue
  call half
  movaps xmm1, xmm0
  mov ecx, 1
  call choose
  addss xmm0, dword ptr [rip+k]
  add rsp, 40
  ret
.seh_endproc
# double real(int c, double x): the same shape, but the value is added as a double
  .p2align 4
real:
  movaps xmm0, xmm1
  test ecx, ecx
  je 1f
  addsd xmm0, xmm1
1: ret
# void wide(double *p, double x): stored as eight bytes
  .p2align 4
wide:
  movsd qword ptr [rcx], xmm1
  ret
# int bump(float *p): its result is ignored
  .p2align 4
bump:
  mov dword ptr [rcx], 0x40000000
  mov eax, dword ptr [rcx]
  add eax, eax
  ret
# float home(float x, int c): the parameter's home slot is the result, changed through its address on one path
  .p2align 4
home:
.seh_proc home
  mov rax, rsp
  movss dword ptr [rax+8], xmm0
  sub rsp, 40
  .seh_stackalloc 40
  .seh_endprologue
  test edx, edx
  je 1f
  lea rcx, [rsp+48]
  call bump
1: movss xmm0, dword ptr [rsp+48]
  add rsp, 40
  ret
.seh_endproc
  .p2align 4
usehome:
.seh_proc usehome
  push rbx
  .seh_pushreg rbx
  sub rsp, 32
  .seh_stackalloc 32
  .seh_endprologue
  mov rbx, rcx
  movss xmm0, dword ptr [rcx]
  mov edx, 1
  call home
  movss dword ptr [rbx], xmm0
  add rsp, 32
  pop rbx
  ret
.seh_endproc
# __m128 four(__m128 x): the result is also stored; the stub only jumps to it
  .p2align 4
four:
  addps xmm0, xmm0
  movaps xmmword ptr [rip+last], xmm0
  ret
  .p2align 4
fourstub:
  jmp four
  .p2align 4
usefour:
.seh_proc usefour
  push rbx
  .seh_pushreg rbx
  sub rsp, 32
  .seh_stackalloc 32
  .seh_endprologue
  mov rbx, rcx
  movups xmm0, xmmword ptr [rcx]
  call fourstub
  movups xmmword ptr [rbx], xmm0
  add rsp, 32
  pop rbx
  ret
.seh_endproc
# bool virt(obj *o, float *out): a virtual call's float result, then `mov al, bl` over what the call left in rax
  .p2align 4
virt:
.seh_proc virt
  push rbx
  .seh_pushreg rbx
  push rdi
  .seh_pushreg rdi
  sub rsp, 40
  .seh_stackalloc 40
  .seh_endprologue
  mov rdi, rdx
  mov bl, 1
  mov rax, qword ptr [rcx]
  call qword ptr [rax+360]
  mulss xmm0, dword ptr [rip+k]
  movss dword ptr [rdi], xmm0
  mov al, bl
  add rsp, 40
  pop rdi
  pop rbx
  ret
.seh_endproc
# void tick(void): the helper it calls on one path leaves its own float in xmm0; the other path never touches xmm0
  .p2align 4
helper:
  mov rax, rsp
  movss xmm0, dword ptr [rip+k]
  addss xmm0, dword ptr [rip+last]
  movss dword ptr [rip+last], xmm0
  ret
  .p2align 4
tick:
.seh_proc tick
  sub rsp, 40
  .seh_stackalloc 40
  .seh_endprologue
  cmp dword ptr [rip+last+4], 0
  je 1f
  call helper
1: add rsp, 40
  ret
.seh_endproc
  .p2align 4
usetick:
.seh_proc usetick
  sub rsp, 40
  .seh_stackalloc 40
  .seh_endprologue
  call tick
  mov eax, 1
  add rsp, 40
  ret
.seh_endproc
  .data
  .p2align 4
last: .zero 16
k: .float 0.5
S
clang --target=x86_64-pc-windows-msvc -c t.s -o t.obj
lld-link /nologo /dll /noentry /nodefaultlib /export:pass /export:choose /export:real /export:wide /export:usehome /export:four /export:fourstub /export:usefour /export:virt /export:usetick /out:t.dll t.obj
mkdir -p .reverseme/annotations
printf 't.dll\t%s\n' "$work/t.dll" > .reverseme/dllpaths.txt
export REVERSEME_ROOT="$work" REVERSEME_ANNOT_DIR="$work/.reverseme/annotations" REVERSEME_QUIET_NAMES=1
"$rm_bin" decompile-all t.dll --out tree > dc.log 2>&1
"$rm_bin" emit t.dll --out tree --target msvc --bytes none > emit.log 2>&1
fail=0
body() { local rva; if [ "$1" = home ]; then cat "tree/fn/$(body usehome | grep -oE 'sub_[0-9A-F]+\(' | tail -1 | sed -E 's/sub_18(.*)\(/0\1/').c"; return; fi;   # (home is not exported: an export's callers are unknown)
  rva=$(llvm-readobj --coff-exports t.dll | awk -v n="$1" '$1 == "Name:" { f = $2 == n } f && $1 == "RVA:" { print $2 }'); cat "tree/fn/$(printf '%08X' "$rva").c"; }
check() {   # name, function, what its C must match
  if body "$2" | grep -E -- "$3" > /dev/null; then echo "ok    $1"; else echo "FAIL  $1"; body "$2" | sed 's/^/      /'; fail=$((fail + 1)); fi
}
check "a parameter only moved is a float"               choose   '^float .*\(int a1, float a2\)'
check "a value added as a double is added as one"       real     '^double .*\(int a1, (double|__m128) a2\)'
check "a value stored as eight bytes stays a double"    wide     ', double a2\)'
if body real | grep -E '_mm_cvtss_f32|float' > /dev/null; then echo "FAIL  a double read as a float"; fail=$((fail + 1)); fi
check "a result read from the home slot is returned"    home     '^float '
check "... and its caller stores it"                    usehome  '= sub_[0-9A-F]+\('
check "a stored vector result is still returned"        four     '^__m128 '
check "... also through a jump to it"                   fourstub '^__m128 '
check "... and its caller stores all of it"             usefour  '^ +__m128 v1;|_mm_storeu_ps\(.*, sub_[0-9A-F]+\('
check "a virtual call's float result is kept"           virt     '\(float \(__fastcall'
check "xmm0 left alone on one path is no float result"  usetick  '^ +sub_[0-9A-F]+\(\);'
[ "$fail" = 0 ] && echo "ALL PASS" || echo "$fail FAILED"
exit "$fail"
