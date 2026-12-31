#!/usr/bin/env bash
# A parameter kept twice, in a register and in its own stack slot: one C variable only while the two cannot differ.
#   tests/home_slot.sh [reverseme]      needs clang, lld-link
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
rm_bin=$(realpath "${1:-$root/build/reverseme}")
work=$(mktemp -d "${TMPDIR:-/tmp}/rmhomeslot.XXXXXX")
trap 'rm -rf "$work"' EXIT
cd "$work"
cat > t.s <<'S'
  .text
  .globl take, drain, same, late, reset
# long long take(long long *out): writes a count
  .p2align 4
take:
  mov qword ptr [rcx], 5
  mov eax, 1
  ret
# the slot is zeroed and used as an output while the register keeps the length left
  .p2align 4
drain:
.seh_proc drain
  mov qword ptr [rsp+8], rcx
  push rbx
  .seh_pushreg rbx
  sub rsp, 32
  .seh_stackalloc 32
  .seh_endprologue
  mov rbx, rcx
1: test rbx, rbx
  jle 2f
  mov qword ptr [rsp+48], 0
  lea rcx, [rsp+48]
  call take
  sub rbx, qword ptr [rsp+48]
  jmp 1b
2: mov rax, rbx
  add rsp, 32
  pop rbx
  ret
.seh_endproc
# the register is read before the call only: one variable is right
  .p2align 4
same:
.seh_proc same
  mov qword ptr [rsp+8], rcx
  sub rsp, 40
  .seh_stackalloc 40
  .seh_endprologue
  add dword ptr [rip+count], ecx
  lea rcx, [rsp+48]
  call take
  mov rax, qword ptr [rsp+48]
  add rsp, 40
  ret
.seh_endproc
# the register's old value is read after the call changed the slot
  .p2align 4
late:
.seh_proc late
  mov qword ptr [rsp+8], rcx
  push rbx
  .seh_pushreg rbx
  sub rsp, 32
  .seh_stackalloc 32
  .seh_endprologue
  mov rbx, rcx
  lea rcx, [rsp+48]
  call take
  mov rax, qword ptr [rsp+48]
  imul rax, rbx
  add rsp, 32
  pop rbx
  ret
.seh_endproc
# ... and is stored back into the slot
  .p2align 4
reset:
.seh_proc reset
  mov qword ptr [rsp+8], rcx
  push rbx
  .seh_pushreg rbx
  sub rsp, 32
  .seh_stackalloc 32
  .seh_endprologue
  mov rbx, rcx
  lea rcx, [rsp+48]
  call take
  mov qword ptr [rsp+48], rbx
  lea rcx, [rsp+48]
  call take
  mov rax, qword ptr [rsp+48]
  add rsp, 32
  pop rbx
  ret
.seh_endproc
  .data
count: .long 0
S
{ echo '.intel_syntax noprefix'; cat t.s; } > u.s
clang --target=x86_64-pc-windows-msvc -c u.s -o t.obj
lld-link /nologo /dll /noentry /nodefaultlib /export:take /export:drain /export:same /export:late /export:reset /out:t.dll t.obj
mkdir -p .reverseme/annotations
printf 't.dll\t%s\n' "$work/t.dll" > .reverseme/dllpaths.txt
export REVERSEME_ROOT="$work" REVERSEME_ANNOT_DIR="$work/.reverseme/annotations" REVERSEME_QUIET_NAMES=1
"$rm_bin" decompile-all t.dll --out tree > dc.log 2>&1
fail=0
body() { local rva; rva=$(llvm-readobj --coff-exports t.dll | awk -v n="$1" '$1 == "Name:" { f = $2 == n } f && $1 == "RVA:" { print $2 }'); cat "tree/fn/$(printf '%08X' "$rva").c"; }
check() {   # name, function, yes|no: is the slot passed on as the parameter itself
  local b got=no; b=$(body "$2"); grep -qE '&a1\b' <<< "$b" && got=yes
  if [ "$got" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1"; sed 's/^/      /' <<< "$b"; fail=$((fail + 1)); fi
}
check "a slot reused as an output is its own variable"      drain no
check "a parameter passed by address stays the parameter"   same  yes
check "its old value read after the call: two variables"    late  no
check "its old value stored back: two variables"            reset no
if [ "$(body reset | grep -cE '^ +v[0-9]+ = .*a1;')" = 2 ]; then echo "ok    ... and the second store is printed"; else echo "FAIL  the second store is missing"; body reset; fail=$((fail + 1)); fi
[ "$fail" = 0 ] && echo "ALL PASS" || echo "$fail FAILED"
exit "$fail"
