#!/usr/bin/env bash
# Calls of variadic functions keep every argument: a function with four named parameters (its `...` starts at the first stack
# argument), more than 16 arguments, an ordinary fifth parameter passed on by address, which stays one, and a fourth parameter
# kept in its home slot and handed on after another call, which is no `...` either.
#   tests/variadic.sh [reverseme]      needs clang, lld-link
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
rm_bin=$(realpath "${1:-$root/build/reverseme}")
work=$(mktemp -d "${TMPDIR:-/tmp}/rmvariadic.XXXXXX")
trap 'rm -rf "$work"' EXIT
cd "$work"
cat > t.c <<'C'
typedef __builtin_va_list va_list;
#define E __declspec(dllexport) __declspec(noinline)
volatile long long sink;
E void walk(va_list ap, const char *f) { for (; *f; ++f) sink += __builtin_va_arg(ap, long long); }
E void bump(long long *p) { *p += sink; }
/* four named parameters */
E int post(void *t, unsigned char ch, unsigned short h, const char *f, ...) {
  va_list ap; __builtin_va_start(ap, f); walk(ap, f); __builtin_va_end(ap); return (int)sink + ch + h + (t != 0);
}
/* two */
E int put(void *t, const char *f, ...) {
  va_list ap; __builtin_va_start(ap, f); walk(ap, f); __builtin_va_end(ap); return (int)sink + (t != 0);
}
/* an ordinary fifth parameter, changed through its address */
E long long five(long long a, long long b, long long c, long long d, long long e) { bump(&e); return a + b * 3 + c * 5 + d * 7 + e; }

E int call_post(volatile long long *p) {
  return post((void *)p, 1, 2, "x", p[1], p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[9], p[10], p[11], p[12], p[13], p[14], p[15], p[16],
              p[17], p[18], p[19], p[20], p[21], p[22], p[23], p[24], p[25], p[26], p[27], p[28], p[29], p[30]) + 1;
}
E int call_put(volatile long long *p) {
  return put((void *)p, "%x", p[1], p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[9], p[10], p[11], p[12], p[13], p[14], p[15], p[16]) + 1;
}
E long long call_five(long long *p) { return five(p[1], p[2], p[3], p[4], p[5]) + 1; }
int _fltused;
C
cat > s.s <<'S'
  .intel_syntax noprefix
  .text
  .globl cmp2, med, part
# cmp2(pred *, a, b)
  .p2align 4
cmp2:
  mov rax, qword ptr [rcx]
  add rax, qword ptr [rdx]
  sub rax, qword ptr [r8]
  ret
# med(a, b, c, pred): compares through its predicate's home slot
  .p2align 4
med:
.seh_proc med
  mov qword ptr [rsp+32], r9
  sub rsp, 40
  .seh_stackalloc 40
  .seh_endprologue
  lea rcx, [rsp+72]
  call cmp2
  add rsp, 40
  ret
.seh_endproc
# part(a, b, c, pred): med twice, then a comparison of its own (std::_Partition_by_median_guess_unchecked)
  .p2align 4
part:
.seh_proc part
  mov qword ptr [rsp+32], r9
  push rbx
  .seh_pushreg rbx
  push rsi
  .seh_pushreg rsi
  push rdi
  .seh_pushreg rdi
  sub rsp, 32
  .seh_stackalloc 32
  .seh_endprologue
  mov rbx, r9
  mov rsi, rdx
  mov rdi, r8
  call med
  mov r9, rbx
  mov r8, rdi
  mov rdx, rsi
  mov rcx, rsi
  call med
  mov r8, rdi
  mov rdx, rsi
  lea rcx, [rsp+88]
  call cmp2
  add rsp, 32
  pop rdi
  pop rsi
  pop rbx
  ret
.seh_endproc
S
clang --target=x86_64-pc-windows-msvc -c s.s -o s.obj
clang --target=x86_64-pc-windows-msvc -O1 -funwind-tables -fno-builtin -ffreestanding -c t.c -o t.obj
lld-link /nologo /dll /noentry /nodefaultlib /export:cmp2 /export:med /export:part /out:t.dll t.obj s.obj
mkdir -p .reverseme/annotations
printf 't.dll\t%s\n' "$work/t.dll" > .reverseme/dllpaths.txt
export REVERSEME_ROOT="$work" REVERSEME_ANNOT_DIR="$work/.reverseme/annotations" REVERSEME_QUIET_NAMES=1
"$rm_bin" decompile-all t.dll --out tree > dc.log 2>&1
fail=0
body() { local rva; rva=$(llvm-readobj --coff-exports t.dll | awk -v n="$1" '$1 == "Name:" { f = $2 == n } f && $1 == "RVA:" { print $2 }'); cat "tree/fn/$(printf '%08X' "$rva").c"; }
has() { if grep -qE -- "$3" <<< "$2"; then echo "ok    $1"; else echo "FAIL  $1: no /$3/"; sed 's/^/      /' <<< "$2" | cut -c1-220 | head -20; fail=$((fail + 1)); fi; }
reads() {   # name, function, how many different p[k] its call passes
  local n; n=$(body "$2" | grep -oE 'a1 \+ (0x)?[0-9A-F]+|a1\[[0-9]+\]' | sort -u | wc -l)
  if [ "$n" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1: $n of $3 values"; body "$2" | cut -c1-400 | sed 's/^/      /'; fail=$((fail + 1)); fi
}
has   "four named parameters, then ..."         "$(body post | head -1)" '^[^,]*, [^,]*, [^,]*, [^,]*, \.\.\.\)'
has   "... starts at the first stack argument"   "$(body post)"          'va_start\([a-z0-9_]+, a4\)'
reads "all 30 values reach it"                   call_post 30
has   "two named parameters, then ..."           "$(body put | head -1)"  '^[^,]*, [^,]*, \.\.\.\)'
reads "a call with 18 arguments keeps them"      call_put 16
has   "an ordinary fifth parameter stays one"    "$(body five | head -1)" 'a5\)$'
reads "... and its caller passes five"           call_five 5
has   "a fourth parameter handed on twice is one"  "$(body part | head -1)"  'a4\)$'
n=$(body part | grep -cE 'sub_[0-9A-F]+\(.*, .*, .*, [^,]*a4\);' || true)
if [ "$n" = 2 ]; then echo "ok    ... and both calls get it"; else echo "FAIL  ... and both calls get it ($n)"; body part | sed 's/^/      /'; fail=$((fail + 1)); fi
[ "$fail" = 0 ] && echo "ALL PASS" || echo "$fail FAILED"
exit "$fail"
