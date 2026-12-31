#!/usr/bin/env bash
# Regression cases: a one-operand `mul rdx` (the high half overwrites the operand), an unsigned range check on a pointer
# difference, a constant put into a vector lane, and float arguments of imported C++ functions, whose types are read from the mangled name.
#   tests/cpp_imports.sh [reverseme]      needs clang, lld-link, llvm-dlltool
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
rm_bin=$(realpath "${1:-$root/build/reverseme}")
work=$(mktemp -d "${TMPDIR:-/tmp}/rmcppimports.XXXXXX")
trap 'rm -rf "$work"' EXIT
cd "$work"
cat > t.s <<'ASM'
.text
.macro fn name
.globl \name
\name:
.seh_proc \name
 subq $0x28,%rsp
.seh_stackalloc 0x28
.seh_endprologue
.endm
.macro done
 addq $0x28,%rsp
 ret
.seh_endproc
.endm

# realloc(p, n * 0x18), or -1 when that overflows
fn grow
 movq $-1,%r8
 movl $0x18,%eax
 mulq %rdx
 cmovoq %r8,%rax
 movq %rax,%rdx
 call *__imp_take_size(%rip)
done

# the size checked by an unsigned compare: 1..7 bytes between the pointers wrap to a huge number
fn far_apart
 movq (%rdx),%rax
 cmpq %rdx,%rax
 jae 1f
 subq %rax,%rdx
 subq $8,%rdx
 cmpq $0x1f,%rdx
 ja 1f
 movl $1,%eax
 jmp 2f
1:
 xorl %eax,%eax
2:
done

# out << *p, with the C++ library's operator<<(float) and operator<<(double)
fn put_float
 movss (%rdx),%xmm1
 call *"__imp_??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@M@Z"(%rip)
done
fn put_double
 movsd (%rdx),%xmm1
 call *"__imp_??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@N@Z"(%rip)
done
# a constructor of a class with a virtual base takes one argument its name does not tell
fn make_stream
 xorl %r8d,%r8d
 movl $1,%r9d
 call *"__imp_??0?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z"(%rip)
done
# a constant wider than a byte put into a vector lane (the rounding constant of Intel's sinf4)
fn word_lane
 xorpd %xmm0,%xmm0
 movl $0x4338,%eax
 pinsrw $3,%eax,%xmm0
 movups %xmm0,(%rcx)
done
ASM
cat > lib.def <<'DEF'
LIBRARY msvcp140.dll
EXPORTS
take_size
"??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@M@Z"
"??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@N@Z"
"??0?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z"
DEF
clang --target=x86_64-pc-windows-msvc -c t.s -o t.obj
llvm-dlltool -m i386:x86-64 -d lib.def -l lib.lib
lld-link /nologo /dll /noentry /nodefaultlib /out:t.dll t.obj lib.lib /export:grow /export:far_apart /export:put_float /export:put_double /export:make_stream /export:word_lane
mkdir -p .reverseme/annotations
printf 't.dll\t%s\n' "$work/t.dll" > .reverseme/dllpaths.txt
export REVERSEME_ROOT="$work" REVERSEME_ANNOT_DIR="$work/.reverseme/annotations" REVERSEME_QUIET_NAMES=1
"$rm_bin" decompile-all t.dll --out tree > dc.log 2>&1
"$rm_bin" emit t.dll --out tree --target msvc --bytes none > emit.log 2>&1
fail=0
body() {   # the C of an exported function
  local rva; rva=$(llvm-readobj --coff-exports t.dll | awk -v n="$1" '$1 == "Name:" { f = $2 == n } f && $1 == "RVA:" { print $2 }')
  cat "tree/fn/$(printf '%08X' "$rva").c"
}
has()   { if grep -qE -- "$3" <<< "$2"; then echo "ok    $1"; else echo "FAIL  $1: no /$3/"; sed 's/^/      /' <<< "$2" | head -20; fail=$((fail + 1)); fi; }
hasnt() { if [ -n "$2" ] && ! grep -qE -- "$3" <<< "$2"; then echo "ok    $1"; else echo "FAIL  $1: /$3/"; sed 's/^/      /' <<< "$2" | head -20; fail=$((fail + 1)); fi; }
has   "mul rdx: the low half is n * 0x18"        "$(body grow)"        'a2 \* 0x18'
hasnt "mul rdx: not the high half times 0x18"    "$(body grow)"        '__umulh\([^)]*\) \*'
hasnt "a pointer difference stays unsigned"      "$(body far_apart)"   '\(__int64\)\(a2 - [av][0-9]+ - 8\) (>|<=) 0x1F'
has   "operator<<(float) gets the float"         "$(body put_float)"   ', \*(\(float \*\))?a2\)'
has   "operator<<(double) gets the double"       "$(body put_double)"  ', \*(\(double \*\))?a2\)'
has   "a constructor keeps its hidden argument"  "$(body make_stream)" ', 0, 1\)'
has   "a lane keeps the constant's 16 bits"       "$(body word_lane)"   '0x4338, 3\)'
ext=$(cat tree/externs.h)
has   "the float import has a real prototype"    "$ext"                '_M_Z\(void \*a1, float a2\);'
has   "the double import has a real prototype"   "$ext"                '_N_Z\(void \*a1, double a2\);'
[ "$fail" = 0 ] && echo "ALL PASS" || echo "$fail FAILED"
exit "$fail"
