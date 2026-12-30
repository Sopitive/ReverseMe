#!/usr/bin/env bash
# Regression cases for narrow return paths and shift counts, with explicit x64 instructions.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
rm_bin=$(realpath "${1:-$root/build/reverseme}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
cat > widths.s <<'ASM'
.text
.macro fn name
.globl \name
\name:
.seh_proc \name
.seh_endprologue
.endm

.globl leaf_select
leaf_select:
 movl $3,%eax
 testl %ecx,%ecx
 jne leaf_target
 ret
 .p2align 4,0xcc
.globl leaf_target
leaf_target:
 leal 1(%rcx),%eax
 ret

.macro stack_return name,wide
fn \name
 movq %rsp,%rax
 testl %ecx,%ecx
 je 1f
 call sqrtf
 movb $1,%al
 jmp 2f
1:
 .if \wide
 andq $-256,%rax
 .else
 xorb %al,%al
 .endif
2:
 ret
.seh_endproc
.endm
stack_return stack_return_byte,0
stack_return stack_return_mask,1

fn reuse_narrow_arg
 testl %ecx,%ecx
 je .Lread_arg32
 movq (%r8),%rdx
 testq %rdx,%rdx
 je .Lread_arg32
 movq %rdx,(%r9)
.Lread_arg32:
 call use_arg32
 ret
.seh_endproc

fn use_arg32
 movl %edx,(%r9)
 ret
.seh_endproc

fn mixed_return_lane
 testl %ecx,%ecx
 je .Ldouble_return
 movss (%rdx),%xmm0
 movss %xmm0,(%r8)
 ret
.Ldouble_return:
 movsd (%rdx),%xmm0
 ret
.seh_endproc

.macro comparison name, load, cmp
fn \name
 \load (%rcx),%xmm0
 \cmp (%rdx),%xmm0
 sete (%r8)
 setne 1(%r8)
 setnp 2(%r8)
 setb 3(%r8)
 setbe 4(%r8)
 seta 5(%r8)
 setae 6(%r8)
 \cmp %xmm0,%xmm0
 setb 7(%r8)
 setae 8(%r8)
 ret
.seh_endproc
.endm
comparison comparison_flags, movss, ucomiss
comparison double_comparison_flags, movsd, ucomisd

.macro minmax name, load, min, max, width
fn \name
 \load (%rcx),%xmm0
 \load (%rdx),%xmm1
 movaps %xmm0,%xmm2
 \min %xmm1,%xmm0
 \max %xmm1,%xmm2
 \load %xmm0,(%r8)
 \load %xmm2,\width(%r8)
 xorps %xmm0,%xmm0
 movaps %xmm0,%xmm2
 \min %xmm1,%xmm0
 \max %xmm1,%xmm2
 \load %xmm0,(2*\width)(%r8)
 \load %xmm2,(3*\width)(%r8)
 xorps %xmm0,%xmm0
 movaps %xmm1,%xmm2
 \min %xmm0,%xmm1
 \max %xmm0,%xmm2
 \load %xmm1,(4*\width)(%r8)
 \load %xmm2,(5*\width)(%r8)
 ret
.seh_endproc
.endm
minmax minmax_single, movss, minss, maxss, 4
minmax minmax_double, movsd, minsd, maxsd, 8

fn nan_minmax
 movl $0x7fc00021,%eax
 movd %eax,%xmm0
 movl $0x7f800017,%eax
 movd %eax,%xmm1
 movaps %xmm0,%xmm2
 minss %xmm1,%xmm0
 maxss %xmm2,%xmm1
 movss %xmm0,(%rcx)
 movss %xmm1,4(%rcx)
 ret
.seh_endproc

fn capture_home_word
 movq %rbx,8(%rsp)
 movq %rcx,%rbx
 movl 16(%rsp),%eax
 movl %eax,(%rbx)
 movq 8(%rsp),%rbx
 ret
.seh_endproc

fn read_home_after_store
 movq %rbx,8(%rsp)
 movq %rcx,%rbx
 testl %r8d,%r8d
 je 1f
 movl $42,(%rdx)
1:
 movl 16(%rsp),%eax
 movl %eax,(%rbx)
 movq 8(%rsp),%rbx
 ret
.seh_endproc

fn load_home_word
 movl 16(%rsp),%eax
 movl %eax,(%rcx)
 ret
.seh_endproc

fn timestamp_pair
 rdtsc
 shlq $32,%rdx
 orq %rdx,%rax
 movq %rax,(%rcx)
 rdtsc
 shlq $32,%rdx
 orq %rdx,%rax
 subq (%rcx),%rax
 ret
.seh_endproc

fn nan_branch
 mov $0x7fc00123,%eax
 movd %eax,%xmm0
 ucomiss %xmm0,%xmm0
 setb %al
 setbe %dl
 movzbl %al,%eax
 movzbl %dl,%edx
 lea (%rax,%rdx,2),%eax
 ret
.seh_endproc

fn offset_index
 movl %edx,%eax
 movq (%rcx),%rcx
 movzbl (%rcx,%rax),%edx
 movzbl 1(%rcx,%rax),%eax
 addl %edx,%eax
 ret
.seh_endproc

fn wrapped_index
 movq (%rcx),%rcx
 incl %edx
 movzbl (%rcx,%rdx),%eax
 ret
.seh_endproc

fn load_single
 movss (%rdx),%xmm0
 ret
.seh_endproc

fn convert_call_lane
 subq $40,%rsp
 call load_single
 cvtss2sd %xmm0,%xmm0
 addq $40,%rsp
 ret
.seh_endproc

fn mixed_call_lane
 subq $40,%rsp
 testl %ecx,%ecx
 je .Lload_double
 call load_single
 jmp .Lmixed_call_done
.Lload_double:
 movsd (%rdx),%xmm0
.Lmixed_call_done:
 movsd %xmm0,(%r8)
 addq $40,%rsp
 ret
.seh_endproc

# A whole-register move into an argument slot after a call still carries
# the scalar loaded into a nonvolatile register before that call.
fn leave_lanes
 ret
.seh_endproc

.macro saved_lane caller,relay,load,overwrite=0,copy=movaps
fn \caller
 subq $56,%rsp
 movaps %xmm6,32(%rsp)
 \load (%rcx),%xmm6
 call leave_lanes
 .if \overwrite
 movsd 8(%rcx),%xmm6
 .endif
 \copy %xmm6,%xmm1
 call \relay
 movaps 32(%rsp),%xmm6
 addq $56,%rsp
 ret
.seh_endproc

fn \relay
 subq $40,%rsp
 movaps %xmm1,%xmm2
 call *(%r8)
 addq $40,%rsp
 ret
.seh_endproc
.endm
saved_lane send_saved_float,relay_saved_float,movss
saved_lane send_saved_double,relay_saved_double,movsd
saved_lane send_replaced_float,relay_replaced_float,movss,1
saved_lane send_vex_float,relay_vex_float,movss,0,vmovaps

fn relay_callback
 subq $40,%rsp
 call *(%rcx)
 addq $40,%rsp
 jmp double_consumer
.seh_endproc

fn double_consumer
 addsd %xmm0,%xmm0
 ret
.seh_endproc

fn whole_lane_param
 movaps %xmm3,%xmm0
 subss (%rcx),%xmm0
 movups %xmm0,(%rdx)
 movl $1,%eax
 ret
.seh_endproc

fn low_lane_param
 movaps %xmm3,%xmm0
 subss (%rcx),%xmm0
 xorps %xmm1,%xmm1
 ucomiss %xmm1,%xmm0
 je .Lno_lane_store
 movss %xmm3,(%rdx)
.Lno_lane_store:
 movl $1,%eax
 ret
.seh_endproc

fn convert_keep_lanes
 movups (%rdx),%xmm1
 cvtsi2ssl %r8d,%xmm1
 movups %xmm1,(%rcx)
 ret
.seh_endproc

fn vex_move_keep_lanes
 movupd (%rdx),%xmm1
 movsd (%r8),%xmm2
 vmovsd %xmm2,%xmm1,%xmm3
 movupd %xmm3,(%rcx)
 ret
.seh_endproc

fn truncate_invalid_float
 movl $0x7f800000,%eax
 movd %eax,%xmm0
 cvttss2sil %xmm0,%eax
 ret
.seh_endproc

fn truncate_double_to_long
 cvttsd2siq (%rcx),%rax
 ret
.seh_endproc

fn rounded_float_to_long
 cvtss2siq (%rcx),%rax
 ret
.seh_endproc

fn rounded_double_to_int
 cvtsd2sil (%rcx),%eax
 ret
.seh_endproc

fn signed_difference_to_float
 movq (%rcx),%rax
 subq (%rdx),%rax
 cvtsi2ssq %rax,%xmm0
 ret
.seh_endproc

fn converted_return_lane
 cvtss2sd (%rdx),%xmm0
 ret
.seh_endproc

fn narrow
 testl %ecx,%ecx
 je .Lfalse
 movl %ecx,%eax
 cmpl $7,%ecx
 jne .Lfalse
 movl $1,%eax
 ret
.Lfalse:
 xorb %al,%al
 ret
.seh_endproc

fn selected_byte
 cmpl $5,%ecx
 setle %al
 xorl %r8d,%r8d
 testl %edx,%edx
 cmovne %eax,%r8d
 movl %r8d,%eax
 ret
.seh_endproc

fn selected_wide
 movl %edx,%eax
 cmpl $5,%ecx
 setle %al
 xorl %r8d,%r8d
 testl %edx,%edx
 cmovne %eax,%r8d
 movl %r8d,%eax
 ret
.seh_endproc

fn call_then_trap
 subq $40,%rsp
 call *%rcx
 int3
.seh_endproc

fn signed_mask64
 andq $-4,%rcx
 cmpq $64,%rcx
 setg %al
 ret
.seh_endproc

fn signed_select
 movl %edx,%eax
 cmpl (%rcx),%edx
 cmovg (%rcx),%eax
 movslq %eax,%rax
 ret
.seh_endproc

fn aligned
 movl %ecx,%eax
 andl $-256,%eax
 ret
.seh_endproc

fn mixed
 testl %ecx,%ecx
 je .Lwide
 xorb %al,%al
 ret
.Lwide:
 movl $0x12345678,%eax
 ret
.seh_endproc

fn shifted
 movl %ecx,%eax
 sarl $5,%eax
 cmpl $1,%eax
 jge .Lzero
 shll $5,%eax
 subl %eax,%ecx
 movl $1,%eax
 shlq %cl,%rax
 ret
.Lzero:
 xorl %eax,%eax
 ret
.seh_endproc

fn signed_mask
 movzwl (%rcx),%eax
 orw %dx,%ax
 cwtl
 ret
.seh_endproc

fn unsigned_range
 subl $0x2ff8c16c,%ecx
 cmpl $1,%ecx
 setbe %al
 ret
.seh_endproc

fn narrow_bit
 movl $1,%eax
 shlw %cl,%ax
 testw %dx,%ax
 setne %al
 ret
.seh_endproc

fn packed
 movsd (%rcx),%xmm1
 movss %xmm1,(%rdx)
 pshufd $85,%xmm1,%xmm2
 movss %xmm2,4(%rdx)
 ret
.seh_endproc

.macro counts name, leading, trailing, pop, src, dst
fn \name
 \leading \src,\dst
 movb %al,(%rdx)
 setc 1(%rdx)
 setz 2(%rdx)
 setbe 3(%rdx)
 \trailing \src,\dst
 movb %al,4(%rdx)
 setc 5(%rdx)
 setz 6(%rdx)
 seta 7(%rdx)
 \pop \src,\dst
 movb %al,8(%rdx)
 setc 9(%rdx)
 setz 10(%rdx)
 setp 11(%rdx)
 movzbl %al,%eax
 ret
.seh_endproc
.endm
.macro bitmap name,op,index,locked=0
fn \name
 .if \locked
 lock
 .endif
 \op \index,(%rcx)
 setc %al
 movzbl %al,%eax
 ret
.seh_endproc
.endm
bitmap bitmap_test,btw,%dx
bitmap bitmap_set,btsl,%edx
bitmap bitmap_reset,btrq,%rdx
bitmap bitmap_toggle,btcw,%dx
bitmap bitmap_atomic_set,btsw,%dx,1
bitmap bitmap_atomic_reset,btrl,%edx,1
bitmap bitmap_atomic_toggle,btcq,%rdx,1
bitmap bitmap_imm_test,btl,$35

fn bit_register
 btl %edx,%ecx
 setc %al
 movzbl %al,%eax
 ret
.seh_endproc

counts word_counts,lzcntw,tzcntw,popcntw,%cx,%ax
counts dword_counts,lzcntl,tzcntl,popcntl,%ecx,%eax
counts qword_counts,lzcntq,tzcntq,popcntq,%rcx,%rax

fn highest_bit32
 bsrl %ecx,%eax
 ret
.seh_endproc

fn highest_bit16
 bsrw %cx,%ax
 movzwl %ax,%eax
 ret
.seh_endproc

fn read_extra_word
 movl (%rcx),%eax
 ret
.seh_endproc

fn save_named_lanes
 subq $40,%rsp
 movq %r9,72(%rsp)
 movss %xmm1,(%rcx)
 movsd %xmm2,8(%rcx)
 leaq 72(%rsp),%rcx
 call read_extra_word
 addq $40,%rsp
 ret
.seh_endproc

fn forward_named_lanes
 movups (%rdx),%xmm1
 movabsq $0x3ff0000000000000,%rax
 movq %rax,%xmm2
 movl $17,%r9d
 jmp save_named_lanes
.seh_endproc

fn square_root_instruction
 sqrtss %xmm0,%xmm0
 ret
.seh_endproc

fn square_root_double_instruction
 sqrtsd %xmm0,%xmm0
 ret
.seh_endproc

fn sqrt
 mulsd %xmm0,%xmm0
 ret
.seh_endproc

fn square_root_double_call
 jmp sqrt
.seh_endproc

fn sqrtf
 mulss %xmm0,%xmm0
 ret
.seh_endproc

fn square_root_call
 jmp sqrtf
.seh_endproc
ASM
clang --target=x86_64-pc-windows-msvc -c widths.s -o widths.obj
functions=(
    leaf_target leaf_select stack_return_byte stack_return_mask use_arg32 reuse_narrow_arg mixed_return_lane converted_return_lane signed_difference_to_float rounded_float_to_long rounded_double_to_int truncate_invalid_float truncate_double_to_long convert_keep_lanes vex_move_keep_lanes double_consumer relay_callback comparison_flags double_comparison_flags timestamp_pair load_home_word capture_home_word read_home_after_store nan_branch nan_minmax minmax_single minmax_double offset_index wrapped_index load_single mixed_call_lane convert_call_lane low_lane_param whole_lane_param narrow selected_byte selected_wide call_then_trap signed_mask64 signed_select aligned mixed shifted signed_mask unsigned_range narrow_bit packed
    leave_lanes relay_saved_float send_saved_float relay_saved_double send_saved_double relay_replaced_float send_replaced_float relay_vex_float send_vex_float
    bitmap_imm_test bit_register bitmap_atomic_set bitmap_atomic_reset bitmap_atomic_toggle
    bitmap_test bitmap_set bitmap_reset bitmap_toggle
    word_counts dword_counts qword_counts highest_bit32 highest_bit16 read_extra_word save_named_lanes forward_named_lanes
    square_root_instruction square_root_call sqrtf
    square_root_double_instruction square_root_double_call sqrt
)
lld-link /dll /noentry /nodefaultlib "${functions[@]/#//export:}" /out:widths.dll widths.obj
mkdir -p .reverseme
printf 'widths.dll\t%s/widths.dll\n' "$work" > .reverseme/dllpaths.txt
export REVERSEME_ROOT="$work"
for unicorn in "${REVERSEME_UNICORN:-}" "$root"/tools/.uvenv/lib/python*/site-packages/unicorn/lib/libunicorn.so.2; do
    if [[ -f "$unicorn" ]]; then
        REVERSEME_UNICORN="$unicorn" "$rm_bin" func widths.dll nan_branch --check --seeds 4 > nan-check.txt
        grep -F '4/4 seeds compared, 0 mismatched' nan-check.txt
        REVERSEME_UNICORN="$unicorn" "$rm_bin" func widths.dll timestamp_pair --check --seeds 4 > timestamp-check.txt
        grep -F '4/4 seeds compared, 0 mismatched' timestamp-check.txt
        REVERSEME_UNICORN="$unicorn" "$rm_bin" func widths.dll nan_minmax --check --seeds 4 > minmax-check.txt
        grep -F '4/4 seeds compared, 0 mismatched' minmax-check.txt
        break
    fi
done
"$rm_bin" func widths.dll minmax_single minmax_double > readable.c
for op in _mm_min_ss _mm_max_ss _mm_min_sd _mm_max_sd; do
    grep -Fq "$op(" readable.c
done
"$rm_bin" func widths.dll "${functions[@]}" --compilable > result.c
python3 - <<'PY'
import re
from pathlib import Path
s = Path('result.c').read_text()
def function(name):
    m = re.search(r'^([^/\n]+) __fastcall '+name+r'\([^\n]*\)\n\{(.*?)^\}', s, re.M|re.S)
    assert m, (name,s)
    return m.groups()
assert '_mm_cvtsd_f64(_mm_castps_pd(_mm_set_ss(' in function('mixed_return_lane')[1], s
assert re.search(r'__fastcall low_lane_param\([^\n]*float a4\)', s), s
assert re.search(r'__vectorcall whole_lane_param\([^\n]*__m128 a4\)', s), s
for suffix in ('float', 'double'):
    assert re.search(r'__fastcall relay_saved_' + suffix + r'\([^)]*\b' + suffix + r' a2\b', s), s
assert re.search(r'__fastcall relay_replaced_float\([^)]*\bdouble a2\b', s), s
assert re.search(r'__fastcall relay_vex_float\([^)]*\bfloat a2\b', s), s
assert function('relay_callback')[0] == 'double', s
assert '_mm_move_ss(' in function('convert_keep_lanes')[1], s
assert '_mm_move_sd(' in function('vex_move_keep_lanes')[1], s
assert '_mm_cvttss_si32(_mm_set_ss(' in function('truncate_invalid_float')[1], s
assert '_mm_cvttsd_si64(_mm_set_sd(' in function('truncate_double_to_long')[1], s
assert '_mm_cvtss_si64(_mm_set_ss(' in function('rounded_float_to_long')[1], s
assert '_mm_cvtsd_si32(_mm_set_sd(' in function('rounded_double_to_int')[1], s
assert '(float)(__int64)' in function('signed_difference_to_float')[1], s
assert '(double)*(float *)' in function('converted_return_lane')[1], s
assert function('stack_return_byte')[0] == 'char', s
assert function('stack_return_mask')[0] in ('__int64','unsigned __int64'), s
reuse = function('reuse_narrow_arg')[1]
assert re.search(r'(__int64|_QWORD) v[0-9]+;', reuse) and 'a2 = *a3;' not in reuse, s
assert 'leaf_target(' in function('leaf_select')[1], s
assert function('narrow')[0] == 'char', s
assert '(__int64)(' in function('signed_mask64')[1], s
assert '__debugbreak()' in function('call_then_trap')[1], s
assert re.search(r'\(int\)\([^;]*\?', function('signed_select')[1]), s
assert function('selected_byte')[0] == 'char', s
for name in ('aligned','mixed','selected_wide'):
    assert function(name)[0] in ('int','unsigned int','__int64','unsigned __int64'), s
assert re.search(r'\(__int16\)\([^;]*\|', function('signed_mask')[1]), s
body = function('unsigned_range')[1]
assert 'unsigned' in body or 'unsigned' in s.split('unsigned_range(', 1)[1].split(')', 1)[0], s
body = function('shifted')[1]
assert '__RM_SHC64(' in body and '(char)' not in body, s
assert '__rm_test_shl16(' in function('narrow_bit')[1], s
assert '_mm_cvtss_f32(_mm_castpd_ps(_mm_set_sd(' in function('packed')[1], s
assert '__RM_CAPTURE_HOME(16)' in function('capture_home_word')[1], function('capture_home_word')
assert '_AddressOfReturnAddress() + 16' in function('read_home_after_store')[1], function('read_home_after_store')
assert '_AddressOfReturnAddress() + 16' in function('load_home_word')[1], function('load_home_word')
assert 'return __RM_SQRTSS(' in function('square_root_instruction')[1], s
assert 'return sqrtf(' in function('square_root_call')[1], s
assert 'return __RM_SQRTSD(' in function('square_root_double_instruction')[1], s
assert 'return sqrt(' in function('square_root_double_call')[1], s
# Compile these generated leaf bodies for the host to check exact result bits.
leaves = ('truncate_invalid_float', 'truncate_double_to_long', 'convert_keep_lanes', 'vex_move_keep_lanes',
          'double_consumer', 'relay_callback', 'load_single', 'mixed_call_lane', 'convert_call_lane', 'offset_index', 'wrapped_index', 'comparison_flags', 'double_comparison_flags', 'minmax_single', 'minmax_double')
# The host helper checks the ordinary C variadic ABI independently of how the
# decompiler prints va_start for the original Win64 callee.
named_sink = """int save_named_lanes(void *out, float first, double second, ...) {
    va_list args;
    va_start(args, second);
    int extra = __builtin_va_arg(args, int);
    __builtin_va_end(args);
    *(float *)out = first;
    ((double *)out)[1] = second;
    return extra;
}
"""
leaves += ('bitmap_imm_test', 'bit_register', 'bitmap_atomic_set', 'bitmap_atomic_reset', 'bitmap_atomic_toggle')
leaves += ('bitmap_test', 'bitmap_set', 'bitmap_reset', 'bitmap_toggle')
leaves += ('forward_named_lanes', 'highest_bit32', 'highest_bit16', 'word_counts', 'dword_counts', 'qword_counts')
Path('native.c').write_text(named_sink + ''.join(re.search(
    r'^[^/\n]+ __fastcall ' + name + r'\([^\n]*\)\n\{.*?^\}\n', s, re.M|re.S
).group() for name in leaves))
PY
cp "$root/src/emit/rm_prelude_sse.h" prelude_sse.h
clang --target=x86_64-pc-windows-msvc -std=gnu17 -flax-vector-conversions=all -fno-builtin -fwrapv \
    -I. -include "$root/src/emit/rm_prelude.h" -O2 -c result.c -o result.obj
if [[ $(uname -sm) == "Linux x86_64" ]]; then
    native_flags=(-mlzcnt -std=gnu17 -fms-extensions -Wno-ignored-attributes -flax-vector-conversions=all
                  -fno-builtin -fno-strict-aliasing -I. -include "$root/src/emit/rm_prelude.h" -O2 -fPIC)
    clang "${native_flags[@]}" -shared native.c -o native.so
    clang "${native_flags[@]}" -ffast-math -c native.c -o fast.o
    clang -shared fast.o -o fast.so
    python3 - <<'CHECK'
from ctypes import CDLL, CFUNCTYPE, POINTER, addressof, byref, c_double, c_int32, c_int64, c_ubyte, c_uint32, c_uint64, c_void_p
import mmap
lib = CDLL('./native.so')
for operation in ('test', 'set', 'reset', 'toggle', 'atomic_set', 'atomic_reset', 'atomic_toggle'):
    f = getattr(lib, 'bitmap_' + operation)
    operation = operation.removeprefix('atomic_')
    f.argtypes = [c_void_p, c_int64]
    for bit in (-73, -65, -64, -33, -17, -1, 0, 15, 16, 32, 63, 64, 77):
        byte, offset = divmod(bit, 8)
        for initial in (0x55, 0xaa):
            expected = bytearray((initial + i * 37) & 255 for i in range(32))
            data = (c_ubyte * 32).from_buffer_copy(expected)
            mask = 1 << offset
            old = bool(expected[16 + byte] & mask)
            if operation == 'set': expected[16 + byte] |= mask
            if operation == 'reset': expected[16 + byte] &= ~mask
            if operation == 'toggle': expected[16 + byte] ^= mask
            actual = f(byref(data, 16), bit)
            assert actual == old and bytes(data) == expected, (operation, bit, old, actual, bytes(data))
lib.bit_register.argtypes = [c_uint32, c_int32]
for value in (0, 1, 8, 0x80000000):
    for bit in (-65, -1, 0, 3, 31, 32, 35, 63, 100):
        assert lib.bit_register(value, bit) == (value >> (bit & 31)) & 1
lib.bitmap_imm_test.argtypes = [c_void_p]
for current, following in ((8, 0), (0, 8)):
    words = (c_uint32 * 2)(current, following)
    assert lib.bitmap_imm_test(words) == bool(current & 8)
for count, width in [(lib.word_counts, 16), (lib.dword_counts, 32), (lib.qword_counts, 64)]:
    count.argtypes = [c_uint64, c_void_p]
    for raw in (0, 1, 2, 3, 1 << (width - 2), 1 << (width - 1), 1 << width, -1, -2):
        value = raw & ((1 << width) - 1)
        leading = width - value.bit_length()
        trailing = (value & -value).bit_length() - 1 if value else width
        out = (c_ubyte * 12)(*[0xee] * 12)
        count(raw, out)
        assert list(out) == [leading, value == 0, leading == 0, value == 0 or leading == 0,
                             trailing, value == 0, trailing == 0, value != 0 and trailing != 0,
                             value.bit_count(), 0, value == 0, 0], (width, hex(raw), list(out))
for scan, sign in [(lib.highest_bit32, 31), (lib.highest_bit16, 15)]:
    scan.argtypes = [c_int32]
    for value in (1, 2, 1 << sign, -1):
        expected = (value & ((1 << (sign + 1)) - 1)).bit_length() - 1
        actual = scan(value)
        assert actual == expected, (scan.__name__, value, actual, expected)
lib.forward_named_lanes.argtypes = [c_void_p, c_void_p]
for low in (0x3fc00000, 0x80000000, 0x7fc01234):
    source = (c_uint32 * 4)(low, 0xdeadbeef, 0x12345678, 0xabcdef01)
    output = (c_uint32 * 4)()
    assert lib.forward_named_lanes(output, source) == 17
    assert list(output) == [low, 0, 0, 0x3ff00000], list(output)
# Only the two endpoint pages of this sparse mapping are touched.
with mmap.mmap(-1, (1 << 32) + mmap.PAGESIZE, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as pages:
    pages[0], pages[(1 << 32) - 1], pages[1 << 32] = 3, 5, 11
    base = c_void_p(addressof(c_ubyte.from_buffer(pages)))
    lib.offset_index.argtypes = [POINTER(c_void_p), c_uint32]
    assert lib.offset_index(byref(base), 0xFFFFFFFF) == 16
    lib.wrapped_index.argtypes = [POINTER(c_void_p), c_uint32]
    assert lib.wrapped_index(byref(base), 0xFFFFFFFF) == 3
flags = (c_ubyte * 9)()
for compiled in (lib, CDLL('./fast.so')):
    for function, bits, sign, nan, one in (
        (compiled.minmax_single, c_uint32, 1 << 31, 0x7fc00000, 0x3f800000),
        (compiled.minmax_double, c_uint64, 1 << 63, 0x7ff8000000000000, 0x3ff0000000000000),
    ):
        function.argtypes = [c_void_p] * 3
        result = (bits * 6)()
        function(byref(bits(sign | one)), byref(bits(one)), result)
        assert list(result) == [sign | one, one, 0, one, 0, one]
        signaling_nan = 0x7f800003 if bits is c_uint32 else 0x7ff0000000000003
        for a, b in [(0, sign), (sign, 0), (nan + 1, 0), (0, nan + 2), (nan + 1, nan + 2), (nan, signaling_nan)]:
            function(byref(bits(a)), byref(bits(b)), result)
            assert list(result) == [b, b, b, b, 0, 0], (function.__name__, hex(a), hex(b), list(result))
    compiled.comparison_flags.argtypes = [c_void_p] * 3
    for left, right, expected in [(0, 0x80000000, [1, 0, 1, 0, 1, 0, 1]), (0, 0x3F800000, [0, 1, 1, 1, 1, 0, 0]),
                                  (0x3F800000, 0, [0, 1, 1, 0, 0, 1, 1]),
                                  (0x7FC00123, 0, [1, 0, 0, 1, 1, 0, 0]), (0, 0x7FC00123, [1, 0, 0, 1, 1, 0, 0])]:
        compiled.comparison_flags(byref(c_uint32(left)), byref(c_uint32(right)), flags)
        unordered = (left & 0x7fffffff) > 0x7f800000
        expected += [int(unordered), int(not unordered)]
        assert list(flags) == expected, (hex(left), hex(right), list(flags))
    compiled.double_comparison_flags.argtypes = [c_void_p] * 3
    for left, right, expected in [(0., -0., [1, 0, 1, 0, 1, 0, 1]), (1., float('inf'), [0, 1, 1, 1, 1, 0, 0]),
                                  (2., 1., [0, 1, 1, 0, 0, 1, 1]),
                                  (float('nan'), 1., [1, 0, 0, 1, 1, 0, 0]), (1., float('nan'), [1, 0, 0, 1, 1, 0, 0])]:
        compiled.double_comparison_flags(byref(c_double(left)), byref(c_double(right)), flags)
        expected += [int(left != left), int(left == left)]
        assert list(flags) == expected, (left, right, list(flags))
calls = []
@CFUNCTYPE(c_double, c_void_p)
def callback(arg):
    calls.append(arg)
    return -3.125
lib.relay_callback.argtypes, lib.relay_callback.restype = [c_void_p], c_double
assert lib.relay_callback(byref(callback)) == -6.25
assert calls == [addressof(callback)]
mixed = lib.mixed_call_lane
mixed.argtypes, mixed.restype = [c_int64, c_void_p, c_void_p], c_double
for branch, expected in [(0, 0xAABBCCDDFFC12345), (1, 0xFFC12345)]:
    raw, stored = c_uint64(0xAABBCCDDFFC12345), c_uint64()
    mixed(branch, byref(raw), byref(stored))
    assert stored.value == expected, hex(stored.value)
assert lib.truncate_invalid_float() == -(1 << 31)
numeric = lib.convert_call_lane
numeric.argtypes, numeric.restype = [c_int64, c_void_p], c_double
assert numeric(0, byref(c_uint32(0x3FC00000))) == 1.5
convert = lib.truncate_double_to_long
convert.argtypes, convert.restype = [POINTER(c_double)], c_int64
for value, expected in [(float('nan'), -(1 << 63)), (float('inf'), -(1 << 63)),
                        (float('-inf'), -(1 << 63)), (2.**63, -(1 << 63)), (-3.9, -3), (3.9, 3), (0., 0)]:
    assert convert(byref(c_double(value))) == expected
words = c_uint32 * 4
source, result = words(0, 0xFFFFFFFF, 0xAABBCCDD, 0x80000000), words()
lib.convert_keep_lanes.argtypes = [c_void_p, c_void_p, c_int32]
lib.convert_keep_lanes(result, source, -3)
assert list(result) == [0xC0400000, *source[1:]]
low = words(1, 2, 3, 4)
lib.vex_move_keep_lanes.argtypes = [c_void_p] * 3
lib.vex_move_keep_lanes(result, source, low)
assert list(result) == [*low[:2], *source[2:]]
CHECK
fi
echo "Return widths, shift counts, packed lanes and floating-point conversions passed"
