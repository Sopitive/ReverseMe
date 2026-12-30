#!/usr/bin/env bash
# Round-trip optimized leaves with a known MSVC 19.16 source and toolset.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
rm_bin=$(realpath "${1:-$root/build/reverseme}")
cl=${RM_MSVC_CL:-$HOME/tools/msvc/cl.sh}
export RM_MSVC_VER=${RM_MSVC_VER:-14.16}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

cat > select.cpp <<'CPP'
#include <intrin.h>
extern "C" int _fltused = 0;
#define EXPORTED extern "C" __declspec(dllexport) __declspec(noinline)
#define ASSIGN(name) EXPORTED void name(unsigned *p, unsigned char c) { \
    p[2] = c; p[3] = 1; if (c) p[4] = 0; }
#define CHOOSE(name) EXPORTED unsigned __int64 *name(unsigned __int64 *p) { \
    return p[131] ? p + 132 : 0; }
#define FLAG(name) EXPORTED void name(unsigned *p, unsigned char c) { \
    unsigned a = p[55]; p[55] = c ? a | 64u : a & ~64u; }

#pragma optimize("t", on)
ASSIGN(assign_a)
CHOOSE(choose_t)
FLAG(flag_t)
#pragma optimize("s", on)
ASSIGN(assign_b)
CHOOSE(choose_s)
FLAG(flag_s)
extern "C" __declspec(dllexport) int offsets[] = { -1, 3, -7, 9 };
EXPORTED void unordered_bits(unsigned fraction, int *out) {
    unsigned bits = 0x7F800000u | (fraction & 0x7FFFFFu);
    float value = _mm_cvtss_f32(_mm_castsi128_ps(_mm_cvtsi32_si128(bits)));
    *out = value != value;
}
EXPORTED void ordered_self(unsigned fraction, int *out) {
    unsigned bits = 0x7F800000u | (fraction & 0x7FFFFFu);
    __m128 value = _mm_castsi128_ps(_mm_cvtsi32_si128(bits));
    *out = _mm_comige_ss(value, value);
}
EXPORTED void entry_stack_slot(unsigned __int64 *out) { *out = (unsigned __int64)_AddressOfReturnAddress(); }
EXPORTED void incoming_home(unsigned *out) {
    *out = *(volatile unsigned *)((char *)_AddressOfReturnAddress() + 16);
}
EXPORTED void caller_stack_slot(unsigned __int64 *out) {
    out[0] = (unsigned __int64)_ReturnAddress();
    out[1] = (unsigned __int64)_AddressOfReturnAddress() + sizeof(void *);
}
EXPORTED __int64 table_offset(unsigned i) { return (__int64)offsets[i] + 3; }
extern "C" int memcmp(const void *, const void *, unsigned __int64);
extern "C" int strcmp(const char *, const char *);
#pragma function(memcmp, strcmp)
EXPORTED int compare16(const void *a, const void *b) { return memcmp(a, b, 16) != 0; }
EXPORTED int compare_key(const char *a) { return strcmp(a, "PUBLIC KEY") != 0; }
extern "C" void *memset(void *, int, unsigned __int64);
#pragma function(memset)
EXPORTED void *fill_word(unsigned *p) { return memset(p, 0x5A, sizeof(*p)); }
EXPORTED void *choose_fill(void *p, unsigned n) {
    void *result = p;
    if (n) result = memset(p, 0, 32);
    return (char *)result + 1;
}
EXPORTED void *repeat_fill(void *p, unsigned n) {
    while (n--) p = memset(p, 0, 32);
    return p;
}
extern "C" void *memcpy(void *, const void *, unsigned __int64);
#pragma function(memcpy)
EXPORTED void *zero_copy(void **out, void *dst, const void *src) { return *out = memcpy(dst, src, 0); }
EXPORTED void *repeat_copy(void *p, const void *src, unsigned n) {
    while (n--) p = memcpy(p, src, 16);
    return p;
}
EXPORTED __int64 round_float64(float a) {
    return _mm_cvtss_si64(_mm_set_ss(a));
}
EXPORTED int round_double32(double a) {
    return _mm_cvtsd_si32(_mm_set_sd(a));
}
EXPORTED int truncate_float32(float a) { return _mm_cvtt_ss2si(_mm_set_ss(a)); }
EXPORTED __int64 truncate_float64(float a) { return _mm_cvttss_si64(_mm_set_ss(a)); }
EXPORTED int truncate_double32(double a) { return _mm_cvttsd_si32(_mm_set_sd(a)); }
EXPORTED __int64 truncate_double64(double a) { return _mm_cvttsd_si64(_mm_set_sd(a)); }
extern "C" double fabs(double);
#pragma function(fabs)
EXPORTED double absolute_call(double a) { return fabs(a); }
EXPORTED float absolute_instruction(float a) {
    return _mm_cvtss_f32(_mm_and_ps(_mm_set_ss(a), _mm_castsi128_ps(_mm_set1_epi32(0x7FFFFFFF))));
}
extern "C" float fminf(float, float);
extern "C" double fmax(double, double);
EXPORTED float minimum_call(float a, float b) { return fminf(a, b); }
EXPORTED double maximum_call(double a, double b) { return fmax(a, b); }
EXPORTED float minimum_instruction(float a, float b) {
    return _mm_cvtss_f32(_mm_min_ss(_mm_set_ss(a), _mm_set_ss(b)));
}
EXPORTED void minmax_zero(unsigned sign, unsigned *out) {
    __m128 x = _mm_castsi128_ps(_mm_cvtsi32_si128(sign << 31));
    __m128 zero = _mm_setzero_ps();
    out[0] = _mm_cvtsi128_si32(_mm_castps_si128(_mm_min_ss(zero, x)));
    out[1] = _mm_cvtsi128_si32(_mm_castps_si128(_mm_max_ss(x, zero)));
}
extern "C" __declspec(dllimport) int ioctlsocket(unsigned __int64, int, unsigned *);
EXPORTED int failed_status(unsigned __int64 s, unsigned *p) { return ioctlsocket(s, 1, p) == -1; }
CPP

printf 'LIBRARY msvcrt.dll\nEXPORTS\nmemcmp\nstrcmp\nmemset\nmemcpy\nfabs\nfminf\nfmax\n' > crt.def
lld-link /lib /def:crt.def /machine:x64 /out:crt.lib
printf 'LIBRARY WS2_32.dll\nEXPORTS\nioctlsocket @10 NONAME\n' > winsock.def
lld-link /lib /def:winsock.def /machine:x64 /out:winsock.lib
flags=(/O2 /Gy /Oi /fp:precise /GF /GS /Ob1)
"$cl" /nologo /c /TP "${flags[@]}" /Foselect.obj select.cpp
cat > capture.s <<'ASM'
.text
.globl capture_home32
capture_home32:
.seh_proc capture_home32
 movq %rbx,8(%rsp)
.seh_endprologue
 movq %rcx,%rbx
 movl 16(%rsp),%eax
 movl %eax,(%rbx)
 movq 8(%rsp),%rbx
 ret
.seh_endproc
.data
.p2align 4
bitmap_window_data:
 .quad 0x1122334455667788,0x1100330044556677
.text
.globl bitmap_window
bitmap_window:
.seh_proc bitmap_window
.seh_endprologue
 andl $63,%ecx
 subl $32,%ecx
 leaq bitmap_window_data+8(%rip),%rdx
 lock btsw %cx,(%rdx)
 setc %al
 movzbl %al,%eax
 ret
.seh_endproc
.globl count_widths
count_widths:
.seh_proc count_widths
.seh_endprologue
 lzcntw %cx,%ax
 movw %ax,(%rdx)
 tzcntl %ecx,%eax
 movl %eax,4(%rdx)
 popcntq %rcx,%rax
 movq %rax,8(%rdx)
 ret
.seh_endproc
.globl recursive_count
recursive_count:
.seh_proc recursive_count
 subq $40,%rsp
 .seh_stackalloc 40
 .seh_endprologue
 testl %ecx,%ecx
 je .Lbase
 cmpl $3,%ecx
 ja .Ltail
 decl %ecx
 callq recursive_count
 incl %eax
 addq $40,%rsp
 ret
.Ltail:
 decl %ecx
 callq recursive_count
 addq $40,%rsp
 ret
.Lbase:
 movl $7,%eax
 addq $40,%rsp
 ret
.seh_endproc
ASM
clang --target=x86_64-pc-windows-msvc -c capture.s -o capture.obj
RM_MSVC_TOOL=link.exe "$cl" /nologo /dll /noentry /nodefaultlib /opt:noicf /opt:noref /out:select.dll /map:select.map /export:capture_home32 /export:recursive_count /export:count_widths /export:bitmap_window select.obj capture.obj crt.lib winsock.lib
mkdir .reverseme
printf 'select.dll\t%s/select.dll\n' "$work" > .reverseme/dllpaths.txt
if [ -z "${REVERSEME_UNICORN:-}" ]; then   # libunicorn of the checkout's venv: the store below hides it
  for f in "$root"/tools/.uvenv/lib/python3*/site-packages/unicorn/lib/libunicorn.so.2; do [ -f "$f" ] && export REVERSEME_UNICORN="$f"; done
fi
export REVERSEME_ROOT="$work"
awk '$2 ~ /^(assign_[ab]|choose_[st]|flag_[st]|compare16|compare_key|unordered_bits|ordered_self|caller_stack_slot|entry_stack_slot|incoming_home|capture_home32|recursive_count|bitmap_window|count_widths|table_offset|fill_word|choose_fill|repeat_fill|repeat_copy|zero_copy|round_float64|round_double32|failed_status|minimum_call|maximum_call|absolute_call|absolute_instruction|minimum_instruction|minmax_zero|truncate_(float|double)(32|64))$/ { print "0x"$3 }' select.map > funcs.txt
"$rm_bin" decompile-all select.dll --out tree --list funcs.txt --jobs 2
# Exercise both floating-point predicates under fast math in the rebuilt objects.
parity_addr=$(awk '$2 == "unordered_bits" {print "0x"$3; exit}' select.map)
printf '0x%x,0x%x,/fp:fast,c\n' "$((parity_addr))" "$((parity_addr + 1))" > regions.csv
ordered_addr=$(awk '$2 == "ordered_self" {print "0x"$3; exit}' select.map)
printf '0x%x,0x%x,/fp:fast,c++\n' "$((ordered_addr))" "$((ordered_addr + 1))" >> regions.csv
minmax_addr=$(awk '$2 == "minmax_zero" {print "0x"$3; exit}' select.map)
printf '0x%x,0x%x,/fp:fast,c++\n' "$((minmax_addr))" "$((minmax_addr + 1))" >> regions.csv
capture_addr=$(awk '$2 == "capture_home32" {print "0x"$3; exit}' select.map)
printf '0x%x,0x%x,/Os,c\n' "$((capture_addr))" "$((capture_addr + 1))" >> regions.csv
"$rm_bin" emit select.dll --out tree --target msvc --flags-map regions.csv
image_base=$(awk '/Preferred load address/ {print "0x"$NF}' select.map | tr -d '\r')
rg -q 'volatile rm_recursive_result = recursive_count(' tree/src --fixed-strings
rg -q "rm_home_body_$(printf '%X' "$((capture_addr - image_base))")" tree/src
"$rm_bin" msvcbuild tree build --cl "$cl" --msvc-ver "$RM_MSVC_VER" --no-drop --flags "${flags[*]}" --jobs 2
"$rm_bin" bytecmp select.dll tree build/obj --rows rows.json
RM_BEHAVE_STRICT=1 "$rm_bin" behavecmp select.dll tree build/obj --rows rows.json --seeds 16 --jobs 2
python3 - <<'PY'
import json
from pathlib import Path
rows = json.loads(Path("rows.json").read_text())
expected = {"assign_a", "assign_b", "choose_s", "choose_t", "flag_s", "flag_t", "compare16", "compare_key", "unordered_bits", "ordered_self", "caller_stack_slot", "entry_stack_slot", "incoming_home", "capture_home32", "recursive_count", "bitmap_window", "count_widths", "fill_word", "choose_fill", "repeat_fill", "repeat_copy", "zero_copy", "round_float64", "round_double32", "failed_status", "minimum_call", "maximum_call", "absolute_call", "absolute_instruction", "minimum_instruction", "minmax_zero", "truncate_float32", "truncate_float64", "truncate_double32", "truncate_double64", "table_offset"}
assert {r["name"] for r in rows} == expected
for row in rows:
    if row["name"] in {"unordered_bits", "ordered_self", "caller_stack_slot", "entry_stack_slot", "incoming_home", "capture_home32", "recursive_count", "bitmap_window", "count_widths", "fill_word", "choose_fill", "repeat_fill", "repeat_copy", "zero_copy", "minimum_instruction", "minmax_zero", "absolute_instruction"}:
        assert row["exact"] or (row.get("behave") == "ok" and row["behave_cov"] == 100), row
    elif row["name"] in {"compare16", "compare_key", "table_offset", "failed_status", "minimum_call", "maximum_call", "absolute_call"}:
        assert row["exact_reloc"] and (row["exact"] or row.get("behave") == "ok"), row
    else:
        assert row["exact"], row
PY

# Compare the library call with its inlined zero-length result, so a wrong
# modeled return register cannot agree merely because both sides made the call.
cat > inline.cpp <<'CPP'
extern "C" void *zero_copy(void **out, void *dst, const void *) { return *out = dst; }
extern "C" void *fill_word(unsigned *p) { *p = 0x5A5A5A5A; return p; }
CPP

# A rebuilt leaf can tail-jump to an object-local helper. Its instructions
# occupy addresses where the original issued a library call.
cat > outlined.cpp <<'CPP'
#include <intrin.h>
static __declspec(noinline) void *store_result(void **out, void *dst) {
    #define FOUR_NOPS __nop(); __nop(); __nop(); __nop()
    FOUR_NOPS; FOUR_NOPS; FOUR_NOPS; FOUR_NOPS;
    FOUR_NOPS; FOUR_NOPS; FOUR_NOPS; FOUR_NOPS;
    #undef FOUR_NOPS
    return *out = dst;
}
extern "C" void *zero_copy(void **out, void *dst, const void *) { return store_result(out, dst); }
CPP
# Integer and pointer arguments use the same x64 registers here. MSVC
# decorates the object symbol even though the source name stays zero_copy.
cat > vectorcall.cpp <<'CPP'
extern "C" void *__vectorcall zero_copy(void **out, void *dst, const void *) { return *out = dst; }
CPP
for variant in inline outlined vectorcall; do
    mkdir -p "$variant/obj"
    "$cl" /nologo /c /TP "${flags[@]}" "/Fo$variant/obj/zero_copy.obj" "$variant.cpp"
    "$rm_bin" bytecmp select.dll tree "$variant/obj" --rows "$variant/rows.json"
    RM_BEHAVE_STRICT=1 "$rm_bin" behavecmp select.dll tree "$variant/obj" --rows "$variant/rows.json" --all --seeds 16 --jobs 1
done
python3 - <<'PYTEST'
import json
from pathlib import Path
for variant in ('inline', 'outlined', 'vectorcall'):
    rows = json.loads((Path(variant) / 'rows.json').read_text())
    assert {row['name'] for row in rows} == ({'zero_copy', 'fill_word'} if variant == 'inline' else {'zero_copy'})
    for row in rows:
        assert row['behave'] == 'ok' and row['behave_cov'] == 100, (variant, row)
PYTEST

# The outlined implementation adds 32 nops. The rebuilt side may take twice the limit.
for limit in 1 16; do
    cp outlined/rows.json "outlined/steps-$limit.json"
    RM_BEHAVE_STRICT=1 "$rm_bin" behavecmp select.dll tree outlined/obj --rows "outlined/steps-$limit.json" --all --seeds 4 --jobs 1 --max-steps "$limit"
done
python3 - <<'PY'
import json
from pathlib import Path
for limit, verdict in [(1, 'uncheckable'), (16, 'differs')]:
    row, = json.loads(Path(f'outlined/steps-{limit}.json').read_text())
    assert row['behave_max_steps'] == limit and row['behave'] == verdict, row
    assert 'step budget' in row['behave_why'], row
PY
