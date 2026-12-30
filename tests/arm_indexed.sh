#!/usr/bin/env bash
# Generate only fixture Mach-O files. Run the emitted C on the host.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cli=${1:-"$root/build/reverseme"}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat >"$tmp/input.s" <<'ASM'
.text
.globl _main, _set, _clear, _read, _write, _scan, _invalid, _tuple, _selectWord, _once, _locale, _flag
_main:
    ret
_set:
    adrp x8, _offset@PAGE
    ldr x8, [x8, _offset@PAGEOFF]
    mov w9, #1
    strb w9, [x0, x8]
    mov w0, #1
    ret
_clear:
    adrp x8, _offset@PAGE
    ldr x8, [x8, _offset@PAGEOFF]
    strb wzr, [x0, x8]
    mov w0, #1
    ret
_read:
    ldrh w0, [x0, w1, sxtw #1]
    ret
_write:
    str w2, [x0, w1, uxtw #2]
    ldr w0, [x0, x1, lsl #2]
    ret
_scan:
    stp x19, x20, [sp,#-32]!
    stp x21, x30, [sp,#16]
    mov x19, x0
    mov x20, x1
    mov x21, #0
    cbz x20, Lfinish
Lloop:
    cmp x21, x20
    b.hs Ltrap
    bl _$sScTss5NeverORszABRs_rlE11isCancelledSbvgZ
    cmp w0, #0
    b.ne Lfinish
    ldrb w8, [x19, x21]
    cmp w8, #7
    b.eq Lfinish
    add x21, x21, #1
    cmp x20, x21
    b.ne Lloop
Lfinish:
    mov x0, x21
    ldp x21, x30, [sp,#16]
    ldp x19, x20, [sp],#32
    ret
Ltrap:
    brk #1
_invalid:
    mov x19, #0
    mov x20, x0
    mov x21, #0
Lbad:
    bl _$sScTss5NeverORszABRs_rlE11isCancelledSbvgZ
    add x19, x19, x21
    add x21, x21, #1
    cmp x20, x21
    b.ne Lbad
    mov x0, x19
    ret
_tuple:
    stp x19, x20, [sp,#-48]!
    stp x21, x22, [sp,#16]
    stp x29, x30, [sp,#32]
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, x3
    bl _$sScTss5NeverORszABRs_rlE11isCancelledSbvgZ
    mov x0, x19
    mov x1, x20
    mov x2, x21
    mov x3, x22
    ldp x29, x30, [sp,#32]
    ldp x21, x22, [sp,#16]
    ldp x19, x20, [sp],#48
    ret
_selectWord:
    stp x29, x30, [sp,#-16]!
    bl _tuple
    add x0, x1, x3
    ldp x29, x30, [sp],#16
    ret
_once:
    stp x29, x30, [sp,#-16]!
    adrp x1, _main@PAGE
    add x1, x1, _main@PAGEOFF
    bl _swift_once
    ldp x29, x30, [sp],#16
    ret
_locale:
    bl _$s10Foundation6LocaleVMa
    ret
 .globl _variable, _unverified, _literal, _bitfield
_variable:
    stp x29, x30, [sp,#-16]!
    mov x29, sp
    mov x8, x0
    mov x9, x8
    adrp x16, ___chkstk_darwin@GOTPAGE
    ldr x16, [x16, ___chkstk_darwin@GOTPAGEOFF]
    blr x16
    mov x9, sp
    add x8, x8, #15
    and x8, x8, #0xfffffffffffffff0
    sub x10, x9, x8
    mov sp, x10
    str x1, [x10]
    ldr x0, [x10]
    sub sp, x29, #0
    ldp x29, x30, [sp],#16
    ret
_unverified:
    stp x29, x30, [sp,#-16]!
    mov x29, sp
    mov x8, x0
    mov x9, x8
    adrp x16, _other@GOTPAGE
    ldr x16, [x16, _other@GOTPAGEOFF]
    blr x16
    mov x9, sp
    sub x10, x9, x8
    mov sp, x10
    sub sp, x29, #0
    ldp x29, x30, [sp],#16
    ret
_literal:
    stp x19, x20, [sp,#-48]!
    stp x21, x22, [sp,#16]
    stp x29, x30, [sp,#32]
    mov x19, x0
    mov x21, x1
    mov x0, #0
    bl _$sSS10FoundationE17LocalizationValueVMa
    mov x20, x0
    ldur x22, [x0, #-8]
    mov x8, x19
    mov x0, #12
    mov x1, #34
    bl _$sSS10FoundationE17LocalizationValueV13stringLiteralACSS_tcfC
    ldr x8, [x22, #16]
    mov x0, x21
    mov x1, x19
    mov x2, x20
    blr x8
    ldr x8, [x22, #8]
    mov x0, x19
    mov x1, x20
    blr x8
    mov x0, x21
    ldp x29, x30, [sp,#32]
    ldp x21, x22, [sp,#16]
    ldp x19, x20, [sp],#48
    ret
_bitfield:
    bfxil w0, w1, #2, #4
    ret
_flag:
    cmp w0, #7
    ccmp w1, #8, #0, eq
    cset w0, eq
    ret
.data
.p2align 3
_offset: .quad 3
ASM
clang -target arm64-apple-macos11 -c "$tmp/input.s" -o "$tmp/input.o"
ld64.lld -arch arm64 -platform_version macos 11.0 11.0 -undefined dynamic_lookup -o "$tmp/input" "$tmp/input.o"
python3 - "$cli" "$tmp" <<'PY'
import json, pathlib, re, subprocess, sys
cli, tmp = sys.argv[1], pathlib.Path(sys.argv[2])
def get(name,rc=0):
    proc=subprocess.run([cli,"func",tmp/"input",name,"--types","--json"],capture_output=True,text=True)
    assert proc.returncode==rc,(name,proc.stdout[:600],proc.stderr)
    return json.loads(proc.stdout)
get("invalid",3)
get("unverified",3)
with (tmp/"test.c").open("w") as out:
    print("#include <stdint.h>\nstatic uint64_t offset;",file=out)
    for name in ("set","clear","read","write","scan","tuple","selectWord","once","locale","flag","variable","literal","bitfield"):
        d=get(name)
        c=d["c"]
        if name=="variable":
            assert "_Alignas(16)" in c
            c=re.sub(r'0x[0-9A-F]+ULL \+ \([0-9]+\)', '(uintptr_t)&offset',c)
        if name in ("set","clear"):
            assert d["field_types"]==[]
            a,=d["indexed_accesses"]
            assert (a["base"],a["index"],a["scale"],a["access"],a["bytes"])==("a0","x8",1,"write",1)
            c,n=re.subn(r'0x[0-9A-F]+ULL \+ \([0-9]+\)', '(uintptr_t)&offset',c)
            assert n==1
        if name=="read":
            assert d["indexed_accesses"][0]["extension"]=="sxtw"
        if name=="scan":
            assert "goto repeat_" in c and "__builtin_trap()" in c
        print(c,file=out)
    print(r'''
#include <assert.h>
static int checks, cancel, once;
uint32_t rm_swift_isCancelled(void) { return ++checks==cancel; }
struct rm_metadata rm_swift_localeMetadata(uint64_t request) {
    return (struct rm_metadata){request+2,9};
}
void rm_swift_once(uint64_t token,uint64_t init) { assert(token==17 && init); once++; }
static uint64_t table[]={0, 51, 52}, metadata[]={0, 0};
struct rm_metadata rm_swift_localizationValueMetadata(uint64_t request) {
    metadata[0]=(uintptr_t)table;
    return (struct rm_metadata){(uintptr_t)&metadata[1],0};
}
void rm_swift_localizationLiteral(uint64_t out,uint64_t a,uint64_t b) {
    *(uint64_t*)(uintptr_t)out=a+b;
}
uint64_t rm_swift_initializeWithCopy(uint64_t entry,uint64_t dest,uint64_t source,uint64_t type){
    assert(entry==52 && type==(uintptr_t)&metadata[1]);
    *(uint64_t*)(uintptr_t)dest=*(uint64_t*)(uintptr_t)source;
    return dest;
}
void rm_swift_destroyValue(uint64_t entry,uint64_t value,uint64_t type){
    assert(entry==51 && type==(uintptr_t)&metadata[1]);
    *(uint64_t*)(uintptr_t)value=0;
}
int main(void){
    uint64_t first=0, second=0;
    assert(_literal((uintptr_t)&first,(uintptr_t)&second)==(uintptr_t)&second && !first && second==46);
    assert(_variable(17,29)==29);
    assert(_bitfield(0xa1,0x1c)==0xa7);
    uint8_t data[16]={0};
    for(offset=0;offset<sizeof data;offset++){
        assert(_set(data)==1 && data[offset]==1);
        assert(_clear(data)==1 && !data[offset]);
    }
    assert(_write(data,1,0x98761234)==0x98761234);
    assert(_read(data+6,UINT32_MAX)==0x1234);
    assert(_scan(data,0)==0 && checks==0);
    data[4]=7;
    assert(_scan(data,8)==4 && checks==5);
    checks=0; cancel=3;
    assert(_scan(data,8)==2 && checks==3);
    checks=0; cancel=0;
    assert(_scan(data,4)==4 && checks==4);
    assert(_selectWord(1,2,3,4)==6);
    _once(17);
    assert(once==1 && _locale(5).value==7);
    assert(_flag(7,8) && !_flag(7,9) && !_flag(0,8));
}
''',file=out)
subprocess.run(["clang","-std=c11","-Werror",tmp/"test.c","-o",tmp/"test"],check=True)
subprocess.run([tmp/"test"],check=True,timeout=5)
PY
echo "ARM64 indexed access, counted scans and Swift register returns passed"
