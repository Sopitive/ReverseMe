#!/usr/bin/env bash
# Generate an ARM64 image offline. Only compile and run the reconstructed host C.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cli=${1:-"$root/build/reverseme"}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat >"$tmp/input.s" <<'ASM'
.text
.globl _main, _fields, _overlap, _merge, _local, _wide, _copy, _retain, _carry, _back, _callback, _switch
_main:
    ret
_fields:
    add x8, x0, #8
    cbz w1, Lread
    strb w1, [x8, #3]
Lread:
    ldrb w9, [x8, #3]
    ldr x0, [x8, #8]
    add x0, x0, x9
    ret
_overlap:
    ldr x8, [x0]
    ldrh w0, [x0, #2]
    add x0, x0, x8
    ret
_merge:
    mov x8, x0
    cbz w2, Ljoin
    mov x8, x1
Ljoin:
    ldr x0, [x8]
    ret
_local:
    sub sp, sp, #32
    stp x29, x30, [sp, #16]
    str x0, [sp, #8]
    add x0, sp, #8
    bl _change
    ldr x0, [sp, #8]
    ldp x29, x30, [sp, #16]
    add sp, sp, #32
    ret
_change:
    ldr x8, [x0]
    add x8, x8, #3
    str x8, [x0]
    ret
_wide:
    movk x0, #0x1234, lsl #48
    ret
_copy:
    ldr q0, [x1, #16]
    stur q0, [x0, #1]
    ret
_retain:
    cbz w2, Lskip
    mov x0, x1
    b _swift_bridgeObjectRetain
Lskip:
    ret
_carry:
    cmp x0, #2
    sbcs xzr, x1, xzr
    b.hs Lyes
    mov w0, #0
    ret
Lyes:
    mov w0, #1
    ret
_back:
    cbz w0, Llower
Lreturn:
    add w0, w0, #7
    ret
Llower:
    bl _$sScTss5NeverORszABRs_rlE11isCancelledSbvgZ
    b Lreturn
_callback:
    ldr x19, [x0]
    blr x19
    ret
 .globl _metadata, _caller, _mutate, _guard, _badGuard, _localWitness, _accessor
_metadata:
    mov x10, x0
    adrp x9, _slot@PAGE
    ldr x0, [x9, _slot@PAGEOFF]
    cbz x0, Lmiss
    mov x1, #0
    ret
Lmiss:
    stp x29, x30, [sp,#-16]!
    mov x0, x10
    mov x1, #77
    bl _swift_getSingletonMetadata
    ldp x29, x30, [sp],#16
    ret
_caller:
    bl _metadata
    add x0, x0, x1
    ret
_mutate:
    mov x5, x5
    mov x20, x6
    mov x21, #0
    bl _$s11Observation0A9RegistrarV12withMutation2of7keyPath_q0_x_s03KeyG0Cyxq_Gq0_yKXEtKAA10ObservableRzr1_lF
    mov x0, x21
    ret
_guard:
    orr x29, x29, #0x1000000000000000
    str x29, [sp, #-16]!
    ldr x19, [x22]
    cbz x19, Ldone
    ldr x20, [x22, #8]
    mov x0, x20
    bl _swift_retain
    blr x19
    mov x0, x19
    mov x1, x20
Ldone:
    mov x0, #17
    ldr x29, [sp], #16
    and x29, x29, #0xefffffffffffffff
    ret
_badGuard:
    orr x29, x29, #0x1000000000000000
    ldr x19, [x22]
    cbz x19, Ldone2
    ldr x20, [x22, #16]
    mov x0, x20
    bl _swift_retain
    blr x19
    mov x0, x19
    mov x1, x20
Ldone2:
    and x29, x29, #0xefffffffffffffff
    ret
_accessor:
    add x0, x0, x1
    ret
_localWitness:
    stp x20, x19, [sp,#-32]!
    stp x29, x30, [sp,#16]
    mov x19, x0
    ldr x0, [x0]
    cbnz x0, Lcached
    mov x20, x3
    mov x0, x1
    mov x1, x2
    bl _accessor
    mov x1, x0
    mov x0, x20
    bl _swift_getWitnessTable
    stlr x0, [x19]
Lcached:
    ldp x29, x30, [sp,#16]
    ldp x20, x19, [sp],#32
    ret
.data
.p2align 3
_slot: .quad 0
.text
_switch:
    sub w8, w0, #2
    cmp w8, #2
    b.hi Ldefault
    adrp x9, Ltable@PAGE
    add x9, x9, Ltable@PAGEOFF
    adr x10, Lbase
    ldrh w11, [x9, x8, lsl #1]
    add x10, x10, x11, lsl #2
    br x10
Lbase:
    mov w0, #1
    ret
    mov w0, #2
    ret
Ldefault:
    mov w0, #3
    ret
.section __TEXT,__const
.p2align 1
Ltable:
    .short 2, 0, 2
ASM
sed 's/\.short 2, 0, 2/.short 2, 0/' "$tmp/input.s" >"$tmp/short.s"
sed 's/\.short 2, 0, 2/.short 2, 65535, 2/' "$tmp/input.s" >"$tmp/invalid.s"
sed 's/b.hi Ldefault/b.gt Ldefault/' "$tmp/input.s" >"$tmp/signed.s"
for f in input short invalid signed; do
    clang -target arm64-apple-macos11 -c "$tmp/$f.s" -o "$tmp/$f.o"
    ld64.lld -arch arm64 -platform_version macos 11.0 11.0 -undefined dynamic_lookup -o "$tmp/$f" "$tmp/$f.o"
done
python3 - "$cli" "$tmp" <<'PY'
import json, pathlib, re, subprocess, sys
cli, tmp = sys.argv[1], pathlib.Path(sys.argv[2])
def get(name, *args, rc=0, image="input"):
    r = subprocess.run([cli, "func", tmp/image, name, "--json", *args], capture_output=True, text=True)
    assert r.returncode == rc, (name,r.stdout[:500],r.stderr)
    return json.loads(r.stdout)
for flags, rc in [(("--asm",),0),((),0)]:
    ins = get("switch", *flags, rc=rc)["instructions"]
    assert ins[8]["switch_targets"] == [ins[i]["va"] for i in (11,9,11)], ins[8]
for image in ["short","invalid","signed"]:
    assert get("switch",rc=3,image=image)["c"] is None
    assert "switch_targets" not in get("switch","--asm",image=image)["instructions"][8]
assert get("callback",rc=3)["c"] is None
typed = get("fields","--types")
assert "struct rm_" in typed["signature"]
assert [(f["offset"],f["bytes"],f["access"]) for f in typed["field_types"]] == [(11,1,"read_write"),(16,8,"read")]
assert not get("merge","--types")["field_types"]
overlap = get("overlap","--types")
assert len(overlap["field_types"]) == 2 and all(f["overlap"] for f in overlap["field_types"])
assert "uint8_t field_0[8]" in overlap["c"]
with (tmp/"test.c").open("w") as out:
    print(typed["c"],overlap["c"],file=out)
    get("badGuard",rc=3)
    metadata=get("metadata")["c"]
    assert "struct rm_metadata _metadata" in metadata
    print("static _Atomic(uint64_t) slot;", file=out)
    print(re.sub(r"0x[0-9A-Fa-f]{8,}ULL", "(&slot)",metadata),file=out)
    for name in ["caller","mutate","guard","accessor","localWitness"]:
        print(get(name)["c"],file=out)
    for name in ["switch","change","local","wide","copy","retain","carry","back"]:
        print(get(name)["c"],file=out)
    print(r'''
#include <assert.h>
uint64_t rm_swift_bridgeObjectRetain(uint64_t v) { return v+1; }
uint32_t rm_swift_isCancelled(void) { return 1; }
struct rm_metadata rm_swift_getSingletonMetadata(uint64_t request, uint64_t desc) {
    assert(request==3 && desc==77);
    return (struct rm_metadata){18,5};
}
uint64_t rm_swift_withMutation(uint64_t a, uint64_t b, uint64_t c, uint64_t d,
                               uint64_t e, uint64_t f, uint64_t g) {
    assert(a==7 && b==1 && c==2 && d==3 && e==4 && f==5 && g==6);
    return 42;
}
static int callbacks;
uint64_t rm_swift_retain(uint64_t v) { assert(v==12); return v; }
void rm_swift_callback(uint64_t entry,uint64_t capture) {
    assert(entry==8 && capture==12);
    ++callbacks;
}
uint64_t rm_swift_lookupWitness(uint64_t desc, uint64_t metadata) {
    assert(desc==4 && metadata==5);
    return 91;
}
int main(void) {
    assert(_switch(1)==3 && _switch(2)==2 && _switch(3)==1 && _switch(4)==2 && _switch(5)==3);
    assert(_caller(3)==23);
    slot=31;
    assert(_caller(6)==31);
    assert(_mutate(1,2,3,4,5,6,7)==42);
    uint64_t ctx[2]={0,12};
    assert(_guard((uintptr_t)ctx)==17 && callbacks==0);
    ctx[0]=8;
    assert(_guard((uintptr_t)ctx)==17 && callbacks==1);
    _Atomic(uint64_t) cache=0;
    assert(_localWitness((uintptr_t)&cache,2,3,4)==91 && cache==91);
    assert(_localWitness((uintptr_t)&cache,0,0,0)==91);
    uint8_t data[48]={0};
    data[16]=4;
    assert(_fields((void*)data, 3)==7 && data[11]==3);
    assert(_fields((void*)data, 0)==7);
    assert(_local(14)==17);
    assert(_wide(UINT64_MAX)==0x1234ffffffffffffULL);
    for (int i=0;i<48;i++) data[i]=i;
    _copy((uintptr_t)data,(uintptr_t)data);
    for(int i=0;i<16;i++) assert(data[i+1]==16+i);
    assert(_retain(8,9,0)==8 && _retain(8,9,1)==10);
    assert(!_carry(1,0) && _carry(2,0) && _carry(0,1));
    assert(_back(0)==8 && _back(2)==9);
}
''',file=out)
subprocess.run(["clang","-std=c11","-Werror",tmp/"test.c","-o",tmp/"test"],check=True)
subprocess.run([tmp/"test"],check=True)
PY
echo "ARM64 typed layouts, stack addresses, branch results and halfword switches passed"
