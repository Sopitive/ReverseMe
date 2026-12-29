#!/usr/bin/env bash
# Validate calling convention evidence without an Apple SDK or Swift runtime.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cli=${1:-"$root/build/reverseme"}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat >"$tmp/input.s" <<'ASM'
.text
.globl _main, _project, _empty, _getter, _capture, _unused, _returned, _consumed, _observer, _badPointer
_main:
    b _getter
_project:
    ret
_empty:
    ret
_getter:
    stp x19, x30, [sp, #-16]!
    mov x19, x8
    ldrb w8, [x0, #7]
    strb w8, [x19]
    ldp x19, x30, [sp], #16
    ret
_badPointer:
    mov w8, w1
    b _getter
_register:
    adrp x2, _capture@PAGE
    add x2, x2, _capture@PAGEOFF
    add x3, sp, #16
    bl _$s11Observation0A9RegistrarV12withMutation2of7keyPath_q0_x_s03KeyG0Cyxq_Gq0_yKXEtKAA10ObservableRzr1_lF
    ret
_capture:
    stp x19, x30, [sp, #-16]!
    mov x19, x21
    ldr x8, [x20, #16]
    ldrb w9, [x20, #24]
    strb w9, [x8, #1]
    mov x21, x19
    ldp x19, x30, [sp], #16
    ret
_unused:
    stp x20, x30, [sp, #-16]!
    mov x20, x1
    bl _observer
    mov w0, #5
    ldp x20, x30, [sp], #16
    ret
_returned:
    mov x20, x1
    bl _observer
    ret
_consumed:
    mov x20, x1
    bl _observer
    add x0, x0, #1
    ret
_observer:
    stp x19, x30, [sp, #-16]!
    mov x19, x20
    and w0, w0, #0xff
    bl _helper
    ldr x8, [x19]
    blr x8
    bl _$s11Observation0A9RegistrarV6access_7keyPathyx_s03KeyE0Cyxq_GtAA10ObservableRzr0_lF
    ldp x19, x30, [sp], #16
    ret
_helper:
    add w0, w0, #3
    ret
.section __DATA_CONST,__const
.p2align 3
Ltable:
    .quad _helper, _helper, _helper, _helper
    .quad _helper, _helper, _helper, _helper
    .quad 1, 1, 0xfd00200000
    .quad _helper, _project, _helper
    .quad 0, Ltable, 0x201
ASM
sed 's/Ltable, 0x201/Ltable, 0x200/' "$tmp/input.s" >"$tmp/struct.s"
sed 's/0xfd00200000/0xfd00000000/' "$tmp/input.s" >"$tmp/flags.s"
sed 's/add x3, sp, #16/mov x2, x3/' "$tmp/input.s" >"$tmp/clobber.s"
sed 's/and w0, w0/and w0, w2/' "$tmp/input.s" >"$tmp/extra.s"
for f in input struct flags clobber extra; do
    clang -target arm64-apple-macos11 -c "$tmp/$f.s" -o "$tmp/$f.o"
    ld64.lld -arch arm64 -platform_version macos 11.0 11.0 -undefined dynamic_lookup -o "$tmp/$f" "$tmp/$f.o"
done
python3 - "$cli" "$tmp" <<'PY'
import json, pathlib, subprocess, sys
cli, tmp = sys.argv[1], pathlib.Path(sys.argv[2])
def get(name, rc=0, image="input", typed=False):
    run = subprocess.run([cli,"func",tmp/image,name,"--json"]+(["--types"] if typed else []),
                         capture_output=True,text=True)
    assert run.returncode == rc, (name,image,run.stdout[:700],run.stderr)
    d=json.loads(run.stdout)
    assert (d["c"] is None)==bool(rc)
    return d
get("empty",4)
get("project",4,"struct")
get("project",4,"flags")
get("capture",3,"clobber")
get("badPointer",3)
get("unused",3,"extra")
get("returned",3)
get("consumed",3)
observer=get("observer",3)
caller=get("unused")
assert len(caller["inferred_calls"])==1
assert caller["inferred_calls"][0]["callee"]==observer["va"]
assert "resultX8" in get("getter",typed=True)["signature"]
assert any(x["base"]=="resultX8" and x["access"]=="write" for x in get("getter",typed=True)["field_types"])
assert "void *value, const void *metadata" in get("project",typed=True)["signature"]
with (tmp/"test.c").open("w") as out:
    for name in ["project","getter","main","capture","unused"]:
        print(get(name)["c"],file=out)
    print(r'''
#include <assert.h>
static unsigned calls;
void rm_effect__observer(uint32_t arg,uint64_t context){
    assert(arg==9 && context==42);
    ++calls;
}
int main(void){
    uint8_t data[8]={0},result=0;
    data[7]=73;
    _main((uintptr_t)data,(uintptr_t)&result);
    assert(result==73);
    _project(&result,0);
    assert(result==73);
    uint64_t capture[]={0,0,(uintptr_t)data,92};
    _capture((uintptr_t)capture);
    assert(data[1]==92);
    assert(_unused(9,42)==5 && calls==1);
}
''',file=out)
subprocess.run(["clang","-std=c11","-Werror",tmp/"test.c","-o",tmp/"test"],check=True)
subprocess.run([tmp/"test"],check=True)
PY
echo "Swift enum, indirect result, capture and observer interface checks passed"
