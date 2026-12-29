#!/usr/bin/env bash
# Generate only fixture Mach-O files. Run the emitted C on the host.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cli=${1:-"$root/build/reverseme"}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export REVERSEME_CACHE_DIR="$tmp/cache"
cat >"$tmp/input.s" <<'ASM'
.text
.globl _main, _set, _wrong, _encode, _invalid, _spill, _destroy, _otherType
_main:
    bl _objc_msgSend
    bl ___chkstk_darwin
    ret
_set:
    mov x3,x2
    mov x2,x1
    bl Lset
    ret
_wrong:
    bl Lwrong
    ret
_encode:
    stp x20,x21,[sp,#-32]!
    stp x29,x30,[sp,#16]
    mov x20,x3
    mov x21,#0
    bl _$s10Foundation11JSONEncoderC6encodeyAA4DataVxKSERzlFTj
    cbnz x21,Lerr
    add x0,x0,x1
    b Ldone
Lerr:
    mov x0,x21
Ldone:
    ldp x29,x30,[sp,#16]
    ldp x20,x21,[sp],#32
    ret
_invalid:
    mov x20,x3
    bl _$s10Foundation11JSONEncoderC6encodeyAA4DataVxKSERzlFTj
    ret
_destroy:
    adrp x1, _$s10Foundation4DataVN@GOTPAGE
    ldr x1, [x1, _$s10Foundation4DataVN@GOTPAGEOFF]
    ldur x8,[x1,#-8]
    ldr x8,[x8,#8]
    blr x8
    ret
_otherType:
    adrp x1, _other@GOTPAGE
    ldr x1, [x1, _other@GOTPAGEOFF]
    ldur x8,[x1,#-8]
    ldr x8,[x8,#8]
    blr x8
    ret
_spill:
    stp x29,x30,[sp,#-16]!
    mov x29,sp
    sub sp,sp,#32
    mov x11,sp
    mov x8,x0
    mov x9,x8
    adrp x16, ___chkstk_darwin@GOTPAGE
    ldr x16, [x16, ___chkstk_darwin@GOTPAGEOFF]
    blr x16
    mov x9,sp
    add x10,x8,#15
    and x12,x10,#0xfffffffffffffff0
    sub x9,x9,x12
    str x9,[x11,#8]
    mov sp,x9
    str x1,[x9]
    sub x13,x29,#24
    ldr x14,[x13]
    ldr x0,[x14]
    sub sp,x29,#0
    ldp x29,x30,[sp],#16
    ret
.section __TEXT,__objc_stubs,regular,pure_instructions
Lset:
    adrp x1,Lref@PAGE
    ldr x1,[x1,Lref@PAGEOFF]
    adrp x16,_objc_msgSend@GOTPAGE
    ldr x16,[x16,_objc_msgSend@GOTPAGEOFF]
    br x16
Lwrong:
    adrp x1,Lref@PAGE
    ldr x1,[x1,Lref@PAGEOFF]
    adrp x16,_other@GOTPAGE
    ldr x16,[x16,_other@GOTPAGEOFF]
    br x16
.section __DATA,__objc_selrefs,regular,no_dead_strip
.p2align 3
Lref: .quad Lname
.section __TEXT,__objc_methname,cstring_literals
Lname: .asciz "setObject:forKey:"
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
def query(verb,*args):
    return json.loads(subprocess.check_output([cli,verb,tmp/"input",*args,"--json"],text=True))
selectors=query("sql","select name from objc_selectors")
assert selectors==[{"name":"setObject:forKey:"}],selectors
assert query("explain","set")["objc_selectors"][0]["name"]=="setObject:forKey:"
assert not query("explain","wrong")["objc_selectors"]
assert "rm_swift_destroyValue(" in get("destroy")["c"]
for name in ("wrong","invalid","otherType"):
    assert get(name,3)["status"]=="assembly_fallback"
with (tmp/"test.c").open("w") as out:
    for name in ("set","encode","spill"):
        d=get(name)
        if name=="set":
            assert "Objective-C selector stub" in json.dumps(d["instructions"])
        print(d["c"],file=out)
    print(r'''
#include <assert.h>
static unsigned calls;
void rm_objc_setObject_forKey_(uint64_t receiver,uint64_t object,uint64_t key) {
    assert(receiver==1 && object==2 && key==3);
    calls++;
}
struct rm_encoded_data rm_swift_encodeJSON(uint64_t encoder,uint64_t value,uint64_t metadata,uint64_t witness){
    assert(encoder==4 && metadata==2 && witness==3);
    return (struct rm_encoded_data){5,8,value};
}
int main(void){
    _set(1,2,3);
    assert(calls==1);
    assert(_encode(0,2,3,4)==13);
    assert(_encode(42,2,3,4)==42);
    assert(_spill(17,23)==23);
}
''',file=out)
# Keep the verified dispatch sequence, change only the selector.
binary=tmp/"input"
binary.write_bytes(binary.read_bytes().replace(b"setObject:forKey:",b"newObject:forKey:"))
unknown=get("set",3)
assert unknown["status"]=="assembly_fallback"
assert "newObject:forKey:" in json.dumps(unknown["instructions"])
subprocess.run(["clang","-std=c11","-Werror",tmp/"test.c","-o",tmp/"test"],check=True)
subprocess.run([tmp/"test"],check=True,timeout=5)
PY
echo "Swift Foundation, selector stubs and dynamic spills passed"
