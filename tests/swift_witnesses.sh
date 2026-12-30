#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cli=${1:-"$root/build/reverseme"}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export REVERSEME_CACHE_DIR="$tmp/cache"
cat >"$tmp/input.s" <<'ASM'
.text
.globl _main,_proxy,_copy,_destroy,_destroyOther,_shared,_forward,_prefix,_conflict,_merge,_clobber
_main:
    ret
_proxy:
    b _copy
_copy:
    ldp w8,w9,[x1]
    stp w8,w9,[x0]
    ret
_destroy:
    str wzr,[x0,#4]
    ret
_destroyOther:
    str wzr,[x0]
    ret
_shared:
    ldr w8,[x1]
    str w8,[x0]
    ret
_forward:
    ldr w8,[x2,#4]
    mov x0,x2
    b _destroy
_prefix:
    add x0,x0,#4
    b _destroy
_conflict:
    cbz w1,Lalt
    b _destroy
Lalt:
    b _destroyOther
_merge:
    cbz w1,Ljoin
    mov x0,x2
Ljoin:
    b _destroy
_clobber:
    bl _main
    b _destroy
.section __TEXT,__const
.p2align 2
Lmodule:
    .long 0,0
    .long Ldemo - .
Lpoint:
    .long 17
    .long Lmodule - .
    .long Lname - .
    .long 0
    .long Lfields - .
    .long 2,2
Lother:
    .long 17
    .long Lmodule - .
    .long LotherName - .
    .long 0
    .long Lfields - .
    .long 2,2
Ldemo: .asciz "Demo"
Lname: .asciz "Point"
LotherName: .asciz "Other"
.section __TEXT,__swift5_fieldmd
.p2align 2
Lfields:
    .long 0,0
    .short 0,12
    .long 2
    .long 2,0
    .long Lx - .
    .long 2,0
    .long Ly - .
.section __TEXT,__swift5_reflstr
Lx: .asciz "x"
Ly: .asciz "y"
.section __TEXT,__swift5_types
.p2align 2
    .long Lpoint - .
    .long Lother - .
.section __DATA_CONST,__const
.p2align 3
Lwitness:
    .quad 0,_destroy,_copy,_shared,0,0,0,0
    .quad 8,8,3
    .quad Lwitness
    .quad 0x200,Lpoint
    .long 0,4
LotherWitness:
    .quad 0,_destroyOther,0,_shared,0,0,0,0
    .quad 8,8,3
    .quad LotherWitness
    .quad 0x200,Lother
    .long 0,4
ASM
clang -target arm64-apple-macos11 -c "$tmp/input.s" -o "$tmp/input.o"
ld64.lld -arch arm64 -platform_version macos 11.0 11.0 -o "$tmp/input" "$tmp/input.o"
python3 - "$cli" "$tmp/input" <<'PY'
import json, subprocess, sys
cli, image = sys.argv[1:]
def get(cmd,*args):
    return json.loads(subprocess.check_output([cli,cmd,image,*args,"--json"],text=True))
for cached in (False,True):
    if cached:
        get("index")
    rows=get("sql","select role,shared from swift_witnesses order by role")
    assert len(rows)==5 and sum(x["shared"] for x in rows)==2,rows
    assert rows[-1]["role"]=="initializeWithCopy"
d=get("func","copy","--types")
assert [v["base"] for v in d["swift_arguments"]]==["a0","a1"],d
assert all(v["swift_type"]=="Demo.Point" for v in d["swift_arguments"])
assert [f["swift_field"] for f in d["field_types"]]==["x","y","x","y"],d
assert "field_4_y" in d["c"]
subprocess.run(["clang","-std=c11","-Werror","-fsyntax-only","-x","c","-"],input=d["c"],text=True,check=True)
proxy=get("func","proxy","--types")
assert not proxy["field_types"] and "Demo_Point *ptr_a0" in proxy["signature"],proxy
assert len(proxy["swift_arguments"])==2
subprocess.run(["clang","-std=c11","-Werror","-fsyntax-only","-x","c","-"],input=proxy["c"],text=True,check=True)
def arguments(name,*args):
    return get("func",name,"--types","--asm",*args)["swift_arguments"]
forward=get("func","forward","--types","--asm")
assert forward["swift_arguments"][0]["base"]=="a2",forward
assert forward["field_types"][0]["swift_field"]=="y"
assert "witness call destroy" in forward["swift_arguments"][0]["source"]
for name in ("prefix","shared","merge","conflict","clobber"):
    assert arguments(name)==[],name
manual=arguments("destroy","--swift-type","a0=Demo.Other")
assert manual[0]["source"]=="--swift-type" and manual[0]["swift_type"]=="Demo.Other"
PY
echo "Swift witness inference, direct calls, ambiguous origins and explicit overrides passed"
