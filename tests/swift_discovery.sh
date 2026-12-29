#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cli=${1:-"$root/build/reverseme"}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export REVERSEME_CACHE_DIR="$tmp/cache"
cat >"$tmp/input.s" <<'ASM'
.text
.globl _main, _access, _sum, _wide
_main:
    bl _access
    ret
_access:
    adrp x0,Lmetadata@PAGE
    add x0,x0,Lmetadata@PAGEOFF
    ret
_sum:
    ldp w8,w9,[x0]
    add w0,w8,w9
    ret
_wide:
    ldr x0,[x0]
    ret
.section __TEXT,__const
.p2align 2
Lmodule:
    .long 0,0
    .long Ldemo - .
Lanonymous:
    .long 2
    .long Lmodule - .
Ltype:
    .long 17
    .long Lanonymous - .
    .long Lname - .
    .long _access - .
    .long Lfields - .
    .long 2,2
Lnested:
    .long 18
    .long Ltype - .
    .long Lstate - .
    .long 0
    .long Lbad - .
    .long 0,0
Ldemo: .asciz "Demo"
Lname: .asciz "Point"
Lstate: .asciz "State"
.section __TEXT,__swift5_fieldmd
.p2align 2
Lfields:
    .long 0,0
    .short 0,16
    .long 2
    .long 2,0
    .long Lx - .
    .long 0,0,0
    .long Ly - .
    .long 0
Lbad:
    .long 0,0
    .short 2,12
    .long 0xffffffff
.section __TEXT,__swift5_reflstr
Lx: .asciz "x"
Ly: .asciz "y"
.section __TEXT,__swift5_types
.p2align 2
    .long Ltype - .
    .long Lnested - .
    .long Ltype - .
    .long 0,0x80000000,0x7ffffffc
.section __DATA_CONST,__const
.p2align 3
Lwitness:
    .space 64
    .quad 8,8,3
    .quad Lwitness
Lmetadata:
    .quad 0x200,Ltype
    .long 0,4
ASM
clang -target arm64-apple-macos11 -c "$tmp/input.s" -o "$tmp/input.o"
ld64.lld -arch arm64 -platform_version macos 11.0 11.0 -o "$tmp/input" "$tmp/input.o"
python3 - "$cli" "$tmp/input" <<'PY'
import json, subprocess, sys
cli, image = sys.argv[1:]
def get(cmd,*args):
    return json.loads(subprocess.check_output([cli,cmd,image,*args,"--json"],text=True))
for indexed in [False,True]:
    if indexed:
        get("index")
    types=get("sql","select qualified,kind,accessor_rva from swift_types order by qualified")
    assert len(types)==2 and types[0]["qualified"]=="Demo.Point" and types[0]["kind"]=="struct",types
    assert types[0]["accessor_rva"] and types[1]==dict(qualified="Demo.Point.State",kind="enum",accessor_rva=None)
    fields=get("sql","select f.name,f.ordinal,f.flags from swift_fields f join swift_types t on t.rva=f.type_rva order by f.ordinal")
    assert fields==[dict(name="x",ordinal=0,flags=2),dict(name="y",ordinal=1,flags=0)],fields
    rows=get("sql","select t.byte_size,f.byte_offset from swift_types t join swift_fields f on t.rva=f.type_rva order by f.ordinal")
    assert rows==[dict(byte_size=8,byte_offset=0),dict(byte_size=8,byte_offset=4)],rows
matches=get("funcs","demo.point")
assert matches["matched"]==1 and matches["functions"][0]["swift_metadata"]=="Demo.Point",matches
for target in ["main","swift:Demo.Point",matches["functions"][0]["rva"]]:
    summary=get("explain",target)["swift_types"]
    assert len(summary)==1 and summary[0]["qualified"]=="Demo.Point",summary
    assert [f["name"] for f in summary[0]["fields"]]==["x","y"]
    assert [f["byte_offset"] for f in summary[0]["fields"]]==[0,4]
for spec in ["Demo.Point","@"+summary[0]["rva"]]:
    d=get("func","sum","--swift-type","a0="+spec)
    assert [f["swift_field"] for f in d["field_types"]]==["x","y"],d
    assert "field_0_x" in d["c"] and "field_4_y" in d["c"],d
    assert "Demo.Point.x" in json.dumps(d["instructions"])
    subprocess.run(["clang","-std=c11","-Werror","-fsyntax-only","-x","c","-"],input=d["c"],text=True,check=True)
assert "swift_field" not in get("func","wide","--swift-type","a0=Demo.Point")["field_types"][0]
assert "swift_field" not in get("func","sum","--types")["field_types"][0]
for name in ["main","access","swift:Demo.Point"]:
    body=get("func",name,"--asm")
    assert "struct Demo.Point metadata" in json.dumps(body["instructions"]),body
# A repeated offset, out-of-bounds offset or incomplete witness table must
# leave the reflection names available without claiming a fixed layout.
import struct,pathlib
path=pathlib.Path(image)
data=path.read_bytes()
off=data.index(struct.pack("<QQQ",8,8,3))
for delta,value in ((52,0),(52,8),(16,0x400003)):
    mutated=bytearray(data)
    struct.pack_into("<I",mutated,off+delta,value)
    path.write_bytes(mutated)
    assert get("sql","select count(byte_offset) as n from swift_fields")==[{"n":0}]
    bad=subprocess.run([cli,"func",image,"sum","--swift-type","a0=Demo.Point"],capture_output=True)
    assert bad.returncode==2 and b"fixed layout" in bad.stderr
PY
echo "Swift type discovery, reflection fields and metadata annotations passed"
