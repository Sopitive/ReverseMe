#!/usr/bin/env bash
# No Apple SDK or Swift runtime required. Run only the recovered fixture C.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cli=${1:-"$root/build/reverseme"}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat >"$tmp/sample.s" <<'ASM'
.text
.globl _main, _done, _retry, _ordinary, _save, _overwritten
_main:
    orr x29, x29, #0x1000000000000000
    str x19, [sp, #-32]!
    stp x29, x30, [sp, #16]
    str x22, [sp, #8]
    add x29, sp, #16
    ldr x19, [x22]
    ldr x0, [x19, #8]
    ldr x22, [x22]
    str x20, [x19, #16]
    bl _swift_task_dealloc
    ldr x0, [x19, #24]
    bl _swift_release
    ldp x1, x2, [x19, #32]
    cbz x20, Lsuccess
    adrp x0, _retry@PAGE
    add x0, x0, _retry@PAGEOFF
    b Lfinish
Lsuccess:
    adrp x0, _done@PAGE
    add x0, x0, _done@PAGEOFF
Lfinish:
    ldp x29, x30, [sp, #16]
    ldr x19, [sp], #32
    and x29, x29, #0xefffffffffffffff
    b _swift_task_switch
_save:
    orr x29, x29, #0x1000000000000000
    ldp x9, x20, [x0, #16]
    str x20, [x22, #40]
    strb w9, [x22, #4]
    adrp x8, _retry@PAGE
    add x8, x8, _retry@PAGEOFF
    stp x22, x8, [x0]
    and x29, x29, #0xefffffffffffffff
    br x9
_ordinary:
    orr x29, x29, #0x1000000000000000
    adrp x1, _done@PAGE
    add x1, x1, _done@PAGEOFF
    bl _unknown
    and x29, x29, #0xefffffffffffffff
    ret
_overwritten:
    orr x29, x29, #0x1000000000000000
    adrp x8, _done@PAGE
    add x8, x8, _done@PAGEOFF
    mov w8, #1
    stp x22, x8, [x0]
    and x29, x29, #0xefffffffffffffff
    ret
_done:
    ret
_retry:
    ret
.globl _fields
_fields:
    adrp x9, _offsets@PAGE
    ldr x8, [x9, _offsets@PAGEOFF]
    adrp x9, _extra@PAGE
    ldr x10, [x9, _extra@PAGEOFF]
    cmp w8, #2
    cmp w10, #2
    ret
.data
.p2align 3
_offsets: .quad 0
_extra: .quad 0
ASM
clang -target arm64-apple-macos11 -c "$tmp/sample.s" -o "$tmp/sample.o"
ld64.lld -arch arm64 -platform_version macos 11.0 11.0 -undefined dynamic_lookup -o "$tmp/sample" "$tmp/sample.o"
python3 - "$cli" "$tmp" <<'PY'
import json, subprocess, sys
from pathlib import Path
cli,d=sys.argv[1],Path(sys.argv[2])
def get(cmd,fn,*flags,rc=0):
    p=subprocess.run([cli,cmd,d/'sample',fn,*flags,'--json'],capture_output=True,text=True)
    assert p.returncode==rc,(p.stdout,p.stderr)
    return json.loads(p.stdout)
r=get('func','main')
assembly=get('func','main','--asm')
assert r['swift_frame'] and r['status']=='reconstructed_c'
for key in ['swift_frame','continuation_candidates','other_code_references','context_accesses','instructions']:
    assert assembly[key]==r[key]
done=get('func','done','--asm')['va']
retry=get('func','retry','--asm')['va']
assert {ref['condition']:ref['target'] for ref in r['continuation_candidates']}=={'x20 == 0':done,'x20 != 0':retry}
assert any(f['role']=='incoming_x20' and f['base']=='parent' and f['offset']=='0x10' for f in r['context_accesses'])
save=get('func','save',rc=3)
assert any(f['role']=='callback_context' and f['bytes']==8 for f in save['context_accesses'])
assert any(f['offset']=='0x4' and f['bytes']==1 for f in save['context_accesses'])
assert get('xref','retry','--direct')['continuations']==[]
refs=get('xref','retry')
assert refs['refs']==[] and {f['name']:f['kind'] for f in refs['continuations']}=={'_main':'task_switch','_save':'context_store'}
assert get('callers','retry')['callers']==[]
for fn,kind in [('ordinary','possible_call_argument'),('overwritten','unresolved')]:
    row=get('func',fn,'--asm')
    assert not row['continuation_candidates']
    assert row['other_code_references'][0]['kind']==kind
unknown=get('func','ordinary',rc=3)
assert unknown['failing_va']==next(i['va'] for i in unknown['instructions'] if i['mnemonic']=='bl')
assert '_unknown' in unknown['reason']
# Two slots contain the same zero placeholder. Only the address identifies the field.
instr=get('func','fields','--asm')['instructions']
def slot(k):
    import re
    page=int(instr[k]['operands'].split(', ')[-1],16)
    off=re.search(r'#(0x[0-9a-f]+|[0-9]+)',instr[k+1]['operands'])
    return hex(page+(int(off[1],0) if off else 0))
annotations=d/'notes.json'
annotations.write_text(json.dumps([
    dict(slot=slot(0),label="left",source="fixture slots"),
    dict(slot=slot(2),label="right",source="fixture slots"),
    dict(va=instr[4]['va'],label="Color.blue",source="fixture enums"),
    dict(va=instr[5]['va'],label="Size.large",source="fixture enums")]))
notes=get('func','fields','--asm','--annotations',str(annotations))['instructions']
assert [notes[k]['annotations'][0]['label'] for k in (1,3,4,5)]==['left','right','Color.blue','Size.large']
assert 'slot 0x' in notes[1]['annotations'][0]['source']
assert notes[5]['annotations'][0]['source']=='fixture enums'
(d/'check.c').write_text(r['c']+f'\n#define DONE {done}ULL\n#define RETRY {retry}ULL\n')
PY
cat >>"$tmp/check.c" <<'C'
#include <assert.h>
static int step;
static uint64_t frame[6],error;
void rm_swift_task_dealloc(uint64_t value) {assert(step++==0 && value==23 && frame[2]==error);}
void rm_swift_release(uint64_t value) {assert(step++==1 && value==37);}
void rm_swift_task_switch(uint64_t context,uint64_t resume,uint64_t executor,uint64_t witness) {
    assert(step++==2 && context==(uintptr_t)frame);
    assert(executor==53 && witness==71);
    assert(resume==(error?RETRY:DONE));
}
int main(void){
    uintptr_t parent=(uintptr_t)frame;
    frame[1]=23;frame[3]=37;frame[4]=53;frame[5]=71;
    for(int n=0;n<2;n++){
        step=0;error=n?0x100000000ULL:0;frame[2]=17;
        _main((uintptr_t)&parent,error);
        assert(step==3);
    }
}
C
clang -std=c11 -Werror "$tmp/check.c" -o "$tmp/test"
"$tmp/test"
echo 'Swift ARM64 checks passed'
