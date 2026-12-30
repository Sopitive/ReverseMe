#!/usr/bin/env bash
# Local, SDK-free fixtures. Only the C recovered from this test runs.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cli=${1:-"$root/build/reverseme"}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/ops.s" <<'ASM'
.text
.globl _main, _saved, _selectop, _empty, _frame, _badtag, _shift, _async, _choose, _mask
_main:
    b _saved
_saved:
    stp x20, x19, [sp, #-16]!
    add w0, w0, #7
    ldp x20, x19, [sp], #16
    ret
_selectop:
    cbz w0, Lzero
    mov w0, #1
Lzero:
    ret
_empty:
    ret
_frame:
    orr x29, x29, #0x1000000000000000
    add w0, w0, #7
    and x29, x29, #0xefffffffffffffff
    ret
_badtag:
    orr x29, x29, #0x1000000000000000
    ret
_shift:
    lsl w0, w0, w1
    ret
_async:
    orr x29, x29, #0x1000000000000000
    str x19, [sp, #-32]!
    stp x29, x30, [sp, #16]
    str x22, [sp, #8]
    add x29, sp, #16
    ldrb w0, [x22, #1]
    ldp x29, x30, [sp, #16]
    ldr x19, [sp], #32
    and x29, x29, #0xefffffffffffffff
    ret
_choose:
    cmp w0, #5
    b.hi Llarge
    mov w0, #7
    ret
Llarge:
    mov w0, #13
    ret
_mask:
    orr x0, x0, #0x1000000000000000
    ret
ASM
clang -target arm64-apple-macos11 -c "$tmp/ops.s" -o "$tmp/ops.o"
ld64.lld -arch arm64 -platform_version macos 11.0 11.0 -o "$tmp/arm64" "$tmp/ops.o"
echo 'int main(void){return 1;}' | clang -target x86_64-apple-macos11 -x c -c - -o "$tmp/intel.o"
ld64.lld -arch x86_64 -platform_version macos 11.0 11.0 -o "$tmp/intel" "$tmp/intel.o"
llvm-lipo -create "$tmp/intel" "$tmp/arm64" -output "$tmp/universal"
mkdir -p "$tmp/Demo.app/Contents/MacOS"
cp "$tmp/universal" "$tmp/Demo.app/Contents/MacOS/Demo"
llvm-strip -o "$tmp/stripped" "$tmp/arm64"
head -c 100 "$tmp/universal" > "$tmp/broken"
python3 - "$cli" "$tmp" <<'PY'
from pathlib import Path
import json,subprocess,sys
cli=sys.argv[1]
d=Path(sys.argv[2])
def get(file,*args,rc=0,cmd='func'):
    p=subprocess.run([cli,cmd,d/file,*args,'--json'],capture_output=True,text=True)
    assert p.returncode==rc,(args,p.stdout,p.stderr)
    return json.loads(p.stdout)
thin=get('arm64',cmd='funcs')
assert thin['format']=='Mach-O' and thin['arch']=='ARM64'
assert len(thin['functions'])==10
assert [f['va'] for f in thin['functions']]==[f['va'] for f in get('stripped',cmd='funcs')['functions']]
for file in ['universal','Demo.app']:
    assert get(file,'saved')['c']==get('arm64','_saved')['c']
    assert get(file)['name']=='_main'
assert get('intel','main','--asm')['arch']=='x86_64'
assert get('arm64','empty',rc=4)['status']=='unknown_signature'
bad=get('arm64','badtag',rc=3)
assert bad['status']=='assembly_fallback' and bad['failing_va']==bad['va'] and bad['c'] is None
assert get('arm64','badtag','--asm')['status']=='assembly'
assert get('arm64','saved',cmd='xref')['refs'][0]['name']=='_main'
assert subprocess.run([cli,'funcs',d/'broken'],capture_output=True).returncode==2
with (d/'recover.c').open('w') as f:
    for fn in ['saved','selectop','frame','shift','async','choose','mask']:
        obj=get('arm64',fn)
        assert obj['status']=='reconstructed_c'
        if fn=='async': assert obj['swift_frame']
        f.write(obj['c'])
PY
cat >>"$tmp/recover.c" <<'C'
#include <assert.h>
int main(void){
    unsigned char context[]={0,42};
    assert(_async((uintptr_t)context)==42);
    assert(_selectop(0)==0 && _selectop(15)==1);
    assert(_saved(2)==9 && _frame(2)==9 && _shift(3,34)==12);
    assert(_choose(5)==7 && _choose(6)==13);
    assert(_mask(1)==0x1000000000000001ULL);
}
C
clang -std=c11 -Werror "$tmp/recover.c" -o "$tmp/check"
"$tmp/check"
echo 'Mach-O and ARM64 reconstruction checks passed'
