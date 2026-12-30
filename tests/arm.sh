#!/usr/bin/env bash
# Cross-compile small fixtures. No ARM runtime or SDK needed.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
rmcli=${1:-"$root/build/reverseme"}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/sample.c" <<'C'
__declspec(dllexport) __declspec(noinline) int twice(int x) {return 2*x;}
__declspec(dllexport) __declspec(noinline) int start(int x) {return twice(x)+7;}
__declspec(dllexport) int large(int x) {
    volatile int a[2048];
    a[x&2047]=x;
    return twice(a[x&2047])+1;
}
__declspec(dllexport) unsigned mix(unsigned x,unsigned y){return (x+3*y)^7;}
__declspec(dllexport) int max2(int x,int y){return x>y?x:y;}
__declspec(dllexport) int tail(int x){return twice(x);}
__declspec(dllexport) int outer(int x){return start(x)+1;}
__declspec(dllexport) int repeat(int x){return twice(twice(x))+1;}
__declspec(dllexport) __declspec(noinline) int cycle(int x){
    if (!x) return 0;
    volatile int y=cycle(x-1);
    return y+1;
}
C
for arch in aarch64 armv7; do
    pe="$tmp/$arch.exe"
    clang -target "$arch-pc-windows-msvc" -O1 -mno-stack-arg-probe -c "$tmp/sample.c" -o "$tmp/sample.obj"
    lld-link /entry:start /subsystem:console /nodefaultlib "/out:$pe" "$tmp/sample.obj"
    "$rmcli" funcs "$pe" --json > "$tmp/list"
    llvm-readobj --unwind "$pe" > "$tmp/unwind"
    read -r inner va < <(python3 - "$tmp/list" "$tmp/unwind" <<'PY'
import json, re, sys
functions = json.load(open(sys.argv[1]))["functions"]
assert {f["name"] for f in functions} == {"twice","start","large","mix","max2","tail","outer","repeat","cycle"}
records = re.findall(r'Function: (0x[\da-fA-F]+).*?FunctionLength: (\d+)',open(sys.argv[2]).read(),re.S)
lengths = {int(address,16)&~1:int(size) for address,size in records}
for f in functions:
    assert f["size"] == lengths.get(int(f["va"],16),0)
    if f["name"] == "start":
        assert f["size"] > 4
        print(hex(int(f["rva"],16)+4),f["va"])
PY
    )
    "$rmcli" entry "$pe+$inner" | grep -q 'Function : start'
    "$rmcli" func "$pe" start --asm > "$tmp/asm"
    grep -Eq ' +bl +' "$tmp/asm"
    "$rmcli" func "$pe" "$va" --asm | cmp - "$tmp/asm"
    "$rmcli" func test.dll start --dll "$pe" --asm | cmp - "$tmp/asm"
    "$rmcli" func "$pe" --asm | cmp - "$tmp/asm"
    "$rmcli" func "$pe" large --asm | grep -Eq ' +bl +'
    # Compile the emitted C and check behavior on boundary values.
    : > "$tmp/recovered.c"
    for fn in twice start mix max2 tail; do
        "$rmcli" func "$pe" "$fn" >> "$tmp/recovered.c"
    done
    cat >> "$tmp/recovered.c" <<'C'
#include <assert.h>
int main(void) {
    uint32_t values[] = {0, 1, 42, 0x7fffffff, 0x80000000, 0xffffffff};
    for (int i=0; i<6; ++i) for (int j=0; j<6; ++j) {
        uint32_t x=values[i], y=values[j];
        assert(twice(x)==2*x && start(x)==2*x+7 && tail(x)==2*x);
        assert(mix(x,y)==((x+3*y)^7));
        assert(max2(x,y)==((int32_t)x>(int32_t)y?x:y));
    }
}
C
    clang -std=c11 -Werror "$tmp/recovered.c" -o "$tmp/check"
    "$tmp/check"
    # A debug build spills arguments to fixed stack slots.
    clang -target "$arch-pc-windows-msvc" -O0 -mno-stack-arg-probe -c "$tmp/sample.c" -o "$tmp/debug.obj"
    lld-link /entry:start /subsystem:console /nodefaultlib "/out:$tmp/debug.exe" "$tmp/debug.obj"
    "$rmcli" func "$tmp/debug.exe" twice > "$tmp/debug.c"
    "$rmcli" func "$tmp/debug.exe" start >> "$tmp/debug.c"
    echo 'int main(void) {return start(8)!=23;}' >> "$tmp/debug.c"
    clang -std=c11 -Werror "$tmp/debug.c" -o "$tmp/debug-check"
    "$tmp/debug-check"
    code=0
    "$rmcli" func "$pe" large > "$tmp/fallback" || code=$?
    [[ $code == 3 ]]
    grep -q 'Showing assembly' "$tmp/fallback"
    python3 - "$rmcli" "$pe" <<'PY'
import json, subprocess, sys
cli,pe=sys.argv[1:]
def graph(verb,*args,rc=0):
    p=subprocess.run([cli,verb,pe,*args,'--json'],capture_output=True,text=True)
    assert p.returncode==rc,(p.args,p.stdout,p.stderr)
    return json.loads(p.stdout)
refs=graph('xref','twice')['refs']
assert len({r['site'] for r in refs})==len(refs)
assert [r['name'] for r in refs].count('repeat')==2,refs
assert any(r['name']=='tail' and r['kind']=='tail' for r in refs),refs
assert {r['name'] for r in graph('callers','twice')['callers']}=={'repeat','large','start','tail'}
assert [r['name'] for r in graph('callees','repeat')['callees']]==['twice']
assert [r['fn'] for r in graph('calltree','outer')['nodes']]==['outer','start','twice']
assert graph('calltree','twice','--in','--max','2')['truncated']
assert graph('calltree','cycle')['nodes'][-1]['seen']
assert [r['name'] for r in graph('callpath','twice','outer','--up')['path']]==['twice','start','outer']
assert not graph('callpath','outer','twice','--max-depth','1',rc=3)['found']
PY
    if "$rmcli" func "$pe" 0x2000 2>/dev/null; then exit 1; fi
done
echo 'int plus(int x) { return x+7; }' > "$tmp/plus.c"
for mode in arm thumb aarch64; do
    args=(-target armv7-none-eabi "-m$mode")
    if [[ $mode == aarch64 ]]; then args=(-target aarch64-none-elf); fi
    clang "${args[@]}" -O2 -c "$tmp/plus.c" -o "$tmp/plus.o"
    ld.lld --image-base=0 -Ttext=0x1000 -e plus "$tmp/plus.o" -o "$tmp/plus.elf"
    "$rmcli" func "$tmp/plus.elf" plus | grep -q 'return'
    "$rmcli" elf "$tmp/plus.o" --dis plus | grep -q 'add'
    "$rmcli" elf "$tmp/plus.elf" --dis plus > "$tmp/asm"
    "$rmcli" elf "$tmp/plus.elf" --dis 0x1000 | cmp - "$tmp/asm"
    case $mode in
        arm) grep -Fq '[ARM]' "$tmp/asm" ;;
        aarch64) grep -Fq '[AArch64]' "$tmp/asm" ;;
        thumb)
            grep -Fq '[ARM, Thumb]' "$tmp/asm"
            "$rmcli" elf "$tmp/plus.elf" --dis 0x1001 | cmp - "$tmp/asm"
            "$rmcli" elf "$tmp/plus.elf" --dis 0x1002 | grep -q 'bx .*lr'
            llvm-strip --strip-all "$tmp/plus.elf"
            "$rmcli" elf "$tmp/plus.elf" --dis 0x1001 | grep -q 'bx .*lr'
            ;;
    esac
done
# Branch with link and exchange crosses from ARM to a Thumb function.
cat > "$tmp/mixed.s" <<'ASM'
.syntax unified
.text
.arm
.global first
.type first,%function
first:
 push {r11, lr}
 blx second
 add r0,r0,#1
 pop {r11,pc}
.size first,.-first
.thumb
.thumb_func
.global second
.type second,%function
second:
 adds r0,#2
 bx lr
.size second,.-second
ASM
clang -target armv7-none-eabi -c "$tmp/mixed.s" -o "$tmp/mixed.o"
ld.lld -e first "$tmp/mixed.o" -o "$tmp/mixed"
"$rmcli" func "$tmp/mixed" first > "$tmp/mixed.c"
"$rmcli" func "$tmp/mixed" second >> "$tmp/mixed.c"
echo 'int main(void){return first(10)!=13;}' >> "$tmp/mixed.c"
clang -std=c11 -Werror "$tmp/mixed.c" -o "$tmp/check"
"$tmp/check"
"$rmcli" calltree "$tmp/mixed" first | grep -q 'second'
echo 'ARM PE and ELF checks passed'
