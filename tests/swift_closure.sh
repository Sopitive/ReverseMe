#!/usr/bin/env bash
# Exercise both sides of an async dispatch with synthetic closure descriptors.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cli=${1:-"$root/build/reverseme"}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/sample.s" <<'ASM'
.text
.globl _main, _first, _second
_main:
    orr x29, x29, #0x1000000000000000
    sub sp, sp, #48
    stp x29, x30, [sp, #32]
    str x19, [sp, #16]
    add x29, sp, #32
    ldrb w8, [x22]
    cbz w8, Lzero
    ldp x9, x20, [x22, #8]
    ldp w10, w0, [x9]
    sxtw x10, w10
    add x10, x9, x10
    str x10, [sp, #8]
    bl _swift_task_alloc
    adrp x8, _first@PAGE
    add x8, x8, _first@PAGEOFF
    b Ljoin
Lzero:
    ldp x9, x20, [x22, #24]
    ldp w10, w19, [x9]
    sxtw x10, w10
    add x10, x9, x10
    str x10, [sp, #8]
    mov x0, x20
    bl _swift_retain
    mov w0, w19
    bl _swift_task_alloc
    adrp x8, _second@PAGE
    add x8, x8, _second@PAGEOFF
Ljoin:
    stp x22, x8, [x0]
    mov x22, x0
    ldp x0, x19, [sp, #8]
    ldp x29, x30, [sp, #32]
    and x29, x29, #0xefffffffffffffff
    add sp, sp, #48
    br x0
_first:
    ret
_second:
    ret
ASM
# A data value instead of a resume address must prevent reconstruction.
sed 's/stp x22, x8, /stp x22, x20, /' "$tmp/sample.s" > "$tmp/data.s"
sed 's/mov x22, x0/mov x22, x20/' "$tmp/sample.s" > "$tmp/wrong.s"
sed 's/add x8, x8, _second@PAGEOFF/mov x8, x20/' "$tmp/sample.s" > "$tmp/partial.s"
sed 's/br x0/br x20/' "$tmp/sample.s" > "$tmp/target.s"
for f in sample data wrong partial target; do
    clang -target arm64-apple-macos11 -c "$tmp/$f.s" -o "$tmp/$f.o"
    ld64.lld -arch arm64 -platform_version macos 11.0 11.0 -undefined dynamic_lookup \
        -o "$tmp/$f" "$tmp/$f.o"
done
python3 - "$cli" "$tmp" <<'PY'
import json, pathlib, subprocess, sys
cli, tmp = sys.argv[1], pathlib.Path(sys.argv[2])
def get(binary, name, *opts, rc=0):
    run = subprocess.run([cli, "func", tmp / binary, name, "--json", *opts], capture_output=True, text=True)
    assert run.returncode == rc, (binary, run.stdout, run.stderr)
    return json.loads(run.stdout)
for binary in ("data", "wrong", "partial", "target"):
    assert get(binary, "main", rc=3)["status"] == "assembly_fallback"
main = get("sample", "main")
assert main["status"] == "reconstructed_c"
targets = [get("sample", n, "--asm")["va"] for n in ("first", "second")]
assert [r["target"] for r in main["continuation_candidates"]] == targets
with (tmp / "test.c").open("w") as out:
    print(main["c"], file=out)
    print("#define FIRST", targets[0] + "ULL", file=out)
    print("#define SECOND", targets[1] + "ULL", file=out)
PY
cat >> "$tmp/test.c" <<'C'
#include <assert.h>
static uint64_t parent[5], child[8], entry, capture;
static unsigned allocations, retains, calls;
uint64_t rm_swift_task_alloc(uint64_t size) {
    assert(size == (parent[0] ? 32 : 64));
    ++allocations;
    return (uintptr_t)child;
}
uint64_t rm_swift_retain(uint64_t value) {
    assert(value == 22);
    ++retains;
    return value;
}
void rm_swift_invokeClosure(uint64_t address, uint64_t context, uint64_t object) {
    assert(context == (uintptr_t)child && child[0] == (uintptr_t)parent);
    assert(child[1] == (parent[0] ? FIRST : SECOND));
    assert(entry == address && capture == object);
    ++calls;
}
int main(void) {
    uint32_t left[] = {(uint32_t)-12, 32}, right[] = {28, 64};
    parent[0] = 1;
    parent[1] = (uintptr_t)left;
    parent[2] = capture = 11;
    entry = (uintptr_t)left - 12;
    _main((uintptr_t)parent);
    assert(allocations == 1 && calls == 1 && !retains);
    parent[0] = parent[1] = 0;
    parent[3] = (uintptr_t)right;
    parent[4] = capture = 22;
    entry = (uintptr_t)right + 28;
    _main((uintptr_t)parent);
    assert(allocations == 2 && calls == 2 && retains == 1);
}
C
clang -std=c11 -Werror -O2 "$tmp/test.c" -o "$tmp/test"
"$tmp/test"
echo "Swift ARM64 closure dispatch passed"
