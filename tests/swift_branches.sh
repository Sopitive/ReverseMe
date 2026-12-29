#!/usr/bin/env bash
# Exercise nested Swift paths using host-side helper implementations.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cli=${1:-"$root/build/reverseme"}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/sample.s" <<'ASM'
.text
.globl _main, _lookup, _top, _middle, _indirect, _mismatch, _runtime
_main:
    orr x29, x29, #0x1000000000000000
    stp x29, x30, [sp, #-32]!
    mov x29, sp
    cbz x20, Lskip
    mov x0, x20
    bl _swift_errorRetain
    bl _$sScTss5NeverORszABRs_rlE11isCancelledSbvgZ
    tbz w0, #0, Lkeep
    str xzr, [x22, #16]
    mov x0, x20
    bl _swift_errorRelease
    b Lreturn
Lkeep:
    str x20, [x22, #16]
    b Lreturn
Lskip:
    str xzr, [sp, #16]
    ldr x8, [sp, #16]
    str x8, [x22, #24]
Lreturn:
    ldr x0, [x22, #8]
    ldp x29, x30, [sp], #32
    and x29, x29, #0xefffffffffffffff
    br x0
_lookup:
    stp x29, x30, [sp, #-16]!
    ldr x8, [x0]
    cmp x8, #0
    ccmp x8, #7, #4, ne
    b.eq Lcached
    add x0, x0, w1, sxtw
    mov w1, #4
    mov x2, #0
    mov x3, #0
    bl _swift_getTypeByMangledNameInContext2
    b Lfinish
Lcached:
    mov x0, x8
Lfinish:
    ldp x29, x30, [sp], #16
    ret
_runtime:
    stp x29, x30, [sp, #-16]!
    bl _swift_dynamicCast
    mov x1, #42
    bl _swift_getKeyPath
    ldp x29, x30, [sp], #16
    ret
_top:
    bl _middle
    ret
_middle:
    bl _indirect
    ret
_indirect:
    blr x1
    ret
_mismatch:
    cbz w0, Lwide
    bl _$sScTss5NeverORszABRs_rlE11isCancelledSbvgZ
    ret
Lwide:
    mov x0, #3
    ret
ASM
sed 's/ldr x0, \[x22, #8\]/ldr x0, [x22, #16]/' "$tmp/sample.s" >"$tmp/wrong.s"
for f in sample wrong; do
    clang -target arm64-apple-macos11 -c "$tmp/$f.s" -o "$tmp/$f.o"
    ld64.lld -arch arm64 -platform_version macos 11.0 11.0 -undefined dynamic_lookup \
        -o "$tmp/$f" "$tmp/$f.o"
done
python3 - "$cli" "$tmp" <<'PY'
import json, pathlib, subprocess, sys
cli, tmp = sys.argv[1], pathlib.Path(sys.argv[2])
def get(name, rc=0, binary="sample", asm=False):
    args = [cli, "func", tmp / binary, name, "--json"]
    if asm:
        args.append("--asm")
    run = subprocess.run(args, capture_output=True, text=True)
    assert run.returncode == rc, (name, run.stdout[:500], run.stderr)
    result = json.loads(run.stdout)
    if rc:
        assert result["c"] is None and result["status"] == "assembly_fallback"
    return result
get("main", 3, "wrong")
get("mismatch", 3)
top = get("top", 3)
middle = get("middle", asm=True)
indirect = get("indirect", asm=True)
assert top["failure_calls"] == [
    {"site": top["va"], "callee": middle["va"]},
    {"site": middle["va"], "callee": indirect["va"]}]
assert top["failing_va"] == indirect["va"] and "blr" in top["reason"]
with (tmp / "test.c").open("w") as out:
    for name in ("main", "lookup", "runtime"):
        d = get(name)
        assert d["status"] == "reconstructed_c" and not d["failure_calls"]
        print(d["c"], file=out)
PY
cat >>"$tmp/test.c" <<'C'
#include <assert.h>
static uint64_t frame[4], slot, expected;
static unsigned retains, releases, checks, resumes, lookups, cancelled;
void rm_swift_errorRetain(uint64_t error) { assert(error == 123); ++retains; }
void rm_swift_errorRelease(uint64_t error) { assert(error == 123 && !frame[2]); ++releases; }
uint32_t rm_swift_isCancelled(void) { ++checks; return cancelled; }
void rm_swift_resume(uint64_t entry, uint64_t context) {
    assert(entry == 71 && context == (uintptr_t)frame);
    ++resumes;
}
uint64_t rm_swift_getTypeByMangledNameInContext2(uint64_t p, uint64_t n, uint64_t a, uint64_t b) {
    assert(p == expected && n == 4 && !a && !b);
    ++lookups;
    return 101;
}
uint32_t rm_swift_dynamicCast(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e) {
    assert(a == 1 && b == 2 && c == 3 && d == 4 && e == 5);
    return 1;
}
uint64_t rm_swift_getKeyPath(uint64_t p, uint64_t n) { assert(p == 1 && n == 42); return 73; }
int main(void) {
    frame[1] = 71;
    frame[2] = frame[3] = 55;
    _main((uintptr_t)frame, 0);
    assert(resumes == 1 && !retains && !checks && !releases && frame[2] == 55 && !frame[3]);
    _main((uintptr_t)frame, 123);
    assert(resumes == 2 && retains == 1 && checks == 1 && !releases && frame[2] == 123);
    cancelled = 1;
    _main((uintptr_t)frame, 123);
    assert(resumes == 3 && retains == 2 && checks == 2 && releases == 1 && !frame[2]);
    assert(_lookup((uintptr_t)&slot, 0) == 0);
    slot = 7;
    assert(_lookup((uintptr_t)&slot, 0) == 7 && !lookups);
    slot = 8;
    expected = (uintptr_t)&slot - 12;
    assert(_lookup((uintptr_t)&slot, (uint32_t)-12) == 101 && lookups == 1);
    assert(_runtime(1, 2, 3, 4, 5) == 73);
}
C
clang -std=c11 -Werror -O2 "$tmp/test.c" -o "$tmp/test"
"$tmp/test"
echo "Swift ARM64 nested branches and failure diagnostics passed"
