#!/usr/bin/env bash
# Generate ARM64 fixtures, then run only the recovered C on the host.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cli=${1:-"$root/build/reverseme"}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat >"$tmp/sample.s" <<'ASM'
.text
.globl _main, _plus, _unknown, _overwritten, _loaded, _witness, _describe, _observe
_main:
    stp x29, x30, [sp, #-16]!
    adrp x8, _plus@PAGE
    add x8, x8, _plus@PAGEOFF
    mov x10, x8
    blr x10
    ldp x29, x30, [sp], #16
    ret
_plus:
    add x0, x0, #17
    ret
_unknown:
    blr x1
    ret
_overwritten:
    adr x8, _plus
    mov w8, w1
    blr x8
    ret
_loaded:
    adr x8, _plus
    ldr x8, [x0]
    blr x8
    ret
_witness:
    stp x21, x19, [sp, #-32]!
    stp x29, x30, [sp, #16]
    add x29, sp, #16
    mov x19, x0
    ldr x0, [x0]
    cbnz x0, Ldone
    mov x21, x2
    mov w0, #255
    blr x1
    mov x1, x0
    mov x0, x21
    bl _swift_getWitnessTable
    stlr x0, [x19]
Ldone:
    ldp x29, x30, [sp, #16]
    ldp x21, x19, [sp], #32
    ret
_describe:
    stp x20, x19, [sp, #-32]!
    stp x29, x30, [sp, #16]
    mov x19, x2
    bl _swift_getErrorValue
    ldp x20, x0, [x19]
    ldr x1, [x19, #16]
    bl _$ss5ErrorP10FoundationE20localizedDescriptionSSvg
    eor x0, x0, x1
    ldp x29, x30, [sp, #16]
    ldp x20, x19, [sp], #32
    ret
_observe:
    stp x20, x30, [sp, #-16]!
    mov x20, x3
    bl _$s11Observation0A9RegistrarV6access_7keyPathyx_s03KeyE0Cyxq_GtAA10ObservableRzr0_lF
    ldp x20, x30, [sp], #16
    ret
ASM
sed 's/stlr x0, \[x19\]/stlr x0, [x21]/' "$tmp/sample.s" >"$tmp/badslot.s"
sed 's/_swift_getWitnessTable/_someOtherCall/' "$tmp/sample.s" >"$tmp/badcall.s"
sed 's/mov w0, #255/mov w0, #7/' "$tmp/sample.s" >"$tmp/badrequest.s"
for f in sample badslot badcall badrequest; do
    clang -target arm64-apple-macos11 -c "$tmp/$f.s" -o "$tmp/$f.o"
    ld64.lld -arch arm64 -platform_version macos 11.0 11.0 -undefined dynamic_lookup \
        -o "$tmp/$f" "$tmp/$f.o"
done
python3 - "$cli" "$tmp" <<'PY'
import json, pathlib, subprocess, sys
cli, tmp = sys.argv[1], pathlib.Path(sys.argv[2])
def get(name, rc=0, binary="sample"):
    run = subprocess.run([cli, "func", tmp / binary, name, "--json"], capture_output=True, text=True)
    assert run.returncode == rc, (name, binary, run.stdout[:500], run.stderr)
    result = json.loads(run.stdout)
    if rc:
        assert result["status"] == "assembly_fallback" and result["c"] is None
        assert "blr" in result["reason"], result["reason"]
    else:
        assert result["status"] == "reconstructed_c"
    return result
for name in ["unknown", "overwritten", "loaded"]:
    get(name, 3)
for binary in ["badslot", "badcall", "badrequest"]:
    get("witness", 3, binary)
with (tmp / "test.c").open("w") as out:
    for name in ["plus", "main", "witness", "describe", "observe"]:
        f = get(name)
        if name == "witness":
            assert "memory_order_release" in f["c"]
        if name == "main":
            assert any(i["mnemonic"] == "blr" for i in f["instructions"])
        print(f["c"], file=out)
PY
cat >>"$tmp/test.c" <<'C'
#include <assert.h>
static unsigned requests, lookups, accesses;
uint64_t rm_swift_requestMetadata(uint64_t accessor, uint64_t request) {
    assert(accessor == 123 && request == 255);
    ++requests;
    return 39;
}
uint64_t rm_swift_lookupWitness(uint64_t descriptor, uint64_t metadata) {
    assert(descriptor == 456 && metadata == 39);
    ++lookups;
    return 0x100000023ULL;
}
void rm_swift_getErrorValue(uint64_t error, uint64_t scratch, uint64_t result) {
    assert(error == 1 && scratch == 2);
    uint64_t *p = (uint64_t *)(uintptr_t)result;
    p[0] = 3;
    p[1] = 4;
    p[2] = 5;
}
struct rm_swift_string rm_swift_localizedDescription(uint64_t value, uint64_t metadata, uint64_t witness) {
    assert(value == 3 && metadata == 4 && witness == 5);
    return (struct rm_swift_string){0x100000000ULL, 0x456};
}
void rm_swift_observationAccess(uint64_t registrar, uint64_t subject, uint64_t path, uint64_t witness) {
    assert(registrar == 44 && subject == 11 && path == 22 && witness == 33);
    ++accesses;
}
int main(void) {
    assert(_main(0x100000000ULL) == 0x100000011ULL);
    _Atomic(uint64_t) slot = 0;
    assert(_witness((uintptr_t)&slot, 123, 456) == 0x100000023ULL);
    assert(atomic_load_explicit(&slot, memory_order_acquire) == 0x100000023ULL);
    assert(_witness((uintptr_t)&slot, 0, 0) == 0x100000023ULL);
    assert(requests == 1 && lookups == 1);
    uint64_t values[3] = {0};
    assert(_describe(1, 2, (uintptr_t)values) == 0x100000456ULL);
    _observe(11, 22, 33, 44);
    assert(accesses == 1);
}
C
clang -std=c11 -Werror -O2 "$tmp/test.c" -o "$tmp/test"
"$tmp/test"
echo "ARM64 indirect calls and Swift witness cache passed"
