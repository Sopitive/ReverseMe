#!/usr/bin/env bash
# Link a synthetic Mach-O and exercise its reconstructed C on the host.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cli=${1:-"$root/build/reverseme"}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat >"$tmp/input.s" <<'ASM'
.text
.globl _main, _plain, _narrow, _access, _skip, _fixed, _forward, _spill, _overlap, _compare, _tag
_main:
    stp x20, x30, [sp, #-16]!
    mov x20, x1
    bl _plain
    ldp x20, x30, [sp], #16
    ret
_plain:
    ldr x8, [x20]
    add x0, x0, x8
    ret
_narrow:
    mov w20, w1
    bl _plain
    ret
_access:
    stp x20, x30, [sp, #-16]!
    ldr x0, [x20]
    bl _swift_bridgeObjectRetain
    ldp x20, x30, [sp], #16
    ret
_skip:
    tst w1, #1
    b.eq Ldone
    b _swift_bridgeObjectRelease
Ldone:
    ret
_forward:
    b _skip
_spill:
    sub sp, sp, #16
    strb w0, [sp, #1]
    strh w1, [sp, #2]
    ldrb w8, [sp, #1]
    ldrh w9, [sp, #2]
    orr w0, w8, w9, lsl #8
    add sp, sp, #16
    ret
_overlap:
    sub sp, sp, #16
    str x0, [sp]
    strb w1, [sp, #2]
    ldr x0, [sp]
    add sp, sp, #16
    ret
_compare:
    stp x29, x30, [sp, #-16]!
    bl _$ss27_stringCompareWithSmolCheck__9expectingSbs11_StringGutsV_ADs01_G16ComparisonResultOtF
    ldp x29, x30, [sp], #16
    ret
_tag:
    cmp w0, w1, uxtb
    csel w0, w2, w3, eq
    ret
_fixed:
    adrp x8, _cache@PAGE
    ldr x0, [x8, _cache@PAGEOFF]
    cbz x0, Lmiss
    ret
Lmiss:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    adrp x0, _plain@PAGE
    add x0, x0, _plain@PAGEOFF
    adrp x1, _access@PAGE
    add x1, x1, _access@PAGEOFF
    bl _swift_getWitnessTable
    adrp x8, _cache@PAGE
    add x8, x8, _cache@PAGEOFF
    stlr x0, [x8]
    ldp x29, x30, [sp], #16
    ret
.data
.p2align 3
_cache: .quad 0
_other: .quad 0
ASM
sed 's/add x8, x8, _cache@PAGEOFF/add x8, x8, _other@PAGEOFF/' "$tmp/input.s" > "$tmp/mismatch.s"
for f in input mismatch; do
    clang -target arm64-apple-macos11 -c "$tmp/$f.s" -o "$tmp/$f.o"
    ld64.lld -arch arm64 -platform_version macos 11.0 11.0 -undefined dynamic_lookup \
        -o "$tmp/$f" "$tmp/$f.o"
done
python3 - "$cli" "$tmp" <<'PY'
import json, pathlib, re, subprocess, sys
cli, tmp = sys.argv[1], pathlib.Path(sys.argv[2])
def get(name, rc=0, binary="input"):
    run = subprocess.run([cli, "func", tmp / binary, name, "--json"], capture_output=True, text=True)
    assert run.returncode == rc, (name, run.stdout[:500], run.stderr)
    d = json.loads(run.stdout)
    if rc:
        assert d["status"] == "assembly_fallback" and d["c"] is None
    else:
        assert d["status"] == "reconstructed_c"
    return d
plain = get("plain", 3)
get("narrow", 3)
get("overlap", 3)
get("fixed", 3, "mismatch")
access = get("access")
assert "uint64_t incomingX20" in access["c"]
with (tmp / "test.c").open("w") as out:
    print("#include <stdint.h>\nstatic _Atomic(uint64_t) cache;", file=out)
    print("#define DESCRIPTOR", plain["va"] + "ULL", file=out)
    print("#define METADATA", access["va"] + "ULL", file=out)
    for name in ("main", "access", "skip", "forward", "spill", "compare", "tag", "fixed"):
        code = get(name)["c"]
        if name == "fixed":
            assert "memory_order_release" in code and "memory_order_relaxed" in code
            # Rebind the fixture's virtual address to host storage.
            code, count = re.subn(r'\(uintptr_t\)0x[0-9a-fA-F]+ULL', '(uintptr_t)&cache', code)
            assert count == 1
        print(code, file=out)
PY
cat >>"$tmp/test.c" <<'C'
#include <assert.h>
static unsigned releases, lookups;
uint64_t _plain(uint64_t n, uint64_t p) { return n + *(uint64_t *)(uintptr_t)p; }
uint64_t rm_swift_bridgeObjectRetain(uint64_t v) { return v; }
void rm_swift_bridgeObjectRelease(uint64_t v) { assert(v == 123); ++releases; }
uint64_t rm_swift_lookupWitness(uint64_t descriptor, uint64_t metadata) {
    assert(descriptor == DESCRIPTOR && metadata == METADATA);
    ++lookups;
    return 0x100000003ULL;
}
uint32_t rm_swift_stringCompare(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint32_t e) {
    assert(a == 1 && b == 2 && c == 3 && d == 4 && e == 5);
    return 1;
}
int main(void) {
    uint64_t value = 0x100000040ULL;
    assert(_main(4, (uintptr_t)&value) == value + 4);
    assert(_access((uintptr_t)&value) == value);
    _forward(123, 2);
    assert(!releases);
    _forward(123, 3);
    assert(releases == 1);
    assert(_spill(0x1234, 0xabcdef) == 0xcdef34);
    assert(_compare(1, 2, 3, 4, 5) == 1);
    assert(_tag(1, 257, 8, 9) == 8 && _tag(257, 1, 8, 9) == 9);
    assert(_fixed() == 0x100000003ULL && _fixed() == 0x100000003ULL && lookups == 1);
}
C
clang -std=c11 -Werror -O2 "$tmp/test.c" -o "$tmp/test"
"$tmp/test"
echo "Swift ARM64 incoming registers, spills and fixed caches passed"
