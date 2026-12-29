#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cli=${1:-"$root/build/reverseme"}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/sample.s" <<'ASM'
.text
.globl _main, _sum, _pack, _choose, _mask, _throwing, _boolean, _actor, _resume, _switch, _offsets, _unsupported
_main:
    b _sum
_sum:
    mov w8, wzr
    cbz w0, Lend
Lagain:
    add w8, w8, w0
    subs w0, w0, #1
    b.ne Lagain
Lend:
    mov w0, w8
    ret
_pack:
    cmp w1, #253
    b.hi Loverflow
    strb w1, [x0]
    sturh wzr, [x0, #1]
    ret
Loverflow:
    sub w8, w1, #254
    strb wzr, [x0]
    sturh w8, [x0, #1]
    ret
_choose:
    cbz w1, Lnone
    cmp w1, #253
    b.ls Lbyte
    ldurh w8, [x0,#1]
    cbz w8, Lbyte
    ldrb w9, [x0]
    orr w0, w9, w8, lsl #8
    ret
Lnone:
    mov w0, #-1
    ret
Lbyte:
    ldrb w0, [x0]
    ret
_mask:
    tbz w0, #3, Lclear
    mov w0, #1
    ret
Lclear:
    mov w0, #0
    ret
_throwing:
    stp x29, x30, [sp,#-16]!
    mov x29, sp
    bl _$sScTss5NeverORszABRs_rlE17checkCancellationyyKFZ
    cbz x21, LnoError
    mov w0, #1
    b Lreturn
LnoError:
    mov w0, #0
Lreturn:
    ldp x29, x30, [sp],#16
    ret
_boolean:
    stp x29, x30, [sp,#-16]!
    mov x29, sp
    bl _$sScTss5NeverORszABRs_rlE11isCancelledSbvgZ
    tbnz w0, #0, Lset
    mov w0, #0
Lset:
    ldp x29, x30, [sp],#16
    ret
_actor:
    orr x29, x29, #0x1000000000000000
    stp x29, x30, [sp,#-16]!
    mov x29, sp
    mov x0, #0
    bl _$sScMMa
    mov x20, x0
    bl _$sScM6sharedScMvgZ
    mov x20, x0
    mov x0, #17
    mov x1, #29
    bl _$sScA15unownedExecutorScevgTj
    mov x2, x1
    mov x1, x0
    adrp x0, _resume@PAGE
    add x0, x0, _resume@PAGEOFF
    ldp x29, x30, [sp],#16
    and x29, x29, #0xefffffffffffffff
    b _swift_task_switch
_resume:
    ret
_switch:
    adrp x10, _offsets@PAGE
    add x10, x10, _offsets@PAGEOFF
Lorigin:
    adr x9, Lorigin
    ldrsw x8, [x10, x0, lsl #2]
    add x9, x9, x8
    br x9
Lone:
    mov w0, #1
    ret
Ltwo:
    mov w0, #2
    ret
_offsets:
    .long Lone-Lorigin
    .long Ltwo-Lorigin
    .long Lone-Lorigin
_unsupported:
    cbz x0, Lunknown
    mov w0, #1
Lunknown:
    add w0, w0, w9
    ret
ASM
clang -target arm64-apple-macos11 -c "$tmp/sample.s" -o "$tmp/sample.o"
ld64.lld -arch arm64 -platform_version macos 11.0 11.0 -undefined dynamic_lookup -o "$tmp/sample" "$tmp/sample.o"
python3 - "$cli" "$tmp" <<'PY'
import json, pathlib, struct, subprocess, sys
cli, tmp = sys.argv[1], pathlib.Path(sys.argv[2])
sample = tmp / "sample"

def query(cmd, path, *args, code=0):
    result = subprocess.run([cli, cmd, path, *args, "--json"], capture_output=True, text=True)
    assert result.returncode == code, (args, result.stderr, result.stdout)
    return json.loads(result.stdout)

def func(name, *args, code=0):
    return query("func", sample, name, *args, code=code)

fixtures = {n: func(n) for n in "sum pack choose mask throwing boolean actor".split()}
assert all(f["status"] == "reconstructed_c" for f in fixtures.values())
assert func("unsupported", code=3)["status"] == "assembly_fallback"
for name, op, result, condition in [
    ("throwing", "checkCancellation", "error_x21", "no_error"),
    ("boolean", "isCancelled", "bool_w0", "cancelled"),
]:
    sites = fixtures[name]["cancellation_sites"]
    assert sites == func(name, "--asm")["cancellation_sites"]
    site, = sites
    assert (site["operation"], site["result"], site["branch_if"]) == (op, result, condition)
    assert site["destination"] in [i["va"] for i in fixtures[name]["instructions"]]

table = func("offsets", "--asm")
assert table["status"] == func("offsets", code=3)["status"] == "jump_table"
owner = func("switch", "--asm")
assert table["owner"] == owner["va"] and table["size"] == 12
branch, = [i for i in owner["instructions"] if i["va"] == table["dispatch"]]
assert branch["switch_targets"] == table["targets"]
a, b, c = table["targets"]
assert a == c and a != b
def tables(path):
    return [f["va"] for f in query("funcs", path, "--all")["functions"] if f.get("kind") == "jump_table"]
assert tables(sample) == [table["va"]]
# The fixture's __TEXT starts at file offset zero.
data = bytearray(sample.read_bytes())
struct.pack_into("<I", data, int(table["rva"], 16) + 4, 0x7fffffff)
invalid = tmp / "invalid"
invalid.write_bytes(data)
assert tables(invalid) == []
with (tmp / "check.c").open("w") as out:
    print("#define RESUME", func("resume", "--asm")["va"] + "ULL", file=out)
    for f in fixtures.values():
        print(f["c"], file=out)
PY
cat >> "$tmp/check.c" <<'C'
#include <assert.h>
static uint64_t error;
static uint32_t cancelled, switches;
uint64_t rm_swift_checkCancellation(void) { return error; }
uint32_t rm_swift_isCancelled(void) { return cancelled; }
uint64_t rm_swift_mainActorMetadata(uint64_t request) { assert(request == 0); return 17; }
uint64_t rm_swift_mainActorShared(uint64_t metadata) { assert(metadata == 17); return 31; }
struct rm_executor rm_swift_unownedExecutor(uint64_t actor, uint64_t metadata, uint64_t conformance) {
    assert(actor == 31 && metadata == 17 && conformance == 29);
    return (struct rm_executor){41, 43};
}
void rm_swift_task_switch(uint64_t context, uint64_t resume, uint64_t identity, uint64_t witness) {
    assert(context == 47 && resume == RESUME && identity == 41 && witness == 43);
    ++switches;
}
int main(void) {
    _actor(47);
    assert(switches == 1);
    assert(!_throwing() && !_boolean());
    error = 1ULL << 32;
    cancelled = 1;
    assert(_throwing() == 1 && _boolean() == 1);
    for (uint32_t n = 0; n <= 100000; ++n) {
        if (n < 100 || n == 100000)
            assert(_sum(n) == (uint32_t)((uint64_t)n * (n + 1) / 2));
        assert(_mask(n) == ((n >> 3) & 1));
        uint8_t buf[] = {99, 255, 255, 255, 88};
        uintptr_t p = (uintptr_t)&buf[1];
        _pack(p, n);
        uint16_t high = n > 253 ? n - 254 : 0;
        assert(buf[0] == 99 && buf[4] == 88);
        assert(buf[1] == (n <= 253 ? n : 0));
        assert(buf[2] == (uint8_t)high && buf[3] == high >> 8);
        buf[1] = 13;
        assert(_choose(p, 0) == UINT32_MAX && _choose(p, 253) == 13);
        assert(_choose(p, 254) == (13u | ((uint32_t)high << 8)));
    }
}
C
clang -std=c11 -Werror -O2 "$tmp/check.c" -o "$tmp/check"
"$tmp/check"
echo "ARM64 control flow, jump tables and Swift runtime models passed"
