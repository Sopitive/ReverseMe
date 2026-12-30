#!/usr/bin/env python3
"""nullderef.py <rebuilt.dll> [<original.dll> <emit-dir>] -- gate for the null-dereference family: an absolute memory operand below 0x10000 in the
rebuilt machine code (`movss 0x0, %xmm0`, `movq 0x8, %rax`). clang emits one where the C dereferences a pointer it has
proved to be a constant near zero: a value the decompiler lost (a call's result typed float, its rax read as 0 --
Matrix_MultiplyPoint3D returns its out pointer; the rebuilt player spawn crashed at `movss 0x0`). The original never
reads page zero, except on purpose (`mov [0], rax` as a crash): with the original and the emit dir (syms.tsv) only
functions with MORE such operands than the original's code count. Must report 0. Prints <rva> <function> <instruction>; exit status = count (capped 255)."""
import bisect, re, subprocess, sys
dll = sys.argv[1]
orig = sys.argv[2] if len(sys.argv) > 3 else None
emit = sys.argv[3] if len(sys.argv) > 3 else None
syms = []
for l in open(dll + ".map", errors="replace"):
    p = l.split()
    if len(p) == 4 and re.fullmatch(r"[0-9a-f]{8}", p[0]) and not p[3].startswith(("obj/", "<", ".")): syms.append((int(p[0], 16), p[3]))
syms.sort(); keys = [a for a, _ in syms]
def scan(path, base=0x180000000):
    out = subprocess.run(["llvm-objdump", "-d", "--no-show-raw-insn", "--section=.text", path], capture_output=True, text=True).stdout
    ins = re.compile(r"^\s*([0-9a-f]+):\s+(\S+)\s*(.*)$")
    res = []
    for line in out.splitlines():
        m = ins.match(line)
        if not m: continue
        va, op, rest = int(m.group(1), 16), m.group(2), m.group(3).split("#")[0].strip()
        if op.startswith(("j", "call", "nop", "ret", "push", "int", "ud2", "lea")): continue
        for a in rest.split(","):
            a = a.strip()
            if re.fullmatch(r"(0x[0-9a-f]+|\d+)", a) and int(a, 0) < 0x10000:
                res.append((va - base, line.strip())); break
    return res
def owner(r, ks, ss):
    j = bisect.bisect_right(ks, r) - 1
    return ss[j][1] if j >= 0 else "?"
hits = [(r, owner(r, keys, syms), t) for r, t in scan(dll)]
if orig and emit:
    import collections, os
    osyms = []
    for l in open(os.path.join(emit, "syms.tsv"), errors="replace"):
        p = l.rstrip("\n").split("\t")
        if len(p) >= 3 and p[2] == "func": osyms.append((int(p[1], 16), p[0]))
    osyms.sort(); okeys = [a for a, _ in osyms]
    have = collections.Counter(owner(r, okeys, osyms) for r, _ in scan(orig))
    got = collections.Counter(f for _, f, _ in hits)
    hits = [h for h in hits if got[h[1]] > have.get(h[1], 0)]
print(f"{dll}: {len(hits)} absolute memory operand(s) below 0x10000 (a dereferenced null)")
for r, f, t in hits[:400]: print(f"  rva 0x{r:X} in {f}: {t[:90]}")
sys.exit(min(len(hits), 255))
