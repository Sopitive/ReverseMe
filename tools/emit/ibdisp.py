#!/usr/bin/env python3
"""ibdisp.py <rebuilt.dll> -- image-base-relative accesses in the rebuilt machine code, checked against the linker map.

MSVC reaches its tables relative to the image base: `lea r10, [__ImageBase]` ... `mov eax, [r10 + rcx*4 + 0x2F41F0]`
(a switch's jump table, a lookup table). The displacement is an RVA. In the C half of a rebuild that is symbolized
(Simplify.cpp, Opt.cpp); the byte-preserved functions (bytes.S) carry the original machine code, so each such
displacement must be fixed up to its object's NEW RVA. One left at the original's RVA reads whatever the rebuilt
image keeps there (a worker thread jumped to `__ImageBase + 0xC7000000` = a garbage "RVA" read from the old table
address, and Forge never finished loading).

Scans .text with llvm-objdump: a register set by `lea reg, [rip+X]` with X = the image base starts an image-base run
(ended by any other write to it, or a branch); every `[reg + ... + D]` on it must have D at or inside a symbol of
<dll>.map that is not code-only padding. Prints the misses; exit status = their count (capped at 255).
"""
import bisect, re, subprocess, sys

REGS = r"(r[a-z0-9]+)"


def main():
    if len(sys.argv) < 2:
        print(__doc__); return 2
    dll = sys.argv[1]
    emit = next((a for a in sys.argv[2:] if not a.startswith("-")), None)
    # the byte-preserved functions' ORIGINAL ranges (bytes.json): every one moved in the rebuild, so a displacement still
    # inside one is a table address the fixups missed (an index table of a two-level switch)
    old = []
    if emit:
        import json, os
        bj = json.load(open(os.path.join(emit, "bytes.json")))
        for f in bj.get("blobs", []):
            r = int(f["rva"], 16); old.append((r, r + int(f["size"])))
    old.sort()
    oldk = [a for a, _ in old]
    stale = []
    syms = []
    for l in open(dll + ".map", errors="replace"):
        p = l.split()
        if len(p) == 4 and re.fullmatch(r"[0-9a-f]{8}", p[0]) and not p[3].startswith(("obj/", "<")):
            syms.append((int(p[0], 16), p[3]))
    syms.sort()
    keys = [s[0] for s in syms]
    # where the original machine code sits in the rebuild (the map's obj/bytes.o input sections): only it can carry an
    # original RVA the fixups missed -- clang's code reaches tables through symbols, so in the C half a large indexed
    # displacement is a struct offset (`0x3c850(%rcx,%r9,2)` in sub_1801C02A0, rcx = a1) that merely lands in an old range
    borig = []
    for l in open(dll + ".map", errors="replace"):
        p = l.split()
        if len(p) >= 4 and re.fullmatch(r"[0-9a-f]{8}", p[0]) and re.fullmatch(r"obj/(?:.*/)?bytes\.o:\(\.text.*\)", p[3]):
            borig.append((int(p[0], 16), int(p[0], 16) + int(p[1], 16)))
    secs = {}   # section name -> (start, end) rva, from the map's section lines
    for l in open(dll + ".map", errors="replace"):
        p = l.split()
        if len(p) == 4 and re.fullmatch(r"[0-9a-f]{8}", p[0]) and p[3].startswith("."):
            secs.setdefault(p[3], (int(p[0], 16), int(p[0], 16) + int(p[1], 16)))
    base = 0x180000000
    out = subprocess.run(["llvm-objdump", "-d", "--no-show-raw-insn", "--section=.text", dll], capture_output=True, text=True).stdout
    ins = re.compile(r"^\s*([0-9a-f]+):\s+(\S+)\s*(.*)$")
    ib = set()
    misses, total = [], 0
    for line in out.splitlines():
        m = ins.match(line)
        if not m: continue
        va, op, rest = int(m.group(1), 16), m.group(2), m.group(3)
        # lea X(%rip), %reg  -> the image base?
        lm = re.match(r"(-?0x[0-9a-f]+)\(%rip\), %" + REGS, rest) if op == "leaq" else None
        if lm:
            tgt = re.search(r"# 0x([0-9a-f]+)", rest)
            if tgt and int(tgt.group(1), 16) == base: ib.add(lm.group(2)); continue
        if op.startswith("j") or op in ("callq", "retq"):
            ib.clear() if op in ("retq",) or op.startswith("jmp") else None
        if old and any(a <= va - base < b for a, b in borig):
            for mm in re.finditer(r"(0x[0-9a-f]+)\(%[a-z0-9]+,%[a-z0-9]+(?:,\d)?\)", rest):   # (objdump omits a scale of 1)
                dd = int(mm.group(1), 16)
                if dd < 0x10000: continue   # a struct field offset (`0x19c8(%rcx,%rax,8)`), not an RVA
                k = bisect.bisect_right(oldk, dd) - 1
                if k >= 0 and old[k][0] <= dd < old[k][1]:
                    j = bisect.bisect_right(keys, va - base) - 1
                    stale.append((va - base, syms[j][1] if j >= 0 else "?", dd, line.strip()))
        for r in list(ib):
            for mm in re.finditer(r"(-?0x[0-9a-f]+)?\(%" + r + r"(?:,%[a-z0-9]+,\d)?\)", rest):
                if not mm.group(1): continue
                d = int(mm.group(1), 16)
                if d <= 0x1000: continue
                total += 1
                i = bisect.bisect_right(keys, d) - 1
                inside = i >= 0 and any(a <= d < b for a, b in secs.values())
                j = bisect.bisect_right(keys, va - base) - 1
                hit = "%s+0x%X" % (syms[i][1], d - syms[i][0]) if i >= 0 else "?"
                if "-v" in sys.argv: print(f"  rva 0x{va - base:X} in {syms[j][1] if j >= 0 else '?'}: D=0x{d:X} -> {hit}   {line.strip()[:70]}")
                if not inside:
                    misses.append((va - base, syms[j][1] if j >= 0 else "?", d, line.strip()))
        dst = re.search(r", %" + REGS + r"$", rest)
        if dst and dst.group(1) in ib and not lm: ib.discard(dst.group(1))
    print(f"{dll}: {total} image-base-relative accesses, {len(misses)} with an RVA outside every section of the rebuild, "
          f"{len(stale)} indexed displacement(s) still at an ORIGINAL preserved-function address")
    for va, fn, d, txt in stale[:20]:
        print(f"  STALE rva 0x{va:X} in {fn}: displacement 0x{d:X}   {txt[:90]}")
    misses += stale
    for va, fn, d, txt in misses[:30]:
        print(f"  rva 0x{va:X} in {fn}: displacement 0x{d:X}   {txt[:90]}")
    return min(len(misses), 255)


if __name__ == "__main__":
    sys.exit(main())
