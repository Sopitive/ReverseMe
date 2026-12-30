#!/usr/bin/env python3
"""alignmask.py <emit-dir> -- gate for the masked-frame-object family: `p = (char *)((__int64)v90 & 0xFFFFFFFFFFFFFFE0)`.
MSVC's frame put that object on an N-byte boundary, so the mask cleared nothing; a C local without that alignment sits
where clang puts it, and the mask moves the pointer DOWN into the neighbouring locals (sub_18021E510: the rebuilt Forge
load wrote over its own loop counter). dc declares such an object `__attribute__((aligned(N)))` (Emit.cpp alignAt);
every masked local must carry at least the mask's alignment. Must report 0."""
import glob, re, sys
hdr = re.compile(r"^[A-Za-z_].*\b([A-Za-z_][A-Za-z_0-9]*)\(.*\)$")
decl = re.compile(r"^  (struct \{.*\}|[A-Za-z_][A-Za-z_0-9 ]*?) (\*?)(v\d+)(\[\d+\])?(?: __attribute__\(\(aligned\((\d+)\)\)\))?;")
# (`(__int64)&v91 & 0xFFFFFFFFFFFFFF00 | 1` is a byte merged into a register that last held an address, not an alignment)
mask = re.compile(r"\(__int64\)(&?)(v\d+)(?:\.[A-Za-z0-9_]+)? & 0x(F{8,}[0-9A-F]+)\b(?!\)? \|)")
hits, total = [], 0
for f in sorted(glob.glob(sys.argv[1] + "/src/*.c")):
    fn, al = None, {}
    for ln in open(f, errors="replace"):
        m = hdr.match(ln)
        if m: fn, al = m.group(1), {}; continue
        d = decl.match(ln)
        if d:   # name -> (alignment, an aggregate: an array / struct decays to its own address)
            al[d.group(3)] = (int(d.group(5) or 0), bool(d.group(4)) or d.group(1).startswith("struct {"))
            continue
        for amp, v, k in mask.findall(ln):
            if v not in al: continue   # not a frame object of this function (a pointer value)
            # a scalar / pointer local is a frame object only through `&v`: `(__int64)v13` is its VALUE (a heap pointer being
            # rounded up, typed `void *v13` in a --types tree), not the local's address
            if not amp and not al[v][1]: continue
            low = (~int(k, 16)) & 0xFFFFFFFFFFFFFFFF
            if low < 15 or low > 4095 or low == 0xFF or (low & (low + 1)): continue   # (0xFF: a byte merge's half; wider: word/dword merges)
            total += 1
            if al[v][0] < low + 1: hits.append(f"{fn}: {v} masked to {low + 1}, declared aligned({al[v][0]})")
print(f"masked frame objects under-aligned: {len(hits)} (of {total} masked)")
for h in hits[:15]: print(" ", h)
sys.exit(1 if hits else 0)
