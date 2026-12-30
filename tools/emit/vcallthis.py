#!/usr/bin/env python3
"""vcallthis.py <emit-dir> -- gate for the virtual-call receiver family: `(*(R (__fastcall **)(float, ...))(*a1 + 0x20))(..)`.
A call through an object's vtable passes that object in rcx; a float (or double) first parameter means the decompiler
took a staging xmm0 for slot 0 (sub_1808B2150 `movaps xmm0, xmm1; ...; mov rax, [rcx]; jmp [rax+20h]` passed 1/x as
`this`, the setter wrote through 0x7F800000 and the rebuilt Forge load crashed). dc: Calls.cpp thisCall. Must report 0."""
import glob, re, sys
vcall = re.compile(r"\(\*\([^()]*\(__(?:fastcall|vectorcall) \*\*\)\((float|double|__m128)\b[^)]*\)\)\(\*")
hits, total = [], 0
hdr = re.compile(r"^[A-Za-z_].*\b([A-Za-z_][A-Za-z_0-9]*)\(.*\)$")
for f in sorted(glob.glob(sys.argv[1] + "/src/*.c")):
    fn = None
    for ln in open(f, errors="replace"):
        m = hdr.match(ln)
        if m: fn = m.group(1); continue
        total += ln.count("(__fastcall **)(")
        for v in vcall.findall(ln): hits.append(f"{fn}: {ln.strip()[:110]}")
print(f"virtual calls passing a float as the object: {len(hits)} (of {total} vtable calls)")
for h in hits[:15]: print(" ", h)
sys.exit(1 if hits else 0)
