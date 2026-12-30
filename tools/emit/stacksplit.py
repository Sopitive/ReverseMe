#!/usr/bin/env python3
"""stacksplit.py <emit-dir> -- gate for the split-frame family: an expression relating the ADDRESSES of two distinct
frame objects (`end - cur`, `cur < end`, pointer vars resolved to the object they point into) only holds if the two stay
adjacent, which separate C locals do not. dc merges such regions (EmitVars.cpp analyzeVars); this must report 0."""
import re, sys, glob
# frame objects: `  _TYPE vN[K];` or `  struct {...} vN;` among a function's declarations
decl = re.compile(r"^  (?:struct \{.*\}|[A-Za-z_][A-Za-z_0-9 ]*?) \*?(v\d+)(\[\d+\])?(?: __attribute__\(\(aligned\(\d+\)\)\))?;$")
hdr = re.compile(r"^[A-Za-z_].*\b([A-Za-z_][A-Za-z_0-9]*)\(.*\)$")
ref = r"(?:\((?:__int64|char \*|_BYTE \*|void \*|_QWORD \*|_DWORD \*)\))?&?(v\d+)(?:\[[^\]]*\]|\.[A-Za-z0-9_]+)?"
assign = re.compile(r"^\s+(v\d+) = " + ref + r"(?: \+ [^;]+)?;$")
pair = re.compile(r"\(__int64\)" + ref + r"\s*(-|<|>|<=|>=)\s*\(__int64\)" + ref)
hits = {}
for f in glob.glob(sys.argv[1] + "/src/*.c"):
    fn, frame, pto = None, set(), {}
    for ln in open(f, errors="replace"):
        ln = ln.rstrip("\n")
        m = hdr.match(ln)
        if m: fn, frame, pto = m.group(1), set(), {}; continue
        d = decl.match(ln)
        if d and (d.group(2) or "struct" in ln): frame.add(d.group(1))
        a = assign.match(ln)
        if a and (a.group(2) in frame or a.group(2) in pto): pto[a.group(1)] = pto.get(a.group(2), a.group(2))
        for x, op, y in pair.findall(ln):
            rx, ry = pto.get(x, x), pto.get(y, y)
            if rx != ry and rx in frame and ry in frame:
                hits.setdefault(fn, []).append(f"{x}({rx}) {op} {y}({ry})")
print(f"functions relating addresses of two distinct frame objects: {len(hits)}")
for k in sorted(hits)[:15]: print(" ", k, hits[k][:2])
sys.exit(1 if hits else 0)
