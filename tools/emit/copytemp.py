#!/usr/bin/env python3
"""copytemp.py <emit-dir> -- gate for the copy-temporary return family: a function typed `float`/`double` whose returned
value is a 16-byte memory copy temporary (`v1 = _mm_loadu_ps(src); _mm_storeu_ps(dst, v1); return _mm_cvtss_f32(v1);`).
That xmm0 is what the original's `movups` copy left behind; the real result is rax (sub_180882C50, a constructor:
`mov rax, rdi`). Its callers dropped the pointer and the rebuilt Forge game crashed leaving to the menu.
dc: Calls.cpp xmmCopyTemp. Must report 0."""
import glob, re, sys
hdr = re.compile(r"^(float|double) __fastcall ([A-Za-z_][A-Za-z_0-9]*)\(")
hits = []
for f in sorted(glob.glob(sys.argv[1] + "/src/*.c")):
    fn, body = None, []
    for ln in open(f, errors="replace"):
        m = hdr.match(ln)
        if m: fn, body = m.group(2), []; continue
        if fn is None: continue
        if ln.startswith("}"):
            text = "".join(body)
            nodecl = re.sub(r"(?m)^  [A-Za-z_][\w ]*\*? ?v\d+;\n", "", text)
            rets = re.findall(r"\breturn ([^;]*);", text)
            def copy_only(r):
                uses = re.findall(r"\b%s\b" % r, nodecl)
                loads = re.findall(r"\b%s = _mm_loadu_p[sd]\(" % r, text)
                zeros = re.findall(r"\b%s = _mm_setzero_p[sd]\(\)" % r, text)
                stores = re.findall(r"_mm_storeu_p[sd]\([^;]*,\s*%s\);" % r, text)
                nret = len(re.findall(r"return _mm_cvts[sd]_f(?:32|64)\(%s\);" % r, text))
                return (loads or zeros) and len(uses) == len(loads) + len(zeros) + len(stores) + nret, bool(loads and stores)
            lanes = [re.fullmatch(r"_mm_cvts[sd]_f(?:32|64)\((v\d+)\)", r) for r in rets]
            if rets and all(lanes):
                res = [copy_only(m.group(1)) for m in lanes]
                if all(c for c, _ in res) and any(cp for _, cp in res): hits.append(fn)   # (every path: a copy or a zero; one a real copy)
            fn = None; continue
        body.append(ln)
print(f"float returns that are a memory-copy temporary: {len(hits)}")
for h in hits[:15]: print(" ", h)
sys.exit(1 if hits else 0)
