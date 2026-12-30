#!/usr/bin/env python3
"""vecnarrow.py <emit-dir> -- gate for the narrowed-vector family: a 16-byte store whose value is a scalar re-widened
(`*(__m128 *)p = _mm_castpd_ps(_mm_set_sd(a1))`, `= _mm_set_ss(x)`): the original stored a whole xmm register, the C
keeps one lane and zeroes the rest. sub_180911DB0 (Havok's AABB quantizer) lost max.z this way, every body overlapped the
floor boundary phantom and the rebuilt game deleted the player each frame. Cause: a vector merged into a scalar xmm web
(dc Calls.cpp xmmCopyTemp: a vector temp is never a float return). Must report 0.
Scope: only a PARAMETER re-widened (the merged xmm0-parameter web). Not gated (known, rarer): a local scalar computed by
addss/mulss whose destination's upper lanes the original keeps and stores (dc models scalar SSE arithmetic as lane-0 only)."""
import glob, re, sys
pat = re.compile(r"\*\((?:__m128[id]?|_OWORD|__m128_u|__m128i_u|_UOWORD) \*\)[^;=]+= (?:_mm_cast\w+\()?_mm_set_s[sd]\(")
# (a scalar LOADED from memory is exact: `movss xmm0, [m]` zeroes the upper lanes, so storing it whole stores zeros too)
arg = re.compile(r"_mm_set_s[sd]\((v\d+|a\d+)\)")
hits = []
for f in sorted(glob.glob(sys.argv[1] + "/src/*.c")):
    fn, body = None, []
    def flush():
        loaded = set(re.findall(r"^\s+(v\d+) = \*\((?:float|double) \*\)", "".join(body), re.M))
        for ln in body:
            if not pat.search(ln): continue
            a = arg.search(ln)
            if not a or not a.group(1).startswith("a"): continue   # (a parameter carried the vector: the merged-web shape)
            if a.group(1) in loaded: continue
            hits.append(f"{fn}: {ln.strip()[:110]}")
    for ln in open(f, errors="replace"):
        m = re.match(r"^[A-Za-z_].*\b([A-Za-z_]\w*)\(.*\)$", ln)
        if m: flush(); fn, body = m.group(1), []; continue
        body.append(ln)
    flush()
print(f"16-byte stores of a re-widened scalar: {len(hits)}")
for h in hits[:15]: print(" ", h)
sys.exit(1 if hits else 0)
