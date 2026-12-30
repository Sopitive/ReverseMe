"""Score `reverseme inlines --json` against the ground truth of gt.py.

    python3 -I tools/inlines/eval.py gt.json det.json [--min-insns N] [--list-misses K]

A detected site is CORRECT when it overlaps (>= 50% of the shorter one) a true site of the same function whose inlinee is the
detected template's name; LOOSE when it overlaps any true site; the rest are false.  Recall counts the true sites with >= N
instructions whose inlinee exists out of line (the detector's templates), found when a CORRECT detection covers them.
"""
import json, sys, collections
a = sys.argv
gt = json.load(open(a[1])); det = json.load(open(a[2]))
mc = int(a[a.index("--min-conf") + 1]) if "--min-conf" in a else 0
det["sites"] = [d for d in det["sites"] if d.get("conf", 2) >= mc]
minn = int(a[a.index("--min-insns") + 1]) if "--min-insns" in a else 5
names = gt["funcs"]
base = 0x1000  # detections are image rvas; gt ranges are rvas too
def ov(a0, a1, b0, b1): return max(0, min(a1, b1) - max(a0, b0))
by = collections.defaultdict(list)
for s in gt["sites"]: by[s["func_rva"]].append(s)
def site_ranges(s): return s["ranges"]
cls = det.get("classes", {})
def same(x, y, i):   # templates x, y (rva) interchangeable: equal strict (i=0) / relaxed (i=1) shape sequences
    return x == y or (str(x) in cls and str(y) in cls and cls[str(x)][i] == cls[str(y)][i])
byname = {v: int(k) for k, v in names.items()}
clones = {}; corr = loose = 0; found = set(); fp = []; eq_s = eq_r = 0; found_eq = set()
for d in det["sites"]:
    nm = names.get(str(d["template"]), "?")
    ok = lo = False
    for s in by.get(d["func"], []):
        o = sum(ov(d["start"], d["end"], r0, r1) for r0, r1 in s["ranges"])
        sz = min(d["end"] - d["start"], sum(r1 - r0 for r0, r1 in s["ranges"])) or 1
        if o >= 0.5 * sz:
            lo = True
            if s["inlinee"] == nm: ok = True; found.add(id(s)); found_eq.add(id(s))
            elif s["inlinee"] in byname and same(byname[s["inlinee"]], d["template"], 0): eq_s += 1; ok2 = True; found_eq.add(id(s))
            elif s["inlinee"] in byname and same(byname[s["inlinee"]], d["template"], 1): eq_r += 1; found_eq.add(id(s))
    if d.get("kind") == "c":
        cl = clones.setdefault("n", [0, 0, 0]); cl[0] += 1; cl[1] += lo or ok
        continue
    corr += ok; loose += lo and not ok
    if not ok: fp.append((d, nm, lo))
n = sum(1 for d in det["sites"] if d.get("kind") != "c")
if clones: print(f"clone-template sites: {clones['n'][0]}, overlapping some true site: {clones['n'][1]} ({100*clones['n'][1]/clones['n'][0]:.1f}%)")
tr = [s for s in gt["sites"] if s["insns"] >= minn and s["out_of_line"]]
rec = sum(1 for s in tr if id(s) in found)
print(f"  + same strict shape sequence as the true inlinee: {eq_s}; same relaxed sequence: {eq_r}")
print(f"detected {n}: correct {corr} ({100*corr/max(n,1):.1f}%), wrong-name-but-overlapping {loose}, false {n-corr-loose}")
print(f"true sites >= {minn} insns with an out-of-line inlinee: {len(tr)}; found {rec} ({100*rec/max(len(tr),1):.1f}%)")
allt = [s for s in gt["sites"] if s["insns"] >= minn]
req = sum(1 for s in tr if id(s) in found_eq)
print(f"  with equivalent templates counted: found {req} ({100*req/max(len(tr),1):.1f}%)")
print(f"  (all true sites >= {minn} insns: {len(allt)}; recall over those {100*rec/max(len(allt),1):.1f}%)")
hist = collections.Counter()
for s in tr:
    b = "5-8" if s["insns"] <= 8 else "9-20" if s["insns"] <= 20 else "21-60" if s["insns"] <= 60 else "61+"
    hist[b, id(s) in found] += 1
for b in ("5-8", "9-20", "21-60", "61+"):
    t = hist[b, True] + hist[b, False]
    print(f"  {b:6s} {hist[b, True]:4d}/{t:4d}")
k = int(a[a.index("--list-misses") + 1]) if "--list-misses" in a else 0
for d, nm, lo in fp[:k]:
    print("  FP", hex(d["func"]), hex(d["start"]), nm, d["matched"], d["len"], "overlaps-other" if lo else "")
