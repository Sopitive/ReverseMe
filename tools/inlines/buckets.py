"""Precision by feature bucket: python3 -I buckets.py gt.json det.json"""
import json, sys, collections
gt = json.load(open(sys.argv[1])); det = json.load(open(sys.argv[2])); names = gt["funcs"]
by = collections.defaultdict(list)
for s in gt["sites"]: by[s["func_rva"]].append(s)
def ov(a0, a1, b0, b1): return max(0, min(a1, b1) - max(a0, b0))
rows = []
for d in det["sites"]:
    if d.get("kind") == "c": continue
    nm = names.get(str(d["template"]), "?"); ok = False
    for s in by.get(d["func"], []):
        o = sum(ov(d["start"], d["end"], a, b) for a, b in s["ranges"])
        sz = min(d["end"] - d["start"], sum(b - a for a, b in s["ranges"])) or 1
        if o >= .5 * sz and s["inlinee"] == nm: ok = True
    rows.append((d, ok))
def rep(title, key):
    c = collections.defaultdict(lambda: [0, 0])
    for d, ok in rows: k = key(d); c[k][0] += ok; c[k][1] += 1
    print(title)
    for k in sorted(c): print(f"   {str(k):12s} {c[k][0]:4d}/{c[k][1]:4d} {100*c[k][0]/c[k][1]:5.1f}%")
rep("fuzzy", lambda d: d["fuzzy"])
rep("score", lambda d: round(d["matched"] / d["len"], 1))
rep("exactfrac", lambda d: round(d["exact"] / d["len"], 1))
rep("len", lambda d: 5 if d["len"] <= 6 else 8 if d["len"] <= 10 else 15 if d["len"] <= 20 else 30 if d["len"] <= 40 else 80)
rep("calls", lambda d: min(d["calls"], 3))
rep("skipped", lambda d: min(d["skipped"], 6))
rep("ev fully matched", lambda d: (d["fuzzy"], d["ev"] == d["ev_total"], d["ev_total"] >= 3))
rep("ev frac", lambda d: round(d["ev"] / max(d["ev_total"], 1), 1))
