"""Try detection filters offline: python3 -I sweep.py gt.json det.json"""
import json, sys, collections
gt = json.load(open(sys.argv[1])); det = json.load(open(sys.argv[2])); names = gt["funcs"]
by = collections.defaultdict(list)
for s in gt["sites"]: by[s["func_rva"]].append(s)
def ov(a0, a1, b0, b1): return max(0, min(a1, b1) - max(a0, b0))
tr = [s for s in gt["sites"] if s["insns"] >= 5 and s["out_of_line"]]
for d in det["sites"]:
    nm = names.get(str(d["template"]), "?"); d["hit"] = []; d["ok"] = False
    for s in by.get(d["func"], []):
        o = sum(ov(d["start"], d["end"], a, b) for a, b in s["ranges"])
        sz = min(d["end"] - d["start"], sum(b - a for a, b in s["ranges"])) or 1
        if o >= .5 * sz and s["inlinee"] == nm: d["ok"] = True; d["hit"].append(id(s))
def ev(name, f):
    k = [d for d in det["sites"] if f(d)]
    ok = sum(d["ok"] for d in k); found = set(h for d in k for h in d["hit"])
    print(f"{name:44s} n={len(k):4d} prec={100*ok/max(len(k),1):5.1f}% recall={100*len(found)/len(tr):5.1f}%")
det["sites"] = [d for d in det["sites"] if d.get("kind") != "c"]
ev("all", lambda d: True)
ev("evfrac>=.7", lambda d: d["ev"] >= .7 * d["ev_total"])
ev("evfrac>=.9", lambda d: d["ev"] >= .9 * d["ev_total"])
ev("evfrac==1", lambda d: d["ev"] == d["ev_total"])
ev("evfrac==1 & ev_total>=3", lambda d: d["ev"] == d["ev_total"] and d["ev_total"] >= 3)
ev("evfrac>=.7 & len>=8", lambda d: d["ev"] >= .7 * d["ev_total"] and d["len"] >= 8)
ev("evfrac>=.7 & (calls or len>=10)", lambda d: d["ev"] >= .7 * d["ev_total"] and (d["calls"] or d["len"] >= 10))
ev("evfrac>=.7 & ev_total>=3", lambda d: d["ev"] >= .7 * d["ev_total"] and d["ev_total"] >= 3)
ev("evfrac>=.7 & ev_total>=3 & exact>=.5", lambda d: d["ev"] >= .7 * d["ev_total"] and d["ev_total"] >= 3 and d["exact"] >= .5 * d["len"])
ev("evfrac>=.7 & exact>=.7", lambda d: d["ev"] >= .7 * d["ev_total"] and d["exact"] >= .7 * d["len"])
