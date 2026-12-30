"""Group the detections that overlap a true site of another inlinee: python3 -I wrong.py gt.json det.json"""
import json, sys, collections
gt = json.load(open(sys.argv[1])); det = json.load(open(sys.argv[2])); names = gt["funcs"]
by = collections.defaultdict(list)
for s in gt["sites"]: by[s["func_rva"]].append(s)
def ov(a0, a1, b0, b1): return max(0, min(a1, b1) - max(a0, b0))
pairs = collections.Counter(); ex = []
for d in det["sites"]:
    nm = names.get(str(d["template"]), "?"); hits = []; ok = False
    for s in by.get(d["func"], []):
        o = sum(ov(d["start"], d["end"], a, b) for a, b in s["ranges"])
        sz = min(d["end"] - d["start"], sum(b - a for a, b in s["ranges"])) or 1
        if o >= .5 * sz:
            hits.append(s["inlinee"]); ok |= s["inlinee"] == nm
    if not ok and hits: pairs[(nm, tuple(sorted(set(hits))))] += 1; ex.append(d)
for k, v in pairs.most_common(25): print(v, k)
print("fuzzy:", collections.Counter(e["fuzzy"] for e in ex))
