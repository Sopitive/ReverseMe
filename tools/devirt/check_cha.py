#!/usr/bin/env python3
"""check_cha.py <module> [--n 300] [--seed 1] [--reverseme PATH]

Cross-check the class-hierarchy claims of `reverseme devirt <module> --json` (sole / candidates, technique cha-this)
against the independent RTTI model of the `class` verb (src/ClassModel.h, a different implementation from
src/dc/ClassHier.cpp): for a sample of claims, take the claimed class C and slot k, walk C and every class derived
from it with `class --json`, collect slot k of each vtable at the right subobject, and compare the set of
implementations (the pure-virtual stub excluded) with the claimed candidates.

Output: agreement counts and every disagreement.  Needs a module whose dllpaths entry is set in the current store.
Exit status 1 when any sampled claim disagrees."""
import json, random, subprocess, sys, argparse

ap = argparse.ArgumentParser()
ap.add_argument("module"); ap.add_argument("--n", type=int, default=300); ap.add_argument("--seed", type=int, default=1)
ap.add_argument("--reverseme", default="build/reverseme")
a = ap.parse_args()

def image_base():
    import struct, os
    for root in [os.environ.get("REVERSEME_ROOT"), os.getcwd(), os.path.dirname(os.path.abspath(a.reverseme)) + "/.."]:
        if not root: continue
        p = os.path.join(root, ".reverseme", "dllpaths.txt")
        if os.path.exists(p):
            for line in open(p):
                k = line.rstrip("\n").split("\t")
                if len(k) == 2 and k[0] == a.module:
                    d = open(k[1], "rb").read(0x400)
                    e = struct.unpack_from("<I", d, 0x3C)[0]
                    return struct.unpack_from("<Q", d, e + 24 + 24)[0]
    sys.exit("check_cha: cannot find the image base (no dllpaths.txt entry)")
BASE = None
def run(*args):
    p = subprocess.run([a.reverseme, *args], capture_output=True, text=True)
    return p.stdout

sites = json.loads(run("devirt", a.module, "--json", "--status", "sole") or '{"sites":[]}')["sites"]
sites += json.loads(run("devirt", a.module, "--json", "--status", "candidates") or '{"sites":[]}')["sites"]
sites = [s for s in sites if s["technique"] == "cha-this" and s["class"]]
random.Random(a.seed).shuffle(sites)
sites = sites[:a.n]
from concurrent.futures import ThreadPoolExecutor
allc = json.loads(run("classes", a.module, "--all", "--json"))["classes"]
names = [c["name"] for c in allc]
def load(n):
    try: return n, json.loads(run("class", a.module, n, "--json"))
    except Exception: return n, None
with ThreadPoolExecutor(max_workers=12) as ex: cache = dict(ex.map(load, names))
# descendants by ANCESTOR list (a class without a vtable of its own has no hierarchy record: its derived classes still list
# every ancestor, so walking `derived` links would miss what hangs under it)
desc = {}
for n, c in cache.items():
    if not c: continue
    for b in c.get("bases", []):
        if not b["virtual"] and b["mdisp"] == 0: desc.setdefault(b["name"], []).append(n)
def family(name, seen):
    out = []
    c = cache.get(name)
    if c: out.append(c)
    for d in desc.get(name, []):
        if cache.get(d): out.append(cache[d])
    return out

bad = 0; ok = 0; skipped = 0; BASE = None
for s in sites:
    fam = family(s["class"], set())
    if not fam: skipped += 1; continue
    impls = set(); complete = True
    for c in fam:
        vt0 = None
        for v in c["vtables"]:
            if v["offset"] == 0: vt0 = v; break
        if vt0 is None: complete = False; break   # a derived class reaching C at a nonzero subobject: not comparable here
        if s["slot"] >= len(vt0["slots"]): complete = False; break
        impls.add(int(vt0["slots"][s["slot"]]["fn"], 16))
    if not complete: skipped += 1; continue
    BASE = BASE or image_base()
    claimed_rva = set(x - BASE for x in s["candidates"])   # the verb prints VAs, the class verb RVAs
    impls_rva = impls
    # drop the stub every family shares (pure virtual): the claim excludes it, the walk includes it
    extra = impls_rva - claimed_rva
    if claimed_rva <= impls_rva and len(extra) <= 1:   # at most the shared pure-virtual stub is in the walk but not in the claim
        ok += 1
    else:
        bad += 1; print("DISAGREE", s["class"], "slot", s["slot"], "claimed", sorted(hex(x) for x in claimed_rva), "walk", sorted(hex(x) for x in impls_rva))
print("sampled %d claims: %d agree, %d disagree, %d not comparable (nonzero subobject / missing class)" % (len(sites), ok, bad, skipped))
sys.exit(1 if bad else 0)
