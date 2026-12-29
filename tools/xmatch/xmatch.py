#!/usr/bin/env python3
"""xmatch.py -- match functions across two builds of the same engine, ACROSS ARCHITECTURES (PowerPC xex -> x64), and
carry names over. builddiff is x64-only (instruction structure); this uses only architecture-neutral evidence from the
two analysis databases (`reverseme db <module>` / the cache .sqlite):

  anchors      a string literal referenced by exactly one function on each side (rarer + longer = stronger); a rare
               constant (immediates table, when built) likewise
  propagation  from each matched pair, the unmatched callees / callers on both sides are scored against each other
               (shared strings, call-order position, degree, size ratio); accepted only as a mutual unique best
  validation   where B already has a name, the share of matches whose names agree (and a sample of disagreements)

    xmatch.py --a <A.sqlite> --b <B.sqlite> --out matches.jsonl [--report]
Writes one row per match {a, b, a_name, b_name, tier, score}. Porting is a separate step (names import).
"""
import argparse, collections, json, math, os, re, sqlite3, sys

def norm_str(t):
    t = t.strip()
    t = re.sub(r"[a-zA-Z]:\\\\?[^ \"']*[\\\\/]", "", t)            # drop build-machine paths, keep file names
    t = re.sub(r"(?:/|\\)[\w.-]+(?:/|\\)", "", t)
    t = re.sub(r"\s+", " ", t)
    return t.lower()

class Build:
    def __init__(self, path):
        c = sqlite3.connect(path)
        self.size, self.insns, self.blocks, self.name = {}, {}, {}, {}
        for rva, size, ni, nb, nm, thunk, stub in c.execute("select rva, size, n_insns, n_blocks, name, is_thunk, is_import_thunk from functions"):
            if thunk or stub: continue
            self.size[rva] = size or 0; self.insns[rva] = ni or 0; self.blocks[rva] = nb or 0
            if nm: self.name[rva] = nm
        self.callees, self.callers = collections.defaultdict(list), collections.defaultdict(list)
        for src, srcrva, dst in c.execute("select src_func, src_rva, dst from xrefs where kind = 'call' and src_func is not null order by src_func, src_rva"):
            if src in self.size and dst in self.size and src != dst:
                if not self.callees[src] or self.callees[src][-1] != dst: self.callees[src].append(dst)
                self.callers[dst].append(src)
        self.strs = collections.defaultdict(set)
        txt = dict(c.execute("select rva, text from strings"))
        for f, srva in c.execute("select func, string_rva from string_refs where func is not null"):
            t = txt.get(srva)
            if f in self.size and t and len(t) >= 4: self.strs[f].add(norm_str(t))
        self.imms = collections.defaultdict(set)
        try:
            for f, imm in c.execute("select func, imm from immediates where func is not null and (imm > 0xFFFF or imm < -0xFFFF)"):
                if f in self.size: self.imms[f].add(imm & 0xFFFFFFFF)
        except sqlite3.Error: pass
        print(f"  {os.path.basename(path)}: {len(self.size)} fns, {len(self.name)} named, {sum(map(len, self.callees.values()))} call edges, "
              f"{len(self.strs)} fns with strings, {len(self.imms)} with constants", file=sys.stderr)

def anchors(A, B, feat, minlen):
    """feature -> (A funcs, B funcs); a pair that shares unique features accumulates their weights"""
    ia, ib = collections.defaultdict(list), collections.defaultdict(list)
    for f, s in getattr(A, feat).items():
        for t in s: ia[t].append(f)
    for f, s in getattr(B, feat).items():
        for t in s: ib[t].append(f)
    score = collections.Counter()
    for t, fa in ia.items():
        fb = ib.get(t)
        if not fb or len(fa) != 1 or len(fb) != 1: continue
        if isinstance(t, str) and len(t) < minlen: continue
        w = 1.0 + (min(len(t), 60) / 20.0 if isinstance(t, str) else 0.5)
        score[(fa[0], fb[0])] += w
    return score

def resolve(score, ma, mb, margin=1.5, floor=1.0):
    """mutual best with a margin over the runner-up on both sides"""
    besta, bestb = {}, {}
    for (a, b), s in score.items():
        if a in ma or b in mb: continue
        besta.setdefault(a, []).append((s, b)); bestb.setdefault(b, []).append((s, a))
    out = []
    for a, lst in besta.items():
        lst.sort(reverse=True); s, b = lst[0]
        if s < floor or (len(lst) > 1 and s < margin * lst[1][0]): continue
        lb = sorted(bestb[b], reverse=True)
        if lb[0][1] != a or (len(lb) > 1 and lb[0][0] < margin * lb[1][0]): continue
        out.append((a, b, s))
    return out

MA, MB = {}, {}   # the current match (set by main): neighbour agreement reads it

def agreement(A, B, a, b):
    """(agree, contradict): matched neighbours of a whose match is / is not a neighbour of b. Callees contradict hard -- an
    encoder calls the bitstream WRITE functions, its decoder twin the READ ones, and they share every caller (the codec
    registration table), so caller agreement alone swapped encode / decode pairs."""
    n = bad = 0
    cb = set(B.callees.get(b, ())); rb = set(B.callers.get(b, ()))
    for x in A.callees.get(a, ()):
        y = MA.get(x)
        if y is None: continue
        if y in cb: n += 1
        else: bad += 1
    for x in A.callers.get(a, ()):
        y = MA.get(x)
        if y is not None and y in rb: n += 1
    # the other direction: b's matched callees that a does not call
    ca = set(A.callees.get(a, ()))
    for y in B.callees.get(b, ()):
        x = MB.get(y)
        if x is not None and x not in ca: bad += 1
    return n, bad

def sim(A, B, a, b, pa=None, pb=None):
    """similarity of two candidate functions in a matched neighbourhood"""
    s = 0.0
    ag, contra = agreement(A, B, a, b)
    s += 1.6 * min(ag, 5)                  # the call graph around them already lines up (the strongest structural evidence)
    s -= 2.0 * min(contra, 4)              # ...and matched callees that point elsewhere say it does not
    sa, sb = A.strs.get(a, set()), B.strs.get(b, set())
    if sa or sb: s += 3.0 * len(sa & sb) / max(1, len(sa | sb)) - (1.0 if (sa and sb and not sa & sb) else 0.0)
    ia, ib = A.imms.get(a, set()), B.imms.get(b, set())
    if ia and ib: s += 2.0 * len(ia & ib) / max(1, len(ia | ib))
    ca, cb = len(A.callees.get(a, ())), len(B.callees.get(b, ()))
    s += 1.0 - abs(ca - cb) / max(1, ca, cb)
    ra, rb = len(A.callers.get(a, ())), len(B.callers.get(b, ()))
    s += 0.5 * (1.0 - abs(ra - rb) / max(1, ra, rb))
    na, nb = max(1, A.blocks.get(a, 1)), max(1, B.blocks.get(b, 1))
    s += 1.0 - min(1.0, abs(math.log(na / nb)) / 1.5)
    if pa is not None and pb is not None: s += 0.75 * (1.0 - min(1.0, abs(pa - pb) / 4.0))   # call-order position
    return s

def propagate(A, B, ma, mb, rounds=200, thresh=4.2, margin=0.8):
    """Frontier propagation: each round looks only at the neighbourhoods of pairs matched in the round before (where new
    evidence appeared); the agreement term makes a pair stronger as more of its neighbours line up."""
    total = 0
    frontier = list(ma.items())
    for r in range(rounds):
        cand = {}
        for a, b in frontier:
            for rel in ("callees", "callers"):
                la = [x for x in getattr(A, rel).get(a, ()) if x not in ma]
                lb = [x for x in getattr(B, rel).get(b, ()) if x not in mb]
                if not la or not lb or len(la) > 60 or len(lb) > 60: continue
                for i, x in enumerate(la):
                    for j, y in enumerate(lb):
                        if (x, y) in cand: continue
                        pa = i / max(1, len(la) - 1) * 4 if rel == "callees" else None
                        pb = j / max(1, len(lb) - 1) * 4 if rel == "callees" else None
                        cand[(x, y)] = sim(A, B, x, y, pa, pb)
        besta, bestb = collections.defaultdict(list), collections.defaultdict(list)
        for (x, y), v in cand.items(): besta[x].append((v, y)); bestb[y].append((v, x))
        new = []
        for x, lst in besta.items():
            lst.sort(reverse=True); v, y = lst[0]
            if v < thresh or (len(lst) > 1 and v - lst[1][0] < margin) or y in mb or x in ma: continue
            lb = sorted(bestb[y], reverse=True)
            if lb[0][1] != x or (len(lb) > 1 and lb[0][0] - lb[1][0] < margin): continue
            ma[x] = y; mb[y] = x; tier[x] = "P"; scr[x] = round(v, 2); new.append((x, y))
        total += len(new)
        print(f"  propagation round {r + 1}: frontier {len(frontier)}, candidates {len(cand)}, +{len(new)}", file=sys.stderr, flush=True)
        if not new: break
        frontier = new
    return total

def base(n):
    n = re.sub(r"<.*>", "", n or "")
    n = n.split("::")[-1].lower().lstrip("_")
    return re.sub(r"_?[0-9a-f]{6,}$", "", n)

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--a", required=True); ap.add_argument("--b", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--min-string", type=int, default=6)
    a = ap.parse_args()
    print("loading", file=sys.stderr)
    A, B = Build(a.a), Build(a.b)
    ma, mb, tier, scr = MA, MB, {}, {}
    for feat, t in (("strs", "S"), ("imms", "K")):
        got = resolve(anchors(A, B, feat, a.min_string), ma, mb)
        for x, y, s in got: ma[x] = y; mb[y] = x; tier[x] = t; scr[x] = round(s, 2)
        print(f"  anchors by {feat}: {len(got)}", file=sys.stderr)
    propagate(A, B, ma, mb)
    agree = disagree = 0; bad = []
    with open(a.out, "w") as f:
        for x, y in ma.items():
            an, bn = A.name.get(x), B.name.get(y)
            if an and bn and not re.fullmatch(r"(sub|FUN)_[0-9A-Fa-f]+", bn):
                if base(an) == base(bn) or base(an) in base(bn) or base(bn) in base(an): agree += 1
                else: disagree += 1; bad.append((tier[x], an, bn))
            f.write(json.dumps(dict(a=x, b=y, a_name=an, b_name=bn, tier=tier[x], score=scr.get(x))) + "\n")
    cnt = collections.Counter(tier.values())
    print(f"matched {len(ma)} ({100 * len(ma) / max(1, len(B.size)):.1f}% of B's {len(B.size)} fns): " +
          ", ".join(f"{k} {v}" for k, v in sorted(cnt.items())))
    if agree + disagree:
        print(f"validation where B already has a name: {agree} agree, {disagree} disagree ({100 * agree / (agree + disagree):.1f}% agree)")
        for t, an, bn in bad[:15]: print(f"   [{t}] A {an}  vs  B {bn}")
