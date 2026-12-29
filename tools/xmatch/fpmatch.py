#!/usr/bin/env python3
"""fpmatch.py -- match functions ACROSS ARCHITECTURES from `reverseme fingerprint` features (the decompiler's optimised IR:
folded constants, float / read-only values, strings, switch case sets, vtable slots, callees in order, shape counts).

    fpmatch.py --a 'xex.*.jsonl' --b 'tag.*.jsonl' --a-db A.sqlite --b-db B.sqlite --out matches.jsonl
               [--oracle-by registrations,proj] [--exclude-by xmatch]

Tiers
  A  anchors: functions sharing RARE tokens (each token in <= --rare functions on each side), scored by rarity
     (idf on both sides) and normalised by the larger side's token weight; accepted when mutual best with a margin.
  P  propagation along the call graph from matched pairs: unmatched callees x callees (and callers x callers) scored by
     full weighted token similarity + shape + call-order position; mutual best with a margin, to a fixed point.
Validation: where B has a name from an independent source (--oracle-by: names.by in B's sqlite), the share of matches
whose names agree exactly (names from --exclude-by are never used: an earlier port from A would agree with itself).
"""
import argparse, collections, glob, json, math, re, sqlite3, sys


def load_fp(pattern):
    fns = {}
    for path in sorted(glob.glob(pattern)):
        for line in open(path):
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if "err" in r:
                continue
            fns[r["rva"]] = r
    return fns


def tokens(r):
    """weighted feature tokens of one function (a Counter: repeats count)"""
    t = collections.Counter()
    for s in r.get("s", []):
        t["s:" + s] += 1
    for v in r.get("c", []):
        if abs(v) >= 16:                        # small values: loop bounds, flag bits, pointer scaling (4 vs 8)
            t["c:%d" % v] += 1
    for x in r.get("ro", []):
        if x not in ("f0", "f-0", "f1", "f-1"):
            t["f:" + x] += 1
    for x in r.get("sw", []):
        t["sw:" + x] += 1
    for x in r.get("vs", []):
        t["v:%d" % x] += 1
    return t


def shape(r):
    return (r.get("blocks", 0), len(r.get("calls", [])), r.get("params", 0), r.get("br", 0), r.get("back", 0))


def shape_sim(x, y):
    sx, sy = shape(x), shape(y)
    def ratio(a, b):
        if a == b:
            return 1.0
        return min(a, b) / max(a, b) if max(a, b) else 1.0
    s = 0.4 * ratio(sx[0] + 1, sy[0] + 1) + 0.3 * ratio(sx[1] + 1, sy[1] + 1) + 0.1 * (sx[2] == sy[2]) \
        + 0.1 * ratio(sx[3] + 1, sy[3] + 1) + 0.1 * (min(sx[4], 1) == min(sy[4], 1))
    return s


class Side:
    def __init__(self, fns):
        self.fns = fns
        self.tok = {k: tokens(r) for k, r in fns.items()}
        self.df = collections.Counter()
        for t in self.tok.values():
            for k in t:
                self.df[k] += 1
        self.callers = collections.defaultdict(list)
        for k, r in fns.items():
            for c in r.get("calls", []):
                if c in fns and c != k:
                    self.callers[c].append(k)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--a", required=True); ap.add_argument("--b", required=True)
    ap.add_argument("--a-db"); ap.add_argument("--b-db")
    ap.add_argument("--out", required=True)
    ap.add_argument("--rare", type=int, default=4)
    ap.add_argument("--min-anchor", type=float, default=0.35)
    ap.add_argument("--min-prop", type=float, default=0.55)
    ap.add_argument("--margin", type=float, default=1.25)
    ap.add_argument("--prop-evidence", type=int, default=1, help="feature tokens a propagated pair must share")
    ap.add_argument("--oracle-by", default="registrations,proj")
    ap.add_argument("--exclude-by", default="xmatch")
    o = ap.parse_args()

    A, B = Side(load_fp(o.a)), Side(load_fp(o.b))
    print("functions: A %d  B %d" % (len(A.fns), len(B.fns)), file=sys.stderr)
    NA, NB = len(A.fns), len(B.fns)

    def w(t):   # rarity on both sides
        da, db = A.df.get(t, 0), B.df.get(t, 0)
        if not da or not db:
            return 0.0
        return 0.5 * (math.log(1 + NA / da) + math.log(1 + NB / db))

    def total(side, k):
        return sum(w(t) * n for t, n in side.tok[k].items())

    totA = {k: total(A, k) for k in A.fns}
    totB = {k: total(B, k) for k in B.fns}

    def sim(a, b):
        ta, tb = A.tok[a], B.tok[b]
        if len(ta) > len(tb):
            sh = sum(w(t) * min(n, ta[t]) for t, n in tb.items() if t in ta)
        else:
            sh = sum(w(t) * min(n, tb[t]) for t, n in ta.items() if t in tb)
        d = max(totA[a], totB[b])
        return sh / d if d else 0.0

    # ---- tier A: rare-token anchors -------------------------------------------------------------------------
    inv = collections.defaultdict(list)
    for k, t in B.tok.items():
        for x in t:
            if B.df[x] <= o.rare:
                inv[x].append(k)
    candA = {}
    for a, t in A.tok.items():
        acc = collections.Counter()
        for x in t:
            if A.df[x] <= o.rare and x in inv:
                for b in inv[x]:
                    acc[b] += 1
        if acc:
            best = sorted(((sim(a, b) * (0.7 + 0.3 * shape_sim(A.fns[a], B.fns[b])), b) for b in acc), reverse=True)[:3]
            candA[a] = best
    # B's view: best A for each B among the candidates
    bestB = {}
    for a, lst in candA.items():
        for s, b in lst:
            if s > bestB.get(b, (0, None))[0]:
                bestB[b] = (s, a)
    match, tier, score = {}, {}, {}
    used_b = set()
    for a, lst in candA.items():
        s, b = lst[0]
        second = lst[1][0] if len(lst) > 1 else 0.0
        if s < o.min_anchor or bestB.get(b, (0, None))[1] != a or b in used_b:
            continue
        if second and s < o.margin * second:
            continue
        match[a] = b; tier[a] = "A"; score[a] = s; used_b.add(b)
    print("tier A anchors: %d" % len(match), file=sys.stderr)

    # ---- tier P: call-sequence alignment -------------------------------------------------------------------------
    # In a matched pair (a, b) the calls run in the same order on both architectures. Map each call to its partner
    # where it is already matched, align the two sequences, and pair the UNMATCHED calls inside an aligned gap of
    # equal length by position. A candidate needs a plausible shape, and is taken only when every parent that proposes
    # x proposes the same y (and y is proposed for x only). Callees only: call order inside a function survives a rebuild,
    # the address order of callers does not.
    import difflib

    def plausible(x, y):
        fx, fy = A.fns[x], B.fns[y]
        # evidence: at least --prop-evidence feature tokens in common (call position alone paired the wrong neighbour:
        # 0 of 5 such pairs agreed with the tag build's real names, against ~88% with shared evidence)
        if len(set(A.tok[x]) & set(B.tok[y])) < o.prop_evidence:
            return False
        bx, by = fx.get("blocks", 0) + 1, fy.get("blocks", 0) + 1
        if max(bx, by) > 3 * min(bx, by) + 2:
            return False
        cx, cy = len(fx.get("calls", [])), len(fy.get("calls", []))
        if max(cx, cy) > 2 * min(cx, cy) + 3:
            return False
        ta, tb = A.tok[x], B.tok[y]
        if ta and tb and totA[x] > 4 and totB[y] > 4 and sim(x, y) == 0:   # both carry rare evidence, none shared
            return False
        # callee agreement: x's already-matched callees must mostly land among y's callees. Twins (an encoder and its
        # decoder) share shape, constants and position, but one calls the bitstream WRITE helpers, the other READ.
        mx = {match[c] for c in fx.get("calls", []) if c in match}
        if len(mx) >= 2 and len(mx & set(fy.get("calls", []))) < 0.5 * len(mx):
            return False
        return True

    def align(sa, sb):
        ma = [("m", match[x]) if x in match else ("a", x) for x in sa]
        mb = [("m", y) if y in used_b else ("b", y) for y in sb]
        ka = [t if t[0] == "m" else ("?",) for t in ma]
        kb = [t if t[0] == "m" else ("?",) for t in mb]
        out = []
        sm = difflib.SequenceMatcher(None, ka, kb, autojunk=False)
        for op, i1, i2, j1, j2 in sm.get_opcodes():
            if op in ("equal", "replace") and i2 - i1 == j2 - j1:
                for i, j in zip(range(i1, i2), range(j1, j2)):
                    if ma[i][0] == "a" and mb[j][0] == "b":
                        out.append((ma[i][1], mb[j][1]))
        return out

    rnd = 0
    while True:
        rnd += 1
        votes = collections.defaultdict(collections.Counter)   # x -> Counter(y)
        rev = collections.defaultdict(set)
        for a, b in list(match.items()):
            fa, fb = A.fns[a], B.fns[b]
            pairs = align([c for c in fa.get("calls", []) if c in A.fns], [c for c in fb.get("calls", []) if c in B.fns])
            # (not callers: their ADDRESS order is not preserved across builds -- aligning the thousand callers of a
            # shared script helper by position paired unrelated `_evaluate` wrappers: 1.7% vs the registrations oracle)
            for x, y in pairs:
                if x in match or y in used_b or not plausible(x, y):
                    continue
                votes[x][y] += 1
                rev[y].add(x)
        added = 0
        for x, cnt in votes.items():
            if len(cnt) != 1:
                continue                                         # parents disagree
            (y, n), = cnt.items()
            if len(rev[y]) != 1 or y in used_b:
                continue                                         # y proposed for two different x
            match[x] = y; tier[x] = "P"; score[x] = float(n); used_b.add(y); added += 1
        print("alignment round %d: +%d" % (rnd, added), file=sys.stderr)
        if not added or rnd >= 30:
            break

    # ---- validation -------------------------------------------------------------------------------------------
    a_name, b_name = {}, {}
    if o.a_db:
        for rva, nm in sqlite3.connect(o.a_db).execute("select rva, name from functions where name is not null"):
            a_name[rva] = nm
    oracle = set(x for x in o.oracle_by.split(",") if x)
    excl = set(x for x in o.exclude_by.split(",") if x)
    if o.b_db:
        con = sqlite3.connect(o.b_db)
        for rva, nm, by in con.execute("select rva, name, by from names"):
            if by in excl:
                continue
            if by in oracle:
                b_name[rva] = (nm, by)

    def norm(n):
        return re.sub(r"[^a-z0-9]", "", n.lower())

    stats = collections.defaultdict(lambda: [0, 0])
    with open(o.out, "w") as f:
        for a, b in match.items():
            row = {"a": a, "b": b, "tier": tier[a], "score": round(score[a], 3), "a_name": a_name.get(a), "b_name": None}
            if b in b_name and a in a_name:
                nm, by = b_name[b]
                row["b_name"] = nm; row["oracle"] = by
                ok = norm(nm) == norm(a_name[a])
                stats[(tier[a], by)][0 if ok else 1] += 1
            f.write(json.dumps(row) + "\n")
    print("matched %d of A %d / B %d: %s" % (len(match), NA, NB,
          dict(collections.Counter(tier.values()))))
    for (t, by), (ok, bad) in sorted(stats.items()):
        print("  tier %s vs %-14s agree %5d  disagree %5d  precision %.1f%%" % (t, by, ok, bad, 100.0 * ok / max(1, ok + bad)))


if __name__ == "__main__":
    main()
