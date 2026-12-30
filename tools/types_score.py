#!/usr/bin/env python3
# types_score.py <db.jsonl from `types <m> dump`> <ida.jsonl from types_ida_export.py> [top-N conflict types] [type name]
import sys, json, collections
K_INT, K_FLOAT, K_PTR = 1, 2, 4
F_SEED = 2
types, sigs = {}, {}
for ln in open(sys.argv[1]):
    r = json.loads(ln)
    if r["k"] == "t": types[r["id"]] = r
    else: sigs[r["rva"]] = r
ida = [json.loads(l) for l in open(sys.argv[2])]
ida = [r for r in ida if "params" in r and r["rva"] in sigs]
fidx = {}
for tid, t in types.items():
    fidx[tid] = {f[0]: f for f in t["f"]}

C = collections.Counter()
groups = collections.defaultdict(list)   # (type) -> [(fn, param, {typeoff: (size, float, ptr)})]
for r in ida:
    s = sigs[r["rva"]]; P = s["p"]; I = r["params"]
    C["fns"] += 1; C["count_eq"] += len(P) == len(I)
    acc = collections.defaultdict(list)
    for a in r["acc"]: acc[a[0]].append(a)
    for i in range(min(len(P), len(I))):
        ours = P[i][0] == K_PTR
        ip = I[i]["ptr"] == 1 or i in acc
        deref = i in acc
        C["params"] += 1
        C["tp"] += ours and ip; C["fp"] += ours and not ip; C["fn"] += (not ours) and ip; C["tn"] += (not ours) and not ip
        C["deref"] += deref; C["deref_typed"] += deref and ours
        if not (deref and ours): continue
        if P[i][2] < 0:     # pointer to a scalar: right when IDA only touches +0
            for (_, off, sz, fl, pt) in acc[i]:
                C["acc"] += 1; h = off == 0; C["acc_hit"] += h; C["acc_size"] += h; C["acc_kind"] += h
            continue
        tid, d = P[i][2], P[i][3]; fx = fidx[tid]; seen = {}
        for (_, off, sz, fl, pt) in acc[i]:
            C["acc"] += 1
            f = fx.get(off + d)
            if f:
                C["acc_hit"] += 1
                C["acc_size"] += (sz == 0 or f[1] == sz)
                C["acc_kind"] += (not fl) or bool(f[2] & K_FLOAT)
            seen[off + d] = (sz, fl, pt)
        groups[tid].append((r["rva"], i, seen))
        t = types[tid]
        C["typed_ptr_params"] += 1
        if len(t["f"]) > 256 or t["size"] > 0x10000: C["giant"] += 1
        C["sumfields"] += len(t["f"])

# pairwise consistency: params sharing a type, compared at common offsets
pairs = agree = strong = 0
for tid, g in groups.items():
    byoff = collections.defaultdict(collections.Counter)
    for (_, _, seen) in g:
        for o, x in seen.items():
            if x[0]: byoff[o][(x[0], x[1], x[2])] += 1
    for o, c in byoff.items():
        n = sum(c.values()); pairs += n * (n - 1) // 2
        agree += sum(v * (v - 1) // 2 for v in c.values())
        # strong conflicts: a pointer (8-byte, IDA pointer type) against a float or a narrower access
        for (k1, v1) in c.items():
            for (k2, v2) in c.items():
                if k1 < k2 and ((k1[2] and (k2[1] or k2[0] < 8)) or (k2[2] and (k1[1] or k1[0] < 8))): strong += v1 * v2
# tag-seeded types: a field that is not a seeded field and does not lie inside one is foreign
tagf = tagx = tagforeign = 0
for t in types.values():
    if t["origin"] != "tag": continue
    seeded = sorted((f[0], f[0] + max(1, f[1]) * max(1, f[5])) for f in t["f"] if f[3] & F_SEED)
    import bisect
    starts = [a for a, _ in seeded]
    for f in t["f"]:
        tagf += 1
        if f[3] & F_SEED: continue
        tagx += 1
        k = bisect.bisect_right(starts, f[0]) - 1
        if k < 0 or not (seeded[k][0] <= f[0] < seeded[k][1]): tagforeign += 1
nt = len(types); nf = sum(len(t["f"]) for t in types.values())
single = sum(1 for t in types.values() if len(t["f"]) <= 1)
pct = lambda a, b: 100.0 * a / b if b else 0.0
print(f"types {nt}  fields {nf}  <=1-field types {single} ({pct(single, nt):.1f}%)  giant(>256f|>64K) {sum(1 for t in types.values() if len(t['f']) > 256 or t['size'] > 0x10000)}")
print(f"IDA fns {C['fns']}  param count agree {pct(C['count_eq'], C['fns']):.1f}%")
print(f"ptr: precision {pct(C['tp'], C['tp'] + C['fp']):.1f}%  recall {pct(C['tp'], C['tp'] + C['fn']):.1f}%  (tp {C['tp']} fp {C['fp']} fn {C['fn']} tn {C['tn']})  deref'd typed {pct(C['deref_typed'], C['deref']):.1f}%")
print(f"field recall {pct(C['acc_hit'], C['acc']):.1f}%  width {pct(C['acc_size'], C['acc_hit']):.1f}%  float {pct(C['acc_kind'], C['acc_hit']):.1f}%  ({C['acc']} IDA accesses)")
print(f"shared-type pairs {pairs}: exact {pct(agree, pairs):.1f}%  strong-conflict {pct(strong, pairs):.2f}%  giant-typed params {pct(C['giant'], C['typed_ptr_params']):.1f}%  mean fields/param type {C['sumfields'] / max(1, C['typed_ptr_params']):.0f}")
print(f"tag types: {tagf} fields, {pct(tagx, tagf):.1f}% unseeded, {pct(tagforeign, tagf):.1f}% foreign (outside every seeded field)")
print(f"SUMMARY {nt} {nf} {pct(single, nt):.1f} {pct(C['tp'], C['tp'] + C['fp']):.1f} {pct(C['tp'], C['tp'] + C['fn']):.1f} {pct(C['acc_hit'], C['acc']):.1f} {pct(C['acc_size'], C['acc_hit']):.1f} {pct(agree, pairs):.1f} {pct(strong, pairs):.2f} {pct(C['giant'], C['typed_ptr_params']):.1f} {C['sumfields'] / max(1, C['typed_ptr_params']):.0f} {pct(tagforeign, tagf):.1f}")
if len(sys.argv) > 3:
    bad = collections.Counter()
    for tid, g in groups.items():
        byoff = collections.defaultdict(collections.Counter)
        for (_, _, seen) in g:
            for o, x in seen.items():
                if x[0]: byoff[o][(x[0], x[1], x[2])] += 1
        for o, c in byoff.items():
            for (k1, v1) in c.items():
                for (k2, v2) in c.items():
                    if k1 < k2 and ((k1[2] and (k2[1] or k2[0] < 8)) or (k2[2] and (k1[1] or k1[0] < 8))): bad[tid] += v1 * v2
    for tid, b in bad.most_common(int(sys.argv[3])):
        t = types[tid]; print(f"  {b:6d} {t['name'][:60]} {t['origin']} size {t['size']:#x} fields {len(t['f'])} members {len(groups[tid])}")
if len(sys.argv) > 4:
    tid = next(t for t in types if types[t]["name"] == sys.argv[4])
    byoff = collections.defaultdict(collections.Counter)
    for (fn, pi, seen) in groups[tid]:
        for o, x in seen.items(): byoff[o][(x[0], x[1])] += 1
    for o in sorted(byoff): print(f"   +{o:#x}: {dict(byoff[o])}")
    print("   members:", [(hex(fn), pi) for fn, pi, _ in groups[tid]][:20])
