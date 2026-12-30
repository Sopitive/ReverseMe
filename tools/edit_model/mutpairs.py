#!/usr/bin/env python3
"""mutpairs.py -- mutation-reversal training pairs (plan M4 Stage 2, source 2).

    tools/.uvenv/bin/python tools/edit_model/mutpairs.py <module> <tree dir> <vas file | va ...>
        [--per 12] [--seed 1] [--jobs 8] [--out pairs.jsonl] [--tag NAME]

For each function whose emitted C already compiles to the original's bytes (exact / exact_reloc / regs_only), make --per
mutants of that C with the permuter's rewrites (tools/permute: commutative swaps, mirrored compares, compound assignment,
if/else inversion, adjacent declaration / statement swaps, signedness flips, dropped casts, the 2^k division idiom), score
them all in one recomp1 run, and keep every mutant that still compiles but no longer matches. Each kept mutant is a pair:

    input  = the mutant C + recomp1's aligned listing of it against the original's bytes
    target = the original (matching) C

i.e. "given C that compiles to the wrong code and how its code differs, give the C that compiles to the right code".
Rows: {kind: "mutation", module, va, input, listing, target, mut_verdict, shape, edits, tag}.
"""
import argparse, hashlib, json, os, random, subprocess, sys, tempfile, concurrent.futures as cf
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'permute'))
import permute as P

RM = os.environ.get('RM_BIN') or os.path.expanduser('~/repos/reverseme/build/reverseme')   # a snapshot for long runs: a rebuild swaps build/reverseme under them

def one(module, tree, va, per, seed):
    rng = random.Random(seed ^ va)
    start = P.region_of(tree, va)
    muts, seen = [], {hashlib.sha1(start.encode('latin1')).hexdigest()}
    for _ in range(per * 4):
        if len(muts) >= per: break
        m = P.mutate(start, rng, rng.choice((1, 1, 2, 3)))
        if m is None: break
        h = hashlib.sha1(m.encode('latin1')).hexdigest()
        if h in seen: continue
        seen.add(h); muts.append(m)
    if not muts: return []
    tmp = tempfile.mkdtemp(prefix='mut_%X_' % va)
    paths = []
    for i, t in enumerate([start] + muts):
        p = os.path.join(tmp, 'c%d.c' % i); open(p, 'w', encoding='latin1').write(t); paths.append(p)
    cmd = [RM, 'recomp1', module, tree, '0x%X' % va, '--json', '--explain']
    for p in paths: cmd += ['--cand', p]
    r = subprocess.run(cmd, capture_output=True, text=True)
    res = {}
    for l in r.stdout.splitlines():
        if l.startswith('{'):
            j = json.loads(l); res[j['cand']] = j
    base = res.get(0)
    if not base or base['verdict'] not in ('exact', 'exact_reloc', 'regs_only'): return []   # the start must match here
    rows = []
    for i, m in enumerate(muts, start=1):
        j = res.get(i)
        if not j or j['verdict'] in ('compile-error', 'exact', 'exact_reloc', 'regs_only'): continue
        rows.append({'kind': 'mutation', 'module': module, 'va': '0x%X' % va, 'input': m, 'listing': j.get('listing', ''),
                     'target': start, 'mut_verdict': j['verdict'], 'shape': j.get('shape'), 'edits': j.get('edits')})
    for p in paths: os.remove(p)
    os.rmdir(tmp)
    return rows

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('module'); ap.add_argument('tree'); ap.add_argument('vas', nargs='+')
    ap.add_argument('--per', type=int, default=12); ap.add_argument('--seed', type=int, default=1)
    ap.add_argument('--jobs', type=int, default=8); ap.add_argument('--out'); ap.add_argument('--tag', default='')
    a = ap.parse_args()
    tree = os.path.abspath(a.tree)
    vas = []
    for v in a.vas:
        if os.path.isfile(v): vas += [int(x.split()[0], 0) for x in open(v) if x.strip()]
        else: vas.append(int(v, 0))
    out = open(a.out, 'a') if a.out else sys.stdout
    n = 0
    with cf.ThreadPoolExecutor(a.jobs) as ex:
        for rows in ex.map(lambda va: one(a.module, tree, va, a.per, a.seed), vas):
            for r in rows:
                r['tag'] = a.tag; out.write(json.dumps(r) + '\n'); n += 1
    print('mutpairs %s: %d functions, %d pairs' % (a.module, len(vas), n), file=sys.stderr)

if __name__ == '__main__':
    main()
