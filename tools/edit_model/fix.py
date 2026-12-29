#!/usr/bin/env python3
"""fix.py -- the iterative search (plan M4 Stage 4): rewrite one function's C again and again until it compiles to the
original's bytes, or a cap is reached; keep the closest version.

    tools/.uvenv/bin/python tools/edit_model/fix.py --ckpt CKPT --module reach_tag_test.exe --tree TREE
        (--functions VAS_FILE | VA ...) [--rounds 8] [--pool 3] [--samples 8] [--mutants 8] [--max-tries 400]
        [--temp 0.9] [--out-dir TREE/overrides]

Each round, for each of the --pool best candidates so far:
  1. recomp1 --explain gives ITS aligned listing (what its code still gets wrong),
  2. the model proposes --samples rewrites of THAT C from that listing (so each round starts from the closest code),
  3. the permuter adds --mutants random rewrites (cheap variety),
and all of them compile in one recomp1 batch. Ranking: exact > exact_reloc > regs_only > fewer inserted/removed
instructions > fewer edits. Stops at a byte-exact match, after --rounds, or after --max-tries candidates.
Writes <out-dir>/<VA>.c (the best text; the start's own text when nothing beat it) and <VA>.json (verdict, scores,
tries, the trajectory). Nothing here is accepted into the tree: a match still needs the grouped msvcbuild + bytecmp /
behavecmp, since the file's other functions can change codegen.
"""
import argparse, hashlib, json, os, random, subprocess, sys, tempfile, time
import torch
from transformers import AutoTokenizer, AutoModelForCausalLM
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.join(HERE, '..', 'permute'))
from train import PROMPT
import permute as P

RM = os.environ.get('RM_BIN') or os.path.expanduser('~/repos/reverseme/build/reverseme')
TIER = {'exact': 4, 'exact_reloc': 3, 'regs_only': 2, 'differs': 1, 'compile-error': 0, 'no-result': 0}

def key(j):
    if not j: return (0, -10**9, -10**9)
    return (TIER.get(j['verdict'], 0), -(j.get('shape') if j.get('shape') is not None else j['edits']), -j['edits'])

def recomp(module, tree, va, texts, explain):
    tmp = tempfile.mkdtemp(prefix='fx_%X_' % va); paths = []
    for i, t in enumerate(texts):
        p = os.path.join(tmp, 'c%d.c' % i); open(p, 'w', encoding='latin1', errors='replace').write(t); paths.append(p)
    cmd = [RM, 'recomp1', module, tree, '0x%X' % va, '--json'] + (['--explain'] if explain else [])
    for p in paths: cmd += ['--cand', p]
    r = subprocess.run(cmd, capture_output=True, text=True)
    res = [None] * len(texts)
    for l in r.stdout.splitlines():
        if l.startswith('{'): j = json.loads(l); res[j['cand']] = j
    for p in paths: os.remove(p)
    os.rmdir(tmp)
    if all(x is None for x in res) and r.returncode != 0:   # a broken harness (no tree PCH, wrong module) is not a model miss
        raise SystemExit('recomp1 failed for 0x%X: %s' % (va, r.stderr.strip()[-400:]))
    return res

def propose(model, tok, cur, listing, n, temp, max_new, max_prompt=3072):
    ids = tok(PROMPT(listing, cur), return_tensors='pt', add_special_tokens=False).input_ids
    if ids.shape[1] > max_prompt: return []
    with torch.no_grad():
        g = model.generate(ids.cuda(), do_sample=True, temperature=temp, top_p=0.95, num_return_sequences=n,
                           max_new_tokens=max_new, pad_token_id=tok.eos_token_id)
    return [tok.decode(s[ids.shape[1]:], skip_special_tokens=True).strip() + '\n' for s in g]

def fix_one(model, tok, a, tree, va):
    rng = random.Random(a.seed ^ va)
    start = P.region_of(tree, va)
    j0 = recomp(a.module, tree, va, [start], True)[0]
    pool = [(key(j0), start, j0)]                       # (rank, text, recomp1 result incl. its listing)
    seen = {hashlib.sha1(start.encode('latin1', 'replace')).hexdigest()}
    tries, traj, t0 = 1, [{'round': 0, 'verdict': j0['verdict'] if j0 else None, 'shape': j0.get('shape') if j0 else None}], time.time()
    for rnd in range(1, a.rounds + 1):
        if pool[0][0][0] >= TIER['exact'] or tries >= a.max_tries: break
        cands = []
        for rank, text, j in pool:
            if j is None or j['verdict'] == 'compile-error': continue
            listing = j.get('listing') or ''
            for c in propose(model, tok, text, listing, a.samples, a.temp, a.max_new, a.max_prompt) if a.samples else []:
                h = hashlib.sha1(c.encode('latin1', 'replace')).hexdigest()
                if h not in seen: seen.add(h); cands.append(c)
            for _ in range(a.mutants):
                m = P.mutate(text, rng, rng.choice((1, 1, 2)))
                if m is None: break
                h = hashlib.sha1(m.encode('latin1', 'replace')).hexdigest()
                if h not in seen: seen.add(h); cands.append(m)
        cands = cands[:max(0, a.max_tries - tries)]
        if not cands: break
        res = recomp(a.module, tree, va, cands, True); tries += len(cands)
        pool = sorted(pool + [(key(j), c, j) for c, j in zip(cands, res) if j], key=lambda x: x[0], reverse=True)[:a.pool]
        b = pool[0][2]
        traj.append({'round': rnd, 'tried': len(cands), 'verdict': b['verdict'], 'shape': b.get('shape'), 'edits': b['edits']})
        print('  0x%X round %d: %d candidates, best %s (%s inserted/removed, %d edits)' % (va, rnd, len(cands), b['verdict'], b.get('shape'), b['edits']), flush=True)
    best = pool[0]
    os.makedirs(a.out_dir, exist_ok=True)
    open(os.path.join(a.out_dir, '%X.c' % va), 'w', encoding='latin1', errors='replace').write(best[1])
    summary = {'va': '0x%X' % va, 'start': {'verdict': j0['verdict'] if j0 else None, 'shape': j0.get('shape') if j0 else None, 'edits': j0['edits'] if j0 else None},
               'best': {'verdict': best[2]['verdict'], 'shape': best[2].get('shape'), 'edits': best[2]['edits']},
               'improved': best[0] > key(j0), 'tries': tries, 'seconds': round(time.time() - t0), 'by': 'edit-model:' + a.ckpt, 'trajectory': traj}
    json.dump(summary, open(os.path.join(a.out_dir, '%X.json' % va), 'w'), indent=1)
    return summary

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--ckpt', required=True); ap.add_argument('--module', required=True); ap.add_argument('--tree', required=True)
    ap.add_argument('--functions'); ap.add_argument('vas', nargs='*')
    ap.add_argument('--rounds', type=int, default=8); ap.add_argument('--pool', type=int, default=3)
    ap.add_argument('--samples', type=int, default=8); ap.add_argument('--mutants', type=int, default=8)
    ap.add_argument('--max-tries', type=int, default=400); ap.add_argument('--temp', type=float, default=0.9)
    ap.add_argument('--max-new', type=int, default=1024); ap.add_argument('--seed', type=int, default=1)
    ap.add_argument('--out-dir'); ap.add_argument('--max-prompt', type=int, default=3072)
    a = ap.parse_args()
    tree = os.path.abspath(a.tree); a.out_dir = a.out_dir or os.path.join(tree, 'overrides')
    vas = [int(v, 0) for v in a.vas]
    if a.functions: vas += [int(x.split()[0], 0) for x in open(a.functions) if x.strip()]
    tok = AutoTokenizer.from_pretrained(a.ckpt)
    model = AutoModelForCausalLM.from_pretrained(a.ckpt, dtype=torch.bfloat16).cuda().eval()
    agg = {}
    for n, va in enumerate(vas, 1):
        s = fix_one(model, tok, a, tree, va)
        agg[s['best']['verdict']] = agg.get(s['best']['verdict'], 0) + 1
        print('%d/%d 0x%X %s/%s -> %s/%s  %d tries %ds%s' % (n, len(vas), va, s['start']['verdict'], s['start']['shape'], s['best']['verdict'],
              s['best']['shape'], s['tries'], s['seconds'], '  IMPROVED' if s['improved'] else ''), flush=True)
    print('best verdicts:', agg)

if __name__ == '__main__':
    main()
