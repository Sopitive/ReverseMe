#!/usr/bin/env python3
"""eval.py -- does the edit proposer's C compile to the original's bytes? (plan M4 verification)

    tools/.uvenv/bin/python tools/edit_model/eval.py --ckpt CKPT/final --module reach_tag_test.exe --tree TREE
        (--pairs holdout.jsonl [--limit N] | --functions VAS_FILE) [--samples 8] [--temp 0.8] [--out results.jsonl]

--pairs:     held-out mutation pairs of that module (rows whose module is --module): the model sees the mutant and its
             listing; success = some sample compiles (recomp1, one batch per function) to exact / exact_reloc / regs_only.
--functions: the real thing -- functions whose CURRENT emitted C does not match (e.g. behavecmp `differs`): input = the
             tree's region + its recomp1 listing.
Prints the fixed rate and, per function, the best verdict. Every sample is judged by its compiled bytes, never its text.
"""
import argparse, json, os, subprocess, sys, tempfile, time
import torch
from transformers import AutoTokenizer, AutoModelForCausalLM
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'permute'))
from train import PROMPT
import permute as P

RM = os.environ.get('RM_BIN') or os.path.expanduser('~/repos/reverseme/build/reverseme')   # a snapshot for long runs: a rebuild swaps build/reverseme under them
GOOD = ('exact', 'exact_reloc', 'regs_only')

def recomp(module, tree, va, texts, explain=False):
    tmp = tempfile.mkdtemp(prefix='ev_%X_' % va); paths = []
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

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--ckpt', required=True); ap.add_argument('--module', required=True); ap.add_argument('--tree', required=True)
    ap.add_argument('--pairs'); ap.add_argument('--functions'); ap.add_argument('--limit', type=int, default=200)
    ap.add_argument('--samples', type=int, default=8); ap.add_argument('--temp', type=float, default=0.8)
    ap.add_argument('--max-new', type=int, default=1024); ap.add_argument('--out')
    ap.add_argument('--max-prompt', type=int, default=3072, help='skip functions whose prompt is longer (tokens)')
    ap.add_argument('--prog', type=int, help='--pairs: the rows of this corpus program (prog / tag prog_N) instead of --module\'s')
    ap.add_argument('--kind', help='--pairs: only rows of this kind (source / mutation)')
    a = ap.parse_args()
    tree = os.path.abspath(a.tree)
    tok = AutoTokenizer.from_pretrained(a.ckpt)
    model = AutoModelForCausalLM.from_pretrained(a.ckpt, torch_dtype=torch.bfloat16).cuda().eval()
    items = []   # (va, current C, listing)
    if a.pairs:
        for l in open(a.pairs):
            r = json.loads(l)
            mine = (r.get('prog') == a.prog or r.get('tag') == 'prog_%d' % a.prog) if a.prog is not None else r.get('module') == a.module
            if mine and (not a.kind or (r.get('kind') or 'mutation') == a.kind): items.append((int(r['va'], 16), r['input'], r['listing']))
        items = items[:a.limit]
    else:
        for x in open(a.functions):
            if not x.strip(): continue
            va = int(x.split()[0], 0)
            cur = P.region_of(tree, va)
            j = recomp(a.module, tree, va, [cur], explain=True)[0]
            if j and j['verdict'] not in GOOD: items.append((va, cur, j.get('listing', '')))
            if len(items) >= a.limit: break
    out = open(a.out, 'w') if a.out else None
    fixed = 0; t0 = time.time()
    for n, (va, cur, listing) in enumerate(items, 1):
        prompt = PROMPT(listing, cur)
        ids = tok(prompt, return_tensors='pt', add_special_tokens=False).input_ids
        if ids.shape[1] > a.max_prompt: continue
        with torch.no_grad():
            g = model.generate(ids.cuda(), do_sample=True, temperature=a.temp, top_p=0.95, num_return_sequences=a.samples,
                               max_new_tokens=a.max_new, pad_token_id=tok.eos_token_id)
            g0 = model.generate(ids.cuda(), do_sample=False, max_new_tokens=a.max_new, pad_token_id=tok.eos_token_id)
        texts = [tok.decode(s[ids.shape[1]:], skip_special_tokens=True) for s in list(g0) + list(g)]
        texts = [t.strip() + '\n' for t in texts]
        res = recomp(a.module, tree, va, texts)
        verd = [r['verdict'] if r else 'no-result' for r in res]
        best = next((v for v in GOOD if v in verd), min(verd, key=lambda v: {'differs': 0}.get(v, 1)))
        ok = best in GOOD; fixed += ok
        if out: out.write(json.dumps({'va': '0x%X' % va, 'best': best, 'verdicts': verd, 'greedy': verd[0]}) + '\n'); out.flush()
        print('%3d/%d 0x%X best %-13s greedy %-13s  fixed so far %d (%.0f%%)  %.0fs' % (n, len(items), va, best, verd[0], fixed, 100.0 * fixed / n, time.time() - t0), flush=True)
    print('fixed %d of %d (%.1f%%)' % (fixed, len(items), 100.0 * fixed / max(1, len(items))))

if __name__ == '__main__':
    main()
