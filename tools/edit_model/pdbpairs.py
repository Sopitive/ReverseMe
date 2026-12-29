#!/usr/bin/env python3
"""pdbpairs.py -- PDB-guided training pairs (plan M4 Stage 2, source 3).

    python3 tools/edit_model/pdbpairs.py <corpus dir> <seed> <blind tree> <pdb tree> <module> [--out pairs.jsonl]

The blind tree is the pipeline as it runs on any binary; the PDB tree the same program decompiled with its true prototypes
and types (tools/msvcfuzz/pdbtree.sh). A function the blind tree gets wrong and the PDB tree gets right is a pair:

    input  = the blind C + recomp1's aligned listing of it (what its code gets wrong)
    target = the PDB-informed C (what dc prints once it knows the real types: the edit is a type / prototype fix)

Rows: {kind: "pdb", prog, va, name, input, listing, target, source}. The target's types are the PDB tree's own (its
types.h); the edit model learns the shape of the fix, and the search (recomp1) only keeps what compiles in the target tree.
"""
import argparse, json, os, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pairs as PR

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('corpus'); ap.add_argument('seed', type=int); ap.add_argument('blind'); ap.add_argument('pdb'); ap.add_argument('module')
    ap.add_argument('--out')
    a = ap.parse_args()
    base = os.path.join(a.corpus, 'prog_%d' % a.seed)
    names, srcf = PR.map_names(base + '.map'), PR.source_functions(base + '.cpp')
    rb, vb = PR.regions(a.blind), PR.verdicts(a.blind)
    rp, vp = PR.regions(a.pdb), PR.verdicts(a.pdb)
    good = ('exact', 'exact_reloc', 'regs_only')
    out = open(a.out, 'a') if a.out else sys.stdout
    n = 0
    for va, name in sorted(names.items()):
        if name not in srcf or va not in rb or va not in rp: continue
        if vb.get(va) in good or vp.get(va) not in good: continue
        r = subprocess.run([PR.RM, 'recomp1', a.module, os.path.abspath(a.blind), '0x%X' % va, '--explain'], capture_output=True, text=True)
        listing = '\n'.join(l for l in r.stdout.split('\n')[2:] if l)
        out.write(json.dumps({'kind': 'pdb', 'prog': a.seed, 'va': '0x%X' % va, 'name': name, 'input': rb[va], 'listing': listing,
                              'target': rp[va], 'source': srcf[name]}) + '\n')
        n += 1
    print('pdbpairs prog_%d: %d pairs (blind wrong, PDB right)' % (a.seed, n), file=sys.stderr)

if __name__ == '__main__':
    main()
