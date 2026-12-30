#!/usr/bin/env python3
"""pairs.py -- the raw training rows of the edit proposer from one corpus program (plan M4 Stage 2, source 1).

    python3 tools/edit_model/pairs.py <corpus dir> <seed> <tree dir> <module> [--out rows.jsonl] [--listing]

Joins, per function of the generated program, what the pipeline produced with what we wrote:
  va, name          from the linker map (prog_<seed>.map; the tree itself is decompiled blind, sub_<VA> names)
  verdict           bytecmp of the rebuilt function (exact / exact_reloc / regs_only / differs), from <tree>/build/rows.json
  dc                the region emit wrote for it (src/<file>.c, from its RM:fn marker): what dc made of the machine code
  source            the original function text from prog_<seed>.cpp (the truth that compiled to those bytes)
  listing           (--listing, non-matching only) recomp1's aligned original-vs-rebuilt listing of dc's text
Only the program's own functions (in the .cpp) are kept; CRT startup is not ours.
"""
import argparse, json, os, re, subprocess, sys

RM = os.environ.get('RM_BIN') or os.path.expanduser('~/repos/reverseme/build/reverseme')   # a snapshot for long runs: a rebuild swaps build/reverseme under them
FN_COMMENT = re.compile(r'^/\* 0x[0-9A-Fa-f]+[ \t]')

def map_names(path):
    out = {}
    for l in open(path, encoding='latin1'):
        m = re.match(r'\s*[0-9a-fA-F]{4}:[0-9a-fA-F]{8}\s+(\S+)\s+([0-9a-fA-F]{16})\s+f\s', l)
        if not m: continue
        sym, va = m.group(1), int(m.group(2), 16)
        n = sym[1:sym.index('@@')] if sym.startswith('?') and '@@' in sym else sym
        out[va] = n
    return out

def source_functions(cpp):
    """name -> text of each top-level function the generator wrote (header line ... a `}` at column 0)."""
    lines = open(cpp, encoding='latin1').read().split('\n')
    out = {}
    for i, l in enumerate(lines):
        m = re.match(r'^(?:static\s+)?(?:__declspec\(noinline\)\s+)?[\w\s\*]+?\b(\w+)\(([^;]*)\)\s*\{', l)
        if not m: continue
        name = m.group(1)
        if l.rstrip().endswith('}'): out[name] = l; continue   # one-line body
        j = i + 1
        while j < len(lines) and lines[j] != '}': j += 1
        out[name] = '\n'.join(lines[i:j + 1])
    return out

def regions(tree):
    """va -> emitted region text (from each RM:fn marker to the next function's comment)."""
    out = {}
    src = os.path.join(tree, 'src')
    for f in os.listdir(src):
        if not f.endswith('.c'): continue
        cur, buf = None, []
        for l in open(os.path.join(src, f), encoding='latin1').read().split('\n'):
            m = re.match(r'^/\* RM:fn (0x[0-9A-Fa-f]+) \*/$', l)
            if m or (cur is not None and FN_COMMENT.match(l)):
                if cur is not None: out[cur] = '\n'.join(buf).rstrip() + '\n'
                cur, buf = (int(m.group(1), 16), [l]) if m else (None, [])
                continue
            if cur is not None: buf.append(l)
        if cur is not None: out[cur] = '\n'.join(buf).rstrip() + '\n'
    return out

def verdicts(tree):
    out = {}
    for l in open(os.path.join(tree, 'build', 'rows.json')):
        l = l.strip().lstrip('[').rstrip(',').rstrip(']')
        if not l.startswith('{'): continue
        r = json.loads(l)
        out[r['va']] = 'exact' if r['exact'] else 'exact_reloc' if r['exact_reloc'] else 'regs_only' if r.get('regs_only') else 'differs'
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('corpus'); ap.add_argument('seed', type=int); ap.add_argument('tree'); ap.add_argument('module')
    ap.add_argument('--out'); ap.add_argument('--listing', action='store_true')
    a = ap.parse_args()
    base = os.path.join(a.corpus, 'prog_%d' % a.seed)
    names, srcf = map_names(base + '.map'), source_functions(base + '.cpp')
    regs, verd = regions(a.tree), verdicts(a.tree)
    out = open(a.out, 'a') if a.out else sys.stdout
    stats = {}
    for va, name in sorted(names.items()):
        if name not in srcf or va not in regs: continue
        v = verd.get(va, 'not-built')
        row = {'prog': a.seed, 'va': '0x%X' % va, 'name': name, 'verdict': v, 'dc': regs[va], 'source': srcf[name]}
        if a.listing and v not in ('exact', 'exact_reloc', 'regs_only', 'not-built'):
            r = subprocess.run([RM, 'recomp1', a.module, os.path.abspath(a.tree), '0x%X' % va, '--explain'], capture_output=True, text=True)
            row['listing'] = '\n'.join(l for l in r.stdout.split('\n')[2:] if l)
        out.write(json.dumps(row) + '\n')
        stats[v] = stats.get(v, 0) + 1
    print('prog_%d: %s' % (a.seed, stats), file=sys.stderr)

if __name__ == '__main__':
    main()
