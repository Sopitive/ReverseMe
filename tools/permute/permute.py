#!/usr/bin/env python3
"""permute.py -- an MSVC permuter: random source rewrites of one function's C, scored by `reverseme recomp1`.

The non-ML baseline of the edit proposer (plan M4 Stage 1) and the mutation engine of its training data (Stage 2).

    tools/.uvenv/bin/python tools/permute/permute.py <module> <emit dir> <va> [<va> ...]
        [--rounds 12] [--batch 48] [--pool 4] [--seed 1] [--jobs 8] [--out DIR]

Each function: the tree's current region (src/<file>.c, from its RM:fn marker) is the start. Every round makes --batch
mutants of the best --pool candidates (1-3 rewrites each, deduplicated), scores them all in ONE recomp1 run, and keeps the
best. A candidate ranks by verdict (exact > exact_reloc > regs_only > differs > compile-error) then by aligned-diff edits.
Stops at regs_only or better, or after --rounds. Writes <out>/<va>.c (the best text) and <out>/<va>.json (the trajectory).

Rewrites change codegen while keeping the C's meaning in the common case; none is trusted: a candidate only counts by its
compiled bytes, and an accepted one still goes through the grouped msvcbuild + bytecmp / behavecmp of the tree.
"""
import argparse, hashlib, json, os, random, re, subprocess, sys, tempfile, concurrent.futures as cf
import tree_sitter, tree_sitter_c

RM = os.environ.get('RM_BIN') or os.path.expanduser('~/repos/reverseme/build/reverseme')   # a snapshot for long runs: a rebuild swaps build/reverseme under them
PARSER = tree_sitter.Parser(tree_sitter.Language(tree_sitter_c.language()))
TIER = {'exact': 4, 'exact_reloc': 3, 'regs_only': 2, 'differs': 1, 'compile-error': 0}

# ------------------------------------------------------------------------------------------------ the function's region
FN_COMMENT = re.compile(r'^/\* 0x[0-9A-Fa-f]+[ \t]')

def region_of(emit, va):
    man = os.path.join(emit, 'manifest.jsonl')
    key = '"va":"0x%X"' % va
    src = None
    with open(man) as f:
        for l in f:
            if key in l:
                src = json.loads(l)['file']; break
    if not src: raise SystemExit('0x%X not in %s' % (va, man))
    lines = open(os.path.join(emit, src), encoding='latin1').read().split('\n')
    # The region starts at the function's `/* RM:fn 0x<VA> */` marker. Trees emitted before that marker existed only have
    # the block header `/* 0x<VA>  [how] */`; start there instead (recomp1 does the same).
    mark = '/* RM:fn 0x%X */' % va
    have_mark = mark in lines
    def header_va(l):
        return int(l[3:].split()[0], 16) if FN_COMMENT.match(l) else None
    def is_start(l):
        return l == mark if have_mark else header_va(l) == va
    out, on = [], False
    for l in lines:
        if not on:
            if is_start(l): on = True
            else: continue
        elif not is_start(l) and ((FN_COMMENT.match(l) and (have_mark or header_va(l) != va)) or l.startswith('/* RM:fn ')): break
        out.append(l)
    if not out: raise SystemExit('no region for 0x%X in %s' % (va, src))
    return '\n'.join(out).rstrip() + '\n'

# ------------------------------------------------------------------------------------------------------------ rewrites
COMMUTATIVE = {'+', '*', '&', '|', '^', '==', '!='}
MIRROR = {'<': '>', '>': '<', '<=': '>=', '>=': '<='}
SIGN = {'int': 'unsigned int', 'unsigned int': 'int', '__int64': 'unsigned __int64', 'unsigned __int64': '__int64',
        '__int16': 'unsigned __int16', 'unsigned __int16': '__int16', 'char': 'unsigned __int8', 'unsigned __int8': 'char',
        '_DWORD': 'int', '_QWORD': '__int64', '_WORD': '__int16', '_BYTE': 'char'}

def walk(n):
    yield n
    for c in n.children: yield from walk(c)

def txt(b, n): return b[n.start_byte:n.end_byte].decode('latin1')

def sites(b, root):
    """Every applicable rewrite as (start, end, replacement) over the byte text b."""
    s = []
    for n in walk(root):
        t = n.type
        if t == 'binary_expression' and len(n.children) == 3:
            l, op, r = n.children; o = txt(b, op)
            if o in COMMUTATIVE: s.append((n.start_byte, n.end_byte, '%s %s %s' % (txt(b, r), o, txt(b, l))))
            elif o in MIRROR: s.append((n.start_byte, n.end_byte, '%s %s %s' % (txt(b, r), MIRROR[o], txt(b, l))))
        elif t == 'assignment_expression' and len(n.children) == 3:
            l, op, r = n.children; o = txt(b, op)
            if o == '=' and r.type == 'binary_expression' and len(r.children) == 3 and txt(b, r.children[0]) == txt(b, l):
                bo = txt(b, r.children[1])
                if bo in {'+', '-', '*', '&', '|', '^', '<<', '>>'}:
                    s.append((n.start_byte, n.end_byte, '%s %s= %s' % (txt(b, l), bo, txt(b, r.children[2]))))
            elif len(o) >= 2 and o.endswith('=') and o[:-1] in {'+', '-', '*', '&', '|', '^', '<<', '>>'}:
                s.append((n.start_byte, n.end_byte, '%s = %s %s (%s)' % (txt(b, l), txt(b, l), o[:-1], txt(b, r))))
        elif t == 'if_statement':
            cond = n.child_by_field_name('condition'); cons = n.child_by_field_name('consequence'); alt = n.child_by_field_name('alternative')
            if cond is not None and cons is not None and alt is not None:
                alt_stmt = [c for c in alt.children if c.type != 'else']
                if alt_stmt:
                    inner = txt(b, cond)
                    inner = inner[1:-1].strip() if inner.startswith('(') and inner.endswith(')') else inner
                    s.append((n.start_byte, n.end_byte, 'if ( !(%s) )\n%s\nelse\n%s' % (inner, txt(b, alt_stmt[0]), txt(b, cons))))
        elif t == 'compound_statement':
            kids = [c for c in n.children if c.type not in ('{', '}', 'comment')]
            for a, c in zip(kids, kids[1:]):
                if a.type == c.type and a.type in ('declaration', 'expression_statement'):
                    s.append((a.start_byte, c.end_byte, txt(b, c) + '\n  ' + txt(b, a)))
        elif t == 'declaration':
            ty = n.child_by_field_name('type')
            if ty is not None:
                tt = ' '.join(txt(b, ty).split())
                if tt in SIGN: s.append((ty.start_byte, ty.end_byte, SIGN[tt]))
        elif t == 'cast_expression':
            v = n.child_by_field_name('value')
            if v is not None: s.append((n.start_byte, n.end_byte, txt(b, v)))
    return s

# dc prints MSVC's signed power-of-two division / remainder as the machine computes it; the source said x / 2^k, x % 2^k
POW2_DIV = re.compile(r'(\b\w+\b) \+ \(\1 >> 0x1F & (0x[0-9A-Fa-f]+|\d+)\) >> (0x[0-9A-Fa-f]+|\d+)')

def idiom_sites(text):
    s = []
    for m in POW2_DIV.finditer(text):
        mask, sh = int(m.group(2), 0), int(m.group(3), 0)
        if mask + 1 == 1 << sh: s.append((m.start(), m.end(), '%s / %d' % (m.group(1), 1 << sh)))
    return s

def mutate(text, rng, k):
    """k rewrites in sequence (each on the re-parsed result); None when nothing applies."""
    for _ in range(k):
        idi = idiom_sites(text)
        if idi and rng.random() < 0.5:   # (character offsets: the region is latin1, one byte per character)
            a, e, r = rng.choice(idi); text = text[:a] + r + text[e:]; continue
        b = text.encode('latin1')
        cand = sites(b, PARSER.parse(b).root_node)
        if not cand: return None
        a, e, r = rng.choice(cand)
        text = (b[:a] + r.encode('latin1') + b[e:]).decode('latin1')
    return text

# -------------------------------------------------------------------------------------------------------------- scoring
def score(module, emit, va, texts, tmp):
    paths = []
    for i, t in enumerate(texts):
        p = os.path.join(tmp, 'c%d.c' % i); open(p, 'w', encoding='latin1').write(t); paths.append(p)
    cmd = [RM, 'recomp1', module, emit, '0x%X' % va, '--json']
    for p in paths: cmd += ['--cand', p]
    r = subprocess.run(cmd, capture_output=True, text=True)
    out = [None] * len(texts)
    for l in r.stdout.splitlines():
        if l.startswith('{'):
            j = json.loads(l); out[j['cand']] = j
    return [o or {'verdict': 'compile-error', 'edits': 10**9, 'error': 'no result'} for o in out]

def key(res): return (TIER[res['verdict']], -res.get('shape', res['edits']), -res['edits'])   # structure first, then registers

def permute_one(module, emit, va, a, seed):
    rng = random.Random(seed ^ va)
    start = region_of(emit, va)
    tmp = tempfile.mkdtemp(prefix='perm_%X_' % va)
    r0 = score(module, emit, va, [start], tmp)[0]
    pool = [(key(r0), start, r0)]
    seen = {hashlib.sha1(start.encode('latin1')).hexdigest()}
    traj = [{'round': 0, 'verdict': r0['verdict'], 'edits': r0['edits']}]
    tried = 1
    for rnd in range(1, a.rounds + 1):
        if pool[0][0][0] >= TIER['regs_only']: break
        muts = []
        for _ in range(a.batch * 3):
            if len(muts) >= a.batch: break
            parent = pool[min(int(rng.expovariate(1.0)), len(pool) - 1)][1]
            m = mutate(parent, rng, rng.choice((1, 1, 2, 3)))
            if m is None: continue
            h = hashlib.sha1(m.encode('latin1')).hexdigest()
            if h in seen: continue
            seen.add(h); muts.append(m)
        if not muts: break
        res = score(module, emit, va, muts, tmp); tried += len(muts)
        pool = sorted(pool + [(key(r), m, r) for m, r in zip(muts, res)], key=lambda x: x[0], reverse=True)[:a.pool]
        traj.append({'round': rnd, 'verdict': pool[0][2]['verdict'], 'edits': pool[0][2]['edits'], 'shape': pool[0][2].get('shape'),
                     'compile_errors': sum(r['verdict'] == 'compile-error' for r in res)})
    best = pool[0]
    os.makedirs(a.out, exist_ok=True)
    open(os.path.join(a.out, '%X.c' % va), 'w', encoding='latin1').write(best[1])
    summary = {'va': '0x%X' % va, 'start': {'verdict': r0['verdict'], 'edits': r0['edits'], 'shape': r0.get('shape')},
               'best': {'verdict': best[2]['verdict'], 'edits': best[2]['edits'], 'shape': best[2].get('shape')}, 'tried': tried, 'trajectory': traj}
    json.dump(summary, open(os.path.join(a.out, '%X.json' % va), 'w'), indent=1)
    return summary

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('module'); ap.add_argument('emit'); ap.add_argument('vas', nargs='+')
    ap.add_argument('--rounds', type=int, default=12); ap.add_argument('--batch', type=int, default=48)
    ap.add_argument('--pool', type=int, default=4); ap.add_argument('--seed', type=int, default=1)
    ap.add_argument('--jobs', type=int, default=8); ap.add_argument('--out', default='permute_out')
    a = ap.parse_args()
    emit = os.path.abspath(a.emit)
    vas = []
    for v in a.vas:
        if os.path.isfile(v): vas += [int(x.split()[0], 0) for x in open(v) if x.strip()]
        else: vas.append(int(v, 0))
    agg = {}
    with cf.ThreadPoolExecutor(a.jobs) as ex:
        futs = {ex.submit(permute_one, a.module, emit, va, a, a.seed): va for va in vas}
        for f in cf.as_completed(futs):
            va = futs[f]
            try: s = f.result()
            except Exception as e: print('0x%X  ERROR %s' % (va, e), flush=True); continue
            st, b = s['start'], s['best']
            improved = key(b) > key(st)
            print('0x%X  %s/%d(%d) -> %s/%d(%d)  (%d tried)%s' % (va, st['verdict'], st['edits'], st.get('shape', -1), b['verdict'], b['edits'], b.get('shape', -1), s['tried'],
                                                            '  IMPROVED' if improved else ''), flush=True)
            agg[b['verdict']] = agg.get(b['verdict'], 0) + 1
    print('best verdicts:', agg)

if __name__ == '__main__':
    main()
