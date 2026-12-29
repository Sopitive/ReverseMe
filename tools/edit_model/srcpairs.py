#!/usr/bin/env python3
"""srcpairs.py -- real-error training pairs from a corpus program's TRUE source (plan M4 v2).

    tools/.uvenv/bin/python tools/edit_model/srcpairs.py <corpus dir> <seed> <tree dir> <module> [--out pairs.jsonl]

For every function of the generated program whose decompiled C (the tree's region) does not compile to the original's
bytes, take the function's ORIGINAL source (prog_<seed>.cpp) and make it compile inside the tree:
  - the source's struct definitions go first (guarded, so a file can hold several such functions),
  - every source global becomes the tree's storage at the same address, typed as the source declared it:
      g_tab_11[i]  ->  (*(int (*)[32])(rm_sec__data + 0x150))[i]      (the section block labels externs.h declares)
  - every call to a source function goes to the tree's function at the same address, with the source's prototype:
      out_of_range(s, i)  ->  ((void (*)(const char*, int))&sub_1400016C0)(s, i)
  - the function itself is named as the tree names it.
recomp1 compiles it against the tree. When that matches (exact / exact_reloc / regs_only) the pair is real:

    input  = dc's C (what the decompiler actually printed) + its aligned listing
    target = C that compiles to the original's bytes, written the way the source was

i.e. the errors dc really makes, not random rewrites. Rows: {kind: "source", prog, va, name, input, listing, target,
target_verdict}. Functions whose translated source still does not match are counted, not written.
"""
import argparse, json, os, re, subprocess, sys
import pefile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pairs as PR

RM = os.environ.get('RM_BIN') or os.path.expanduser('~/repos/reverseme/build/reverseme')
GOOD = ('exact', 'exact_reloc', 'regs_only')

def all_symbols(mapfile):
    """undecorated name -> VA, for functions and data (the map lists statics too)."""
    out = {}
    for l in open(mapfile, encoding='latin1'):
        m = re.match(r'\s*[0-9a-fA-F]{4}:[0-9a-fA-F]{8}\s+(\S+)\s+([0-9a-fA-F]{16})\s', l)
        if not m: continue
        sym = m.group(1)
        if not sym.startswith('?') or sym.startswith('??'): continue
        out.setdefault(sym[1:sym.index('@@')] if '@@' in sym else sym[1:], int(m.group(2), 16))
    return out

def block_expr(pe, va):
    """the tree's lvalue base for a data address: (rm_sec_<sec> + off) or the zero-filled tail's (rm_sec_<sec>_b + off)."""
    base = pe.OPTIONAL_HEADER.ImageBase; r = va - base
    for s in pe.sections:
        a = s.VirtualAddress; vs = s.Misc_VirtualSize or s.SizeOfRawData
        if a <= r < a + vs:
            name = 'rm_sec_' + re.sub(r'[^0-9A-Za-z]', '_', s.Name.rstrip(b'\0').decode())
            iend = a + min(vs, s.SizeOfRawData)
            if r < iend: return '(%s + 0x%X)' % (name, r - a)
            if iend % 16 == 0: return '(%s_b + 0x%X)' % (name, r - iend)
    return None

def parse_source(cpp):
    text = open(cpp, encoding='latin1').read()
    structs = '\n'.join(l for l in text.split('\n') if l.startswith('struct '))
    glob = {}   # name -> (type, dims or None)
    for l in text.split('\n'):
        if not l.startswith('static ') or '(' in l.split('=')[0]: continue
        for seg in l.split(';'):
            seg = seg.strip()
            if not seg.startswith('static '): continue
            m = re.match(r'static\s+((?:const\s+)?[\w ]+?\s*\**)\s*(\w+)\s*(?:\[(\d+)\])?\s*(?:=.*)?$', seg)
            if m: glob[m.group(2)] = (m.group(1).strip(), m.group(3))
    protos = {}  # function name -> (return type, params)
    for l in text.split('\n'):
        m = re.match(r'^(?:static\s+)?(?:__declspec\(noinline\)\s+)?([\w\s\*]+?)\s+(\w+)\(([^)]*)\)\s*\{', l)
        if m: protos[m.group(2)] = (m.group(1).strip(), m.group(3).strip() or 'void')
    return structs, glob, protos

def translate(fn_text, fname, tree_name, structs, glob, protos, syms, pe, seed, va2tree):
    """the source function, made to compile inside the tree (None when an address has no tree symbol)."""
    repl = {}
    for g, (ty, dim) in glob.items():
        if g not in syms: continue
        b = block_expr(pe, syms[g])
        if not b: return None
        repl[g] = '(*(%s (*)[%s])%s)' % (ty, dim, b) if dim else '(*(%s *)%s)' % (ty, b)
    for f, (ret, params) in protos.items():
        if f == fname or f == 'main' or f not in syms: continue
        t = va2tree.get(syms[f])
        if not t: continue
        repl[f] = '((%s (*)(%s))&%s)' % (ret, params, t)
    out = []
    for tok in re.split(r'(\b\w+\b|"(?:[^"\\]|\\.)*")', fn_text):
        if tok == fname: out.append(tree_name)
        elif tok in repl: out.append(repl[tok])
        else: out.append(tok)
    guard = 'RM_SRC_STRUCTS_%d' % seed
    return '#ifndef %s\n#define %s\n%s\n#endif\n%s\n' % (guard, guard, structs, ''.join(out))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('corpus'); ap.add_argument('seed', type=int); ap.add_argument('tree'); ap.add_argument('module'); ap.add_argument('--out')
    a = ap.parse_args()
    base = os.path.join(a.corpus, 'prog_%d' % a.seed)
    names, srcf = PR.map_names(base + '.map'), PR.source_functions(base + '.cpp')
    syms = all_symbols(base + '.map')
    structs, glob, protos = parse_source(base + '.cpp')
    pe = pefile.PE(base + '.exe', fast_load=True)
    tree = os.path.abspath(a.tree)
    regs, verd = PR.regions(tree), PR.verdicts(tree)
    va2tree = {}
    for l in open(os.path.join(tree, 'manifest.jsonl')):
        r = json.loads(l); va2tree[int(r['va'], 16)] = r['name']
    out = open(a.out, 'a') if a.out else sys.stdout
    stats = {'tried': 0, 'matched': 0, 'no-translation': 0}
    for va, name in sorted(names.items()):
        if name not in srcf or name == 'main' or va not in regs or verd.get(va) in GOOD: continue
        tn = va2tree.get(va)
        cand = translate(srcf[name], name, tn, structs, glob, protos, syms, pe, a.seed, va2tree) if tn else None
        if not cand: stats['no-translation'] += 1; continue
        stats['tried'] += 1
        p = os.path.join(tree, 'build', 'srcpair_cand.c'); open(p, 'w', encoding='latin1').write(cand)
        r = subprocess.run([RM, 'recomp1', a.module, tree, '0x%X' % va, '--json', '--explain', '--cand', p], capture_output=True, text=True)
        res = {}
        for l in r.stdout.splitlines():
            if l.startswith('{'): j = json.loads(l); res[j['cand']] = j
        j = res.get(0)
        if not j or j['verdict'] not in GOOD:
            stats.setdefault('target-' + (j['verdict'] if j else 'none'), 0); stats['target-' + (j['verdict'] if j else 'none')] += 1
            continue
        # the input's listing: recomp1 of the tree's own region
        r2 = subprocess.run([RM, 'recomp1', a.module, tree, '0x%X' % va, '--json', '--explain'], capture_output=True, text=True)
        lst = ''
        for l in r2.stdout.splitlines():
            if l.startswith('{'): lst = json.loads(l).get('listing', ''); break
        out.write(json.dumps({'kind': 'source', 'prog': a.seed, 'va': '0x%X' % va, 'name': name, 'input': regs[va], 'listing': lst,
                              'target': cand, 'target_verdict': j['verdict']}) + '\n')
        stats['matched'] += 1
    print('srcpairs prog_%d: %s' % (a.seed, stats), file=sys.stderr)

if __name__ == '__main__':
    main()
