#!/usr/bin/env python3
"""Per-file best compiler flags for an `emit --target msvc` tree.

usage: filebest.py <tree> <label>=<extra flags> [...]

<tree>/build/rows.json is the tree built with its own CFLAGS; <tree>/build_<label>/rows.json the same tree rebuilt with
the extra flags added (tools: flagvariants.sh). cl compiles each file on its own, so each file may take the flags under which
the most of ITS functions match the original (ties keep the default). The choice is appended to the tree's Makefile as
`obj/src/<file>.obj: FILE_FLAGS += <extra>` lines (msvcbuild adds a file's FILE_FLAGS after the base flags; later cl
options win). Writes <tree>/filebest.json too. Rebuild and compare the tree afterwards to confirm."""
import json, os, re, sys

MARK = re.compile(r'^/\* RM:fn (0x[0-9A-Fa-f]+) \*/$', re.M)


def stable(path):
    return {r['va']: 1 if (r['exact_reloc'] or r['regs_only']) else 0 for r in json.load(open(path))}


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    tree = sys.argv[1]
    variants = [a.split('=', 1) for a in sys.argv[2:]]
    base = stable(os.path.join(tree, 'build', 'rows.json'))
    vrows = {lab: stable(os.path.join(tree, f'build_{lab}', 'rows.json')) for lab, _ in variants}
    lo = min(base) & ~0xFFFFFFF
    fileof = {}
    for name in os.listdir(os.path.join(tree, 'src')):
        if name.endswith('.c'):
            t = open(os.path.join(tree, 'src', name), encoding='utf-8', errors='surrogateescape').read()
            for m in MARK.finditer(t):
                v = int(m.group(1), 16)
                fileof[v + lo if v < lo else v] = name
    per = {}
    for va, f in fileof.items():
        d = per.setdefault(f, {'': 0, **{lab: 0 for lab, _ in variants}})
        d[''] += base.get(va, 0)
        for lab, _ in variants:
            d[lab] += vrows[lab].get(va, 0)
    choice, gain = {}, 0
    for f, d in per.items():
        bl = max(d, key=lambda k: (d[k], k == ''))
        if bl and d[bl] > d['']:
            choice[f] = bl; gain += d[bl] - d['']
    flags = dict(variants)
    mk = os.path.join(tree, 'Makefile')
    text = open(mk).read()
    marker = '# ---- filebest.py: per-file flags'
    if marker in text:
        text = text[:text.index(marker)]
    text += marker + f' ({len(choice)} files, +{gain} matching functions predicted)\n'
    for f, lab in sorted(choice.items()):
        text += f'obj/src/{f[:-2]}.obj: FILE_FLAGS += {flags[lab]}\n'
    open(mk, 'w').write(text)
    json.dump({f: flags[l] for f, l in choice.items()}, open(os.path.join(tree, 'filebest.json'), 'w'), indent=1)
    from collections import Counter
    print(f'filebest: {len(choice)} of {len(per)} files take other flags, predicted +{gain} matching functions')
    for lab, n in Counter(choice.values()).most_common():
        print(f'  {n:5} files {flags[lab]}')


if __name__ == '__main__':
    main()
