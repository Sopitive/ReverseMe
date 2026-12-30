#!/usr/bin/env python3
"""Best-of merge of `emit --target msvc` trees built with different printing variants.

usage: bestof.py <base run> <out dir> <variant run> [<variant run> ...]

Each run is a directory with `src/` (an emit --target msvc tree's sources) and `build/rows.json` (`reverseme bytecmp` of
its msvcbuild objects). The variants must differ only in how functions are PRINTED (REVERSEME_DC_VARIANT switches such as
no-homed, memset, no-sizeopt): the same files, the same functions in each, the same prototypes. Every function's region --
from its `/* RM:fn 0x... */` marker to the next one -- is taken from the run whose compile of it is best: matching the
original (exact outside relocations, or registers only) first, then the higher instruction similarity; ties keep the base.

The out dir gets a copy of the base run's emit files with the chosen regions swapped in, plus bestof.json (function ->
run). Build and compare it like any tree (`reverseme msvcbuild`, `reverseme bytecmp`): functions are compiled together
with their file's other functions, so the merged tree's numbers are the ones that count, not the per-run maxima."""
import json, os, re, shutil, sys

MARK = re.compile(r'^/\* RM:fn (0x[0-9A-Fa-f]+) \*/$', re.M)


BASE = [0]   # the image base, for markers written as RVAs (emit before it wrote VAs)


def regions(text):
    """{va: (start, end)} of each marked region"""
    ms = list(MARK.finditer(text))
    out = {}
    for i, m in enumerate(ms):
        v = int(m.group(1), 16)
        if v < BASE[0]:
            v += BASE[0]
        out[v] = (m.start(), ms[i + 1].start() if i + 1 < len(ms) else len(text))
    return out


def load_rows(run):
    rows = json.load(open(os.path.join(run, 'build', 'rows.json')))
    return {r['va']: (1 if (r['exact_reloc'] or r['regs_only']) else 0, r['sim']) for r in rows}


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    base, out, variants = sys.argv[1], sys.argv[2], sys.argv[3:]
    runs = [base] + variants
    rows = [load_rows(r) for r in runs]
    lo = min(rows[0]) if rows[0] else 0
    BASE[0] = lo & ~0xFFFFFFF   # (a PE's code sits within 256 MB above its base)
    # the best run per function
    best = {}
    for va, sc in rows[0].items():
        bi, bs = 0, sc
        for i in range(1, len(runs)):
            s = rows[i].get(va)
            if s is not None and s > bs:
                bi, bs = i, s
        best[va] = bi
    if os.path.exists(out):
        sys.exit(f'bestof: {out} exists (remove it first)')
    shutil.copytree(base, out, ignore=shutil.ignore_patterns('build', 'fn', '*.log'))
    swapped, missing = {}, 0
    src = os.path.join(out, 'src')
    cache = {}
    for name in sorted(os.listdir(src)):
        if not name.endswith('.c'):
            continue
        path = os.path.join(src, name)
        text = open(path, encoding='utf-8', errors='surrogateescape').read()
        regs = regions(text)
        repl = []
        for va, (a, b) in regs.items():
            i = best.get(va, 0)
            if i == 0:
                continue
            key = (i, name)
            if key not in cache:
                vp = os.path.join(runs[i], 'src', name)
                vt = open(vp, encoding='utf-8', errors='surrogateescape').read() if os.path.exists(vp) else ''
                cache[key] = (vt, regions(vt))
            vt, vregs = cache[key]
            if va not in vregs:
                missing += 1
                continue
            va_a, va_b = vregs[va]
            repl.append((a, b, vt[va_a:va_b]))
            swapped[i] = swapped.get(i, 0) + 1
        if repl:
            for a, b, t in sorted(repl, reverse=True):
                text = text[:a] + t + text[b:]
            open(path, 'w', encoding='utf-8', errors='surrogateescape').write(text)
        cache = {k: v for k, v in cache.items() if k[1] == name}   # one file's variants at a time
    # a variant may name data the base's externs.h does not declare (no-volatile prints `dword_X` where the base reads it
    # through another name). externs.h declares each global twice: `#define NAME (*(T *)(block + off))` under
    # `#ifndef RM_GLOBALS_C`, `extern T NAME;` under its `#else` (globals.c). A missing name gets both, each in its branch.
    ext = os.path.join(out, 'externs.h')
    if swapped and os.path.exists(ext):
        el = open(ext, encoding='utf-8', errors='surrogateescape').read().split('\n')
        def branches(lines):
            g = next((k for k, l in enumerate(lines) if l.startswith('#ifndef RM_GLOBALS_C')), -1)
            e = next((k for k in range(g + 1, len(lines)) if lines[k].startswith('#else')), -1) if g >= 0 else -1
            f = next((k for k in range(e + 1, len(lines)) if lines[k].startswith('#endif')), -1) if e >= 0 else -1
            return g, e, f
        g, e, f = branches(el)
        dname = re.compile(r'^#define ([A-Za-z_][A-Za-z0-9_]*) ')
        xname = re.compile(r'^extern .*?\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s*;')
        have = {m.group(1) for l in el if (m := dname.match(l) or xname.match(l))}
        adds_d, adds_x = [], []
        if g >= 0 and e > g and f > e:
            for i in sorted(swapped):
                vp = os.path.join(runs[i], 'externs.h')
                if not os.path.exists(vp):
                    continue
                vl = open(vp, encoding='utf-8', errors='surrogateescape').read().split('\n')
                vg, ve, vf = branches(vl)
                if vg < 0 or ve < 0 or vf < 0:
                    continue
                vd = {m.group(1): l for l in vl[vg + 1:ve] if (m := dname.match(l))}
                vx = {m.group(1): l for l in vl[ve + 1:vf] if (m := xname.match(l))}
                for nm in sorted(set(vd) | set(vx)):
                    if nm in have:
                        continue
                    have.add(nm)
                    if nm in vd: adds_d.append(vd[nm])
                    if nm in vx: adds_x.append(vx[nm])
        if adds_d or adds_x:
            el = el[:f] + adds_x + el[f:]          # (the later insertion point first: indices above stay valid)
            el = el[:e] + adds_d + el[e:]
            open(ext, 'w', encoding='utf-8', errors='surrogateescape').write('\n'.join(el))
            print(f'  externs.h: {len(adds_d)} #define + {len(adds_x)} extern declarations added from the variants')
    json.dump({hex(va): runs[i] for va, i in best.items() if i}, open(os.path.join(out, 'bestof.json'), 'w'), indent=0)
    n = len(best)
    upper = sum(1 for va, i in best.items() if rows[i][va][0])
    print(f'bestof: {n} functions; per-run best matches {upper} (base alone {sum(s[0] for s in rows[0].values())})')
    for i, r in enumerate(runs[1:], 1):
        print(f'  {swapped.get(i, 0):6} functions from {r}')
    if missing:
        print(f'  {missing} chosen regions missing in their variant file (kept the base)')


if __name__ == '__main__':
    main()
