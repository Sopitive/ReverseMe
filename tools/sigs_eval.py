#!/usr/bin/env python3
"""Score `reverseme sigs <module> match --json` against IDA's library (FLIRT) names.

    python3 tools/sigs_eval.py match.json ida_funcs.json [--min-size 16] [--show 30]

ida_funcs.json: {"base":..., "funcs":[{"rva","size","name","lib","demangled"}...]}, from
tools/ida_libfuncs.py run on a COPY of the .i64.

IDA's own FLIRT set is noisy: it repeats one library name on dozens of small game functions
(`?raw_length@charNode@@UEBAHXZ_84`). The reference ("credible IDA library names") therefore
keeps only FUNC_LIB functions whose base name (IDA's `_N` duplicate suffix removed) occurs
once and whose size is at least --min-size bytes.
"""
import argparse, collections, json, re, sys


def base(n):
    return re.sub(r'_\d+$', '', n)


def norm(n):
    # per-compile anonymous-namespace hashes and IDA's `<lambda_1>` -> `_lambda_1_` spelling
    n = re.sub(r'\?A0x[0-9a-f]{8}', '?A0x', base(n))
    return n.replace('<', '_').replace('>', '_')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('match'); ap.add_argument('ida')
    ap.add_argument('--min-size', type=int, default=16)
    ap.add_argument('--show', type=int, default=30)
    ap.add_argument('--emit-credible', metavar='OUT', help='write the credible IDA names as [{rva,name}] (names import --from file)')
    a = ap.parse_args()
    m = json.load(open(a.match)); ida = json.load(open(a.ida))
    byrva = {f['rva']: f for f in ida['funcs']}
    lib = [f for f in ida['funcs'] if f['lib']]
    cnt = collections.Counter(base(f['name']) for f in lib)
    cred = {f['rva']: f for f in lib if cnt[base(f['name'])] == 1 and f['size'] >= a.min_size
            and not f['name'].startswith(('unknown_libname', 'sub_'))}
    if a.emit_credible:
        json.dump([{'rva': '0x%X' % r, 'name': base(f['name'])} for r, f in sorted(cred.items())], open(a.emit_credible, 'w'), indent=0)
        print('wrote %d credible IDA library names to %s' % (len(cred), a.emit_credible))
    cls = collections.Counter(); ex = collections.defaultdict(list)
    for h in m['hits']:
        f = byrva.get(h['rva'])
        ours = h['decorated']
        if f is None: k = 'ida: no function here'
        elif f['lib'] and f['name'].startswith('unknown_libname'): k = 'ida: library, unnamed'
        elif f['lib'] and norm(f['name']) == norm(ours): k = 'agree' if h['rva'] in cred else 'agree (ida name repeated or small)'
        elif f['lib']: k = 'ida: library, OTHER name'
        elif f['name'].startswith(('sub_', 'nullsub_', 'j_')): k = 'ida: no name'
        else: k = 'ida: non-library name'
        cls[k] += 1; ex[k].append((h['rva'], ours, f['name'] if f else '', h['len'], h['verified'], h['lib']))
    got = {h['rva']: h for h in m['hits']}
    rec_ok = sum(1 for r, f in cred.items() if r in got and norm(got[r]['decorated']) == norm(f['name']))
    rec_any = sum(1 for r in cred if r in got)
    print('hits %d   credible IDA library names %d (of %d FUNC_LIB)' % (len(m['hits']), len(cred), len(lib)))
    for k, v in cls.most_common(): print('  %-40s %5d' % (k, v))
    print('recall vs credible IDA names: %d / %d named the same (%.1f%%), %d named at all' % (rec_ok, len(cred), 100.0 * rec_ok / max(1, len(cred)), rec_any))
    for k in ('ida: library, OTHER name', 'ida: non-library name', 'ida: no name', 'ida: no function here'):
        for e in ex[k][:a.show]: print('  [%s] +0x%X ours=%s ida=%s len=%d conf=%d %s' % (k, e[0], e[1][:70], e[2][:60], e[3], e[4], e[5]))
    miss = [f for r, f in sorted(cred.items()) if r not in got]
    print('credible IDA names we miss: %d' % len(miss))
    for f in miss[:a.show]: print('  miss +0x%X %s size %d' % (f['rva'], f['name'][:80], f['size']))


if __name__ == '__main__':
    sys.exit(main())
