#!/usr/bin/env python3
"""Auto-fix's edits (src/autofix/Variants.cpp): for one small function per case, exactly the edits of tests/autofix/expected.txt,
in that order. No compiler needed. `autofix_edits.py <engine> --write` writes the file anew after a change to look over with git diff."""
import os, re, subprocess, sys, tempfile
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); B = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else R + '/build/reverseme'
D = R + '/tests/autofix/'; out = []; families = set()
with tempfile.TemporaryDirectory() as t:
    for case in re.split(r'^@ ', open(D + 'cases.txt').read(), flags=re.M)[1:]:
        head, rest = case.split('\n', 1); name, _, lines = head.split(' '); listing, text = (['', rest[3:]] if rest.startswith('@@\n') else rest.split('\n@@\n', 1))
        open(t + '/f.c', 'w').write(text); open(t + '/l.txt', 'w').write(listing + '\n')
        r = subprocess.run([B, 'autofix', 'x.dll', '--show-edits', t + '/f.c', '--lines', lines, '--listing', t + '/l.txt'], capture_output=True, text=True)
        assert r.returncode == 0, (name, r.stderr[-400:])
        families |= set(re.findall(r'^== ([\w-]+):', r.stdout, re.M)); out.append('@ %s\n%s' % (name, r.stdout))
got = ''.join(out)
if '--write' in sys.argv: open(D + 'expected.txt', 'w').write(got); print('written:', got.count('\n== '), 'edits'); sys.exit(0)
want = open(D + 'expected.txt').read()
if got != want:
    import difflib; print('\n'.join(list(difflib.unified_diff(want.split('\n'), got.split('\n'), 'expected', 'got', lineterm='', n=1))[:60])); print('FAIL  auto-fix edits changed'); sys.exit(1)
every = {'args', 'bitcast', 'bool', 'callee', 'callptr', 'cast', 'compare', 'exit', 'fence', 'fp-varargs', 'global', 'hoist', 'icall', 'ifelse', 'load', 'local', 'loop', 'mask', 'narrow', 'reorder', 'ret', 'rule', 'scope', 'simd', 'store', 'tail-scope', 'varargs'}
assert families == every, ('families without a case', every ^ families)
print('ok    auto-fix: %d edits of %d families are made as expected' % (got.count('\n== '), len(families)))
