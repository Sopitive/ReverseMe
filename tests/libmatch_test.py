#!/usr/bin/env python3
"""tools/libmatch/match.py on a small DLL built here: finds the library's functions, names them right, and claims nothing
for a changed function or in a DLL without the library. Needs clang and lld-link (skips without)."""
import os, shutil, subprocess, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'tools', 'libmatch'))
import match
if not (shutil.which('clang') and shutil.which('lld-link')): print('skip  libmatch: no clang / lld-link'); sys.exit(0)
LIB = '''int g1, g2; int sink(int*, int);
int mix(int a, int b) { for (int i = 0; i < b; i++) a = (a ^ i) * 16777619 + (a >> 7) + sink(&g1, i); return a; }
int one(int a) { return mix(a, 11) + sink(&g1, a) * 3; }
int two(int a) { return mix(a, 11) + sink(&g2, a) * 3; }
int changed(int a, int b) { for (int i = 1; i < b; i++) a = a * 31 + sink(&g2, i) %s 5; return a ^ b; }
'''
MAIN = '''int sink(int *p, int v) { *p += v * 7; return *p; } int _fltused;
__declspec(dllexport) int app(int a, int b) { for (int i = 0; i < b; i++) a = a * 33 + sink(&a, i); return a; }
'''
EXP = '__declspec(dllexport) int e(int a, int b) { return mix(a, b) + one(a) + two(b) + changed(a, b); }\n'
def run(*a): subprocess.run(a, check=True)
with tempfile.TemporaryDirectory() as t:
    def obj(name, text):
        open(t + '/%s.c' % name, 'w').write(text)
        run('clang', '--target=x86_64-pc-windows-msvc', '-O2', '-fno-inline', '-ffunction-sections', '-c', '-w', t + '/%s.c' % name, '-o', t + '/%s.obj' % name); return t + '/%s.obj' % name
    def dll(name, *objs): run('lld-link', '/dll', '/noentry', '/nodefaultlib', '/debug:symtab', '/opt:noicf', '/out:%s/%s.dll' % (t, name), *objs); return match.Image(t + '/%s.dll' % name)
    lib = obj('lib', LIB % '+'); shipped = obj('shipped', LIB % '-'); main = obj('main', MAIN)
    img = dll('with', main, shipped, obj('e', 'int mix(int,int),one(int),two(int),changed(int,int);' + EXP)); none = dll('without', main)
    starts = lambda im: {va + i for va, b in im.text for i in range(0, len(b), 16)}
    ok, st = match.match(img, match.read_coff(lib, 'lib'), starts(img)); names = sorted(f.name for f in ok)
    assert names == ['mix', 'one', 'two'], names
    where = {f.name: f.at for f in ok}; assert len(set(where.values())) == 3, where
    truth = {f.name: f for f in match.match(img, match.read_coff(shipped, 'x'), starts(img))[0]}
    assert all(truth[n].at == a for n, a in where.items()), (where, {n: f.at for n, f in truth.items()})
    assert [f.name for f in st['near'].values()] == [] or 'changed' in [f.name for f in st['near'].values()]
    assert match.match(none, match.read_coff(lib, 'lib'), starts(none))[0] == []
print('ok    libmatch: right functions, right places, nothing claimed that differs')
