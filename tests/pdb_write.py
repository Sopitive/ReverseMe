import os, random, re, shutil, subprocess, sys
B, W, PU, SY, RO = sys.argv[1:6]; bad = 0
def run(*a, **k): return subprocess.run(a, capture_output=True, text=True, cwd=W, **k)
def check(what, ok, why=''):
    global bad; bad += not ok; print(('ok    ' if ok else 'FAIL  ') + what + ('' if ok else f': {str(why)[:400]}'))
base = int(re.search(r'ImageBase: (\w+)', run(RO, '--file-headers', 'p.dll').stdout)[1], 16)
def symbolize(pdb, addrs):
    shutil.copy(f'{W}/{pdb}', f'{W}/p.pdb'); return [b.split('\n')[0] for b in run(SY, '--obj=p.dll', '--no-inlines', input=''.join(hex(base + a) + '\n' for a in addrs)).stdout.strip().split('\n\n')]
def byname(pdb, n): return run(PU, 'dump', '--globals', f'--global-name={n}', pdb).stdout
shutil.copy(f'{W}/p.pdb', f'{W}/linker.pdb'); guid = lambda p: re.findall(r'(?:Age|GUID): (.*)', run(PU, 'dump', '--summary', p).stdout)
# ---- the writer alone
for n in (0, 1, 50000):
    r = run('./w', 'p.dll', f'o{n}.pdb', str(n)); d = run(PU, 'dump', '--all', f'o{n}.pdb'); check(f'{n} functions: LLVM reads the whole file', r.returncode == 0 and d.returncode == 0 and not d.stderr, r.stderr + d.stderr)
d = d.stdout; name = lambda i: f'fn_{i}' + ('' if i % 3 else '::method with spaces<a,b>')
random.seed(1); at = [0, 1, 1999, 2000, 2001, 49999] + random.sample(range(50000), 60)
got = symbolize('o50000.pdb', [0x1000 + i * 16 + 5 for i in at]); check('a function is found by any address in it', got == [name(i) for i in at], [x for x in zip(got, at) if x[0] != name(x[1])][:3])
miss = [q for q in [name(0), name(49999), name(31234), 'g_item', 's_many', 'item_ptr', 'ns::s_item<int>'] if f'`{q}`' not in byname('o50000.pdb', q)]; check('names are found through the hash table', not miss and 'S_' not in byname('o50000.pdb', 'nothere'), miss)
check('a field list longer than one record is complete', d.count('name = `member_number_') == 9000, d.count('name = `member_number_'))
check('enumerators keep their values', all(x in d for x in ('k_low = -5]', 'k_big = 70000]', 'k_short = -300]', 'k_wide = -5000000000]')))
check('the identifier is the program\'s', guid('o1.pdb') == guid('linker.pdb'), (guid('o1.pdb'), guid('linker.pdb')))
# ---- export
open(f'{W}/t.h', 'w').write('''#include <stdint.h>
typedef struct vec3 { float x, y, z; } vec3;
struct item { struct item *next; vec3 at; uint8_t pad[4]; union { uint32_t flags; float heat; }; int16_t slots[3][2]; };
''')
ex = dict(re.findall(r'(0x[0-9A-Fa-f]+|\+0x[0-9A-Fa-f]+).*?\b(weigh|f)\b', run(B, 'exports', 'p.dll', '--dll', f'{W}/p.dll').stdout)); rva = {v: int(k.strip('+'), 16) % base for k, v in ex.items()}
secs = re.findall(r'Name: (\S+).*?VirtualAddress: (\w+)', run(RO, '--sections', 'p.dll').stdout, re.S); data = next(int(a, 16) for n, a in secs if n == '.data')
H = lambda a: hex(base + a); dll = ('--dll', f'{W}/p.dll')
cmds = [('types', 'p.dll', 'import', f'{W}/t.h', *dll), ('types', 'p.dll', 'set-arg', H(rva['weigh']), 'a1', 'struct item *', *dll), ('types', 'p.dll', 'set-global', H(data), 'vec3 *', *dll), ('tag', 'p.dll', H(rva['weigh']), '--name', 'sum_items', *dll), ('tag', 'p.dll', H(data), '--name', 'g_table', *dll)]
rs = [run(B, *c) for c in cmds]; r = run(B, 'export', 'p.dll', *dll, '--to', 'pdb', 'e.pdb')
why = '\n'.join((x.stdout + x.stderr)[-200:] for x in rs + [r] if x.returncode); check('names and types of a program are exported', r.returncode == 0 and not why, why)
d = run(PU, 'dump', '--all', 'e.pdb'); check('LLVM reads the exported file', d.returncode == 0 and not d.stderr, d.stderr); d = d.stdout
check('the function has the given name at its address', symbolize('e.pdb', [rva['weigh'] + 4]) == ['sum_items'], symbolize('e.pdb', [rva['weigh'] + 4]))
o = run(B, 'pdb', 'e.pdb', '--types', '--funcs', '--globals', '--udts').stdout; s = o[o.find('struct item'):][:600]
check('the struct keeps its layout, unnamed members included', all(re.search(p, s) for p in (r'\+0x0+\s.*item.*next', r'\+0x0*8\s.*vec3.*at', r'\+0x0*14\s.*pad', r'\+0x0*18\s.*flags', r'\+0x0*18\s.*heat', r'\+0x0*1[cC]\s.*slots')), s)
check('the parameter has its type', re.search(r'sum_items\(.*item', o), [l for l in o.split('\n') if 'sum_items' in l])
check('the global has its type', re.search(r'vec3.*\*.*g_table', o), [l for l in o.split('\n') if 'g_table' in l])
n0 = d.count('S_GPROC32 ['); r = run(B, 'export', 'p.dll', *dll, '--to', 'pdb', 'e.pdb', '--all'); n1 = run(PU, 'dump', '--symbols', 'e.pdb').stdout.count('S_GPROC32 ['); check('--all adds the functions without a name', n1 >= n0, (n0, n1, r.stderr))
before = open(f'{W}/linker.pdb', 'rb').read(); r = run(B, 'export', 'p.dll', *dll, '--to', 'pdb', 'linker.pdb'); check('a PDB from somewhere else is not replaced', r.returncode == 2 and open(f'{W}/linker.pdb', 'rb').read() == before, r.stdout + r.stderr)
r = run(B, 'export', 'bare.dll', '--dll', f'{W}/bare.dll', '--to', 'pdb'); check('a program without a debug record is explained', r.returncode == 0 and 'by hand' in r.stdout and os.path.exists(f'{W}/bare.pdb'), r.stdout + r.stderr)
r = run(B, 'export', 'p.dll', *dll); check('without --to the command explains itself', r.returncode == 2, r.returncode)
# ---- a compiler's PDB in, ours out: the same functions, prototypes and layouts
r1 = run(B, 'import', 'rt.dll', '--dll', f'{W}/rt.dll', '--from', 'pdb', 'rt.pdb'); r2 = run(B, 'export', 'rt.dll', '--dll', f'{W}/rt.dll', '--to', 'pdb', 'rt2.pdb'); check('a compiler\'s PDB is imported and exported again', not r1.returncode and not r2.returncode, r1.stderr[-200:] + r2.stderr[-200:])
def parts(p):
    o = run(B, 'pdb', p, '--types', '--funcs').stdout; f = {m[1]: (m[0], re.sub(r'\bstruct |\benum |\bunion ', '', m[2])) for m in re.findall(r'(0x[0-9A-F]{8}) .*?\b(rt_\w+)(\(.*)', o)}
    t = {}; cur = None
    for l in o.split('\n'):
        m = re.match(r'\s*(?:struct|union|enum|class) (\w+)', l)
        if m: cur = t.setdefault(m[1], [])
        elif cur is not None and l.strip(): cur.append(re.sub(r'\s+', ' ', l.strip()))
    return f, {k: sorted(v) for k, v in t.items() if k.startswith('rt_')}   # enumerators are stored by value
(fa, ta), (fb, tb) = parts('rt.pdb'), parts('rt2.pdb')
check('every function keeps its address and prototype', len(fa) >= 3 and fa == fb, [(k, fa.get(k), fb.get(k)) for k in {*fa, *fb} if fa.get(k) != fb.get(k)])
check('a negative enumerator and the order of array dimensions are read right', 'RT_LOW = -4' in ta.get('rt_rank', []) and any('[3][4] grid' in x for x in ta.get('rt_node', [])), ta)
check('every type keeps its members', len(ta) >= 4 and ta == tb, [(k, ta.get(k), tb.get(k)) for k in {*ta, *tb} if ta.get(k) != tb.get(k)])
print(f'{bad} failed' if bad else 'all passed'); sys.exit(bool(bad))
