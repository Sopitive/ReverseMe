#!/usr/bin/env python3
"""tests/dwarf_more.py <engine> <workdir> -- the part of tests/dwarf.sh that is not a comparison with llvm-dwarfdump: split files, debug
files of another build, addresses against llvm-symbolizer, damaged files, `symstore fetch`, and what `import --from dwarf` stores."""
import http.server, os, random, re, shutil, subprocess, sys, threading
ENG, W = sys.argv[1:3]; bad = 0
def run(*a, env=None, inp=None, t=60):
    p = subprocess.run([ENG, *a], capture_output=True, text=True, errors='replace', timeout=t, input=inp or '', env={**os.environ, **(env or {})}); return p.returncode, p.stdout, p.stderr
def ok(name, good, detail=''):
    global bad
    print(('ok    ' if good else 'FAIL  ') + name + ('' if good else '\n      ' + str(detail)[:1500]), flush=True); bad += not good
def body(p, *more):
    rc, o, e = run('dwarf', p, '--funcs', '--globals', '--types', '--udts', '--lines', *more); i = o.find('\n  functions\n'); return rc, sorted(o[i:].split('\n'))

# --- .dwo and .dwp: the same answer as the same program with its data inside
for d in sorted(os.listdir('.')):
    m = re.fullmatch(r's(gcc|clang)(\d)', d)
    if not m: continue
    cc, v = m.groups(); prog, whole = f'{d}/split-{cc}-{v}', f'nosplit-{cc}-{v}'; want = body(whole); n = len(want[1])
    ok(f'{prog}: .dwo files ({n} lines)', n > 100 and body(prog) == want, body(prog)[1][:20])
    dwp = shutil.which('llvm-dwp')
    try: packed = dwp and subprocess.run([dwp, '-e', os.path.basename(prog), '-o', os.path.basename(prog) + '.dwp'], cwd=d, capture_output=True, timeout=20).returncode == 0
    except subprocess.TimeoutExpired: packed = False; print(f'skip  {prog}: llvm-dwp never ends on it (LLVM 18 with DWARF 5 from GCC)', flush=True)
    if packed:
        os.mkdir(d + '/away'); [os.rename(f'{d}/{f}', f'{d}/away/{f}') for f in os.listdir(d) if f.endswith('.dwo')]
        ok(f'{prog}: .dwp package', body(prog) == want, body(prog)[1][:20])
        m = re.search(r'\.debug_cu_index +PROGBITS +\w+ (\w+)', subprocess.run(['readelf', '-SW', prog + '.dwp'], capture_output=True, text=True).stdout); b = bytearray(open(prog + '.dwp', 'rb').read()); i = int(m[1], 16)
        b[i + 4:i + 12] = b'\0\0\0\0\xff\xff\xff\xff'; os.rename(prog + '.dwp', d + '/away/y'); open(prog + '.dwp', 'wb').write(b)
        try: rc, o, e = run('dwarf', prog, '--funcs', t=10)
        except subprocess.TimeoutExpired: rc, o, e = 'hang', '', ''
        ok(f'{prog}: a damaged package index is reported', rc == 0 and 'index of the .dwp package is damaged' in o + e, (rc, o[-500:], e))
        os.rename(prog + '.dwp', d + '/away/x'); rc, o, e = run('dwarf', prog, '--funcs'); ok(f'{prog}: without either it says so', 'not found' in o + e, o + e)

# --- a debug file from another build
if os.path.exists('part'):
    rc, o, e = run('dwarf', 'part', '--debug-file', 'whole'); ok('a debug file of the same build is taken', rc == 0, e)
    rc, o, e = run('dwarf', 'part', '--debug-file', 'a-gcc-5-0', '--funcs'); ok('one of another build is refused', rc == 5 and 'functions' not in o, (rc, o, e))
    os.makedirs('other/.debug', exist_ok=True); shutil.copy('part', 'other/part'); shutil.copy('a-gcc-5-0', 'other/part.debug')
    rc, o, e = run('dwarf', 'other/part'); ok('and not picked up by itself', rc == 3 and 'another build' in e, (rc, o, e))

# --- addresses: function, inlined calls, file and line, against llvm-symbolizer
sym = shutil.which('llvm-symbolizer')
for p in ('a-gcc-5-2', 'a-clang-4-2', 'c-gcc-5-2', 'c-clang-5-0', 'rust-O'):
    if not sym or not os.path.exists(p): continue
    fs = [(int(a, 16), int(n)) for a, n in re.findall(r'^  0x([0-9A-F]+) +(\d+)  ', run('dwarf', p, '--funcs')[1], re.M)]; random.seed(5)
    at = sorted({hex(a + random.randrange(max(n, 1))) for a, n in fs for _ in range(3 if len(fs) < 100 else 1)}); rc, o, e = run('symbolize', p, *at)
    ours = [[(os.path.basename(f), int(l)) for f, l in re.findall(r'  (\S+):(\d+)(?: |$)', b, re.M)] for b in re.split(r'^\S+\+0x[0-9A-F]+$', o, flags=re.M)[1:]]
    ll = subprocess.run([sym, '-e', p, '--inlines', *at], capture_output=True, text=True).stdout.strip('\n').split('\n\n')
    theirs = [[(os.path.basename(x.rsplit(':', 2)[0]), int(x.rsplit(':', 2)[1])) for x in b.split('\n')[1::2] if not x.startswith('??')] for b in ll]
    d = [(a, x, y) for a, x, y in zip(at, theirs, ours) if x != y and [i for i in x if i[1]] != [i for i in y if i[1]]]
    ok(f'{p}: {len(at)} addresses, {sum(map(len, theirs))} frames', len(ours) == len(at) and len(at) > 10 and not d, (len(d), len(ours), d[:4]))

# --- -g1 records no types: that must not read as `void f(void)`
for p in ('g1-gcc', 'g1-clang'):
    if os.path.exists(p): o = run('dwarf', p, '--funcs')[1]; ok(f'{p}: unknown parameters are shown as unknown', '? main(?)' in o and '(void)' not in o and 'without types' in o, o)

# --- a function the optimizer split: the parameters come from the source, not from the repeated and reordered list of the copy
if os.path.exists('split-func') and 'check.part' in subprocess.run(['nm', 'split-func'], capture_output=True, text=True).stdout:
    o = run('dwarf', 'split-func', '--func', 'check')[1]; p = re.findall(r'^int check\((.*)\)$', o, re.M)
    ok('a split function keeps its real prototype, and is marked', p == ['const char *path, const struct st *sb, int flag, void *unused'] * 2 and o.count('compiler changed') == 1, o)

# --- damage: an answer or an error, never a crash or a hang
random.seed(11); src = [p for p in ('a-gcc-5-0', 'a-clang-4-2', 'types-clang', 'z-zlib', 'z-zstd', 'win.exe', 'mac.dSYM/Contents/Resources/DWARF/mac') if os.path.exists(p)]; odd = []; N = 140
for i in range(N):
    p = src[i % len(src)]; d = bytearray(open(p, 'rb').read())
    if i % 5 == 0: d = d[:random.randrange(len(d))]
    else:
        o = subprocess.run(['llvm-readobj', '-S', p], capture_output=True, text=True).stdout if i < len(src) * 2 else ''
        for _ in range(random.choice((1, 3, 40))): d[random.randrange(len(d) // 3 if random.random() < .3 else len(d))] = random.choice((0, 0xff, 0x80, random.randrange(256)))
    open('hurt', 'wb').write(d)
    try: rc = run('dwarf', 'hurt', '--funcs', '--globals', '--types', '--lines', '--func', 'main', t=20)[0]
    except subprocess.TimeoutExpired: rc = 'hang'
    if rc not in (0, 1, 2, 3): odd.append((i, p, rc))
ok(f'{N} damaged files', not odd, odd)

# --- symstore fetch, against a server on this machine
log = []; files = {}
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s):
        log.append((s.path, s.headers.get('User-Agent'), [k for k in s.headers])); b = files.get(s.path)
        if isinstance(b, str): s.send_response(302); s.send_header('Location', b); s.send_header('Content-Length', '0'); s.end_headers(); return
        s.send_response(200 if b else 404); s.send_header('Content-Length', str(len(b or b''))); s.end_headers(); s.wfile.write(b or b'')
    def log_message(s, *a): pass
srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start(); U = f'http://127.0.0.1:{srv.server_port}'
if os.path.exists('part'):
    os.makedirs('f', exist_ok=True); shutil.copy('part', 'f/prog'); bid = re.search(r'Build ID: ([0-9a-f]+)', subprocess.run(['readelf', '-n', 'part'], capture_output=True, text=True).stdout)[1]; want = f'/buildid/{bid}/debuginfo'
    st = {'REVERSEME_SYMSTORE': os.path.abspath('store1'), 'DEBUGINFOD_URLS': U}; stored = f'store1/_.debug/elf-buildid-sym-{bid}/_.debug'
    rc, o, e = run('symstore', 'fetch', 'f/prog', env=st); ok('fetch without --yes: prints the address, sends nothing', rc == 0 and U + want in o and 'Nothing was sent' in o and not log and not os.path.exists('store1'), (rc, o, e, log))
    for c in (('dwarf', 'f/prog'), ('symbolize', 'f/prog', '0x1139')): run(*c, env=st)
    ok('no other command asks', not log, log)
    rc, o, e = run('symstore', 'fetch', 'f/prog', '--yes', env=st); ok('not on the server: exit 4, nothing stored', rc == 4 and len(log) == 1 and not os.path.exists(stored), (rc, o, e, log))
    files[want] = open('a-gcc-5-0', 'rb').read(); rc, o, e = run('symstore', 'fetch', 'f/prog', '--yes', env=st); ok('the file of another build: exit 5, not stored', rc == 5 and not os.path.exists('store1/_.debug'), (rc, o, e))
    files[want] = open('part', 'rb').read(); rc, o, e = run('symstore', 'fetch', 'f/prog', '--yes', env=st); ok('the right id without debug data: not stored', rc == 5 and not os.path.exists(stored), (rc, o, e))
    files[want] = b'<html>sign in</html>'; rc, o, e = run('symstore', 'fetch', 'f/prog', '--yes', env=st); ok('a web page: not stored', rc == 5 and not os.path.exists(stored), (rc, o, e))
    files[want] = '/else'; files['/else'] = open('whole', 'rb').read(); log.clear(); rc, o, e = run('symstore', 'fetch', 'f/prog', '--yes', env=st)
    ok('the right file, after a redirect: stored', rc == 0 and os.path.exists(stored) and [x[0] for x in log] == [want, '/else'], (rc, o, e, log))
    ok('the request carries the plain client name and nothing else', all(x[1] == 'source-fetch/1.0' and set(x[2]) <= {'Host', 'User-Agent', 'Accept', 'Accept-Encoding', 'Connection'} for x in log), log)
    log.clear(); rc, o, e = run('symstore', 'fetch', 'f/prog', '--yes', env=st); ok('a second time: nothing is asked', rc == 0 and not log, (rc, o, log))
    rc, o, e = run('dwarf', 'f/prog', env=st); ok('`dwarf` then finds it in the store', rc == 0 and 'symbol store' in o, (rc, o, e))
    rc, o, e = run('symstore', 'fetch', 'f/prog', '--server', 'http://user:secret@127.0.0.1/', '--yes', env={**st, 'REVERSEME_SYMSTORE': os.path.abspath('store2')}); ok('a server address with a user name is refused', rc == 1, (rc, o, e))
if shutil.which('clang') and shutil.which('lld-link'):
    open('w.c', 'w').write('int go(int a) { return a + 1; }\nint mainCRTStartup(void) { return go(1); }\n')
    subprocess.run(['clang', '-target', 'x86_64-pc-windows-msvc', '-g', '-gcodeview', '-O0', '-c', 'w.c', '-o', 'w.o'], check=True)
    for n in ('w', 'w2'): subprocess.run(['lld-link', '/debug', '/nodefaultlib', '/entry:mainCRTStartup', '/subsystem:console', f'/out:{n}.exe', f'/pdb:{n}.pdb', '/pdbaltpath:a b.pdb', 'w.o'], check=True, capture_output=True)
    os.makedirs('g', exist_ok=True); shutil.copy('w.exe', 'g/w.exe'); st = {'REVERSEME_SYMSTORE': os.path.abspath('store3')}; log.clear()
    rc, o, e = run('symstore', 'fetch', 'g/w.exe', env=st); m = re.search(r'GET (https://msdl\.microsoft\.com/download/symbols)(/a%20b\.pdb/[0-9A-F]{33,}/a%20b\.pdb)\n', o)
    ok("a Windows program: Microsoft's address, its licence terms, nothing sent", rc == 0 and m and 'license-terms' in o and 'Nothing was sent' in o, (rc, o, e))
    if m:
        files[m[2]] = b'Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0' + b'\0' * 9000; rc, o, e = run('symstore', 'fetch', 'g/w.exe', '--server', U, '--yes', env=st); ok('a broken PDB: not stored', rc == 5 and not os.path.exists('store3/a b.pdb'), (rc, o, e))
        d = bytearray(open('w.pdb', 'rb').read()); d2 = open('w.exe', 'rb').read(); g = d2[d2.index(b'RSDS') + 4:][:16]; i = d.index(g); d[i] ^= 1
        files[m[2]] = bytes(d); rc, o, e = run('symstore', 'fetch', 'g/w.exe', '--server', U, '--yes', env=st); ok('a PDB with another GUID: not stored', rc == 5 and not os.path.exists('store3/a b.pdb'), (rc, o, e))
        files[m[2]] = open('w.pdb', 'rb').read(); rc, o, e = run('symstore', 'fetch', 'g/w.exe', '--server', U, '--yes', env=st); ok('the right PDB: stored in the symsrv layout', rc == 0 and os.path.exists('store3' + m[2].replace('%20', ' ')), (rc, o, e))

# --- import: needs the whole engine
if not os.environ.get('CORE'):
    for p, off in (('a-gcc-5-0', 0), ('a-clang-4-2', 0), ('part', 0)):
        if not os.path.exists(p): continue
        q = os.path.abspath(f'imp-{p}'); shutil.copy(p, q)
        if p == 'part': shutil.copy('whole', 'part.debug')
        rc, o, e = run('import', q, '--from', 'dwarf'); ok(f'import {p} --from dwarf', rc == 0, (rc, o, e))
        rc, o, e = run('func', q, 'main'); ok(f'{p}: `func main` shows the imported prototype', rc == 0 and re.search(r'main\s*\(\s*int\w*\s+argc\s*,\s*char\s*\*\s*\*\s*argv\s*\)', o), (rc, o, e))
        rc, o, e = run('func', q, 'total'); typed = re.search(r'total\s*\(\s*(struct )?node\s*\*\s*n\s*,[^,)]*count\s*\)', o)
        if p == 'a-gcc-5-0': ok(f'{p}: `func total` shows a struct pointer parameter', rc == 0 and typed, (rc, o, e))
        else: ok(f'{p}: `total`, whose parameters the optimizer changed, is named but not given its source prototype', rc == 0 and 'total(' in o and not typed, (rc, o, e))
        rc, o, e = run('import', q, '--from', 'dwarf', 'a-gcc-2-0'); ok(f'{p}: a debug file of another build is refused', rc == 5, (rc, o, e))
sys.exit(bad != 0)
