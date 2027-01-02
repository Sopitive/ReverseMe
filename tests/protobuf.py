import base64, glob, gzip, json, os, random, re, shutil, struct, subprocess, sys
B, W, SRC = sys.argv[1:4]; bad = 0
def check(what, ok, got=''):
    global bad
    print(('PASS  ' if ok else 'FAIL  ') + what + ('' if ok else '   got ' + str(got)[:600])); bad += not ok
def run(*a): return subprocess.run([B, 'protobuf', *a], capture_output=True, text=True, timeout=60)
def protoc(*a): return subprocess.run(['protoc', *a], capture_output=True, text=True, timeout=60)
def fields(b):                                           # the files of a FileDescriptorSet: (name, bytes)
    i = 0; out = []
    def var():
        nonlocal i; v = s = 0
        while True:
            c = b[i]; i += 1; v |= (c & 127) << s; s += 7
            if c < 128: return v
    while i < len(b): var(); n = var(); d = b[i:i + n]; i += n; k = d[1]; out.append((d[2:2 + k].decode(), d))
    return out
def compiled(root, names): 
    r = protoc('-I', root, '--include_imports', '--descriptor_set_out=' + W + '/set', *names)
    return (fields(open(W + '/set', 'rb').read()), '') if r.returncode == 0 else ([], r.stderr)
def load(r):
    try: return json.loads(r.stdout)
    except ValueError: return {'files': [], 'damaged': [], 'error': r.stdout[-300:] + r.stderr[-600:]}
ver = [int(x) for x in re.findall(r'\d+', protoc('--version').stdout)]
names = sorted(os.path.relpath(p, SRC) for p in glob.glob(SRC + '/*/**/*.proto', recursive=True))
if ver[0] < 27 or (ver[0] == 3 and len(ver) > 2): names = [n for n in names if 'ed2' not in n]           # no editions yet
if ver[0] < 32: names = [n for n in names if 'ed24' not in n]
want, err = compiled(SRC, names); check(f'protoc compiles the {len(names)} test files', len(want) > len(names), err)
if not want: sys.exit(1)

def same(what, prog, want, form, *more):
    out = W + '/out'; shutil.rmtree(out, ignore_errors=True); r = run(prog, '--out', out, '--json', *more); j = load(r)
    got = {f['path']: f for f in j['files']}; why = j.get('error', '') or ('damaged: ' + str(j['damaged']) if j['damaged'] else '')
    for n, d in want:
        if n not in got: why = why or n + ' was not found'
        elif got[n]['bytes'] != len(d) or form not in got[n]['form']: why = why or f'{n}: {got[n]["bytes"]} bytes, {got[n]["form"]}'
        elif got[n]['notes'] and 'nothing but its own structure' not in str(got[n]['notes']): why = why or str(got[n]['notes'])
    if len(got) != len(want): why = why or f'{len(got)} files instead of {len(want)}: {sorted(got)}'
    back, err = compiled(out, [n for n, _ in want]) if not why else ([], ''); why = why or err
    for (n, d), (m, e) in zip(sorted(want), sorted(back)):
        if (n, d) != (m, e): why = why or n + ' compiles to another description:\n' + open(out + '/' + n).read()[-1500:]
    check(what, not why and r.returncode == 0, why or r.stderr); return j

# ---- one file of plain bytes, one after the other with and without space between, the way Rust, Python and Go keep them
raw = b'\0' * 64
for i, (n, d) in enumerate(want): raw += d + [b'\0', b'', b'\0\0\0Zz', b'\xff\xff', b'z\x0aDESCRIPTOR'][i % 5]
open(W + '/plain.bin', 'wb').write(raw); same('plain bytes, packed tightly', W + '/plain.bin', want, 'plain')
s, _ = compiled(SRC, names); shutil.copy(W + '/set', W + '/set.bin'); same('a whole descriptor set (Rust, gRPC reflection)', W + '/set.bin', want, 'plain')
open(W + '/gz.bin', 'wb').write(b'abc' + b'\0\x1f\x8b'.join(gzip.compress(d) for _, d in want) + b'end'); same('compressed with gzip (Go before 2020)', W + '/gz.bin', want, 'gzip')
z = bytearray(gzip.compress(want[-1][1])); z[-6] ^= 1; open(W + '/sum.bin', 'wb').write(z); j = load(run(W + '/sum.bin', '--json')); check('a wrong gzip checksum is damage', not j['files'] and len(j['damaged']) == 1, j)
open(W + '/b64.js', 'w').write('\n'.join(f'const f{i} = fileDesc("{base64.b64encode(d).decode().rstrip("=")}");' for i, (_, d) in enumerate(want))); same('base64 text (JavaScript)', W + '/b64.js', want, 'base64')

# ---- a Windows and a Linux library with the tables generated C++ has: the size in front of the pointer, the name behind
def c_source(ds, lie=0):
    t = ''.join(f'static const char d{i}[] = {{{",".join(str(x - 256 if x > 127 else x) for x in d)}}};\n' for i, (_, d) in enumerate(ds))
    t += 'struct T { char once, eager; int size; const char *d, *name; };\n'
    return t + ''.join(f'__attribute__((visibility("default"))) struct T t{i} = {{ 0, 0, {len(d) + lie}, d{i}, "{n}" }};\n' for i, (n, d) in enumerate(ds)) + '#ifdef _WIN32\n' + ''.join(f'__declspec(dllexport) struct T *g{i}(void) {{ return &t{i}; }}\n' for i in range(len(ds))) + '#endif\n'
def build(src, out, win):
    open(W + '/t.c', 'w').write(src); cc = ['clang', '-target', 'x86_64-pc-windows-msvc', '-c', W + '/t.c', '-o', W + '/t.o'] if win else ['clang', '-shared', '-fPIC', '-o', out, W + '/t.c']
    r = subprocess.run(cc, capture_output=True, text=True)
    if win and r.returncode == 0: r = subprocess.run([os.environ.get('LD_LINK') or shutil.which('lld-link') or sorted(glob.glob('/usr/lib/llvm-*/bin/lld-link'))[-1], '/dll', '/noentry', '/nodefaultlib', '/out:' + out, W + '/t.o'], capture_output=True, text=True)
    return r.stderr + r.stdout if r.returncode else ''
for win, f in ((True, 'cpp.dll'), (False, 'cpp.so')):
    e = build(c_source(want), f'{W}/{f}', win)
    if e: check('the C++ stand-in builds', False, e); continue
    j = same(f'C++ tables in {f}', f'{W}/{f}', want, 'plain'); check(f'{f}: every length is confirmed by the program, and every address is there', all(x['end_confirmed_by'] == 'length' and 'va' in x for x in j['files']), [(x['path'], x['end_confirmed_by']) for x in j['files']])
    build(c_source(want, 5), f'{W}/lie{f}', win); j = load(run(f'{W}/lie{f}', '--json')); check(f'{f}: a length that does not fit is reported as damage', not j['files'] and len(j['damaged']) == len(want), (len(j['files']), len(j['damaged'])))

# ---- the C++ code protoc really writes: recovered files must generate the same code again
if subprocess.run(['clang++', '-x', 'c++', '-fsyntax-only', '-std=c++17', '-'], input='#include <google/protobuf/message.h>', capture_output=True, text=True).returncode == 0:
    os.makedirs(W + '/gen1', exist_ok=True); os.makedirs(W + '/gen2', exist_ok=True); few = ['shop/v1/common.proto', 'shop/v1/options.proto', 'shop/v1/shop.proto', 'legacy/names.proto', 'legacy/target.proto', 'legacy/target_sub.proto']
    r = protoc('-I', SRC, '--cpp_out=' + W + '/gen1', *few); objs = []
    for k, n in enumerate(few[:3]):
        o = f'{W}/g{k}.o'; objs.append(o); r = subprocess.run(['clang++', '-std=c++17', '-fPIC', '-O1', '-w', '-I' + W + '/gen1', '-c', f'{W}/gen1/{n[:-6]}.pb.cc', '-o', o], capture_output=True, text=True)
        if r.returncode: break
    if r.returncode == 0: r = subprocess.run(['clang++', '-shared', '-o', W + '/real.so', *objs], capture_output=True, text=True)
    if r.returncode: check('generated C++ builds', False, r.stderr)
    else:
        shutil.rmtree(W + '/o2', ignore_errors=True); j = load(run(W + '/real.so', '--out', W + '/o2', '--json')); e = protoc('-I', W + '/o2', '--cpp_out=' + W + '/gen2', *few[:3]).stderr; diff = [n for n in few[:3] for x in ('.pb.cc', '.pb.h') if not os.path.exists(f'{W}/gen2/{n[:-6]}{x}') or open(f'{W}/gen1/{n[:-6]}{x}').read() != open(f'{W}/gen2/{n[:-6]}{x}').read()]
        check('real generated C++: the recovered files generate identical code', len(j['files']) == 3 and not diff and not e, (e, diff, j['damaged'])); check('real generated C++: every length is confirmed', all(f['end_confirmed_by'] == 'length' for f in j['files']))
else: print('SKIP  real generated C++ (no protobuf headers)')

# ---- C#: base64 in string literals, equal pieces stored once
if shutil.which('mcs'):
    os.makedirs(W + '/cs', exist_ok=True); big = ''.join(f'  string field_{i:04d} = {i};\n' for i in range(1, 60)); text = 'syntax = "proto3"; package rep; message R {\n  reserved "' + 'a' * 400 + '";\n' + big + '}\n'
    os.makedirs(W + '/extra', exist_ok=True); open(W + '/extra/rep.proto', 'w').write(text); rep, e = compiled(W + '/extra', ['rep.proto']); cases = want + rep; code = 'using System; class P { static byte[][] all = new byte[][] {\n'
    def lit(d): t = base64.b64encode(d).decode(); return [t[i:i + 60] for i in range(0, len(t), 60)]
    check('the C# test has a piece that comes twice', len(set(lit(rep[0][1]))) < len(lit(rep[0][1]))); code += ',\n'.join('Convert.FromBase64String(string.Concat(' + ', '.join(f'"{x}"' for x in lit(d)) + '))' for _, d in cases) + '}; static void Main() {} }\n'
    open(W + '/p.cs', 'w').write(code); r = subprocess.run(['mcs', '-out:' + W + '/p.exe', W + '/p.cs'], capture_output=True, text=True)
    if r.returncode: check('the C# program builds', False, r.stdout + r.stderr)
    else: same('C# string literals', W + '/p.exe', cases, 'C#')
else: print('SKIP  C# (no mcs)')

# ---- what cannot be written is said
only = [x for x in want if x[0] == 'shop/v1/shop.proto']; open(W + '/one.bin', 'wb').write(only[0][1] + b'\0'); j = load(run(W + '/one.bin', '--json')); f = j['files'][0] if j['files'] else {'notes': [], 'proto': ''}
check('an option whose definition is not there is a note and a comment, not a guess', any('50001' in n for n in f['notes']) and '// option 50001 is not written' in f['proto'] and '(label)' not in f['proto'], f['notes'])
check('types of a file that is not there are written in full', '.google.protobuf.Timestamp at = 7' in f['proto'], f['proto'][:600])

# ---- paths out of the folder
def fake(name, body=b'\x22\x03\x0a\x01M\x62\x06proto3'): n = name.encode(); return b'\x0a' + bytes([len(n)]) + n + body + b'\0\0'
evil = ['../up.proto', '/abs.proto', 'a/../../b.proto', 'C:/x.proto', 'aux.proto', 'ok/fine.proto', 'dot./x.proto', 'OK/Fine.proto']; open(W + '/evil.bin', 'wb').write(b''.join(map(fake, evil))); os.makedirs(W + '/deep/er'); r = run(W + '/evil.bin', '--out', W + '/deep/er', '--json')
files = sorted(os.path.relpath(os.path.join(a, f), W) for a, _, c in os.walk(W) for f in c if f.endswith('.proto') and '/deep' in a + '/'); j = load(r)
check('paths that lead out of the folder stay inside, under another name, and are reported', len(j['files']) == 8 and len(files) == 8 and all(f.startswith('deep/er/') for f in files) and 'deep/er/ok/fine.proto' in files and sum('_renamed' in f for f in files) == 7 and not os.path.exists('/abs.proto'), (files, [f.get('error') for f in j['files']]))
os.makedirs(W + '/link'); os.symlink(W + '/deep', W + '/link/ok'); open(W + '/l.bin', 'wb').write(fake('ok/fine.proto')); r = run(W + '/l.bin', '--out', W + '/link'); check('a link in the folder does not lead out either', r.returncode == 1 and not os.path.exists(W + '/deep/fine.proto') and 'NOT WRITTEN' in r.stdout, r.stdout)
open(W + '/deep/er/ok/fine.proto', 'w').write('mine'); r = run(W + '/evil.bin', '--out', W + '/deep/er'); check('a file of yours is not replaced', r.returncode == 1 and open(W + '/deep/er/ok/fine.proto').read() == 'mine', r.stdout)

# ---- lite, nothing, damage
open(W + '/lite.bin', 'wb').write(b'\0google/protobuf/message_lite.cc\0'); r = run(W + '/lite.bin'); check('a lite build is explained', r.returncode == 3 and 'lite runtime' in r.stdout, r.stdout)
open(W + '/none.bin', 'wb').write(b'\0nothing here\0' * 9); r = run(W + '/none.bin'); check('a program without protobuf says so', r.returncode == 3 and 'no sign of the library' in r.stdout, r.stdout)
random.seed(5); wrong = []; hurt = cut = 0; d = dict(want)['shop/v1/shop.proto']
for n in list(range(40, len(d) - 1, 13)):
    open(W + '/cut.bin', 'wb').write(d[:n]); j = load(run(W + '/cut.bin', '--json')); cut += 1
    for f in j['files']:
        if 'nothing but its own structure' not in str(f['notes']): wrong.append((n, f['notes']))
    hurt += len(j['damaged'])
check(f'a description cut off anywhere is never shown as surely whole ({hurt} of {cut} are seen to be damaged)', not wrong and hurt > cut * 0.8, (wrong[:3], hurt, cut))
crash = 0
for k in range(150):
    x = bytearray(raw)
    for _ in range(random.choice([1, 5, 60])): x[random.randrange(len(x))] = random.randrange(256)
    open(W + '/bad.bin', 'wb').write(x); r = run(W + '/bad.bin', '--json', *(['--out', W + '/fz', '--force'] if k % 5 == 0 else []))
    try: json.loads(r.stdout); ok = r.returncode in (0, 1, 3) and 'Sanitizer' not in r.stderr and 'runtime error' not in r.stderr
    except ValueError: ok = False
    if not ok: crash += 1; print(r.returncode, r.stderr[:800])
check('150 damaged files: an answer for each', not crash)
print(f'{bad} failed'); sys.exit(bad > 0)
