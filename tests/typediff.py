import json, os, shutil, subprocess, sys
B, W, T = sys.argv[1:4]; bad = 0
def check(what, ok, got=''):
    global bad
    print(('PASS  ' if ok else 'FAIL  ') + what + ('' if ok else '   got ' + str(got)[:900])); bad += not ok
def run(*a): return subprocess.run([B, *a], capture_output=True, text=True, timeout=120)
def changes(a, b, *more):
    r = run('typediff', a, b, '--json', *more)
    try: j = json.loads(r.stdout)
    except ValueError: return None, r.stdout[-300:] + r.stderr[-500:]
    return [(c['grade'], c['kind'], c['type'], c.get('member', ''), c.get('old', ''), c.get('new', '')) for s in j['sources'] for c in s['changes']], j
def expect(what, a, b, want, *more):
    got, j = changes(a, b, *more)
    if got is None: check(what, False, j); return None
    check(f'{what}: all {len(want)} planted changes, each with its grade, and nothing else', sorted(got) == sorted(want), f'missing {sorted(set(want) - set(got))} extra {sorted(set(got) - set(want))}')
    for x in (a, b):
        n, k = changes(x, x, *more); check(f'{what}: {os.path.basename(x)} against itself gives nothing', n == [] and sum(s['compared'] for s in k['sources']) > 0 and all(s['compared'] == s['unchanged'] for s in k['sources']), n if n is None else n[:3] or k)
    return j

# ---- Unreal
UE = [('silent', 'field_moved', 'UMover', 'Health', '0x40', '0x44'), ('silent', 'field_moved', 'UMover', 'bFlying', '0x70 mask 0x2', '0x70 mask 0x8'), ('silent', 'type_changed', 'UMover', 'Lives', 'int32_t', 'float'),
      ('silent', 'signature_changed', 'UMover', 'Hit', 'void Hit(float, UAncient*)', 'void Hit(int32_t, UModern*)'), ('breaks', 'field_removed', 'UMover', 'Gone', 'float at 0x54', ''), ('breaks', 'field_renamed', 'UMover', 'Stamina', 'Stamina', 'Vigour'),
      ('breaks', 'method_removed', 'UMover', 'Jump', 'void Jump(float)', ''), ('info', 'method_added', 'UMover', 'Fly', '', 'void Fly(int32_t, UModern*)'), ('info', 'field_added', 'UMover', 'Armor', '', 'int32_t at 0x40'),
      ('silent', 'field_moved', 'UChild', 'Ammo', '0x48', '0x50'), ('silent', 'field_moved', 'UChild', 'Range', '0x4C', '0x54'), ('info', 'size_changed', 'UChild', '', '0x50', '0x58'), ('info', 'size_changed', 'UParent', '', '0x48', '0x50'), ('info', 'field_added', 'UParent', 'Extra', '', 'int64_t at 0x48'),
      ('breaks', 'type_renamed', 'UAncient', '', 'UAncient', 'UModern'), ('breaks', 'type_removed', 'URetired', '', 'class URetired', ''), ('info', 'type_added', 'UFresh', '', '', 'class UFresh'),
      ('silent', 'size_changed', 'Point', '', '0x8', '0x10'), ('info', 'field_added', 'Point', 'Depth', '', 'float at 0x8'),
      ('silent', 'value_changed', 'EMode', 'Run', '1', '2'), ('silent', 'value_changed', 'EMode', 'Swim', '2', '3'), ('breaks', 'value_removed', 'EMode', 'Dead', '9', ''), ('info', 'value_added', 'EMode', 'Walk', '', '1'), ('info', 'value_changed', 'EMode', 'EMode_MAX', '10', '4'), ('breaks', 'value_renamed', 'EKind', 'Large', 'Large', 'Huge')]
for v in ('500', '501', '505', '507'):
    j = expect('Unreal ' + v, f'{W}/old{v}.dll', f'{W}/new{v}.dll', UE)
    if j and v == '507':
        c = [x for s in j['sources'] for x in s['changes']]
        check('a class that moves because its base grew says so', all('UParent grew by 0x8' in x.get('cause', '') for x in c if x['type'] == 'UChild' and x['grade'] == 'silent') and not any('cause' in x for x in c if x['type'] == 'UMover'))
        check('every rename is marked as a guess, with its evidence', all(x.get('guess') and x.get('evidence') for x in c if 'renamed' in x['kind']))
        order = [x['grade'] for x in c]; check('what goes wrong silently comes first', order == sorted(order, key=('silent', 'breaks', 'info').index))
expect('Unreal, two engine versions of one game', f'{W}/old501.dll', f'{W}/new507.dll', UE)
t = run('typediff', f'{W}/old507.dll', f'{W}/new507.dll').stdout
check('the text lists the same in words', all(x in t for x in ('WRONG WITHOUT AN ERROR', '0x40 -> 0x44  +0x4', 'probably now  Vigour', 'its base UParent grew by 0x8', f'// {len(UE)} difference(s)')) and '// no differences' in run('typediff', f'{W}/old507.dll', f'{W}/old507.dll').stdout, t)
got, _ = changes(f'{W}/old507.dll', f'{W}/new507.dll', '--match', 'umover'); check('--match narrows to one type', got and {x[2] for x in got} == {'UMover'}, got)

# ---- Unity IL2CPP: the made-up game of tests/il2cpp.py, with changes
from pathlib import Path
src = open(T + '/il2cpp.py').read().split('\nwith tempfile.')[0]; import copy
def game(name, edit):
    g = {'__name__': 'fake', '__file__': T + '/il2cpp.py'}; old = sys.argv; sys.argv = ['il2cpp.py', B]; exec(compile(src, 'il2cpp.py', 'exec'), g); sys.argv = old
    k = [list(c) for c in g['CLASSES']]; edit({c[0]: c for c in k}); g['CLASSES'][:] = [tuple(c) for c in k]; d = Path(W, name); d.mkdir(); g['build'](d, 31); return str(d / 'GameAssembly.dll')
def newer(c):
    p = c['Player']; p[5] = [(n, 'int' if n == 'health' else t, a, {'lives': 36}.get(n, o), {'Limit': -50}.get(n, v)) for n, t, a, o, v in p[5]]
    p[6] = [(n, r, [('damage', 'float'), ('by', 'Player')] if n == 'Hit' else a, f, 4 if n == 'ToString' else s) for n, r, a, f, s in p[6] if n != 'Reset']
    c['Mood'][5] = [(n, t, a, o, {70000: 3}.get(v, v)) for n, t, a, o, v in c['Mood'][5]]
try: a, b = game('g1', lambda c: None), game('g2', newer)
except Exception as e: a = None; check('the Unity games build', False, repr(e))
if a: expect('IL2CPP', a, b, [('silent', 'type_changed', 'Game.Player', 'health', 'float', 'int'), ('silent', 'field_moved', 'Game.Player', 'lives', '0x20', '0x24'), ('silent', 'value_changed', 'Game.Player', 'Limit', '-100', '-50'), ('silent', 'slot_moved', 'Game.Player', 'ToString', '3', '4'),
    ('silent', 'signature_changed', 'Game.Player', 'Hit', 'bool Hit(int, Game.Player)', 'bool Hit(float, Game.Player)'), ('breaks', 'method_removed', 'Game.Player', 'Reset', 'static void Reset(int)', ''), ('silent', 'value_changed', 'Game.Mood', 'Angry', '70000', '3')])

# ---- .NET
if shutil.which('mcs'):
    cs = '''using System; using System.Runtime.InteropServices; namespace G { public class %s { public int One; public string Two; public float Three; class Inner { int x; } }
      [StructLayout(LayoutKind.Explicit)] public struct Raw { [FieldOffset(0)] public int A; [FieldOffset(%s)] public int B; } public enum Mode : %s { Off, %s On }
      public class Player { public %s health; %s const int Limit = %s; public const string Title = "x"; public void Hit(%s n) { Func<int, int> f = x => x + (int)n; f(1); } public void Hit(string s) {} %s public %s Friend; public T Any<T>(T v) { return v; } } class P { static void Main() {} } }'''
    for n, v in (('o', ('Before', '4', 'int', '', 'int', 'public', '5', 'int', 'public void Old() {}', 'Before')), ('n', ('After', '8', 'byte', 'Mid,', 'float', 'public', '6', 'long', '', 'After'))):
        open(f'{W}/{n}.cs', 'w').write(cs % v); r = subprocess.run(['mcs', f'-out:{W}/{n}.exe', f'{W}/{n}.cs'], capture_output=True, text=True)
        if r.returncode: check('the .NET programs build', False, r.stderr + r.stdout)
    j = changes(f'{W}/o.exe', f'{W}/n.exe')[0] or []; kinds = sorted((g, k, t, m) for g, k, t, m, _, _ in j)
    want = sorted([('breaks', 'field_moved', 'G.Raw', 'B'), ('breaks', 'type_changed', 'G.Player', 'health'), ('breaks', 'signature_changed', 'G.Player', 'Hit'), ('breaks', 'method_removed', 'G.Player', 'Old'), ('silent', 'value_changed', 'G.Player', 'Limit'), ('breaks', 'type_renamed', 'G.Before', ''), ('breaks', 'type_renamed', 'G.Before.Inner', ''),
                   ('breaks', 'base_changed', 'G.Mode', ''), ('silent', 'value_changed', 'G.Mode', 'On'), ('info', 'value_added', 'G.Mode', 'Mid')])
    check('.NET: all planted changes, each with its grade, and nothing else', kinds == want, f'missing {[x for x in want if x not in kinds]} extra {[x for x in kinds if x not in want]}'); check('.NET: against itself gives nothing', changes(f'{W}/o.exe', f'{W}/o.exe')[0] == [])
else: print('SKIP  .NET (no mcs)')

# ---- types of one's own
H = ['''typedef unsigned int u32; typedef u32 handle_t; enum color { RED, GREEN = 4 };
struct vec { float x, y; }; struct unit { int id; struct vec at; union { int raw; float value; }; struct { short a, b; } pair; int grid[4]; enum color tint; struct unit *next; }; struct left { int a, b, c; };''',
     '''typedef unsigned int u32; typedef unsigned long long handle_t; enum color { RED, GREEN = 5 };
struct vec { float x, y, z; }; struct unit { int id; struct vec at; union { int raw; float value; }; struct { short a, b; } pair; int grid[6]; enum color tint; struct unit *next; }; struct right { int a, b, c; };''']
V = '{"format":"reverseme-usertypes-1","structs":[],"typedefs":[],"enums":[{"name":"color","values":[{"v":0,"n":"RED"},{"v":%d,"n":"GREEN"}]}],"vmethods":[{"class":"Shape","methods":[%s]}]}'
def vm(green, *names): return V % (green, ','.join(f'{{"slot":{8 * s},"name":"{n}","proto":"void {n}(Shape *)","nargs":1}}' for s, n in names))
ok = True
for n, k in (('u1.dll', 0), ('u2.dll', 1)):
    shutil.copy(f'{W}/{("old", "new")[k]}507.dll', f'{W}/{n}'); open(f'{W}/{n}', 'ab').write(b'user%d' % k); open(f'{W}/t{k}.h', 'w').write(H[k]); r = run('types', n, 'import', f'{W}/t{k}.h', '--dll', f'{W}/{n}')
    if 'stored' not in r.stdout: os.environ['REVERSEME_DLL_ROOTS'] = W; r = run('types', n, 'import', f'{W}/t{k}.h')
    ok &= 'stored' in r.stdout
check('headers are imported for both builds', ok, r.stdout + r.stderr)
U = [('silent', 'field_moved', 'unit', m, a, b) for m, a, b in (('raw', '0xC', '0x10'), ('value', '0xC', '0x10'), ('pair', '0x10', '0x14'), ('pair.a', '0x10', '0x14'), ('pair.b', '0x12', '0x16'), ('grid', '0x14', '0x18'), ('tint', '0x24', '0x30'), ('next', '0x28', '0x38'))]
U += [('silent', 'type_changed', 'unit', 'grid', 'int[4]', 'int[6]'), ('silent', 'size_changed', 'unit', '', '0x30', '0x40'), ('silent', 'size_changed', 'vec', '', '0x8', '0xC'), ('info', 'field_added', 'vec', 'z', '', 'float at 0x8'), ('silent', 'base_changed', 'handle_t', '', 'u32', 'unsigned long long'), ('breaks', 'type_renamed', 'left', '', 'left', 'right')]
if ok: expect('types of one\'s own', f'{W}/u1.dll', f'{W}/u2.dll', U, '--source', 'types')
ok2 = True
for k, names in ((0, ((0, 'Free'), (1, 'Draw'), (2, 'Move'))), (1, ((0, 'Free'), (1, 'Hide'), (2, 'Draw'), (3, 'Move')))):
    n = f'u{k + 1}.dll'; open(f'{W}/v{k}.json', 'w').write(vm(4 + k, *names)); r = run('types', n, 'import', f'{W}/v{k}.json', '--force', '--dll', f'{W}/{n}'); ok2 &= 'stored' in r.stdout
check('JSON types are imported for both builds', ok2, r.stdout + r.stderr)
if ok2: expect('virtual methods and enums of one\'s own', f'{W}/u1.dll', f'{W}/u2.dll', [('silent', 'value_changed', 'color', 'GREEN', '4', '5'), ('silent', 'slot_moved', 'Shape', 'Draw', '1', '2'), ('silent', 'slot_moved', 'Shape', 'Move', '2', '3'), ('info', 'method_added', 'Shape', 'Hide', '', 'void Hide(Shape *)')], '--source', 'types')

# ---- nothing to compare
open(W + '/x.bin', 'wb').write(b'not a program'); r = run('typediff', W + '/x.bin', f'{W}/old507.dll'); check('no declared types is an error that says why', r.returncode == 3 and 'no declared types' in r.stderr and not r.stdout, r.stdout + r.stderr)
r = run('typediff', W + '/absent.dll', f'{W}/old507.dll'); check('a file that is not there is an error', r.returncode == 1 and 'no file' in r.stderr, r.stderr)
print(f'{bad} failed'); sys.exit(bad > 0)
