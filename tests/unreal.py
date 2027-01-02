import json, os, re, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
B, W = sys.argv[1:3]; bad = 0
def check(what, ok, got=''):
    global bad
    print(('PASS  ' if ok else 'FAIL  ') + what + ('' if ok else '   got ' + str(got)[:300])); bad += not ok
def run(f, verb, *a): return subprocess.run([B, verb, f, '--dll', W + '/' + f, *a], capture_output=True, text=True, timeout=60)
NAMES = 'Alpha Bravo Cargo Delta Eagle Ivory Gamma Hotel'.split()
def block(t, head):
    m = re.search(r'^' + head + r'\b[^\n]*\{[^\n]*\n(.*?)^\};', t, re.M | re.S); return re.sub(r' +', ' ', m[0]) if m else ''
for v, form in (('500', '5.0'), ('501', '5.1 and 5.2'), ('505', '5.3 and later'), ('507', '5.3 and later')):
    r = run(f'ue{v}.dll', 'uesdk'); t = r.stdout; miss = []
    for i, n in enumerate(NAMES):
        size = 0xE0 + 16 * i; c = block(t, 'class U' + n); s = block(t, f'struct F{n}Info'); e = block(t, 'enum class E' + n)
        for where, want in ((c, f'size 0x{size:X}'), (c, '/*0x40 */ int32_t Health;'), (c, f'/*0x48 */ U{n}* Target;'), (c, '/*0x50 */ TArray<float> Scores;'),
                            (c, f'/*0x60 */ {n}Info Info;'), (c, '/*0x78 */ TMap<FName, int32_t> Counts;'), (c, f'/*0x{size-8:X} :04*/ uint8_t bActive : 1;'), (c, f'void Hit{n}(Float Amount, Object<U{n}> Who);'), (c, 'BlueprintCallable'),
                            (s, 'size 0x18, align 8'), (s, '/*0x8 */ double Y;'), (s, '/*0x10 */ FName Tag;'), (e, 'High = 1'), (e, 'Max = 7')):
            if want not in where: miss.append(f'{n}: {want} in {where[:120]!r}')
    check(f'{v}: every class, struct, enum and function reads as it was written', r.returncode == 0 and not miss, miss[:2] or r.stderr)
    j = run(f'ue{v}.dll', 'ueclasses', '--json'); ev = json.loads(j.stdout).get('engine_layout_evidence', '') if j.stdout else j.stderr
    check(f'{v}: the form is named ({form})' + ('' if v > '503' else ', and that no real game checked it'), 'UE ' + form in ev and ('test files only' in ev) == (v < '503'), ev)
from usmap_read import read
for v in ('500', '501', '505', '507'):
    p = f'{W}/{v}.usmap'; r = run(f'ue{v}.dll', 'uesdk', '--usmap', p); why = ''
    try:
        ver, en, st = read(p)
        for n in NAMES:
            sup, cnt, ps = st[n]; want = [('Health', 'Int'), ('Target', 'Object'), ('Scores', 'Array<Float>'), ('Info', f'Struct<{n}Info>'), ('Counts', 'Map<Name,Int>'), ('bActive', 'Bool')]; got = [(a, b) for _, _, a, b in ps]
            if got != want or [q[0] for q in ps] != list(range(6)) or cnt != 6: why = why or f'{n}: {got}'
            if [(a, b) for _, _, a, b in st[n + 'Info'][2]] != [('X', 'Double'), ('Y', 'Double'), ('Tag', 'Name')]: why = why or f'{n}Info: {st[n + "Info"]}'
            if en['E' + n] != {0: 'Low', 1: 'High', 7: 'Max'}: why = why or f'E{n}: {en["E" + n]}'
    except Exception as e: why = repr(e) + r.stderr[-200:]
    check(f'{v}: the .usmap file holds every type, in the order it was declared', not why, why)
r = run('ue999.dll', 'uesdk')
check('an unknown form is refused, and nothing is printed', r.returncode != 0 and 'Health' not in r.stdout and 'class U' not in r.stdout and 'none of the known forms' in r.stderr, r.stdout[:200] + r.stderr)
# a cut or damaged file: an answer or a refusal, never a crash or a hang
whole = open(W + '/ue505.dll', 'rb').read(); nt = int.from_bytes(whole[60:64], 'little'); table = nt + 24 + int.from_bytes(whole[nt + 20:nt + 22], 'little'); hurt = []
cases = [whole[:len(whole) * k // 8] for k in range(2, 8)] + [whole[:table + 40 * i + o] + v.to_bytes(4, 'little') + whole[table + 40 * i + o + 4:] for i in range(3) for o in (8, 16, 20) for v in (0x7FFFFFF0, 0xFFFFFFF0)]
for i, b in enumerate(cases):
    open(W + '/hurt.dll', 'wb').write(b)
    try: rc = subprocess.run([B, 'uesdk', 'hurt.dll', '--dll', W + '/hurt.dll'], capture_output=True, timeout=20).returncode
    except subprocess.TimeoutExpired: rc = 'hangs'
    if rc == 'hangs' or rc < 0 or rc > 128: hurt.append((i, rc))
check('cut and damaged files never crash it or make it hang', not hurt, hurt)
print(f'{bad} failed'); sys.exit(bad > 0)
