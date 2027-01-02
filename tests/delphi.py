#!/usr/bin/env python3
"""tests/delphi.py <reverseme> <asan driver or -> <work folder> -- small programs with the class records of every compiler
generation `delphi` reads, written here byte by byte, then the same ones damaged. Run by tests/delphi.sh."""
import json, os, random, re, struct, subprocess, sys

ENGINE, DRIVER, W = sys.argv[1:4]
fails = 0
def check(ok, what, more=''):
    global fails
    if not ok: fails += 1; print('FAIL ', what, str(more)[:600])
def run(*a, t=60):
    r = subprocess.run(a, capture_output=True, timeout=t); return r.returncode, r.stdout.decode('utf-8', 'replace'), r.stderr.decode('utf-8', 'replace')
ss = lambda s: bytes([len(s)]) + s.encode('latin-1')
GUID = bytes(range(16))

class Image:
    """A PE file in the making: code is `ret` every 16 bytes, data is bytes with labels."""
    def __init__(s, P):
        s.P, s.base = P, 0x400000; s.fns = 0; s.d = bytearray(16); s.at = {}; s.fix = []; s.imports = []; s.res = {}
    def fn(s): s.fns += 1; return s.base + 0x1000 + 16 * s.fns
    def label(s, n): s.at[n] = s.base + 0x10000 + len(s.d)
    def raw(s, b): s.d += b
    def n(s, v, size): s.d += (v & (1 << 8 * size) - 1).to_bytes(size, 'little')
    def ptr(s, v):                                   # a number, a label, or None
        if isinstance(v, str): s.fix.append((len(s.d), v)); v = 0
        s.n(v or 0, s.P)
    def align(s): s.d += bytes(-len(s.d) % s.P)
    def cell(s, n): s.align(); s.label('&' + n); s.ptr(n)
    def write(s, path, damage=None):
        P = s.P; imp = b''
        if s.imports:                                # one package, its classes by name
            s.align(); t = len(s.d); names = t + (len(s.imports) + 1) * P * 2 + 40; hints = b''; iat = b''
            for x in s.imports: iat += (0x10000 + names + len(hints)).to_bytes(P, 'little'); hints += b'\0\0' + x.encode() + b'\0'; hints += bytes(len(hints) % 2)
            iat += bytes(P); dll = 0x10000 + names + len(hints); size = len(iat)
            for i, x in enumerate(s.imports): s.at['import:' + x] = s.base + 0x10000 + t + i * P
            s.d += iat + iat + struct.pack('<5I', 0x10000 + t + size, 0, 0, dll, 0x10000 + t) + bytes(20); s.d += bytes(names - len(s.d)) + hints + b'vcl50.bpl\0'; imp = struct.pack('<II', 0x10000 + t + 2 * size, 40)
        for o, l in s.fix: s.d[o:o + P] = s.at[l].to_bytes(P, 'little')
        if damage: damage(s)
        r = s.resources(); text = b'\xc3' + b'\xcc' * 15; secs = [(b'.text', 0x1000, text * (s.fns + 2), 0x60000020), (b'.data', 0x10000, bytes(s.d), 0xC0000040), (b'.rsrc', 0x100000, r, 0x40000040)]
        dirs = bytearray(128); dirs[8:16] = imp or bytes(8); dirs[16:24] = struct.pack('<II', 0x100000, len(r)); nt = b'PE\0\0' + struct.pack('<HHIIIHH', 0x8664 if P == 8 else 0x14c, 3, 0, 0, 0, 240 if P == 8 else 224, 0x22 if P == 8 else 0x102)
        opt = struct.pack('<HBBIIIII', 0x20b if P == 8 else 0x10b, 2, 25, 0x1000, 0x1000, 0, 0x1000, 0x1000) + (struct.pack('<Q', s.base) if P == 8 else struct.pack('<II', 0x10000, s.base))
        opt += struct.pack('<IIHHHHHHIIIIHH', 0x1000, 0x200, 5, 0, 0, 0, 5, 0, 0, 0x200000, 0x400, 0, 2, 0) + struct.pack('<4Q' if P == 8 else '<4I', 0x100000, 0x1000, 0x100000, 0x1000) + struct.pack('<II', 0, 16) + bytes(dirs)
        out = bytearray(b'MZ' + bytes(58) + struct.pack('<I', 64) + nt + opt); raw = 0x400; body = b''
        for n, va, b, f in secs: size = len(b) + -len(b) % 512; out += struct.pack('<8sIIIIIIHHI', n, len(b), va, size, raw, 0, 0, 0, 0, f); body += b.ljust(size, b'\0'); raw += size
        open(path, 'wb').write(bytes(out).ljust(0x400, b'\0') + body); return path
    def resources(s):
        n = len(s.res); data = 0x40 + n * 0x40; out = bytearray(data); blob = b''
        out[:24] = struct.pack('<IIHHHHII', 0, 0, 0, 0, 0, 1, 10, 0x80000018); out[24:40] = struct.pack('<IIHHHH', 0, 0, 0, 0, n, 0); ent = 40; sub = 40 + n * 8; out = out.ljust(sub + n * 40, b'\0')
        for i, (k, v) in enumerate(s.res.items()):
            d, e = sub + i * 40, sub + i * 40 + 24; nm = len(out) + len(blob); blob += struct.pack('<H', len(k)) + k.encode('utf-16-le'); blob += bytes(-len(blob) % 4); at = len(out) + len(blob); blob += v + bytes(-len(v) % 4)
            struct.pack_into('<II', out, ent + i * 8, 0x80000000 | nm, 0x80000000 | d); struct.pack_into('<IIHHHHII', out, d, 0, 0, 0, 0, 0, 1, 0, e); struct.pack_into('<IIII', out, e, 0x100000 + at, len(v), 0, 0)
        return bytes(out) + blob

# ---- forms
def prop(n, kind, v=b''): return ss(n) + bytes([kind]) + v
def form(cls, name, props, kids=()): return ss(cls) + ss(name) + b''.join(props) + b'\0' + b''.join(kids) + b'\0'
FORM = b'TPF0' + form('TMainForm', 'MainForm', [prop('Caption', 6, ss("It's")), prop('ClientWidth', 3, struct.pack('<h', -300)), prop('OnCreate', 7, ss('FormCreate'))],
    [form('TButton', 'Button1', [prop('Left', 2, b'\x0a'), prop('OnClick', 7, ss('Button1Click'))]), form('TButton', 'Button2', [prop('OnClick', 7, ss('Nowhere'))])])
TEXT = """object MainForm: TMainForm
  Caption = 'It''s'
  ClientWidth = -300
  OnCreate = FormCreate
  object Button1: TButton
    Left = 10
    OnClick = Button1Click
  end
  object Button2: TButton
    OnClick = Nowhere
  end
end
"""

# ---- class records. Per generation: pointers before the first virtual method, then where each thing is (in pointers from the start)
GEN = {  #          size ptr  where                                                                                     standard methods  extended  direct
    'd2':      (4, 12, dict(init=0, ti=1, field=2, meth=3, dyn=4, name=5, size=6, parent=7), 4, False, True, 'Delphi 2'),
    'd3':      (4, 16, dict(self=0, intf=1, init=3, ti=4, field=5, meth=6, dyn=7, name=8, size=9, parent=10), 5, False, False, 'Delphi 3'),
    'd7':      (4, 19, dict(self=0, intf=1, init=3, ti=4, field=5, meth=6, dyn=7, name=8, size=9, parent=10), 8, False, False, 'Delphi 4 to 2007'),
    'd2009':   (4, 22, dict(self=0, intf=1, init=3, ti=4, field=5, meth=6, dyn=7, name=8, size=9, parent=10), 11, False, False, 'Delphi 2009'),
    'd2010':   (4, 22, dict(self=0, intf=1, init=3, ti=4, field=5, meth=6, dyn=7, name=8, size=9, parent=10), 11, True, False, 'Delphi 2010 or later'),
    'dx64':    (8, 25, dict(self=0, intf=1, init=3, ti=4, field=5, meth=6, dyn=7, name=8, size=9, parent=10), 14, True, False, 'Delphi XE2 or later, 64-bit'),
    'fpc32':   (4, 12, dict(size=0, minus=1, parent=2, name=3, dyn=4, meth=5, field=6, ti=7, init=8, intf=10), 13, False, False, 'Free Pascal 3.2 or later'),
    'fpc64':   (8, 12, dict(size=0, minus=1, parent=2, name=3, dyn=4, meth=5, field=6, ti=7, init=8, intf=10), 13, False, False, 'Free Pascal 3.2 or later'),
    'fpc30':   (8, 12, dict(size=0, minus=1, parent=2, name=3, dyn=4, meth=5, field=6, ti=7, init=8, intf=10), 13, False, True, 'Free Pascal 3.0'),
}

class Gen:
    def __init__(s, gen, skew=0):
        s.gen = gen; s.P, s.head, s.w, s.nstd, s.ext, s.direct, s.family = GEN[gen]; s.skew = skew; s.head += skew; s.fpc = gen.startswith('fpc'); s.m = Image(s.P); s.std = [s.m.fn() for _ in range(s.nstd)]; s.va = {}; s.cells = set()
    def ref(s, n):
        """How a record names a type or class: by a cell holding its address, or by the address itself."""
        if n is None or n.startswith('import:') or s.direct: return n
        return '&' + n
    def types(s, events=True):
        m = s.m; f = s.fpc; new = s.ext or s.gen == 'd2009'
        m.cell('ti:Integer'); m.label('ti:Integer'); m.raw(bytes([1]) + ss('Integer') + b'\4' + struct.pack('<ii', -2**31, 2**31 - 1) + b'\2\0')
        m.cell('ti:string'); m.label('ti:string'); m.raw(bytes([9 if f else 18 if new else 10]) + ss('string') + b'\2\0' * 2)
        m.cell('ti:TNotifyEvent'); m.label('ti:TNotifyEvent'); m.raw(bytes([6 if f else 8]) + ss('TNotifyEvent') + b'\0\1' + b'\x08' + ss('Sender') + ss('TObject'))
        if new or f: m.raw(b'\0'); m.ptr(s.ref('ti:TObject')); m.raw(b'\2\0' + bytes(8))
        if s.gen != 'd2' and not f: m.cell('ti:IThing'); m.label('ti:IThing'); m.raw(bytes([15]) + ss('IThing')); m.ptr(None); m.raw(b'\1' + GUID + ss('MainUnit') + b'\0\0\xff\xff\2\0')
    def cls(s, name, parent, size, unit='MainUnit', fields=(), methods=(), props=(), hidden=(), public=(), iface=0, message=None, over={}, virtuals=(), managed=(), broken=None):
        m, P, w = s.m, s.P, s.w; key = 'vmt:' + name; t = {}
        if f'&{key}' not in m.at: m.cell(key)
        # type information
        m.cell('ti:' + name); m.label('ti:' + name); m.raw(bytes([15 if s.fpc else 7]) + ss(name)); m.ptr('vmt:TObject' if broken == 'type' else key); up = parent and not parent.startswith('import:'); m.ptr(s.ref('ti:' + parent) if up else None)
        m.n(len(props), 2); m.raw(ss(unit)); m.n(len(props), 2)
        for i, (n, ty, off) in enumerate(props):
            m.ptr(s.ref('ti:' + ty)); acc = off if s.fpc else 0xff << 8 * P - 8 | off; m.ptr(acc); m.ptr(acc); m.ptr(1); m.n(-2**31, 4); m.n(-2**31, 4); m.n(i, 2)
            if s.fpc: m.n(0x30, 1)
            m.raw(ss(n))
        if s.ext: m.n(0, 2)
        t['ti'] = 'ti:' + name; kinds = sorted({k for _, k, _ in fields})
        if fields:
            m.align(); m.label('fc:' + name); m.n(len(kinds), 2)
            for k in kinds: m.ptr(s.ref('vmt:' + k))
        if s.ext:                                            # extended method entries live apart
            for n, va, sig in public:
                m.label(f'me:{name}.{n}'); tail = len(m.d); m.n(0, 2); m.ptr(va); m.raw(ss(n)); m.raw(b'\3\0'); m.ptr(sig[0] and '&ti:' + sig[0]); m.n(0, 2); m.n(len(sig[1]), 1)
                for fl, ty, pn in sig[1]: m.n(fl, 1); m.ptr('&ti:' + ty if not ty.startswith('vmt') else None); m.n(0, 2); m.raw(ss(pn) + b'\2\0')
                m.raw(b'\2\0'); m.d[tail:tail + 2] = struct.pack('<H', len(m.d) - tail)
        # the record
        m.align(); start = len(m.d); head = [None] * (s.head + 0); body = {}
        if s.fpc:
            m.label(key); s.va[name] = m.at[key]
        else: s.va[name] = m.at[key] = m.base + 0x10000 + start + s.head * P
        std = [over.get(i, v) for i, v in enumerate(s.std)]; shift = s.skew
        head[w['size'] + shift] = size; head[w['parent'] + shift] = parent if parent and parent.startswith('import:') else s.ref('vmt:' + parent) if parent else None; head[w['name'] + shift] = 'nm:' + name; head[w['ti'] + shift] = t['ti']
        if s.fpc: head[1] = -size
        elif 'self' in w: head[0] = key
        for k, on, l in (('intf', iface, 'if:'), ('init', managed, 'in:'), ('field', fields or hidden, 'fl:'), ('meth', methods or public, 'mt:'), ('dyn', message, 'dy:')):
            if on: head[w[k] + shift] = l + name
        if not s.fpc: head[s.head - s.nstd:] = std; tail = list(virtuals)
        else: tail = std + list(virtuals) + [None]
        for v in head + tail: m.ptr(v)
        # its tables, one after another
        if iface:
            m.align(); m.label('if:' + name); m.n(1, P)
            if s.fpc: m.ptr(s.ref('guid')); m.ptr('ivt'); m.n(iface, P); m.ptr(None); m.n(0, P)
            else: m.raw(GUID); m.ptr('ivt'); m.n(iface, 4); m.raw(bytes(P + (4 if P == 8 else 0)))
            if s.ext: m.ptr('&ti:IThing')
        if managed:
            m.label('in:' + name); m.raw(b'\x0e\0' + struct.pack('<II', 0, len(managed)))
            for ty, off in managed: m.ptr(s.ref('ti:' + ty)); m.n(off, P)
        if fields or hidden:
            m.label('fl:' + name); m.n(len(fields), 2); m.ptr('fc:' + name if fields else None)
            for n, ty, off in fields: m.n(off, P if s.fpc else 4); m.n(kinds.index(ty) + (1 if s.fpc else 0), 2); m.raw(ss(n))
            if s.ext:
                m.n(len(hidden), 2)
                for n, ty, off in hidden: m.n(0, 1); m.ptr('&ti:' + ty); m.n(off, 4); m.raw(ss(n) + b'\2\0')
        if methods or public:
            if s.fpc:
                for n, _ in methods: m.label(f'mn:{name}.{n}'); m.raw(ss(n))
                m.label('mt:' + name); m.n(len(methods), 4)
                for n, va in methods: m.ptr(f'mn:{name}.{n}'); m.ptr(va)
            else:
                m.label('mt:' + name); m.n(len(methods), 2)
                for n, va in methods: m.n(3 + P + len(n) + (50 if broken == 'method' else 0), 2); m.ptr(va); m.raw(ss(n))
                if s.ext:
                    m.n(len(public), 2)
                    for n, va, sig in public: m.ptr(f'me:{name}.{n}'); m.n(2 | 2 << 5, 2); m.n(-12 if P == 4 else -15, 2)
                    m.n(0, 2)
        if message:
            m.align() if s.fpc else None; m.label('dy:' + name)
            if s.fpc: m.n(1, P); m.n(message[0], P); m.ptr(message[1])
            else: m.n(1, 2); m.n(message[0], 2); m.ptr(message[1])
        m.label('nm:' + name); m.raw(ss(name))
    def program(s, extra=(), package=False):
        m, P = s.m, s.P; s.f = f = {k: m.fn() for k in ('Button1Click', 'FormCreate', 'Add', 'paint', 'destroy', 'fresh')}; m.align(); m.label('guid'); m.raw(GUID); m.cell('guid'); m.label('ivt'); m.ptr(m.fn()); s.types()
        names = ['TMainForm'] if package else ['TObject', 'TComponent', 'TForm', 'TButton', 'TMainForm'] + [e[0] for e in extra]
        for n in names: m.cell('vmt:' + n)
        if package: m.imports = ['@Forms@TForm@']
        else:
            s.cls('TObject', None, P, 'System'); s.cls('TComponent', 'TObject', 4 * P, 'Classes'); s.cls('TForm', 'TComponent', 12 * P, 'Forms', props=[('OnCreate', 'TNotifyEvent', 6 * P), ('Caption', 'string', 5 * P)])
        if not package: s.cls('TButton', 'TComponent', 10 * P, 'StdCtrls', props=[('OnClick', 'TNotifyEvent', 6 * P), ('Left', 'Integer', 5 * P)])
        new = not s.fpc; kw = dict(iface=14 * P if s.gen != 'd2' else 0, message=(15, f['paint']), over={0 if s.fpc else s.nstd - (4 if s.gen == 'dx64' else 1): f['destroy']}, virtuals=[f['fresh']], managed=[('string', 13 * P)] if new else ())
        if s.ext: kw.update(hidden=[('FCount', 'Integer', 15 * P), ('FTitle', 'string', 13 * P)], public=[('Add', f['Add'], ('Integer', [(8, 'vmt', 'Self'), (0, 'Integer', 'A'), (2, 'string', 'S')]))])
        if package: kw.pop('hidden', 0)
        s.cls('TMainForm', 'import:@Forms@TForm@' if package else 'TForm', 16 * P, fields=[] if package else [('Button1', 'TButton', 12 * P)], methods=[('Button1Click', f['Button1Click']), ('FormCreate', f['FormCreate'])], **kw)
        for n, up, k in extra: s.cls(n, up, 16 * P, 'Extra', methods=[('Go', f['fresh'])], **k)
        m.res['TMAINFORM'] = FORM; return s
def ask(path, *a):
    r, o, e = run(ENGINE, 'delphi', path, *a, '--json')
    try: return json.loads(o) if r == 0 else None
    except ValueError: check(False, f'{path} {a}: not JSON', o[:300]); return None
def refused(path, what, *words):
    for a in ((), ('--classes',), ('--forms', '--json')):
        r, o, e = run(ENGINE, 'delphi', path, *a); check(r != 0 and not o.strip() and all(w in e for w in words), f'{what}: must be refused ({" ".join(a)})', f'rc={r} {o[:300]} {e[:300]}')

good = {}
for g in GEN:
    s = Gen(g).program(); p = good[g] = s.m.write(f'{W}/{g}.exe'); f = s.f; P = s.P; j = ask(p, '--classes', '--forms', '--interfaces', '--funcs', '--units')
    check(j, f'{g}: readable', run(ENGINE, 'delphi', p)[2])
    if not j: continue
    C = {c['name']: c for c in j['classes']}; M = C.get('TMainForm', {}); hx = lambda v: '0x%X' % v; check(j['layout'] == s.family, f'{g}: layout', j['layout'])
    check([(n, C[n]['parent'], C[n]['size'] // P, C[n]['vmt']) for n in sorted(C)] == [(n, u, z, hx(s.va[n])) for n, u, z in (('TButton', 'TComponent', 10), ('TComponent', 'TObject', 4), ('TForm', 'TComponent', 12), ('TMainForm', 'TForm', 16), ('TObject', '', 1))], f'{g}: classes', list(C))
    F = {(x['name'], x['type'], x['offset'] // P, x['from']) for x in M['fields']}; want = {('Button1', 'TButton', 12, 'published')} | ({(None, 'IThing' if not s.fpc else '{03020100-0504-0706-0809-0A0B0C0D0E0F}', 14, 'interface')} if g != 'd2' else set())
    want |= {('FCount', 'Integer', 15, 'extended'), ('FTitle', 'string', 13, 'extended')} if s.ext else set() if s.fpc else {(None, 'string', 13, 'managed')}
    check(F == want, f'{g}: fields', F ^ want); got = {(x['name'], x['va'], x['visibility']) for x in M['methods']}; want = {(n, hx(f[n]), 'published') for n in ('Button1Click', 'FormCreate')} | ({('Add', hx(f['Add']), 'public')} if s.ext else set()); check(got == want, f'{g}: methods', got ^ want)
    if s.ext: d = [x['declaration'] for x in M['methods'] if x['name'] == 'Add']; check(d and 'A: Integer; const S: string): Integer' in d[0], f'{g}: declaration', d)
    check([(x['index'], x['va']) for x in M['messages']] == [(15, hx(f['paint']))], f'{g}: message', M['messages']); own = {x['va']: x['name'] for x in M['virtuals'] if x['own']}; check(own == {hx(f['destroy']): 'Destroy', hx(f['fresh']): None}, f'{g}: virtual methods', own)
    props = {(x['name'], x['type']) for x in C['TForm']['properties']}; check(props == {('OnCreate', 'TNotifyEvent'), ('Caption', 'string')}, f'{g}: properties', props)
    fm = j['forms']; check(len(fm) == 1 and fm[0]['text'] == TEXT, f'{g}: form text', fm); ev = {(e['component'], e['event'], e['handler'], e['va'], e['proven']) for e in fm[0]['events']} if fm else 0
    check(ev == {('MainForm', 'OnCreate', 'FormCreate', hx(f['FormCreate']), True), ('Button1', 'OnClick', 'Button1Click', hx(f['Button1Click']), True), ('Button2', 'OnClick', 'Nowhere', None, False)}, f'{g}: events', ev)
    N = {x['name']: x['va'] for x in j['funcs']}; check(N.get('TMainForm::Button1Click') == hx(f['Button1Click']) and N.get('TMainForm::Destroy') == hx(f['destroy']) and N.get('TMainForm::on_WM_PAINT') == hx(f['paint']), f'{g}: function names', N)
    for a in ((), ('--classes',), ('--c',), ('--forms',), ('--events', '--match', 'mainform')): r, o, e = run(ENGINE, 'delphi', p, *a); check(r == 0 and o, f'{g}: text output {a}', e)
    check(re.search(r'Button1\.OnClick += Button1Click -> ' + hx(f['Button1Click']) + r'\n', run(ENGINE, 'delphi', p, '--events')[1]), f'{g}: event line'); check('TMainForm' not in run(ENGINE, 'delphi', p, '--classes', '--match', 'TButton')[1].replace('TMainForm::', ''), f'{g}: --match')

# a program that takes its base classes from a package
s = Gen('d7').program(package=True); j = ask(s.m.write(f'{W}/package.exe'), '--classes'); check(j and [(c['name'], c['parent']) for c in j['classes']] == [('TMainForm', 'TForm')], 'class from a package', j and j['classes'])

# ---- what must be refused
for g in ('d7', 'd2010', 'dx64'):
    s = Gen(g, skew=1).program(); refused(s.m.write(f'{W}/skew_{g}.exe'), f'{g} with one pointer more in the record')
    ten = [(f'TGood{i}', 'TObject', {}) for i in range(6)]
    s = Gen(g).program(ten + [(f'TBad{i}', 'TObject', dict(broken='type')) for i in range(3)]); refused(s.m.write(f'{W}/half_{g}.exe'), f'{g}: 3 of 14 records inconsistent', 'only in part')
    s = Gen(g).program(ten + [(f'TBad{i}', 'TObject', dict(broken='method')) for i in range(9)]); refused(s.m.write(f'{W}/tables_{g}.exe'), f'{g}: 9 method tables of a wrong length', 'tables do not')
s = Gen('d7').program([(f'TLoop{i}', f'TLoop{(i + 1) % 2}', {}) for i in range(2)] + [(f'TGood{i}', 'TObject', {}) for i in range(30)]); j = ask(s.m.write(f'{W}/loop.exe'), '--classes'); check(j and not any(c['name'].startswith('TLoop') for c in j['classes']) and len(j['classes']) == 35, 'classes that are their own ancestors', j and len(j['classes']))
open(f'{W}/text.exe', 'w').write('not a program\n' * 50); refused(f'{W}/text.exe', 'a text file'); m = Image(8); m.raw(bytes(4096)); refused(m.write(f'{W}/empty.exe'), 'a program of another language', 'no Delphi'); refused(f'{W}/none.exe', 'a missing file')
r, o, e = run(ENGINE, 'delphi', good['d7'], '--c', '--json'); check(r != 0 and '--c' in e, '--c with --json')

# ---- forms that lie about themselves
def badform(name, data, *words):
    s = Gen('d7').program(); s.m.res['TMAINFORM'] = data; j = ask(s.m.write(f'{W}/form_{name}.exe'), '--forms'); e = j and j['forms'] and j['forms'][0]['error']; check(e and all(w in e for w in words), f'form: {name}', j and j['forms'])
deep = b''
for i in range(3000): deep = form('TButton', 'B', [], [deep] if deep else [])
badform('deep', b'TPF0' + deep); badform('cut', FORM[:-20]); badform('long', b'TPF0' + ss('TMainForm') + ss('M') + prop('Caption', 12, b'\xff\xff\xff\x7f') + b'x\0\0'); badform('kind', b'TPF0' + ss('TMainForm') + ss('M') + prop('Caption', 99) + b'\0\0')

# ---- damage: whatever comes out, it must come out (and be JSON, and from the sanitizer's point of view clean)
rnd = random.Random(7); tool = DRIVER if DRIVER != '-' else ENGINE; runs = 0; kept = 0
def survive(b, what):
    global runs, kept
    p = f'{W}/damaged.exe'; open(p, 'wb').write(b); runs += 1
    try: r, o, e = run(tool, 'delphi', p, '--classes', '--forms', '--interfaces', '--funcs', '--units', '--json', t=30)
    except subprocess.TimeoutExpired: return check(False, what + ': hangs')
    bad = r < 0 or r > 3 or 'Sanitizer' in e or 'runtime error' in e
    if r == 0:
        kept += 1
        try: json.loads(o)
        except ValueError: bad = True
    check(not bad and (r == 0 or e.strip()), what, f'rc={r} {e[-500:]}')
for g, p in good.items():
    b = open(p, 'rb').read(); d = b.find(b'\xc3\xcc\xcc', 0x400); data = 0x400 + (len(b) - 0x400) // 8
    for i in range(1, 9): survive(b[:len(b) * i // 9], f'{g}: cut at {i}/9')
    for i in range(45):
        x = bytearray(b)
        for _ in range(rnd.choice((1, 1, 2, 4, 16))): o = rnd.randrange(0x40 if i % 5 == 0 else 0x400, len(x)); w = rnd.choice((1, 2, 4)); x[o:o + w] = rnd.choice((b'\xff' * w, bytes(w), rnd.randbytes(w), b'\xff\xff\xff\x7f'[-w:]))
        survive(bytes(x[:len(b)]), f'{g}: flip {i}')
check(runs > 400 and kept > runs // 10, 'damaged files: enough of them still get past the first check', (runs, kept))

# ---- --apply: the names reach the other views
p = good['dx64']; r, o, e = run(ENGINE, 'delphi', p, '--apply', '--dry-run'); check(r == 0, '--apply --dry-run', e); check('Button1Click' not in run(ENGINE, 'names', os.path.basename(p), 'list', '--dll', p)[1], '--dry-run stores nothing')
for g in ('dx64', 'd7'):
    p = good[g]; r, o, e = run(ENGINE, 'delphi', p, '--apply'); check(r == 0, f'{g}: --apply', e + o); n = run(ENGINE, 'names', os.path.basename(p), 'list', '--dll', p)[1]; check('TMainForm::Button1Click' in n and 'TMainForm::on_WM_PAINT' in n, f'{g}: names after --apply', n)
    if g == 'd7': continue                            # `types` and `func` read 64-bit programs only
    t = run(ENGINE, 'types', os.path.basename(p), 'show', 'TMainForm', '--dll', p); check('Button1' in t[1], f'{g}: the class as a struct after --apply', t)
o = run(ENGINE, 'func', 'dx64.exe', 'TMainForm::Button1Click', '--dll', good['dx64'])[1]; check('TObject *Sender' in o and 'TMainForm *Self' in o, 'dx64: prototype after --apply', o)
print(f'delphi: {len(good)} layouts, {runs} damaged files ({kept} still readable), {fails} failure(s)'); sys.exit(1 if fails else 0)
