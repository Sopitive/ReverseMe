"""Reads a .usmap mapping file (uncompressed): read(path) -> (version, {enum: {value: name}}, {struct: (super, count, [(index, dim, name, type)])})."""
import struct
T = 'Byte Bool Int Float Object Name Delegate Double Array Struct Str Text Interface MulticastDelegate WeakObject LazyObject AssetObject SoftObject UInt64 UInt32 UInt16 Int64 Int16 Int8 Map Set Enum FieldPath Optional Utf8Str AnsiStr Class MulticastInlineDelegate SoftClass VerseString VerseDynamic VerseFunction'.split()
def read(path):
    b = open(path, 'rb').read(); p = 0
    def r(f):
        nonlocal p
        v = struct.unpack_from('<' + f, b, p); p += struct.calcsize('<' + f); return v[0] if len(v) == 1 else v
    assert r('H') == 0x30C4, 'not a .usmap'; ver = r('B')
    if ver >= 1 and r('i'):
        if ver >= 5: r('HHHI'); n = r('i'); p += n if n >= 0 else -2 * n
        r('ii'); p += 20 * r('i'); r('I')
    assert r('B') == 0, 'compressed'; c, d = r('II'); assert c == d == len(b) - p, (c, d, len(b) - p)
    names = []
    for _ in range(r('I')): n = r('H' if ver >= 2 else 'B'); names.append(b[p:p + n].decode()); p += n
    nm = lambda: (lambda i: None if i == 0xFFFFFFFF else names[i])(r('I'))
    def ty():
        t = r('B'); k = T[t] if t < len(T) else f'?{t}'
        if k == 'Enum': i = ty(); return f'Enum<{i},{nm()}>'
        if k == 'Struct': return f'Struct<{nm()}>'
        if k in ('Set', 'Array', 'Optional'): return f'{k}<{ty()}>'
        if k == 'Map': a = ty(); return f'Map<{a},{ty()}>'
        return k
    enums = {}
    for _ in range(r('I')):
        e = nm(); n = r('H' if ver >= 3 else 'B'); enums.setdefault(e, {(r('q') if ver >= 4 else i): nm() for i in range(n)})
    structs = {}
    for _ in range(r('I')):
        s, sup, cnt, n = nm(), nm(), r('H'), r('H'); structs[s] = (sup, cnt, [(r('H'), r('B'), nm(), ty()) for _ in range(n)])
    assert p == len(b), f'{len(b) - p} bytes left over'; return ver, enums, structs
