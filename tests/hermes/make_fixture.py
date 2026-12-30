#!/usr/bin/env python3
"""tests/hermes/make_fixture.py OUT.hbc -- hand-author a tiny VALID Hermes bytecode (version 96) file for tests/hermes.sh.

No Hermes compiler is needed: this script lays out the documented HBC file format itself (header, function headers,
string kinds / hashes / small + overflow string tables / storage, array + object literal buffers, regexp table, function
bodies with an exception table and one large (overflowed) function header, empty debug info, SHA-1 footer).
The program is Metro-shaped on purpose: the global function makes two  __d(factory, id, [deps])  calls and one  __r(0)
call; factory 0 requires module 1 and exports an endpoint string and a closure `send`, which builds a request object.
"""
import hashlib, struct, sys

OPS = {  # name: (opcode, operand types)  R=Reg8 b=UInt8 h=UInt16 w=UInt32 a=Addr8   (numbers from Hermes' BytecodeList.def, version 96)
    'NewObjectWithBuffer': (1, 'Rhhhh'), 'NewArray': (7, 'Rh'), 'NewArrayWithBuffer': (5, 'Rhhh'), 'Add': (22, 'RRR'),
    'StoreToEnvironment': (42, 'RbR'), 'GetGlobalObject': (48, 'R'), 'CreateEnvironment': (50, 'R'), 'PutById': (59, 'RRbh'),
    'TryGetById': (57, 'RRbh'), 'PutNewOwnById': (64, 'RRh'), 'GetByVal': (73, 'RRR'), 'Call2': (83, 'RRRR'), 'Call4': (85, 'RRRRRR'),
    'Ret': (92, 'R'), 'Catch': (93, 'R'), 'Throw': (95, 'R'), 'CreateClosure': (100, 'RRh'), 'LoadParam': (108, 'Rb'),
    'LoadConstUInt8': (110, 'Rb'), 'LoadConstString': (115, 'Rh'), 'LoadConstUndefined': (118, 'R'), 'LoadConstZero': (122, 'R'),
    'CreateRegExp': (132, 'Rwww'), 'JStrictEqual': (188, 'aRR'),
}

class Asm:
    def __init__(self, strid): self.b = bytearray(); self.fix = []; self.labels = {}; self.strid = strid
    def op(self, name, *args):
        code, types = OPS[name]; start = len(self.b); self.b.append(code)
        for t, a in zip(types, args):
            if t == 'a': self.fix.append((len(self.b), start, a)); self.b.append(0); continue
            if isinstance(a, str): a = self.strid[a]
            self.b += struct.pack('<B' if t in 'Rb' else '<H' if t == 'h' else '<I', a)
        return self
    def label(self, n): self.labels[n] = len(self.b)
    def done(self):
        for at, start, name in self.fix: self.b[at] = (self.labels[name] - start) & 0xFF
        return bytes(self.b)

IDENT = ['global', 'factory0', 'send', 'factory1', 'guarded', 'bigFn', '__d', '__r', 'endpoint', 'Authorization', 'x-xbl-contract-version', 'catalog']
STRS = ['https://sisu.xboxlive.com/connect/', 'XBL3.0 x=', '2', 'profile.xboxlive.com', '/users/xuid({xuid})/profile/settings', '^a+b$', 'i',
        'https://catalog.gamepass.com/v2/products?market=US', 'Café ☃', 'A' * 300, 'a']
ALL = IDENT + STRS
SID = {s: i for i, s in enumerate(ALL)}

def functions():
    s = SID; fns = []                                              # (name, params, frame, env, flags, code, handlers)
    a = Asm(s).op('GetGlobalObject', 0).op('CreateEnvironment', 3).op('LoadConstUndefined', 2)
    a.op('TryGetById', 7, 0, 1, '__d').op('CreateClosure', 6, 3, 1).op('LoadConstZero', 5).op('NewArrayWithBuffer', 4, 1, 1, 0).op('Call4', 4, 7, 2, 6, 5, 4)
    a.op('TryGetById', 7, 0, 2, '__d').op('CreateClosure', 6, 3, 3).op('LoadConstUInt8', 5, 1).op('NewArray', 4, 0).op('Call4', 4, 7, 2, 6, 5, 4)
    a.op('TryGetById', 7, 0, 3, '__r').op('LoadConstZero', 5).op('Call2', 4, 7, 2, 5).op('LoadConstUndefined', 0).op('Ret', 0)
    fns.append(('global', 1, 16, 0, 0x02, a.done(), []))
    a = Asm(s).op('CreateEnvironment', 1).op('LoadConstUndefined', 0).op('LoadParam', 2, 2).op('LoadParam', 3, 7).op('LoadConstZero', 4).op('GetByVal', 3, 3, 4)
    a.op('Call2', 5, 2, 0, 3).op('StoreToEnvironment', 1, 0, 5).op('LoadParam', 6, 6).op('LoadConstString', 7, 'https://sisu.xboxlive.com/connect/')
    a.op('PutById', 6, 7, 1, 'endpoint').op('CreateClosure', 8, 1, 2).op('PutById', 6, 8, 2, 'send').op('LoadConstUndefined', 0).op('Ret', 0)
    fns.append(('factory0', 8, 20, 1, 0x06, a.done(), []))
    a = Asm(s).op('LoadParam', 1, 1).op('NewObjectWithBuffer', 2, 1, 1, 0, 0).op('LoadConstString', 3, 'XBL3.0 x=').op('Add', 4, 3, 1)
    a.op('PutNewOwnById', 2, 4, 'Authorization').op('LoadConstUndefined', 6).op('JStrictEqual', 'skip', 1, 6)
    a.op('LoadConstString', 7, 'https://catalog.gamepass.com/v2/products?market=US').op('PutById', 2, 7, 3, 'catalog')
    a.label('skip')
    a.op('LoadConstString', 7, 'profile.xboxlive.com').op('PutById', 2, 7, 4, 'endpoint').op('LoadConstString', 7, '/users/xuid({xuid})/profile/settings').op('PutById', 2, 7, 5, 'endpoint')
    a.op('NewArrayWithBuffer', 8, 4, 4, 5).op('PutById', 2, 8, 6, 'catalog').op('CreateRegExp', 9, '^a+b$', 'i', 0).op('PutById', 2, 9, 7, 'catalog').op('Ret', 2)
    fns.append(('send', 2, 20, 0, 0x06, a.done(), []))
    a = Asm(s).op('LoadConstUndefined', 0).op('Ret', 0)
    fns.append(('factory1', 8, 12, 0, 0x06, a.done(), []))
    a = Asm(s).op('LoadConstUndefined', 0).op('Throw', 0).op('Catch', 1).op('Ret', 1)
    fns.append(('guarded', 1, 4, 0, 0x0E, a.done(), [(0, 4, 4)]))             # try [0,4) -> handler at 4
    a = Asm(s).op('LoadConstUndefined', 0).op('Ret', 0)
    fns.append(('bigFn', 1, 4, 0, 0x22, a.done(), []))                         # large (overflowed) header
    return fns

def pad4(b): b += b'\0' * (-len(b) % 4)

def build():
    fns = functions(); out = bytearray(128)
    kinds = struct.pack('<II', (len(IDENT)) | 0x80000000, len(STRS))
    idhash = b''.join(struct.pack('<I', 0x1000 + i) for i in range(len(IDENT)))
    storage = bytearray(); small = bytearray(); overflow = bytearray(); novf = 0
    for t in ALL:
        u16 = any(ord(c) > 255 for c in t); data = t.encode('utf-16-le') if u16 else t.encode('latin-1'); n = len(t)
        off = len(storage); storage += data
        if n < 255: small += struct.pack('<I', (1 if u16 else 0) | (off << 1) | (n << 24))
        else: small += struct.pack('<I', (1 if u16 else 0) | (novf << 1) | (255 << 24)); overflow += struct.pack('<II', off, n); novf += 1
    arr = bytes([0x71]) + struct.pack('<i', 1) + bytes([0x51]) + struct.pack('<H', SID['a']) + bytes([0x11, 0x01, 0x31]) + struct.pack('<d', 1.5)
    keys = bytes([0x51]) + struct.pack('<H', SID['x-xbl-contract-version']); vals = bytes([0x51]) + struct.pack('<H', SID['2'])
    rxs = b'RXBC\x01\x02\x03\x04'; rxt = struct.pack('<II', 0, len(rxs))
    segs = [('fh', None), ('kinds', kinds), ('idh', idhash), ('small', bytes(small)), ('ovf', bytes(overflow)), ('stor', bytes(storage)), ('arr', arr), ('key', keys), ('val', vals),
            ('bigt', b''), ('bigs', b''), ('rxt', rxt), ('rxs', rxs), ('cjs', b''), ('fsrc', b'')]
    return fns, segs, len(IDENT), novf, len(storage), len(arr), len(keys), len(vals), len(rxs)

def assemble():
    fns, segs, nident, novf, nstor, narr, nkey, nval, nrxs = build(); out = bytearray(128); at = {}
    for name, data in segs:
        pad4(out); at[name] = len(out)
        out += b'\0' * (16 * len(fns)) if name == 'fh' else data
    bodies = []
    for f in fns: bodies.append(len(out)); out += f[5]
    pad4(out); heads = []
    for i, (name, params, frame, env, flags, code, handlers) in enumerate(fns):
        info = len(out)
        if flags & 0x20:                                           # overflowed: the large header sits at `lh`, the small header points at it
            pad4(out); lh = len(out)
            out += struct.pack('<IIIIIIIBBB', bodies[i], params, len(code), SID[name], lh, frame, env, 0, 0, flags & ~0x20)
            heads.append(struct.pack('<IIIBBBB', (lh & 0xFFFF), 0, (lh >> 16), 0, 0, 0, flags)); continue
        if handlers:
            pad4(out); info = len(out); out += struct.pack('<I', len(handlers))
            for h in handlers: out += struct.pack('<III', *h)
        pad4(out)
        heads.append(struct.pack('<III', bodies[i] | (params << 25), len(code) | (SID[name] << 15), info | (frame << 25)) + bytes([env, 0, 0, flags]))
    pad4(out); dbg = len(out); out += b'\0' * 28
    for i, h in enumerate(heads): out[at['fh'] + 16 * i: at['fh'] + 16 * i + 16] = h
    total = len(out) + 20
    hdr = struct.pack('<Q', 0x1F1903C103BC1FC6) + struct.pack('<I', 96) + hashlib.sha1(b'hermes-fixture').digest()
    hdr += struct.pack('<19I', total, 0, len(fns), 2, nident, len(ALL), novf, nstor, 0, 0, 1, nrxs, narr, nkey, nval, 0, 0, 0, dbg) + bytes([0]) + b'\0' * 19
    assert len(hdr) == 128; out[0:128] = hdr
    return bytes(out) + hashlib.sha1(bytes(out)).digest()

if __name__ == '__main__':
    if len(sys.argv) != 2: sys.exit('usage: make_fixture.py OUT.hbc')
    data = assemble(); open(sys.argv[1], 'wb').write(data); print('wrote %s (%d bytes)' % (sys.argv[1], len(data)))
