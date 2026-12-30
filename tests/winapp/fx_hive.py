"""Synthetic Windows registry hive (regf) writer for tests/winapp.sh. Stdlib only.

tree = {"values": {name: (kind, value)}, "keys": {name: tree}}; kinds: sz expand multi dword qword bin.
One hbin; lf subkey lists; vk values with inline data, plain cells, and 'db' big data above 16344 bytes."""
import struct

KINDS = {'sz': 1, 'expand': 2, 'bin': 3, 'dword': 4, 'multi': 7, 'qword': 11}
NONE = 0xFFFFFFFF


def _enc(kind, v):
    if kind in ('sz', 'expand'):
        return (v + '\0').encode('utf-16-le')
    if kind == 'multi':
        return ''.join(s + '\0' for s in v).encode('utf-16-le') + b'\0\0'
    if kind == 'dword':
        return struct.pack('<I', v)
    if kind == 'qword':
        return struct.pack('<Q', v)
    return bytes(v)


class _Hive:
    def __init__(self):
        self.cells = bytearray()

    def alloc(self, payload):
        n = (len(payload) + 4 + 7) & ~7
        off = 0x20 + len(self.cells)
        self.cells += struct.pack('<i', -n) + payload + b'\0' * (n - 4 - len(payload))
        return off

    def set(self, off, payload):                     # rewrite the payload of an allocated cell in place
        pos = off - 0x20 + 4
        self.cells[pos:pos + len(payload)] = payload

    def value(self, name, kind, val):
        data = _enc(kind, val)
        nb = name.encode('ascii')
        if 0 < len(data) <= 4:
            dl, doff = len(data) | 0x80000000, struct.unpack('<I', data.ljust(4, b'\0'))[0]
        elif len(data) > 16344:
            segs = [self.alloc(data[i:i + 16344]) for i in range(0, len(data), 16344)]
            lst = self.alloc(b''.join(struct.pack('<I', s) for s in segs))
            dl, doff = len(data), self.alloc(b'db' + struct.pack('<HI', len(segs), lst))
        else:
            dl, doff = len(data), (self.alloc(data) if data else NONE)
        return self.alloc(b'vk' + struct.pack('<HIIIHH', len(nb), dl, doff, KINDS[kind], 1 if nb else 0, 0) + nb)

    def key(self, name, tree, parent, root=False):
        nb = name.encode('ascii')
        vals = [self.value(n, k, v) for n, (k, v) in tree.get('values', {}).items()]
        vlist = self.alloc(b''.join(struct.pack('<I', v) for v in vals)) if vals else NONE
        me = self.alloc(b'\0' * (0x4C + len(nb)))
        subs = sorted(((n, self.key(n, t, me)) for n, t in tree.get('keys', {}).items()), key=lambda s: s[0].lower())
        slist = self.alloc(b'lf' + struct.pack('<H', len(subs)) + b''.join(struct.pack('<II', o, 0) for _, o in subs)) if subs else NONE
        body = (b'nk' + struct.pack('<H', 0x20 | (0x0C if root else 0)) + struct.pack('<Q', 0x01D8000000000000) + struct.pack('<I', 0)
                + struct.pack('<IIIIIIII', parent, len(subs), 0, slist, NONE, len(vals), vlist, NONE)
                + struct.pack('<IIIIII', NONE, 0, 0, 0, 0, 0) + struct.pack('<HH', len(nb), 0) + nb)
        assert len(body) == 0x4C + len(nb), len(body)
        self.set(me, body)
        return me


def build(tree, root_name='ROOT'):
    h = _Hive()
    root = h.key(root_name, tree, NONE, root=True)
    area = bytes(h.cells)
    size = (0x20 + len(area) + 4095) & ~4095
    hbin = (b'hbin' + struct.pack('<II', 0, size) + b'\0' * 20 + area).ljust(size, b'\0')
    hdr = bytearray(4096)
    hdr[0:4] = b'regf'
    struct.pack_into('<IIQ', hdr, 4, 7, 7, 0x01D8000000000000)
    struct.pack_into('<IIII', hdr, 0x14, 1, 5, 0, 1)
    struct.pack_into('<III', hdr, 0x24, root, size, 1)
    return bytes(hdr) + hbin
