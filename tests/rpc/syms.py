#!/usr/bin/env python3
"""tests/rpc/syms.py FILE.dll NAME... -- print "NAME 0xRVA" for symbols of the COFF symbol table of an unstripped MinGW DLL (stdlib only)."""
import struct
import sys

f = open(sys.argv[1], 'rb').read()
pe = struct.unpack_from('<I', f, 0x3c)[0]
nsec, = struct.unpack_from('<H', f, pe + 6)
symptr, nsym = struct.unpack_from('<II', f, pe + 12)
osz, = struct.unpack_from('<H', f, pe + 20)
secs = [struct.unpack_from('<I', f, pe + 24 + osz + 40 * i + 12)[0] for i in range(nsec)]
strtab = symptr + 18 * nsym
want = set(sys.argv[2:])
i = 0
while i < nsym:
    o = symptr + 18 * i
    raw = f[o:o + 8]
    if raw[:4] == b'\0\0\0\0':
        off, = struct.unpack('<I', raw[4:]); e = f.index(b'\0', strtab + off); name = f[strtab + off:e].decode()
    else:
        name = raw.rstrip(b'\0').decode()
    val, sn, ty, sc, aux = struct.unpack_from('<IhHBB', f, o + 8)
    if name.lstrip('_') in want or name in want:
        if sn > 0: print(name.lstrip('_') if name.lstrip('_') in want else name, hex(secs[sn - 1] + val))
    i += 1 + aux
