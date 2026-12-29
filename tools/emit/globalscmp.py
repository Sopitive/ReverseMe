"""Compare a compiled globals.c with the image: the bytes of every data object (docs/EMIT.md).
usage: tools/.uvenv/bin/python -I tools/emit/globalscmp.py <pe> <emit dir> <globals .o/.obj>...
Prints, per object file, float/double objects and all objects whose bytes equal the image's."""
import sys, re, struct, pefile
pe = pefile.PE(sys.argv[1], fast_load=True); base = pe.OPTIONAL_HEADER.ImageBase
img = pe.get_memory_mapped_image()
rawend = {}
for s in pe.sections: rawend[s.VirtualAddress] = (s.VirtualAddress, s.VirtualAddress + s.SizeOfRawData)
objs = {}   # name -> (rva, size, type)
for l in open(sys.argv[2] + '/externs.h'):
    m = re.match(r'extern (\w+) (\w+)(\[\d+\])?;  /\* 0x([0-9A-F]+) (\S+) (\d+) \*/', l)
    if m:
        es = {'_BYTE': 1, '_WORD': 2, '_DWORD': 4, 'float': 4, '_QWORD': 8, 'double': 8, '_OWORD': 16}.get(m.group(1), 1)
        n = int(m.group(3)[1:-1]) if m.group(3) else 1
        rva = int(m.group(4), 16) - base
        size = es * n
        objs[m.group(2)] = (rva, size, m.group(1))
def coff_syms(path):
    d = open(path, 'rb').read()
    _, nsec, _, symoff, nsym, opt, _ = struct.unpack_from('<HHIIIHH', d, 0)
    strtab = symoff + nsym * 18
    secs = []
    for i in range(nsec):
        _, _, _, size, raw, _, _, _, _, ch = struct.unpack_from('<8sIIIIIIHHI', d, 20 + opt + i * 40)
        secs.append((raw, size, ch))
    out = {}; i = 0
    while i < nsym:
        o = symoff + i * 18
        nm = d[o:o+8]
        name = d[strtab + struct.unpack_from('<I', nm, 4)[0]:].split(b'\0')[0] if nm[:4] == b'\0\0\0\0' else nm.rstrip(b'\0')
        val, sec, _, cls, naux = struct.unpack_from('<IhHBB', d, o + 8)
        if sec > 0 and cls == 2:
            raw, size, ch = secs[sec - 1]
            bss = ch & 0x80
            out[name.decode()] = (None if bss else d[raw:raw + size], val)
        i += 1 + naux
    return out
for path in sys.argv[3:]:
    syms = coff_syms(path)
    fl = ok_fl = 0; allo = ok_all = 0; bad = []; badother = {}
    for name, (rva, size, t) in objs.items():
        if name not in syms: continue
        data, off = syms[name]
        want = bytes(img[rva:rva + size])
        fe = max((e for (st, e) in rawend.values() if st <= rva), default=0)   # past the file bytes: zero-initialised
        if rva + size > fe: want = bytes(img[rva:max(rva, fe)]) + bytes(rva + size - max(rva, fe))
        got = bytes(size) if data is None else data[off:off + size]
        same = got == want
        allo += 1; ok_all += same
        if t in ('float', 'double'):
            fl += 1; ok_fl += same
            if not same: bad.append(name)
        elif not same: badother.setdefault(t, []).append(name)
    print('%s: float/double objects %d, bytes equal %d; all objects %d, equal %d; bad: %s' % (path.split('/')[-1], fl, ok_fl, allo, ok_all, bad[:5]))
    print('  other mismatches by type:', {k: (len(v), v[:3]) for k, v in badother.items()})
