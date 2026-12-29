#!/usr/bin/env python3
"""tests/mkdump.py -- write a small, valid x64 Windows minidump for `reverseme crash` tests.

  mkdump.py OUT.dmp --module PATH[,BASE[,WINPATH]] [--ts HEX --soi HEX] [--cv PDBGUIDFILE.exe]
            --rip MOD+0xRVA --ret MOD+0xRVA [--ret ...] [--code C0000005] [--fault 0x0]

One thread (tid 0x1234) faulting at --rip. Its stack: [rsp] = the first --ret, every following qword
the next --ret, then zeros -- so a leaf frame at --rip unwinds through the given return addresses
(frames with a prolog need slots of their own; tests pick leaf-style rips or pad with --ret 0).

The module record takes TimeDateStamp/SizeOfImage from PATH's PE header unless --ts/--soi override
(a dump of a build that is no longer on disk). --cv copies PATH's RSDS record into the module's
CvRecord (what a Windows-written dump has; Wine leaves it empty). WINPATH is the path recorded in
the dump (default Z:<PATH>, the way Wine records Linux paths)."""
import struct, sys

def pe_facts(path):
    with open(path, 'rb') as f: b = f.read()
    e = struct.unpack_from('<I', b, 0x3C)[0]
    ts = struct.unpack_from('<I', b, e + 8)[0]
    soi = struct.unpack_from('<I', b, e + 24 + 56)[0]
    base = struct.unpack_from('<Q', b, e + 24 + 24)[0]
    # RSDS (file layout): debug dir RVA -> file offset through the section table
    ns = struct.unpack_from('<H', b, e + 6)[0]; osz = struct.unpack_from('<H', b, e + 20)[0]
    secs = [struct.unpack_from('<IIII', b, e + 24 + osz + i * 40 + 8) for i in range(ns)]  # vs, va, rs, rp
    def off(rva):
        for vs, va, rs, rp in secs:
            if va <= rva < va + max(vs, rs): return rp + rva - va
        return None
    drva, dsz = struct.unpack_from('<II', b, e + 24 + 112 + 6 * 8)
    cv = b''
    if drva:
        o = off(drva)
        for i in range(dsz // 28):
            typ, size, rva, ptr = struct.unpack_from('<IIII', b, o + i * 28 + 12)
            if typ == 2: cv = b[ptr:ptr + size]; break
    return ts, soi, base, cv

def main(a):
    out = a[0]; mods = []; rip = None; rets = []; code = 0xC0000005; fault = 0; ts = soi = None; cvmods = set()
    i = 1
    while i < len(a):
        k = a[i]; v = a[i + 1] if i + 1 < len(a) else None
        if k == '--module': mods.append(v.split(',')); i += 2
        elif k == '--ts': ts = int(v, 16); i += 2
        elif k == '--soi': soi = int(v, 16); i += 2
        elif k == '--cv': cvmods.add(v); i += 2
        elif k == '--rip': rip = v; i += 2
        elif k == '--ret': rets.append(v); i += 2
        elif k == '--code': code = int(v, 16); i += 2
        elif k == '--fault': fault = int(v, 16); i += 2
        else: sys.exit('unknown ' + k)
    M = []
    for m in mods:
        path = m[0]; t, s, b0, cv = pe_facts(path)
        base = int(m[1], 16) if len(m) > 1 and m[1] else b0
        win = m[2] if len(m) > 2 else 'Z:' + path.replace('/', '\\')
        name = win.replace('\\', '/').split('/')[-1]
        M.append(dict(path=path, base=base, ts=ts if ts is not None else t, soi=soi if soi is not None else s,
                      win=win, name=name, cv=cv if path in cvmods else b''))
    def va(expr):
        if expr in ('0', '0x0'): return 0
        n, r = expr.split('+'); r = int(r, 16)
        for m in M:
            if m['name'].lower() == n.lower(): return m['base'] + r
        sys.exit('no module ' + n)

    STACK = 0x7FFE0000; RSP = STACK + 0x100
    stack = bytearray(0x1000)
    for j, r in enumerate(rets): struct.pack_into('<Q', stack, 0x100 + j * 8, va(r))

    blob = bytearray(); streams = []
    def put(data):
        nonlocal blob
        while len(blob) % 8: blob.append(0)
        o = 32 + 12 * 5 + len(blob); blob += data; return o
    def mdstr(s):
        u = s.encode('utf-16le'); return put(struct.pack('<I', len(u)) + u + b'\0\0')

    ctx = bytearray(0x4D0)
    struct.pack_into('<I', ctx, 0x30, 0x10001F)                            # ContextFlags (CONTEXT_FULL|AMD64)
    struct.pack_into('<HHHHHHI', ctx, 0x38, 0x33, 0x2B, 0x2B, 0x53, 0x2B, 0x2B, 0x10246)
    regs = [0] * 16; regs[4] = RSP                                         # RAX RCX RDX RBX RSP RBP RSI RDI R8..R15
    for j, r in enumerate(regs): struct.pack_into('<Q', ctx, 0x78 + j * 8, r)
    struct.pack_into('<Q', ctx, 0xF8, va(rip))
    ctx_rva = put(bytes(ctx))
    stack_rva = put(bytes(stack))

    names = [mdstr(m['win']) for m in M]
    cvs = [(len(m['cv']), put(m['cv']) if m['cv'] else 0) for m in M]
    ml = struct.pack('<I', len(M))
    for m, n, (cs, cr) in zip(M, names, cvs):
        rec = bytearray(108)
        struct.pack_into('<QIIII', rec, 0, m['base'], m['soi'], 0, m['ts'], n)
        struct.pack_into('<II', rec, 76, cs, cr)
        ml += bytes(rec)
    streams.append((4, ml))
    th = struct.pack('<I', 1) + struct.pack('<IIIIQQIIII', 0x1234, 0, 0, 0, 0x7FFDF000, STACK, len(stack), stack_rva, len(ctx), ctx_rva)
    streams.append((3, th))
    streams.append((5, struct.pack('<IQII', 1, STACK, len(stack), stack_rva)))
    ex = bytearray(168)
    struct.pack_into('<IIIIQQII', ex, 0, 0x1234, 0, code, 0, 0, va(rip), 2, 0)
    struct.pack_into('<QQ', ex, 40, 0, fault)
    struct.pack_into('<II', ex, 160, len(ctx), ctx_rva)
    streams.append((6, bytes(ex)))
    si = bytearray(56); struct.pack_into('<HHHBBIII', si, 0, 9, 6, 0, 8, 1, 10, 0, 19045)
    streams.append((7, bytes(si)))

    dirs = b''
    for t, d in streams:
        o = put(d); dirs += struct.pack('<III', t, len(d), o)
    hdr = struct.pack('<IIIIIIQ', 0x504D444D, 0xA793, len(streams), 32, 0, 0x6B18A5D6, 0)
    with open(out, 'wb') as f: f.write(hdr + dirs + bytes(blob))

main(sys.argv[1:])
