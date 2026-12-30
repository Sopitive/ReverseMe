"""Synthetic PE32+ writer for tests/winapp.sh (headers, exports, imports, VERSIONINFO, optional CLI metadata). Stdlib only."""
import struct

SA, FA = 0x1000, 0x200


def _al(n, a):
    return (n + a - 1) // a * a


def _u16(s):
    return (s + '\0').encode('utf-16-le')


def _node(key, value=b'', children=b'', vlen=None, wtype=0):
    kb = _u16(key)
    body = bytearray(struct.pack('<HHH', 0, len(value) if vlen is None else vlen, wtype) + kb)
    body += b'\0' * (-len(body) % 4)
    body += value
    body += b'\0' * (-len(body) % 4)
    body += children
    body[0:2] = struct.pack('<H', len(body))
    return bytes(body)


def version_blob(v):
    fixed = struct.pack('<IIIIIIIIIIIII', 0xFEEF04BD, 0x10000, v['maj'] << 16 | v['min'], v['bld'] << 16 | v['rev'], v['maj'] << 16 | v['min'], v['bld'] << 16 | v['rev'],
                        0x3F, 0, 0x40004, 1, 0, 0, 0)
    strs = b''
    for k in ('CompanyName', 'FileDescription', 'FileVersion', 'InternalName', 'OriginalFilename', 'ProductName', 'ProductVersion'):
        if k in v:
            strs += _node(k, _u16(v[k]), vlen=len(v[k]) + 1, wtype=1)
    table = _node('040904B0', children=strs, wtype=1)
    return _node('VS_VERSION_INFO', fixed, _node('StringFileInfo', children=table, wtype=1))


def _dir(entries, off):                # resource directory with id entries -> list of (id, target_offset, is_subdir)
    d = struct.pack('<IIHHHH', 0, 0, 0, 0, 0, len(entries))
    for i, t, sub in entries:
        d += struct.pack('<II', i, t | (0x80000000 if sub else 0))
    return d


def build(kind='dll', exports=(), imports=None, version=None, subsystem=3, clr=None, ts=0x5F000000, machine=0x8664):
    """kind: dll|exe|sys. exports: names. imports: {dll: [fn]}. version: dict. clr: metadata bytes (CLI header added)."""
    imports = imports or {}
    # .text
    text = b'\xC3' + b'\0' * 15
    clr_off = None
    if clr is not None:
        clr_off = len(text)
        text += struct.pack('<IHHIIIIIIQQQQQ', 72, 2, 5, 0x1000 + clr_off + 72, len(clr), 1, 0, 0, 0, 0, 0, 0, 0, 0)
        text = text.ljust(clr_off + 72, b'\0') + clr
    text_rva = 0x1000
    rdata_rva = text_rva + _al(len(text), SA)
    # .rdata: exports, imports
    r = bytearray(); dirs = {}
    if exports:
        dirs['exp'] = (rdata_rva + len(r), 0)
        n = len(exports); base = rdata_rva + len(r)
        off_funcs, off_names, off_ords, off_str = 40, 40 + 4 * n, 40 + 8 * n, 40 + 10 * n
        strs = b''; name_rvas = []
        modname = b'fixture.dll\0'; strs += modname
        for e in sorted(exports):
            name_rvas.append(base + off_str + len(strs)); strs += e.encode() + b'\0'
        hdr = struct.pack('<IIHHIIIIIII', 0, ts, 0, 0, base + off_str, 1, n, n, base + off_funcs, base + off_names, base + off_ords)
        r += hdr + b''.join(struct.pack('<I', text_rva) for _ in exports) + b''.join(struct.pack('<I', x) for x in name_rvas)
        r += b''.join(struct.pack('<H', i) for i in range(n)) + strs
        dirs['exp'] = (base, len(r))
    r += b'\0' * (-len(r) % 8)
    if imports:
        ibase = rdata_rva + len(r); descs = len(imports) + 1
        blob = bytearray(20 * descs); cur = ibase + len(blob); thunks = []
        pieces = bytearray()
        for i, (dll, fns) in enumerate(imports.items()):
            ilt_rva = cur + len(pieces); ilt = bytearray(8 * (len(fns) + 1)); pieces += ilt
            hn_rva = cur + len(pieces); hn = b''; offs = []
            for f in fns:
                offs.append(hn_rva + len(hn)); hn += struct.pack('<H', 0) + f.encode() + b'\0'
                if len(hn) % 2: hn += b'\0'
            pieces += hn
            for k, o in enumerate(offs): struct.pack_into('<Q', pieces, ilt_rva - cur + 8 * k, o)
            dn_rva = cur + len(pieces); pieces += dll.encode() + b'\0'
            struct.pack_into('<IIIII', blob, 20 * i, ilt_rva, 0, 0, dn_rva, ilt_rva)
        r += blob + pieces; dirs['imp'] = (ibase, 20 * descs)
    rdata = bytes(r)
    rsrc_rva = rdata_rva + _al(max(len(rdata), 1), SA)
    rsrc = b''
    if version:
        vb = version_blob(version)
        d1 = _dir([(16, 24, True)], 0); d2 = _dir([(1, 24 + 24, True)], 0); d3 = _dir([(0x409, 24 + 24 + 24, False)], 0)
        rsrc = d1 + d2 + d3 + struct.pack('<IIII', rsrc_rva + 24 * 3 + 16, len(vb), 1252, 0) + vb
    secs = [(b'.text', text_rva, text, 0x60000020)]
    if rdata: secs.append((b'.rdata', rdata_rva, rdata, 0x40000040))
    if rsrc: secs.append((b'.rsrc', rsrc_rva, rsrc, 0x40000040))
    hdr_size = 0x200; raw = hdr_size; shs = b''; body = b''
    for name, rva, data, ch in secs:
        rs = _al(len(data), FA)
        shs += struct.pack('<8sIIIIIIHHI', name, len(data), rva, rs, raw, 0, 0, 0, 0, ch); body += data.ljust(rs, b'\0'); raw += rs
    last = secs[-1]; image_size = last[1] + _al(len(last[2]), SA)
    dd = [(0, 0)] * 16
    if 'exp' in dirs: dd[0] = dirs['exp']
    if 'imp' in dirs: dd[1] = dirs['imp']
    if rsrc: dd[2] = (rsrc_rva, len(rsrc))
    if clr_off is not None: dd[14] = (text_rva + clr_off, 72)
    chars = {'dll': 0x2022, 'exe': 0x0022, 'sys': 0x0022}[kind]
    if kind == 'sys': subsystem = 1
    opt = struct.pack('<HBBIIIIIQIIHHHHHHIIIIHHQQQQII', 0x20b, 14, 0, len(text), 0, 0, text_rva, text_rva, 0x180000000, SA, FA, 10, 0, 0, 0, 10, 0, 0, image_size, hdr_size, 0, subsystem,
                      0x8160 if kind != 'sys' else 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    opt = opt[:108] + struct.pack('<II', 0, 16) if len(opt) < 112 else opt
    opt += b''.join(struct.pack('<II', a, b) for a, b in dd)
    pe = b'PE\0\0' + struct.pack('<HHIIIHH', machine, len(secs), ts, 0, 0, len(opt), chars) + opt + shs
    dos = b'MZ' + b'\0' * 58 + struct.pack('<I', 0x80)
    return (dos.ljust(0x80, b'\0') + pe).ljust(hdr_size, b'\0') + body
