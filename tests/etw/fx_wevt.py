"""Writer for the binary provider manifest (the WEVT_TEMPLATE resource, CRIM/WEVT layout) and for MESSAGETABLE resources, used by
tests/etw.sh to build a fixture with known answers. Stdlib only. Everything in the fixture is invented (Contoso-Fixture-Provider)."""
import struct, uuid


class Asm:
    """A byte buffer with labels; 32-bit label references are patched when the layout is final."""
    def __init__(self):
        self.b = bytearray(); self.lab = {}; self.fix = []

    def here(self): return len(self.b)
    def label(self, n): self.lab[n] = len(self.b)
    def u8(self, v): self.b += struct.pack('<B', v)
    def u16(self, v): self.b += struct.pack('<H', v)
    def u32(self, v): self.b += struct.pack('<I', v)
    def u64(self, v): self.b += struct.pack('<Q', v)
    def raw(self, d): self.b += d
    def ref(self, name):                       # a 32-bit offset to a label (0 for None)
        self.fix.append((len(self.b), name)); self.b += b'\0\0\0\0'
    def patch(self, at, v): struct.pack_into('<I', self.b, at, v)
    def finish(self):
        for at, name in self.fix:
            self.patch(at, 0 if name is None else self.lab[name])
        return bytes(self.b)


def mstr(a, label, text):
    a.label(label); data = text.encode('utf-16-le') + b'\0\0'; a.u32(4 + len(data)); a.raw(data)


def guid_bytes(g): return uuid.UUID(g).bytes_le


def build(P):
    """P: dict(guid, name, msgid, channels[(name,value,flags,msgid)], levels[(value,msgid,name)], opcodes[(opcode,task,msgid,name)],
    tasks[(value,msgid,name)], keywords[(mask,msgid,name)], maps[(name,[(value,msgid)])], templates[(key, guid, [(name,in,out,flags,count,length,map)])],
    events[dict(id,version,channel,level,opcode,task,keywords,msgid,template,opcode_ref,level_ref,task_ref,keyword_ref,channel_ref)])."""
    a = Asm()
    a.raw(b'CRIM'); a.u32(0); a.u16(5); a.u16(1); a.u32(1); a.raw(guid_bytes(P['guid'])); a.ref('prov')
    a.label('prov'); a.raw(b'WEVT'); a.u32(0); a.u32(P['msgid'])
    elems = [('CHAN', 5), ('MAPS', 6), ('TTBL', 7), ('PRVA', 13), ('OPCO', 2), ('LEVL', 0), ('TASK', 1), ('KEYW', 3), ('EVNT', 4)]
    a.u32(len(elems))
    for sig, ty in elems: a.u32(ty); a.ref('E_' + sig)
    # CHAN
    a.label('E_CHAN'); a.raw(b'CHAN'); a.u32(12 + 16 * len(P['channels'])); a.u32(len(P['channels']))
    for i, (n, v, fl, mid) in enumerate(P['channels']): a.label('chan%d' % i); a.u32(fl); a.ref('chan%d_n' % i); a.u32(v); a.u32(mid)
    # MAPS
    a.label('E_MAPS'); a.raw(b'MAPS'); a.u32(0); a.u32(len(P['maps']))
    for i in range(len(P['maps'])): a.ref('map%d' % i)
    for i, (n, ents) in enumerate(P['maps']):
        a.label('map%d' % i); a.raw(b'VMAP'); a.u32(20 + 8 * len(ents) + 0); a.ref('map%d_n' % i); a.u32(0); a.u32(len(ents))
        for v, mid in ents: a.u32(v); a.u32(mid)
    # TTBL
    a.label('E_TTBL'); a.raw(b'TTBL'); a.u32(0); a.u32(len(P['templates']))
    for key, g, fields in P['templates']:
        a.label('tmpl_' + key); start = a.here(); a.raw(b'TEMP'); sz_at = a.here(); a.u32(0); a.u32(len(fields)); a.u32(len(fields)); items_at = a.here(); a.u32(0); a.u32(1)
        a.raw(guid_bytes(g)); a.raw(b'\x0f\x01\x01\x00')                  # the binary-XML body is not interpreted by the reader
        a.patch(items_at, a.here())
        for j, (n, it, ot, fl, cnt, ln, mp) in enumerate(fields):
            a.u32(fl); a.u8(it); a.u8(ot); a.u16(0)
            if mp: a.ref('map_' + mp)
            else: a.u32(0)
            a.u16(cnt); a.u16(ln); a.ref('tmpl_%s_f%d' % (key, j))
        for j, f in enumerate(fields): mstr(a, 'tmpl_%s_f%d' % (key, j), f[0])
        a.patch(sz_at, a.here() - start)
    # PRVA: count, then {message id, name offset}
    a.label('E_PRVA'); a.raw(b'PRVA'); a.u32(0); a.u32(1); a.u32(P['msgid']); a.ref('prov_name'); a.label('prov_name'); a.raw(P['name'].encode('utf-16-le') + b'\0\0'); a.raw(b'\0\0')
    # OPCO / LEVL / TASK / KEYW
    a.label('E_OPCO'); a.raw(b'OPCO'); a.u32(12 + 12 * len(P['opcodes'])); a.u32(len(P['opcodes']))
    for i, (op, tk, mid, n) in enumerate(P['opcodes']): a.label('opco%d' % i); a.u32(op << 16 | tk); a.u32(mid); a.ref('opco%d_n' % i)
    a.label('E_LEVL'); a.raw(b'LEVL'); a.u32(12 + 12 * len(P['levels'])); a.u32(len(P['levels']))
    for i, (v, mid, n) in enumerate(P['levels']): a.label('levl%d' % i); a.u32(v); a.u32(mid); a.ref('levl%d_n' % i)
    a.label('E_TASK'); a.raw(b'TASK'); a.u32(12 + 28 * len(P['tasks'])); a.u32(len(P['tasks']))
    for i, (v, mid, n) in enumerate(P['tasks']): a.label('task%d' % i); a.u32(v); a.u32(mid); a.raw(guid_bytes('00000000-0000-0000-0000-000000000000')); a.ref('task%d_n' % i)
    a.label('E_KEYW'); a.raw(b'KEYW'); a.u32(12 + 16 * len(P['keywords'])); a.u32(len(P['keywords']))
    for i, (m, mid, n) in enumerate(P['keywords']): a.label('keyw%d' % i); a.u64(m); a.u32(mid); a.ref('keyw%d_n' % i)
    # EVNT
    a.label('E_EVNT'); a.raw(b'EVNT'); a.u32(16 + 48 * len(P['events'])); a.u32(len(P['events'])); a.u32(0)
    for e in P['events']:
        a.u16(e['id']); a.u8(e['version']); a.u8(e['channel']); a.u8(e['level']); a.u8(e['opcode']); a.u16(e['task']); a.u64(e['keywords']); a.u32(e['msgid'])
        for k in ('template', 'opcode_ref', 'level_ref', 'task_ref', 'keyword_ref'):
            v = e.get(k); a.ref(v) if v else a.u32(0)
        a.u32(0); a.ref(e['channel_ref']) if e.get('channel_ref') else a.u32(0)
    # names (referenced above)
    for i, c in enumerate(P['channels']): mstr(a, 'chan%d_n' % i, c[0])
    for i, m in enumerate(P['maps']): mstr(a, 'map%d_n' % i, m[0])
    for i, o in enumerate(P['opcodes']): mstr(a, 'opco%d_n' % i, o[3])
    for i, o in enumerate(P['levels']): mstr(a, 'levl%d_n' % i, o[2])
    for i, o in enumerate(P['tasks']): mstr(a, 'task%d_n' % i, o[2])
    for i, o in enumerate(P['keywords']): mstr(a, 'keyw%d_n' % i, o[2])
    a.label('end')
    for i, (n, ents) in enumerate(P['maps']): a.lab['map_' + n] = a.lab['map%d' % i]       # templates refer to a map by name
    # sizes: CRIM, WEVT and the element lists
    out = bytearray(a.finish())
    struct.pack_into('<I', out, 4, len(out))
    wevt = a.lab['prov']; struct.pack_into('<I', out, wevt + 4, len(out) - wevt)
    for sig in ('MAPS', 'TTBL', 'PRVA'):
        at = a.lab['E_' + sig]; nxt = min(v for k, v in a.lab.items() if v > at and (k.startswith('E_') or k == 'end')); struct.pack_into('<I', out, at + 4, nxt - at)
    return bytes(out)


def messagetable(msgs):
    """msgs: {id: text}. One block per run of consecutive ids, UTF-16 entries (MESSAGE_RESOURCE_DATA)."""
    ids = sorted(msgs); blocks = []
    for i in ids:
        if blocks and blocks[-1][1] + 1 == i: blocks[-1][1] = i
        else: blocks.append([i, i])
    head = struct.pack('<I', len(blocks)); off = 4 + 12 * len(blocks); body = b''; table = b''
    for lo, hi in blocks:
        table += struct.pack('<III', lo, hi, off + len(body))
        for i in range(lo, hi + 1):
            t = (msgs[i] + '\r\n').encode('utf-16-le') + b'\0\0'; t += b'\0' * (-len(t) % 4)
            body += struct.pack('<HH', 4 + len(t), 1) + t
    return head + table + body
