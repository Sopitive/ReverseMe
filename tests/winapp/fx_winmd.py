"""Synthetic WinRT metadata (.winmd) writer for tests/winapp.sh: Contoso.Auth with an interface (IID, contract, property, event,
generic return), a factory interface (ExclusiveTo), an activatable runtime class, an enum and a struct. Stdlib only."""
import struct
import fx_pe


class Heaps:
    def __init__(self):
        self.s = bytearray(b'\0'); self.b = bytearray(b'\0'); self.sm = {}

    def S(self, text):
        if not text: return 0
        if text not in self.sm:
            self.sm[text] = len(self.s); self.s += text.encode() + b'\0'
        return self.sm[text]

    def B(self, data):
        if not data: return 0
        off = len(self.b); n = len(data)
        self.b += (bytes([n]) if n < 0x80 else struct.pack('>H', 0x8000 | n)) + bytes(data); return off


def ser(text):
    t = text.encode(); return bytes([len(t)]) + t


def build_metadata():
    H = Heaps(); T = {i: [] for i in range(45)}
    def row(t, *vals): T[t].append(vals); return len(T[t])
    mscor, found = 1, 2
    row(32, 0, 255, 255, 255, 255, 0x200, 0, H.S('Contoso.Auth'), 0)
    row(0, 0, H.S('Contoso.Auth.winmd'), 1, 0, 0)
    row(35, 4, 0, 0, 0, 0, 0, H.S('mscorlib'), 0, 0)
    row(35, 255, 255, 255, 255, 0, 0, H.S('Windows.Foundation.FoundationContract'), 0, 0)
    def tr(scope, ns, name): return row(1, (scope << 2) | 2, H.S(name), H.S(ns))
    obj, enum, vt = tr(mscor, 'System', 'Object'), tr(mscor, 'System', 'Enum'), tr(mscor, 'System', 'ValueType')
    ty = tr(mscor, 'System', 'Type')
    M = 'Windows.Foundation.Metadata'
    guid_a, cv_a, ex_a, act_a, def_a, ver_a = [tr(found, M, n) for n in ('GuidAttribute', 'ContractVersionAttribute', 'ExclusiveToAttribute', 'ActivatableAttribute', 'DefaultAttribute', 'VersionAttribute')]
    ivec = tr(found, 'Windows.Foundation.Collections', 'IVector`1')
    coded_tr = lambda r: (r << 2) | 1
    def ctor(att, sig): return row(10, (att << 3) | 1, H.S('.ctor'), H.B(sig))
    TYPE = bytes([0x12, coded_tr(ty)])
    c_guid = ctor(guid_a, bytes([0x20, 11, 1, 9, 7, 7] + [5] * 8)); c_cv = ctor(cv_a, bytes([0x20, 2, 1]) + TYPE + b'\x09'); c_ex = ctor(ex_a, bytes([0x20, 1, 1]) + TYPE)
    c_act = ctor(act_a, bytes([0x20, 2, 1]) + TYPE + b'\x09'); c_def = ctor(def_a, bytes([0x20, 0, 1])); c_ver = ctor(ver_a, bytes([0x20, 1, 1, 9]))
    def guid_blob(g):
        a, b, c, d, e = g.split('-'); raw = bytes.fromhex(d + e)
        return struct.pack('<HIHH', 1, int(a, 16), int(b, 16), int(c, 16)) + raw + b'\0\0'
    def ca(parent_coded, ctor_row, blob): row(12, parent_coded, (ctor_row << 3) | 3, H.B(blob))
    def td(flags, ns, name, ext, f0, m0): return row(2, flags, H.S(name), H.S(ns), ext, f0, m0)
    CONTRACT = 'Windows.Foundation.UniversalApiContract'
    cvb = lambda v: b'\x01\x00' + ser(CONTRACT) + struct.pack('<I', v) + b'\0\0'
    def method(name, flags, sig, params): 
        p0 = len(T[8]) + 1
        for fl, seq, pn in params: row(8, fl, seq, H.S(pn))
        return row(6, 0, 0, flags, H.S(name), H.B(sig), p0 if params else p0)
    td(0, '', '<Module>', 0, 1, 1)
    # IContosoToken (TypeDef 2)
    t_tok = td(0x40A1, 'Contoso.Auth', 'IContosoToken', 0, 1, 1)
    m0 = len(T[6]) + 1
    m_get = method('get_Scope', 0xDC6, bytes([0x20, 0, 0x0E]), [])
    method('GetToken', 0x5C6, bytes([0x20, 2, 8, 0x0E, 0x10, 8]), [(1, 1, 'resource'), (2, 2, 'status')])
    method('GetScopes', 0x5C6, bytes([0x20, 0, 0x15, 0x12, coded_tr(ivec), 1, 0x0E]), [])
    m_add = method('add_Changed', 0xDC6, bytes([0x20, 1, 1, 0x12, coded_tr(obj)]), [(1, 1, 'handler')])
    m_rem = method('remove_Changed', 0xDC6, bytes([0x20, 1, 1, 8]), [(1, 1, 'token')])
    row(21, t_tok, 1); row(23, 0, H.S('Scope'), H.B(bytes([0x28, 0, 0x0E]))); row(24, 2, m_get, (1 << 1) | 1)
    row(18, t_tok, 1); row(20, 0, H.S('Changed'), coded_tr(obj)); row(24, 8, m_add, (1 << 1) | 0); row(24, 0x10, m_rem, (1 << 1) | 0)
    ca((t_tok << 5) | 3, c_guid, guid_blob('11112222-3333-4444-5555-666677778888')); ca((t_tok << 5) | 3, c_cv, cvb(65536))
    # IContosoTokenFactory (3)
    t_fac = td(0x40A1, 'Contoso.Auth', 'IContosoTokenFactory', 0, 1, len(T[6]) + 1)
    method('CreateWithScope', 0x5C6, bytes([0x20, 1, 0x12, t_tok << 2, 0x0E]), [(1, 1, 'scope')])
    ca((t_fac << 5) | 3, c_guid, guid_blob('aaaabbbb-cccc-dddd-eeee-ffff00001111')); ca((t_fac << 5) | 3, c_cv, cvb(65536))
    ca((t_fac << 5) | 3, c_ex, b'\x01\x00' + ser('Contoso.Auth.ContosoToken') + b'\0\0')
    # ContosoToken (4): runtime class
    t_cls = td(0x104101, 'Contoso.Auth', 'ContosoToken', coded_tr(obj), 1, len(T[6]) + 1)
    method('.ctor', 0x1886, bytes([0x20, 1, 1, 0x0E]), [(1, 1, 'scope')])
    row(9, t_cls, t_tok << 2)
    ca((1 << 5) | 5, c_def, b'\x01\x00\0\0')
    ca((t_cls << 5) | 3, c_act, b'\x01\x00' + ser('Contoso.Auth.IContosoTokenFactory') + struct.pack('<I', 65536) + b'\0\0')
    ca((t_cls << 5) | 3, c_cv, cvb(65536)); ca((t_cls << 5) | 3, c_ver, b'\x01\x00' + struct.pack('<I', 65536) + b'\0\0')
    # ContosoStatus (5): enum
    f0 = len(T[4]) + 1
    t_enum = td(0x4101, 'Contoso.Auth', 'ContosoStatus', coded_tr(enum), f0, len(T[6]) + 1)
    row(4, 0x606, H.S('value__'), H.B(bytes([6, 8])))
    for i, n in enumerate(('Ok', 'Failed')):
        fr = row(4, 0x8056, H.S(n), H.B(bytes([6, 0x11, t_enum << 2]))); row(11, 8, (fr << 2) | 0, H.B(struct.pack('<i', i)))
    ca((t_enum << 5) | 3, c_cv, cvb(65536))
    # ContosoPoint (6): struct
    t_st = td(0x4109, 'Contoso.Auth', 'ContosoPoint', coded_tr(vt), len(T[4]) + 1, len(T[6]) + 1)
    row(4, 6, H.S('X'), H.B(bytes([6, 8]))); row(4, 6, H.S('Y'), H.B(bytes([6, 8])))
    t_nest = td(0x100002, '', 'Detail', coded_tr(obj), len(T[4]) + 1, len(T[6]) + 1)     # nested public class ContosoPoint.Detail
    row(41, t_nest, t_st)
    return H, T


FMT = {0: '<HHHHH', 1: '<HHH', 2: '<IHHHHH', 4: '<HHH', 6: '<IHHHHH', 8: '<HHH', 9: '<HH', 10: '<HHH', 11: '<HHH', 12: '<HHH', 18: '<HH', 20: '<HHH',
       21: '<HH', 23: '<HHH', 24: '<HHH', 41: '<HH', 32: '<IHHHHIHHH', 35: '<HHHHIHHHH'}


def pad4(b):
    return bytes(b) + b'\0' * (-len(b) % 4)


def build_winmd():
    H, T = build_metadata()
    valid = 0; counts = b''; rows = b''
    for t in range(45):
        if T[t]:
            valid |= 1 << t; counts += struct.pack('<I', len(T[t]))
            for r in T[t]: rows += struct.pack(FMT[t], *r)
    tbl = pad4(struct.pack('<IBBBBQQ', 0, 2, 0, 0, 1, valid, 0) + counts + rows)
    streams = [('#~', tbl), ('#Strings', pad4(H.s)), ('#US', pad4(b'\0')), ('#GUID', b'\x11' * 16), ('#Blob', pad4(H.b))]
    ver = b'WindowsRuntime 1.4\0'.ljust(20, b'\0')
    hdr_len = 16 + len(ver) + 4 + sum(8 + len(pad4(n.encode() + b'\0')) for n, _ in streams)
    off = hdr_len; heads = b''; body = b''
    for n, d in streams:
        heads += struct.pack('<II', off, len(d)) + pad4(n.encode() + b'\0'); body += d; off += len(d)
    root = b'BSJB' + struct.pack('<HHII', 1, 1, 0, len(ver)) + ver + struct.pack('<HH', 0, len(streams)) + heads + body
    return fx_pe.build('dll', clr=root, version={'maj': 10, 'min': 0, 'bld': 22621, 'rev': 1, 'FileDescription': 'Contoso Auth metadata', 'FileVersion': '10.0.22621.1', 'OriginalFilename': 'Contoso.Auth.winmd'}, subsystem=3)
