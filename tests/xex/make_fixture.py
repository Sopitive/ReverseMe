#!/usr/bin/env python3
"""make_fixture.py OUTDIR -- tiny synthetic XEX2 containers + an Xbox 360 style link map for tests/xex.sh.

Everything here is invented: a 0x4000-byte PowerPC-flavoured PE image (machine 0x1F2), wrapped as
  plain.xex        encryption none,   compression none
  enc.xex          encryption normal, compression none
  basic.xex        encryption normal, compression basic (data/zero block list)
  basic_plain.xex  encryption none,   compression basic
  lzx.xex          encryption normal, compression normal (LZX, frames of the invented encoder below)
The file key is wrapped with the all-zero container key (the publicly documented devkit key); the key
inside the container is a made-up constant. Nothing here comes from any game.
Also writes fixture.pe (the raw memory image), fixture.flat.pe (expected `xex extract` output) and fixture.map.
"""
import struct, sys, os, hashlib

# ---------------------------------------------------------------- AES-128 (encrypt) for the fixture only
def _xt(x): return ((x << 1) ^ 0x1b) & 0xff if x & 0x80 else x << 1
def _sbox():
    p = q = 1; sb = [0] * 256
    while True:
        p = p ^ ((p << 1) & 0xff) ^ (0x1b if p & 0x80 else 0)
        q ^= (q << 1) & 0xff; q ^= (q << 2) & 0xff; q ^= (q << 4) & 0xff
        if q & 0x80: q ^= 0x09
        rot = lambda v, n: ((v << n) | (v >> (8 - n))) & 0xff
        sb[p] = q ^ rot(q, 1) ^ rot(q, 2) ^ rot(q, 3) ^ rot(q, 4) ^ 0x63
        if p == 1: break
    sb[0] = 0x63
    return sb
SB = _sbox()
def _expand(key):
    rk = list(key); rc = 1
    for i in range(16, 176, 4):
        t = rk[i - 4:i]
        if i % 16 == 0:
            t = [SB[t[1]] ^ rc, SB[t[2]], SB[t[3]], SB[t[0]]]; rc = _xt(rc)
        rk += [rk[i - 16 + j] ^ t[j] for j in range(4)]
    return rk
def aes_block(rk, blk):
    s = [b ^ k for b, k in zip(blk, rk[:16])]
    for r in range(1, 11):
        s = [SB[b] for b in s]
        s = [s[((c + row) & 3) * 4 + row] for c in range(4) for row in range(4)]
        if r != 10:
            o = []
            for c in range(4):
                a = s[c * 4:c * 4 + 4]
                o += [_xt(a[0]) ^ _xt(a[1]) ^ a[1] ^ a[2] ^ a[3], a[0] ^ _xt(a[1]) ^ _xt(a[2]) ^ a[2] ^ a[3],
                      a[0] ^ a[1] ^ _xt(a[2]) ^ _xt(a[3]) ^ a[3], _xt(a[0]) ^ a[0] ^ a[1] ^ a[2] ^ _xt(a[3])]
            s = o
        s = [b ^ k for b, k in zip(s, rk[r * 16:r * 16 + 16])]
    return bytes(s)
def cbc_encrypt(key, data, iv=None):
    rk = _expand(list(key)); prev = iv or bytes(16); out = b''
    for i in range(0, len(data), 16):
        blk = bytes(a ^ b for a, b in zip(data[i:i + 16], prev)); prev = aes_block(rk, blk); out += prev
    return out

# ---------------------------------------------------------------- the invented PE image (memory layout)
BASE = 0x82000000
IMG = 0x8000
TEXT_RVA, RDATA_RVA, PDATA_RVA = 0x1000, 0x2000, 0x3000
FILE_KEY = bytes.fromhex('00112233445566778899aabbccddeeff')[::-1]       # invented
WRAP_KEY = bytes(16)                                                      # the documented all-zero container key

def pe_image():
    img = bytearray(IMG)
    img[0:2] = b'MZ'; struct.pack_into('<I', img, 0x3c, 0x80)
    pe = 0x80
    img[pe:pe + 4] = b'PE\0\0'
    struct.pack_into('<HHIIIHH', img, pe + 4, 0x1F2, 3, 0x4E000000, 0, 0, 0xE0, 0x102)
    o = pe + 24
    struct.pack_into('<HBBIIIII', img, o, 0x10b, 8, 0, 0x100, 0x100, 0, TEXT_RVA, TEXT_RVA)
    struct.pack_into('<III', img, o + 28, BASE, 0x1000, 0x200)             # ImageBase, SectionAlignment, FileAlignment
    struct.pack_into('<IIII', img, o + 56, IMG, 0x200, 0, 0)               # SizeOfImage, SizeOfHeaders, CheckSum, Subsystem..
    struct.pack_into('<II', img, o + 0x60 + 3 * 8, PDATA_RVA, 0x18)        # exception directory: 3 entries
    sh = o + 0xE0
    for i, (n, va, vs, fl) in enumerate([(b'.text', TEXT_RVA, 0x100, 0x60000020), (b'.rdata', RDATA_RVA, 0x200, 0x40000040),
                                         (b'.pdata', PDATA_RVA, 0x18, 0x40000040)]):
        struct.pack_into('<8sIIIIIIHHI', img, sh + i * 40, n, vs, va, 0x200, 0x200 + 0x200 * i, 0, 0, 0, 0, fl)  # stale raw pointers
    # .text: three tiny "functions" (blr = 4E800020, nop = 60000000)
    for off, words in [(0x00, [0x60000000, 0x4E800020]), (0x20, [0x7C0802A6, 0x60000000, 0x7C0803A6, 0x4E800020]), (0x80, [0x4E800020])]:
        for k, w in enumerate(words): struct.pack_into('>I', img, TEXT_RVA + off + 4 * k, w)
    # .pdata: {begin, prolog(8) | len(22 instr) << 8 | 32bit << 30}
    for k, (off, ln) in enumerate([(0x00, 2), (0x20, 4), (0x80, 1)]):
        struct.pack_into('>II', img, PDATA_RVA + k * 8, BASE + TEXT_RVA + off, 0x40000000 | (ln << 8))
    # .rdata: import slots (word = type<<24 | lib<<16 | ordinal), export table
    struct.pack_into('>I', img, RDATA_RVA + 0x00, 0x00000123)               # variable import, ordinal 0x123
    struct.pack_into('>I', img, RDATA_RVA + 0x10, 0x01000123)               # its function thunk
    struct.pack_into('>I', img, RDATA_RVA + 0x04, 0x00010042)               # lib 1, ordinal 0x42
    img[RDATA_RVA + 0x40:RDATA_RVA + 0x4c] = b'hello_xex\0\0\0'
    img[0x6000:0x6010] = b'tail-of-image!!\0'   # data after a zero gap: the basic variant gets two blocks
    ex = RDATA_RVA + 0x100
    struct.pack_into('>III', img, ex + 0x20, BASE >> 16, 3, 7)              # imagebaseaddr hi, count, base ordinal
    for k, off in enumerate([TEXT_RVA, 0, TEXT_RVA + 0x20]): struct.pack_into('>I', img, ex + 0x2c + 4 * k, off)
    return bytes(img)

def flat(img):
    out = bytearray(img); pe = struct.unpack_from('<I', out, 0x3c)[0]
    ns = struct.unpack_from('<H', out, pe + 6)[0]; so = struct.unpack_from('<H', out, pe + 20)[0]
    sh = pe + 24 + so
    for i in range(ns):
        o = sh + i * 40; vs, va = struct.unpack_from('<II', out, o + 8)
        rs = (vs + 0x1ff) & ~0x1ff
        struct.pack_into('<II', out, o + 16, rs, va)
    return bytes(out)

# ---------------------------------------------------------------- a small LZX encoder (verbatim / aligned / uncompressed blocks)
import heapq
class Bits:
    def __init__(self): self.w = []; self.acc = 0; self.n = 0
    def put(self, v, k):
        for i in range(k - 1, -1, -1):
            self.acc = (self.acc << 1) | ((v >> i) & 1); self.n += 1
            if self.n == 16: self.w.append(self.acc); self.acc = 0; self.n = 0
    def align(self):
        if self.n: self.put(0, 16 - self.n)
    def bytes(self): return b''.join(struct.pack('<H', x) for x in self.w)

def huff_lens(freq, limit):
    used = [i for i, f in enumerate(freq) if f]
    lens = [0] * len(freq)
    if not used: return lens
    while len(used) < 2: used.append(next(i for i in range(len(freq)) if i not in used))
    f = {i: max(freq[i], 1) for i in used}
    while True:
        h = [(f[i], i, [i]) for i in used]; heapq.heapify(h); depth = {i: 0 for i in used}; tick = len(freq)
        while len(h) > 1:
            a = heapq.heappop(h); b = heapq.heappop(h)
            for i in a[2] + b[2]: depth[i] += 1
            heapq.heappush(h, (a[0] + b[0], tick, a[2] + b[2])); tick += 1
        if max(depth.values()) <= limit: break
        f = {i: (v + 1) // 2 + 1 for i, v in f.items()}
    for i in used: lens[i] = depth[i]
    return lens

def codes(lens):
    out = {}; code = 0
    for ln in range(1, 17):
        for s, l in enumerate(lens):
            if l == ln: out[s] = (code, ln); code += 1
        code <<= 1
    return out

FOOT = lambda s: 0 if s < 4 else ((s - 2) >> 1 if s < 36 else 17)
def slot_tables(nslots):
    base = []; b = 0
    for s in range(nslots): base.append(b); b += 1 << FOOT(s)
    return base

def write_tree(bw, lens, prev, lo, hi):
    pre = []   # (sym, extra bits value, extra bit count)
    i = lo
    while i < hi:
        if lens[i] == 0:
            j = i
            while j < hi and lens[j] == 0 and j - i < 51: j += 1
            run = j - i
            if run >= 20: pre.append((18, run - 20, 5)); i = j; continue
            if run >= 4: pre.append((17, run - 4, 4)); i = j; continue
        pre.append(((prev[i] - lens[i] + 17) % 17, 0, 0)); i += 1
    pf = [0] * 20
    for s, _, _ in pre: pf[s] += 1
    pl = huff_lens(pf, 15); pc = codes(pl)
    for l in pl: bw.put(l, 4)
    for s, v, k in pre:
        c, l = pc[s]; bw.put(c, l)
        if k: bw.put(v, k)
    prev[lo:hi] = lens[lo:hi]

class LzxEnc:
    def __init__(self, wbits=15):
        self.wbits = wbits; self.window = 1 << wbits; self.nslots = {15: 30, 16: 32, 17: 34}[wbits]
        self.base = slot_tables(self.nslots); self.melem = 256 + 8 * self.nslots
        self.hist = b''; self.R = [1, 1, 1]; self.pm = [0] * self.melem; self.pl = [0] * 249; self.first = True
    def frame(self, data, kind='verbatim'):
        bw = Bits()
        if self.first: bw.put(0, 1); self.first = False
        if kind == 'uncompressed':
            bw.put(3, 3); bw.put(len(data) >> 8, 16); bw.put(len(data) & 255, 8)
            if bw.n == 0: bw.put(0, 16)
            else: bw.align()
            raw = bw.bytes() + struct.pack('<III', *self.R) + data + (b'\0' if len(data) & 1 else b'')
            self.hist += data; return raw
        toks = []; i = 0; hist = self.hist; full = hist + data; off0 = len(hist); R = list(self.R)
        tab = {}
        for p in range(max(0, off0 - 4000), off0 - 2): tab.setdefault(full[p:p + 3], []).append(p)
        while i < len(data):
            p = off0 + i; best = (0, 0)
            for q in reversed(tab.get(full[p:p + 3], [])[-8:]):
                d = p - q
                if d > 32000 or d < 1: continue
                l = 0
                while l < 257 and i + l < len(data) and full[q + l] == full[p + l]: l += 1
                if l > best[0]: best = (l, d)
            if best[0] >= 3:
                toks.append(('m', best[0], best[1]))
                for k in range(best[0]): tab.setdefault(full[p + k:p + k + 3], []).append(p + k)
                i += best[0]
            else:
                toks.append(('l', data[i])); tab.setdefault(full[p:p + 3], []).append(p); i += 1
        mf = [0] * self.melem; lf = [0] * 249; af = [0] * 8; enc = []
        aligned = kind == 'aligned'
        for t in toks:
            if t[0] == 'l': mf[t[1]] += 1; enc.append(t); continue
            _, ln, d = t
            if d == R[0]: slot = 0
            elif d == R[1]: slot = 1; R[0], R[1] = R[1], R[0]
            elif d == R[2]: slot = 2; R[0], R[2] = R[2], R[0]
            else:
                fo = d + 2; slot = max(s for s in range(self.nslots) if self.base[s] <= fo)
                R[2], R[1], R[0] = R[1], R[0], d
            extra = (d + 2 - self.base[slot]) if slot >= 3 else 0
            hd = min(ln - 2, 7); mf[256 + (slot << 3) + hd] += 1
            if ln - 2 >= 7: lf[ln - 9] += 1
            if aligned and slot >= 3 and FOOT(slot) >= 3: af[extra & 7] += 1
            enc.append(('M', ln, slot, extra, hd))
        self.R = R
        bw.put(2 if aligned else 1, 3); bw.put(len(data) >> 8, 16); bw.put(len(data) & 255, 8)
        if aligned:
            al = [3] * 8
            for l in al: bw.put(l, 3)
            ac = codes(al)
        ml = huff_lens(mf, 16); ll = huff_lens(lf, 16)
        write_tree(bw, ml, self.pm, 0, 256); write_tree(bw, ml, self.pm, 256, self.melem); write_tree(bw, ll, self.pl, 0, 249)
        mc = codes(ml); lc = codes(ll)
        for t in enc:
            if t[0] == 'l': c, l = mc[t[1]]; bw.put(c, l); continue
            _, ln, slot, extra, hd = t
            c, l = mc[256 + (slot << 3) + hd]; bw.put(c, l)
            if ln - 2 >= 7: c, l = lc[ln - 9]; bw.put(c, l)
            fb = FOOT(slot) if slot >= 3 else 0
            if aligned and fb >= 3:
                bw.put(extra >> 3, fb - 3); c, l = ac[extra & 7]; bw.put(c, l)
            elif fb > 16: bw.put(extra >> 16, fb - 16); bw.put(extra & 0xffff, 16)
            elif fb: bw.put(extra, fb)
        bw.align(); self.hist += data
        return bw.bytes()

def lzx_frames(img, kinds):
    e = LzxEnc(); out = []
    for k, i in enumerate(range(0, len(img), 32768)):
        out.append(e.frame(img[i:i + 32768], kinds[k % len(kinds)]))
    return out

def make_cab(frames, img):
    data = b''.join(struct.pack('<IHH', 0, len(f), min(32768, len(img) - 32768 * k)) + f for k, f in enumerate(frames))
    name = b'f.bin\0'
    hdr_len = 36 + 8 + 16 + len(name); coff = hdr_len
    cab = b'MSCF' + struct.pack('<IIIIIBBHHHHH', 0, 0, 0, 36 + 8, 0, 3, 1, 1, 1, 0, 0, 0)
    cab = bytearray(cab); struct.pack_into('<I', cab, 8, hdr_len + len(data)); struct.pack_into('<I', cab, 16, 36 + 8)
    folder = struct.pack('<IHH', coff, len(frames), 0x0F03)
    cfile = struct.pack('<IIHHHH', len(img), 0, 0, 0, 0, 0x20) + name
    return bytes(cab) + folder + cfile + data

# ---------------------------------------------------------------- the XEX2 container
def be(*a): return b''.join(struct.pack('>I', x) for x in a)

def build_xex(img, enc, comp, wrap=None):
    """enc: 0/1.  comp: 'none' | 'basic' | 'lzx'."""
    fk_wrapped = b''.join(aes_block(_expand(list(wrap or WRAP_KEY)), FILE_KEY[i:i + 16]) for i in range(0, 16, 16))
    payload = img; fmt = b''; lz_first = 0
    if comp == 'basic':
        blocks = []; i = 0; page = 0x1000
        while i < len(img):
            j = i
            while j < len(img) and any(img[j:j + page]): j += page
            d = j - i; k = j
            while k < len(img) and not any(img[k:k + page]): k += page
            if d == 0 and k == j: break
            blocks.append((d, k - j)); i = k
        out = b''; pos = 0
        for d, z in blocks: out += img[pos:pos + d]; pos += d + z
        payload = out
        fmt = struct.pack('>IHH', 8 + 8 * len(blocks), enc, 1) + b''.join(be(d, z) for d, z in blocks)
    elif comp == 'lzx':
        frames = lzx_frames(img, ['verbatim', 'aligned', 'uncompressed', 'verbatim'])
        cks = [struct.pack('>H', len(f)) + f for f in frames]
        half = max(1, len(cks) // 2)
        b1 = b''.join(cks[:half]) + b'\0\0'; b2 = b''.join(cks[half:]) + b'\0\0'
        blk2 = be(0) + bytes(20) + b2; blk1 = be(len(blk2)) + bytes(20) + b1
        payload = blk1 + blk2; lz_first = len(blk1)
        fmt = struct.pack('>IHH', 8 + 4 + 4 + 20, enc, 2) + be(32768, lz_first) + bytes(20)
    else:
        fmt = struct.pack('>IHH', 8, enc, 0)
    payload += bytes((-len(payload)) % 16)
    if enc: payload = cbc_encrypt(FILE_KEY, payload)
    # optional header data
    def blob(b): return be(len(b) + 4) + b
    res = blob(b'res1\0\0\0\0' + be(BASE + RDATA_RVA + 0x40, 12))
    strs = b'xam.xex\0xboxkrnl.exe\0'; strs += bytes((-len(strs)) % 4)
    def lib(name_idx, recs, ver):
        return be(0x28 + 4 * len(recs)) + bytes(20) + be(0, ver, 0x07D10000 | 0) + struct.pack('>HH', name_idx, len(recs)) + b''.join(be(r) for r in recs)
    imp = be(0, len(strs), 2) + strs
    imp += lib(0, [BASE + RDATA_RVA, BASE + RDATA_RVA + 0x10], 0x20002490) + lib(1, [BASE + RDATA_RVA + 4], 0x20002490)
    imp = be(len(imp)) + imp[4:]
    name = blob(b'fixture.exe\0'); name += bytes((-len(name)) % 4)
    stat = be(4 + 16 * 2) + b'XAPILIB\0' + struct.pack('>HHHBB', 2, 0, 9328, 64, 13) + b'LIBCPMT\0' + struct.pack('>HHHBB', 2, 0, 9328, 64, 0)
    tls = be(64, BASE + RDATA_RVA + 0x40, 12, 12)
    exe = be(0x11223344, 0x20002490, 0, 0xBAADD00D) + bytes([1, 0, 1, 2]) + be(0xCAFE)
    hdrs = [(0x2FF, res), (0x3FF, fmt), (0x10100, BASE + TEXT_RVA), (0x10201, BASE), (0x103FF, imp), (0x18002, be(0x1234, 0x4E000000)),
            (0x183FF, name), (0x200FF, stat), (0x20104, tls), (0x20200, 0x10000), (0x30000, 0x800400), (0x40006, exe)]
    fmt_blob = hdrs[1][1]
    hdrs[1] = (0x3FF, fmt_blob)
    n = len(hdrs); tab_end = 24 + 8 * n
    pages = len(img) // 0x1000; sec_len = 0x184 + 24 * pages
    sec_off = tab_end
    data_off = sec_off + sec_len; blobs = b''; table = b''
    for k, v in hdrs:
        if isinstance(v, int): table += be(k, v); continue
        table += be(k, data_off + len(blobs)); blobs += v + bytes((-len(v)) % 4)
    hdr_size = data_off + len(blobs); pe_off = (hdr_size + 0xFFF) & ~0xFFF
    sec = bytearray(sec_len)
    struct.pack_into('>II', sec, 0, pe_off, len(img)); struct.pack_into('>II', sec, 0x10c, 0, BASE)
    sec[0x150:0x160] = fk_wrapped; struct.pack_into('>I', sec, 0x160, BASE + RDATA_RVA + 0x100)
    struct.pack_into('>III', sec, 0x178, 0xFFFFFFFF, 0x08000605, pages)
    for p in range(pages): struct.pack_into('>I', sec, 0x184 + 24 * p, (1 << 0) | (1 << 4))
    head = b'XEX2' + be(0x00000001, pe_off, 0, sec_off, n)
    f = head + table + bytes(sec) + blobs
    f += bytes(pe_off - len(f)) + payload
    return f

def build_map():
    L = [' fixture', '', ' Timestamp is 4e000000 (Thu Jun 21 03:20:00 2011)', '', ' Preferred load address is 82000000', '',
         ' Start         Length     Name                   Class',
         ' 0001:00000000 00000100H .text                   CODE', ' 0002:00000000 00000200H .rdata                  DATA', '',
         '  Address         Publics by Value              Rva+Base       Lib:Object', '',
         ' 0001:00000000       ?first_fn@@YAXXZ           82001000 f   unit_a.obj',
         ' 0001:00000020       ?second_fn@@YAHPAXH@Z      82001020 f   core:unit_b.obj',
         ' 0001:00000080       ?tail_fn@@YAXXZ            82001080 f   core:unit_b.obj',
         ' 0001:000000a0       ?orphan_fn@@YAXXZ          820010a0 f   unit_c.obj',
         ' 0002:00000000       __imp_XamFake              82002000     xam:xam.xex@2.0',
         ' 0002:00000040       ?g_table@@3PAHA            82002040     unit_a.obj',
         ' 0002:00000050       ??_C@_0BA@ABCDEFGH@hello?5xex?$AA@ 82002050     unit_a.obj',
         ' 0000:00000000       __ImageBase                82000000     <linker-defined>', '',
         ' entry point at        0001:00000000', '', ' Static symbols', '',
         ' 0001:00000040       ?static_fn@@YAXXZ          82001040 f   unit_a.obj',
         ' 0001:ffad0070       __unwind$123               82000070 f   unit_a.obj', '']
    return ('\r\n'.join(L)).encode() + b'\x00' + bytes((i * 37 + 11) & 255 for i in range(300)) + b'\x00\x00\xff'

if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--selftest':
        print(aes_block(_expand(list(range(16))), bytes(i * 0x11 for i in range(16))).hex()); sys.exit(0)
    out = sys.argv[1]; os.makedirs(out, exist_ok=True)
    img = pe_image()
    wr = lambda n, b: open(os.path.join(out, n), 'wb').write(b)
    wr('fixture.pe', img); wr('fixture.flat.pe', flat(img)); wr('fixture.map', build_map())
    wr('plain.xex', build_xex(img, 0, 'none')); wr('enc.xex', build_xex(img, 1, 'none'))
    wr('basic.xex', build_xex(img, 1, 'basic')); wr('basic_plain.xex', build_xex(img, 0, 'basic'))
    wr('badkey.xex', build_xex(img, 1, 'basic', wrap=bytes([0x5a]) * 16))   # wrapped with a key that is not a documented container key
    big = bytearray(img + bytes(0x10000))
    import random; random.seed(7)
    words = [b'alpha ', b'beta ', b'gamma ', b'delta ', b'x' * 40, bytes(range(60))]
    big[0x4000:0x4000 + 0xC000] = (b''.join(random.choice(words) for _ in range(12000))[:0xC000])
    struct.pack_into('<I', big, 0x80 + 24 + 56, len(big))
    wr('lzx_big.pe', bytes(big)); wr('lzx.xex', build_xex(bytes(big), 1, 'lzx'))
