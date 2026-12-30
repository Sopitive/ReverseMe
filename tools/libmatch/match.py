"""match -- find a library's compiled functions in an image, byte for byte.

A function matches where every byte outside its relocation fields is equal. That alone is weak for small functions, so
the relocations are used too: in a match, each `call X` / `lea [X]` field of the image gives X's address, and every match
that mentions X must agree. A function is accepted when it is unambiguous and nothing contradicts it; what the
references say then settles the small and the repeated ones."""
import collections, struct

REL32 = {4: 0, 5: 1, 6: 2, 7: 3, 8: 4, 9: 5}   # IMAGE_REL_AMD64_REL32[_1.._5]: bytes between the field and the next instruction
HEAD = 4
STRONG = 32                                     # this many fixed bytes identify a function on their own when found once

class Fn:
    __slots__ = ('name', 'key', 'obj', 'code', 'rel', 'fixed', 'at', 'also')
    def __init__(self, name, key, obj, code, rel):
        self.name, self.key, self.obj, self.code, self.rel = name, key, obj, code, rel
        self.fixed = len(code) - sum(w for _, w, _, _, _ in rel); self.at = None; self.also = []

def read_archive(path, name):
    """The functions of every x64 object in a static library (.lib), and why the other members were not used."""
    d = open(path, 'rb').read(); fns, skipped, longs, p = [], {}, b'', 8
    if d[:8] != b'!<arch>\n': return fns, {'not a library': 1}
    while p + 60 <= len(d):
        h = d[p:p + 60]; size = int(h[48:58] or b'0'); body = d[p + 60:p + 60 + size]; n = h[:16].rstrip(); p += 60 + size + (size & 1)
        if n == b'//': longs = body; continue
        if n in (b'/', b'/<HYBRIDMAP>/', b'/<ECSYMBOLS>/'): continue
        if n[:1] == b'/' and n[1:].isdigit():
            o = int(n[1:]); n = longs[o:].split(b'\0', 1)[0].split(b'\n', 1)[0]
        why = unusable(body)
        if why: skipped[why] = skipped.get(why, 0) + 1
        else: fns += read_coff(None, name + ':' + n.rstrip(b'/').decode('latin1').replace('\\', '/').split('/')[-1], body)
    return fns, skipped

def unusable(d):
    """Why an object holds no x64 machine code, or None."""
    if len(d) < 20: return 'empty'
    mach, second = struct.unpack_from('<HH', d, 0)
    if mach == 0 and second == 0xFFFF: return 'import stub' if struct.unpack_from('<H', d, 4)[0] == 0 else 'built with /GL (link-time code: no machine code inside)'
    return None if mach == 0x8664 else '32-bit or another machine'

def read_coff(path, obj, d=None):
    """The functions of an object: code with zeroed relocation fields; relocations (offset, width, type, symbol, addend).
    A symbol only this object sees (static) is keyed with the object, an external one by its name."""
    if d is None: d = open(path, 'rb').read()
    if unusable(d): return []
    mach, nsec, _, symoff, nsym, opt, _ = struct.unpack_from('<HHIIIHH', d, 0)
    if mach != 0x8664: return []
    strs = symoff + 18 * nsym
    def text(o):
        raw = d[o:o + 8]
        if raw[:4] == b'\0\0\0\0':
            a = strs + struct.unpack_from('<I', raw, 4)[0]; return d[a:d.index(b'\0', a)].decode('latin1')
        return raw.rstrip(b'\0').decode('latin1')
    syms, i = {}, 0
    while i < nsym:
        o = symoff + 18 * i
        val, sec, typ, cls, aux = struct.unpack_from('<IhHBB', d, o + 8)
        n = text(o); syms[i] = (n, val, sec, typ, n if cls == 2 else (obj, n)); i += 1 + aux
    out = []
    for k in range(nsec):
        o = 20 + opt + 40 * k
        size, raw, rel, _, nrel, _, flags = struct.unpack_from('<IIIIHHI', d, o + 16)
        if not flags & 0x20 or not size or not raw: continue
        code, rs = bytearray(d[raw:raw + size]), []
        for r in range(nrel):
            at, s, t = struct.unpack_from('<IIH', d, rel + 10 * r); w = 8 if t == 1 else 4
            add = int.from_bytes(code[at:at + w], 'little', signed=True); name, val, sec = syms[s][0], syms[s][1], syms[s][2]
            rs.append((at, w, t, syms[s][4], add)); code[at:at + w] = bytes(w)
        starts = sorted((v, n, key) for n, v, sec, typ, key in syms.values() if sec == k + 1 and typ == 0x20)
        for q, (v, n, key) in enumerate(starts):
            end = starts[q + 1][0] if q + 1 < len(starts) else size
            out.append(Fn(n, key, obj, bytes(code[v:end]), [(a - v, w, t, s, add) for a, w, t, s, add in rs if v <= a < end]))
    return out

class Image:
    def __init__(self, path):
        d = self.d = open(path, 'rb').read(); e = struct.unpack_from('<I', d, 0x3C)[0]
        n = struct.unpack_from('<H', d, e + 6)[0]; opt = struct.unpack_from('<H', d, e + 20)[0]
        self.base = struct.unpack_from('<Q', d, e + 48)[0]; self.sections = []; self.heads = None
        for i in range(n):
            o = e + 24 + opt + 40 * i; vs, va, rs, rp = struct.unpack_from('<IIII', d, o + 8)
            self.sections.append((va, vs, rp, rs, struct.unpack_from('<I', d, o + 36)[0]))
        self.text = [(va, d[rp:rp + min(rs, vs)]) for va, vs, rp, rs, fl in self.sections if fl & 0x20000000]
    def at(self, rva, n):
        for va, t in self.text:
            if va <= rva and rva + n <= va + len(t): return t[rva - va:rva - va + n]
        return b''

def fixed_runs(f):
    runs, p = [], 0
    for a, w, *_ in sorted(f.rel) + [(len(f.code), 0)]:
        if a > p: runs.append((p, f.code[p:a]))
        p = max(p, a + w)
    return runs

def places(img, starts, f, limit=4000):
    """The function starts of the image where f's fixed bytes are."""
    runs = fixed_runs(f)
    if not runs: return []
    if runs[0][0] == 0 and len(runs[0][1]) >= HEAD:   # nearly all: look only where a function starts with these bytes
        if img.heads is None or img.heads[0] is not starts:
            by = collections.defaultdict(list)
            for x in sorted(starts): by[img.at(x, HEAD)].append(x)
            img.heads = (starts, by)
        n = len(f.code); out = []
        for x in img.heads[1].get(runs[0][1][:HEAD], ()):
            b = img.at(x, n)
            if b and all(b[a:a + len(y)] == y for a, y in runs): out.append(x)
        return out[:limit + 1]
    at, key = max(runs, key=lambda r: len(r[1])); out = []
    for va, t in img.text:
        p = t.find(key)
        while p >= 0:
            q = p - at
            if q >= 0 and va + q in starts and all(t[q + x:q + x + len(y)] == y for x, y in runs): out.append(va + q)
            if len(out) > limit: return out
            p = t.find(key, p + 1)
    return out

def refs(img, f, rva):
    """[(symbol, address)] the image's relocation fields give for a match at rva."""
    b, out = img.at(rva, len(f.code)), []
    for a, w, t, s, add in f.rel:
        if t in REL32 and a + 4 <= len(b):
            disp = struct.unpack_from('<i', b, a)[0]
            out.append((s, rva + a + 4 + disp - add))     # the field's addend already counts the bytes after it
    return out

def match(img, fns, starts, sizes=None):
    """-> (accepted [Fn with .at], stats). `starts`: function start rvas; `sizes`: rva -> size, when known."""
    cand = {}
    for f in fns:
        if f.fixed < 1: continue
        c = places(img, starts, f)
        if sizes: c = [x for x in c if not sizes.get(x) or sizes[x] <= len(f.code) <= sizes[x] + 15]
        if c: cand[id(f)] = (f, c)
    where = collections.defaultdict(collections.Counter)   # symbol -> address -> how many matches say so
    def accept(f, rva):
        f.at = rva; taken[rva] = f
        where[f.key][rva] += 1
        for s, a in refs(img, f, rva): where[s][a] += 1
    def known(s):
        c = where.get(s)
        if not c: return None
        (a, n), *rest = c.most_common(2)
        return a if not rest or n > 2 * rest[0][1] else None
    taken = {}
    def rivals(fits):
        """place -> the different functions that fit it (one symbol compiled into several objects is one function)."""
        at = collections.defaultdict(set)
        for f, xs in fits:
            for x in xs: at[x].add(f.key)
        return at
    alone = rivals((f, c) for f, c in cand.values())
    for f, c in cand.values():
        if len(c) == 1 and f.fixed >= STRONG and c[0] not in taken and len(alone[c[0]]) == 1: accept(f, c[0])
    first = len(taken)
    while True:
        moved, fitting = 0, []
        for f, c in cand.values():
            if f.at is not None: continue
            own = known(f.key); fits = {}
            for x in c:
                if x in taken or (own is not None and own != x): continue
                votes = [(known(s), a) for s, a in refs(img, f, x)]
                if any(k is not None and k != a for k, a in votes): continue
                # how well it is tied to the place: 3 its own name leads here, 2 everything it mentions agrees, 1 something does
                agree = sum(k == a for k, a in votes)
                fits[x] = 3 if own == x else 2 if votes and agree == len(votes) else 1 if agree else 0
            if fits: fitting.append((f, fits))
        at = rivals(fitting)
        for f, fits in fitting:     # named by its callers: certain
            x = next((x for x, n in fits.items() if n == 3), None)
            if x is not None and x not in taken: accept(f, x); moved += 1
        if moved: continue
        for f, fits in fitting:     # the only function that fits its only place
            sure = [x for x, n in fits.items() if n]
            if len(sure) == 1 and sure[0] not in taken and len(at[sure[0]]) == 1 and (len(fits) == 1 or f.fixed >= 12): accept(f, sure[0]); moved += 1
        if moved: continue
        for f, fits in fitting:     # several functions with the same code and the same callees: the linker keeps one for all
            sure = [x for x, n in fits.items() if n == 2]
            if len(sure) == 1 and sure[0] not in taken and f.fixed >= 12 and known(f.key) is None: accept(f, sure[0]); moved += 1
        if not moved: break
    bad = 0
    for f in list(taken.values()):     # a match the others contradict is not one
        if any(known(s) is not None and known(s) != a for s, a in refs(img, f, f.at) + [(f.key, f.at)]):
            f.at = None; bad += 1
    ok = [f for f in taken.values() if f.at is not None]
    # other functions the same bytes could be: identical code (the linker folds such functions into one), and nothing says no
    for f, c in cand.values():
        for x in c:
            g = taken.get(x)
            if g is None or g.at is None or g.key == f.key or f.name == g.name or (f.at is not None and f.at != x): continue
            if known(f.key) in (None, x) and all(known(s) in (None, a) for s, a in refs(img, f, x)) and f.name not in g.also: g.also.append(f.name)
    proven = sum(1 for f in ok if sum(where[f.key].values()) > 1 or any(sum(where[s].values()) > 1 for s, _ in refs(img, f, f.at)))
    # where the library's other functions must be: referenced there, but the bytes differ (flags, an assembler version)
    near = {}
    for f in fns:
        a = known(f.key)
        if f.at is None and a in starts and a not in taken: near[a] = f
    return ok, {'compiled': len(fns), 'alone': first, 'by_reference': len(taken) - first, 'contradicted': bad, 'cross_checked': proven, 'near': near}
