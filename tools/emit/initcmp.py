"""Did the rebuilt DLL's static initialisers do what the original's did? (runtime state after DllMain attach)

usage: python3 -I tools/emit/initcmp.py <original.dll> <tree dir> <rebuilt.map> <orig.dump> <rebuilt.dump> [--verbose] [--status file]
(--status writes name, rva, size, verdict per object: same / address / other / unchanged-equal / unchanged-differ / skipped)

Both dumps come from tools/emit/loadhost.c --dump (the writable sections right after LoadLibrary). For every data
object of the tree (externs.h name, original rva and size) in a writable section that holds no relocated pointer and no
linker table, compares the original's bytes with the rebuilt object's (rebuilt rva from lld's /lldmap):
  - objects whose bytes the original's start-up CHANGED (differ from the file's initial image): how many the rebuilt DLL
    changed the same way (the static initialisers and DllMain wrote the same values)
  - objects nothing changed: how many are still equal
Noise is expected from values that depend on the run (time, addresses, the stack cookie, thread ids); pointer-sized
cells holding a heap or module address are listed as `address` and excluded from the verdict."""
import bisect, os, re, struct, sys


def load_pe(path):
    d = open(path, 'rb').read()
    e = struct.unpack_from('<I', d, 0x3C)[0]
    nsec, = struct.unpack_from('<H', d, e + 6)
    optsz, = struct.unpack_from('<H', d, e + 20)
    opt = e + 24
    base, = struct.unpack_from('<Q', d, opt + 24)
    dirs = [struct.unpack_from('<II', d, opt + 112 + 8 * i) for i in range(16)]
    secs = []
    for i in range(nsec):
        o = opt + optsz + 40 * i
        nm = d[o:o + 8].rstrip(b'\0').decode()
        vs, va, rs, rp = struct.unpack_from('<IIII', d, o + 8)
        ch, = struct.unpack_from('<I', d, o + 36)
        secs.append(dict(name=nm, va=va, vsize=vs, rawsize=rs, rawptr=rp, chars=ch))
    return dict(data=d, base=base, dirs=dirs, secs=secs)


def read_dump(path):
    d = open(path, 'rb').read()
    recs, o = [], 0
    while o + 8 <= len(d):
        rva, n = struct.unpack_from('<II', d, o)
        recs.append((rva, d[o + 8:o + 8 + n]))
        o += 8 + n
    return recs


def at(dump, rva, n):
    for r, b in dump:
        if r <= rva and rva + n <= r + len(b):
            return b[rva - r:rva - r + n]
    return None


def is_addr(v):
    """a heap / module / stack address: above the first MB, in user space, and 8-aligned (Wine places the heap below 4 GB in some runs)"""
    return 0x100000 <= v < 0x800000000000 and not v & 7


def main():
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    verbose = '--verbose' in sys.argv
    stfile = sys.argv[sys.argv.index('--status') + 1] if '--status' in sys.argv else None
    if stfile:
        args.remove(stfile)
    status = []
    orig_p, tree, map_p, od_p, rd_p = args[:5]
    orig = load_pe(orig_p)
    od, rd = read_dump(od_p), read_dump(rd_p)
    newrva = {}
    for l in open(map_p, errors='replace'):
        m = re.match(r'\s*([0-9a-f]{8}) ([0-9a-f]{8}) +(\d+) +(\S+)$', l)
        if m and not m.group(4).endswith(')') and m.group(4)[0] != '.':
            newrva.setdefault(m.group(4), int(m.group(1), 16))
    objs = []
    for l in open(os.path.join(tree, 'externs.h'), errors='replace'):
        m = re.search(r'\b(\w+)(?:\[\d+\])?;\s*/\* 0x([0-9A-F]+) (\S+) (\d+) \*/', l)
        if m and l.startswith('extern '):
            objs.append((int(m.group(2), 16) - orig['base'], m.group(1), m.group(3), int(m.group(4))))
    # relocated pointer sites and linker-owned holes of the original
    sites = []
    va, sz = orig['dirs'][5]
    d = orig['data']
    def r2o(r):
        for s in orig['secs']:
            if s['va'] <= r < s['va'] + max(s['vsize'], s['rawsize']):
                return r - s['va'] + s['rawptr']
    o = r2o(va); end = o + sz
    while o + 8 <= end:
        pg, bs = struct.unpack_from('<II', d, o)
        if bs < 8: break
        for k in range(8, bs, 2):
            t, = struct.unpack_from('<H', d, o + k)
            if t >> 12 == 10: sites.append(pg + (t & 0xFFF))
        o += bs
    sites.sort()
    holes = []
    if os.path.exists(os.path.join(tree, 'holes.txt')):
        for l in open(os.path.join(tree, 'holes.txt')):
            f = l.split()
            if len(f) >= 2 and not l.startswith('#'):
                holes.append((int(f[0], 16), int(f[0], 16) + int(f[1], 16)))
    def has_site(a, b):
        i = bisect.bisect_left(sites, a)
        return i < len(sites) and sites[i] < b
    def in_hole(a, b):
        return any(h0 < b and h1 > a for h0, h1 in holes)
    def writable(rva):
        for s in orig['secs']:
            if s['va'] <= rva < s['va'] + max(s['vsize'], s['rawsize']):
                return bool(s['chars'] & 0x80000000)
    def initial(rva, n):
        for s in orig['secs']:
            if s['va'] <= rva < s['va'] + max(s['vsize'], s['rawsize']):
                init = min(s['rawsize'], s['vsize']) if s['vsize'] else s['rawsize']
                out = bytearray(n)
                if rva - s['va'] < init:
                    k = min(n, init - (rva - s['va']))
                    out[:k] = d[s['rawptr'] + rva - s['va']: s['rawptr'] + rva - s['va'] + k]
                return bytes(out)
    changed = same_changed = equal_unchanged = unchanged = skipped = noise = 0
    differ = []
    for rva, name, sec, size in objs:
        if size > 1 << 20 or not writable(rva) or name not in newrva or has_site(rva, rva + size) or in_hole(rva, rva + size):
            skipped += 1
            status.append((name, rva, size, 'skipped'))
            continue
        a, b = at(od, rva, size), at(rd, newrva[name], size)
        ini = initial(rva, size)
        if a is None or b is None or ini is None:
            skipped += 1
            status.append((name, rva, size, 'skipped'))
            continue
        def same_modulo_addresses(x, y):
            """equal, or differing only in 8-byte cells that hold an address in both (module, heap, stack: by construction)"""
            if x == y:
                return True
            if len(x) != len(y):
                return False
            for i in range(0, len(x) - 7, 8):
                p, q = struct.unpack_from('<Q', x, i)[0], struct.unpack_from('<Q', y, i)[0]
                if p != q and not (is_addr(p) and is_addr(q)):
                    return False
            return x[len(x) - len(x) % 8:] == y[len(y) - len(y) % 8:]
        if a != ini:
            changed += 1
            if a == b:
                same_changed += 1
                status.append((name, rva, size, 'same'))
            elif same_modulo_addresses(a, b):
                noise += 1
                status.append((name, rva, size, 'address'))
            else:
                differ.append((name, rva, size, a[:16].hex(), b[:16].hex(), ini[:16].hex()))
                status.append((name, rva, size, 'other'))
        else:
            unchanged += 1
            if a == b:
                equal_unchanged += 1
                status.append((name, rva, size, 'unchanged-equal'))
            elif same_modulo_addresses(a, b):
                equal_unchanged += 1
                status.append((name, rva, size, 'unchanged-equal'))
            else:
                differ.append((name, rva, size, a[:16].hex(), b[:16].hex(), ini[:16].hex()))
                status.append((name, rva, size, 'unchanged-differ'))
    print('data objects in writable sections without pointers: %d (+%d skipped: pointers, linker tables, > 1 MB, no symbol)' % (changed + unchanged, skipped))
    print('  changed by the original start-up: %d   rebuilt has the same bytes: %d   differ only in address-valued cells: %d   other: %d' %
          (changed, same_changed, noise, changed - same_changed - noise))
    print('  untouched by the original start-up: %d   equal in the rebuilt DLL: %d' % (unchanged, equal_unchanged))
    for x in differ[:30 if not verbose else 400]:
        print('  DIFF %s (%#x, %d): orig %s  rebuilt %s  initial %s' % x)
    if stfile:
        with open(stfile, 'w') as f:
            for st in status:
                f.write('%s\t%#x\t%d\t%s\n' % st)
    return 0


sys.exit(main())
