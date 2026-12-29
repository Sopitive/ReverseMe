"""Static check of a relinked emit tree against the original image (no execution).

usage: python3 -I tools/emit/relocverify.py <original.dll> <tree dir> <rebuilt.dll> <rebuilt.map> [--verbose]

For every base-relocated 8-byte value in the original's data sections, finds the same place in the rebuilt DLL
(the data object that holds it, by name, at the same offset), reads the pointer there, and checks that it points
to the symbol the original's target corresponds to: the same function / data object (by externs.h name) at the
same offset. The rebuilt DLL is linked at the original's preferred base, so its stored pointers need no relocation
here. Also compares section names, sizes and characteristics, and the bytes of every data object that holds no
pointer (a non-pointer byte must survive the relink).

<rebuilt.map> is lld-link's /lldmap output (`lld-link ... /lldmap:x.map`): symbol RVAs for the rebuilt names.
Exit 0 when no mismatch."""
import bisect, os, re, struct, sys


def load_pe(path):
    d = open(path, 'rb').read()
    e = struct.unpack_from('<I', d, 0x3C)[0]
    nsec, = struct.unpack_from('<H', d, e + 6)
    optsz, = struct.unpack_from('<H', d, e + 20)
    opt = e + 24
    base, = struct.unpack_from('<Q', d, opt + 24)
    soi, = struct.unpack_from('<I', d, opt + 56)
    dirs = [struct.unpack_from('<II', d, opt + 112 + 8 * i) for i in range(16)]
    secs = []
    for i in range(nsec):
        o = opt + optsz + 40 * i
        nm = d[o:o + 8].rstrip(b'\0').decode()
        vs, va, rs, rp = struct.unpack_from('<IIII', d, o + 8)
        ch, = struct.unpack_from('<I', d, o + 36)
        secs.append(dict(name=nm, va=va, vsize=vs, rawsize=rs, rawptr=rp, chars=ch))
    return dict(data=d, base=base, size=soi, dirs=dirs, secs=secs)


def sec_of(pe, rva):
    for s in pe['secs']:
        if s['va'] <= rva < s['va'] + max(s['vsize'], s['rawsize']):
            return s
    return None


def u64(pe, rva):
    s = sec_of(pe, rva)
    if not s or rva - s['va'] + 8 > s['rawsize']:
        return None
    o = rva - s['va'] + s['rawptr']
    return struct.unpack_from('<Q', pe['data'], o)[0]


def relocs(pe):
    va, sz = pe['dirs'][5]
    out = []
    if not va:
        return out
    s = sec_of(pe, va)
    o = va - s['va'] + s['rawptr']
    end = o + sz
    d = pe['data']
    while o + 8 <= end:
        pg, bs = struct.unpack_from('<II', d, o)
        if bs < 8:
            break
        for k in range(8, bs, 2):
            t, = struct.unpack_from('<H', d, o + k)
            if t >> 12 == 10:
                out.append(pg + (t & 0xFFF))
        o += bs
    return out


def main():
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    verbose = '--verbose' in sys.argv
    orig_p, tree, reb_p, map_p = args[:4]
    orig, reb = load_pe(orig_p), load_pe(reb_p)
    # original names -> original rvas (externs.h: data `/* 0xVA section size */`, functions `/* 0xVA */`)
    fn, data = {}, {}
    for l in open(os.path.join(tree, 'externs.h'), errors='replace'):
        m = re.search(r'\b(\w+)(?:\[\d+\])?;\s*/\* 0x([0-9A-F]+) (\S+) (\d+) \*/', l)
        if m and l.startswith('extern '):
            data[m.group(1)] = (int(m.group(2), 16) - orig['base'], int(m.group(4)))
            continue
        m = re.search(r'\b(\w+)\([^;]*\);\s*/\* 0x([0-9A-F]+) \*/\s*$', l)
        if m and not l.startswith('extern '):
            fn[m.group(1)] = int(m.group(2), 16) - orig['base']
    # macro-redirected user-typed objects are not in this form; they are rare and counted as unmatched
    newrva = {}
    for l in open(map_p, errors='replace'):
        m = re.match(r'\s*([0-9a-f]{8}) ([0-9a-f]{8}) +(\d+) +(\S+)$', l)
        if m and not m.group(4).endswith(')') and m.group(4)[0] != '.':
            newrva.setdefault(m.group(4), int(m.group(1), 16))
    holes = []   # linker-owned ranges (holes.txt): zeros in the rebuilt data image
    if os.path.exists(os.path.join(tree, 'holes.txt')):
        for l in open(os.path.join(tree, 'holes.txt')):
            f = l.split()
            if len(f) >= 2 and not l.startswith('#'):
                holes.append((int(f[0], 16), int(f[0], 16) + int(f[1], 16)))
    holes.sort()
    hkeys = [h[0] for h in holes]

    def in_hole(a, b=None):
        b = a + 1 if b is None else b
        i = bisect.bisect_left(hkeys, b) - 1
        while i >= 0 and holes[i][1] > a:
            if holes[i][0] < b and holes[i][1] > a:
                return True
            i -= 1
        return False

    # start of each data section's block in the rebuilt image: globals.S is the only input that has these section names
    # first in its chunk; lld's map lists it as `<rva> <size> <align> globals_s.o:(.rdata)`
    chunk = {}
    for l in open(map_p, errors='replace'):
        m = re.match(r'\s*([0-9a-f]{8}) ([0-9a-f]{8}) +\d+ +(?:\S*/)?globals_s\.(?:o|obj):\((\S+)\)$', l)
        if m:
            chunk.setdefault(m.group(3), int(m.group(1), 16))

    def anchored(rva):
        """rebuilt rva of an original data address from its section block (the block keeps the image's offsets)"""
        so = sec_of(orig, rva)
        if so is None:
            return None
        init = min(so['rawsize'], so['vsize']) if so['vsize'] else so['rawsize']
        if rva - so['va'] < init:
            return chunk[so['name']] + (rva - so['va']) if so['name'] in chunk else None
        # the zero-filled tail: `<sec>$b`, contiguous after the initialised block (EmitData, since 2026-11-05) -- or `.bss`
        # (older trees: merged after every object's .data, NOT at the image's offset)
        if so['name'] + '$b' in chunk:
            return chunk[so['name'] + '$b'] + (rva - so['va'] - init)
        return chunk['.bss'] + (rva - so['va'] - init) if '.bss' in chunk and so['name'] == '.data' else None

    dstart = sorted((r, n, sz) for n, (r, sz) in data.items())
    dkeys = [d[0] for d in dstart]
    fstart = {r: n for n, r in fn.items()}

    def locate(rva):
        """(symbol, offset) of an original rva: a function start, else the data object holding it."""
        if rva in fstart:
            return fstart[rva], 0
        i = bisect.bisect_right(dkeys, rva) - 1
        if i >= 0:
            r, n, sz = dstart[i]
            s_o, s_t = sec_of(orig, r), sec_of(orig, rva)
            if s_o is not None and s_o is s_t and rva < r + max(sz, 1):
                return n, rva - r
        return None, 0

    stat = dict(sites=0, ok=0, mismatch=0, no_site=0, no_target=0, no_symbol=0, skipped=0)
    bad = []
    sites = relocs(orig)
    skip_names = {'.pdata', '.xdata', '.reloc', '.rsrc', '.edata', '.idata', '.didat'}
    for site in sites:
        s = sec_of(orig, site)
        if s is None or (s['chars'] & 0x20000000) or s['name'] in skip_names:
            stat['skipped'] += 1
            continue
        v = u64(orig, site)
        if v is None:
            stat['skipped'] += 1
            continue
        if in_hole(site, site + 8):
            stat['skipped'] += 1
            continue
        stat['sites'] += 1
        holder, hoff = locate(site)
        if holder is not None and holder in newrva:
            site_new = newrva[holder] + hoff
        else:
            site_new = anchored(site)
            if site_new is None:
                stat['no_site'] += 1
                continue
        tname, toff = locate(v - orig['base'])
        if tname is not None and tname in newrva:
            want = reb['base'] + newrva[tname] + toff
        else:
            t_new = anchored(v - orig['base'])   # a data address outside every object: its place in the section block
            if t_new is None:
                stat['no_target' if tname is None else 'no_symbol'] += 1
                continue
            want = reb['base'] + t_new
        got = u64(reb, site_new)
        if got == want:
            stat['ok'] += 1
        else:
            stat['mismatch'] += 1
            if len(bad) < 40:
                bad.append('site %#x (orig): points to %s, want %s+%#x = %#x' % (site, hex(got) if got is not None else 'none', tname, toff, want))
    print('pointer sites in data: %d (+%d in linker tables / code, skipped)' % (stat['sites'], stat['skipped']))
    print('  match: %(ok)d   mismatch: %(mismatch)d   holder not found: %(no_site)d   target has no symbol in the original tree: %(no_target)d   no symbol in the rebuilt map: %(no_symbol)d' % stat)
    for b in bad:
        print('  MISMATCH', b)
    # bytes of pointer-free objects
    rs = set(sites)
    nobj = nbytes = nbad = 0
    for r, n, sz in dstart:
        so = sec_of(orig, r)
        if so is None or n not in newrva or so['name'] in skip_names or (so['chars'] & 0x20000000):
            continue
        end = min(r + sz, so['va'] + (min(so['rawsize'], so['vsize']) if so['vsize'] else so['rawsize']))
        if end <= r or any(x in rs for x in range(r, end)) or in_hole(r, end):
            continue
        ob = orig['data'][so['rawptr'] + r - so['va']: so['rawptr'] + end - so['va']]
        sr = sec_of(reb, newrva[n])
        if sr is None or newrva[n] - sr['va'] + len(ob) > sr['rawsize']:
            continue
        nb = reb['data'][sr['rawptr'] + newrva[n] - sr['va']: sr['rawptr'] + newrva[n] - sr['va'] + len(ob)]
        nobj += 1
        nbytes += len(ob)
        if nb != ob:
            nbad += 1
            if nbad <= 10:
                print('  BYTES differ: %s (%#x, %d bytes)' % (n, r, len(ob)))
    print('pointer-free data objects compared: %d (%d bytes), differing: %d' % (nobj, nbytes, nbad))
    print('sections        original                              rebuilt')
    fmt = lambda s: '%-8s va %#9x vsize %#9x raw %#8x chars %#010x' % (s['name'], s['va'], s['vsize'], s['rawsize'], s['chars'])
    for i in range(max(len(orig['secs']), len(reb['secs']))):
        a = fmt(orig['secs'][i]) if i < len(orig['secs']) else ' ' * 60
        b = fmt(reb['secs'][i]) if i < len(reb['secs']) else ''
        print('  ' + a + '   ' + b)
    return 1 if stat['mismatch'] or nbad else 0


sys.exit(main())
