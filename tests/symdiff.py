#!/usr/bin/env python3
"""tests/symdiff.py <reverseme> <file.exe> [N] [seed] -- differential check of `reverseme symbolize`
against `llvm-symbolizer --inlines` on N random .text RVAs of a PE with a PDB.

Compares, per address, the frame chain: names (innermost first) and line numbers. Exits 1 when
more than 2% of addresses differ in their NAMES (the known residue, ~0.5%: identical-code-folded
procedures, where either name is right, and vtable shims, where llvm drops two inline frames that the
PDB records -- e.g. Option::take inlined into call_once_force::closure$0). Line differences are counted but not gated:
llvm's PDB line lookup is wrong in places (checked against the source), so it is no oracle there."""
import random, re, struct, subprocess, sys

def text_ranges(path):
    with open(path, 'rb') as f:
        h = f.read(4096)
    e = struct.unpack_from('<I', h, 0x3C)[0]
    ns, osz = struct.unpack_from('<HH', h, e + 6)[0], struct.unpack_from('<H', h, e + 20)[0]
    out = []
    for i in range(ns):
        s = e + 24 + osz + i * 40
        vs, va, ch = struct.unpack_from('<I', h, s + 8)[0], struct.unpack_from('<I', h, s + 12)[0], struct.unpack_from('<I', h, s + 36)[0]
        if ch & 0x20000000:                       # IMAGE_SCN_MEM_EXECUTE
            out.append((va, va + vs))
    return out

def llvm(exe, rvas):
    r = subprocess.run(['llvm-symbolizer', '--obj=' + exe, '--relative-address', '--inlines', '--no-demangle']
                       + ['0x%x' % a for a in rvas], capture_output=True, text=True)
    blocks = r.stdout.strip('\n').split('\n\n')
    res = []
    for b in blocks:
        ls = b.split('\n'); fr = []
        for i in range(0, len(ls) - 1, 2):
            name = ls[i]; m = re.search(r':(\d+):\d+$', ls[i + 1]); line = int(m.group(1)) if m else 0
            fr.append((name, line))
        res.append(fr)
    return res

def ours(rm, exe, rvas):
    r = subprocess.run([rm, 'symbolize', exe] + ['0x%x' % a for a in rvas], capture_output=True, text=True)
    res = []; cur = None
    for l in r.stdout.split('\n'):
        if not l.startswith('  '):
            if cur is not None: res.append(cur)
            cur = [] if l else None
            continue
        t = l.strip()
        if t == '??': continue
        m = re.match(r'(.*?)(?:\+0x[0-9A-F]+)?(?:  [^ :]+(?::(\d+))?)?(?:   \((?:inlined|public symbol)\))?$', t)
        cur.append((m.group(1), int(m.group(2) or 0)))
    if cur is not None: res.append(cur)
    return res

def main():
    rm, exe = sys.argv[1], sys.argv[2]
    n = int(sys.argv[3]) if len(sys.argv) > 3 else 500
    random.seed(int(sys.argv[4]) if len(sys.argv) > 4 else 1)
    rng = text_ranges(exe)
    total = sum(b - a for a, b in rng)
    rvas = []
    for _ in range(n):
        k = random.randrange(total)
        for a, b in rng:
            if k < b - a: rvas.append(a + k); break
            k -= b - a
    L, O = llvm(exe, rvas), ours(rm, exe, rvas)
    if len(L) != len(O):
        print('symdiff: output count mismatch llvm=%d ours=%d' % (len(L), len(O))); return 1
    bad, badline = [], []
    for a, l, o in zip(rvas, L, O):
        l = [x for x in l if x[0] != '??']
        # llvm names some outer frames by their mangled public symbol (_R... Rust v0, ?... MSVC) where the PDB
        # procedure record has the readable name; a mangled llvm name matches any name in that slot.
        # Identical-code folding puts several procedures at one address; either name is correct, so an outermost
        # name that differs only in its generic arguments (<...>) counts as the same.
        strip = lambda n: n.split('<', 1)[0]
        names_ok = len(l) == len(o) and all(a[0] == b[0] or a[0].startswith(('_R', '?')) or
                                             (i == len(l) - 1 and strip(a[0]) == strip(b[0])) for i, (a, b) in enumerate(zip(l, o)))
        if not names_ok: bad.append((a, l, o))
        elif [x[1] for x in l] != [x[1] for x in o]: badline.append((a, l, o))
    # Lines are reported, not gated: llvm-symbolizer's native PDB line lookup is itself wrong in places
    # (docs/PROFILER-LANDSCAPE.md §5 has two verified-by-source cases where ReverseMe is right).
    print('symdiff: %d addrs, %d same frames, %d differ in names, %d differ only in a line number'
          % (len(rvas), len(rvas) - len(bad) - len(badline), len(bad), len(badline)))
    for a, l, o in bad[:6]:
        print('  NAME 0x%x\n    llvm: %s\n    ours: %s' % (a, l, o))
    for a, l, o in badline[:3]:
        print('  line 0x%x\n    llvm: %s\n    ours: %s' % (a, l, o))
    return 1 if len(bad) * 50 > len(rvas) else 0

sys.exit(main())
