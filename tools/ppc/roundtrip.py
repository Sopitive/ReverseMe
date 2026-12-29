#!/usr/bin/env python3
"""Round-trip check of the disassembler against LLVM's assembler (llvm-mc, powerpc64 big-endian):
sample instruction words of an image, print them with `reverseme ppc decode`, assemble the text with llvm-mc and
compare the encoding with the original word.  Branches with absolute targets, VMX128 words (LLVM has no VMX128) and mftb (LLVM assembles it as mfspr 268) are skipped.
usage: roundtrip.py <reverseme> <pe> [N=200000]"""
import re, struct, subprocess, sys, os, random, tempfile
rm, pe = sys.argv[1], sys.argv[2]
n = int(sys.argv[3]) if len(sys.argv) > 3 else 200000
d = open(pe, 'rb').read()
nt = struct.unpack_from('<I', d, 0x3c)[0]
nsec = struct.unpack_from('<H', d, nt + 6)[0]; opt = nt + 24; so = opt + struct.unpack_from('<H', d, nt + 20)[0]
words = set()
for i in range(nsec):
    o = so + i * 40
    vs, va, rs, rp, = struct.unpack_from('<IIII', d, o + 8); ch = struct.unpack_from('<I', d, o + 36)[0]
    if not ch & 0x20000000: continue
    cnt = min(vs, rs) // 4
    for k in range(0, cnt, max(1, cnt // (n * 2))):
        words.add(struct.unpack_from('>I', d, rp + k * 4)[0])
words = sorted(words); random.seed(1); random.shuffle(words); words = words[:n]
bad = 0; checked = 0; skipped = 0; shown = 0
env = dict(os.environ, REVERSEME_QUIET_NAMES='1')
for b in range(0, len(words), 20000):
    chunk = words[b:b + 20000]
    out = subprocess.run([rm, 'ppc', 'decode'] + ['%08X' % w for w in chunk], capture_output=True, text=True, env=env).stdout.splitlines()
    lines, srcw = [], []
    for w, ln in zip(chunk, out):
        txt = ln.split('  ', 2)[2] if ln.count('  ') >= 2 else ''
        m = txt.split()[0] if txt.split() else ''
        if not txt or txt.startswith('.long') or txt.startswith('mftb') or '128' in m or re.search(r'\b0x8[0-9A-F]{7}\b', txt) or (m.startswith('b') and re.search(r'0x[0-9A-F]{5,}', txt)):
            skipped += 1; continue
        def conv(m):
            return str(int(m.group(1)) * 4 + {'lt': 0, 'gt': 1, 'eq': 2, 'so': 3, 'un': 3}[m.group(2)]) if m.group(2) else m.group(1)
        t2 = re.sub(r'4\*cr(\d)\+(lt|gt|eq|so)', conv, txt)
        t2 = re.sub(r'\b(?:r|f|v|cr)(\d+)\b', lambda m: m.group(1), t2)
        lines.append(t2); srcw.append(w)
    src = '\n'.join('\t' + l for l in lines) + '\n'
    r = subprocess.run(['llvm-mc', '-triple=powerpc64', '-mcpu=pwr7', '-show-encoding'], input=src, capture_output=True, text=True)
    enc = [re.search(r'\[(0x[0-9a-f]{2}),(0x[0-9a-f]{2}),(0x[0-9a-f]{2}),(0x[0-9a-f]{2})\]', x) for x in r.stdout.splitlines() if 'encoding:' in x]
    errs = {}
    for e in r.stderr.split('\n'):
        mm = re.match(r'<stdin>:(\d+):\d+: error', e)
        if mm: errs[int(mm.group(1))] = True
    ei = 0
    for i, (l, w) in enumerate(zip(lines, srcw)):
        if (i + 1) in errs: skipped += 1; continue
        if ei >= len(enc): break
        got = int(''.join(enc[ei].group(k)[2:] for k in range(1, 5)), 16); ei += 1
        checked += 1
        if got != w:
            bad += 1
            if shown < 25: shown += 1; print('MISMATCH %08X %-40s -> llvm %08X' % (w, l, got))
print('roundtrip: %d checked, %d mismatched, %d skipped (branches, VMX128, text llvm-mc rejects)' % (checked, bad, skipped))
sys.exit(1 if bad else 0)
