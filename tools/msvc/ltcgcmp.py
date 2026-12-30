"""LTCG experiment: compare functions in a /LTCG-linked rebuild (link /MAP) with the stock PE.
usage: tools/.uvenv/bin/python -I tools/msvc/ltcgcmp.py <emit dir> <rebuilt.dll> <rebuilt.map> <stock pe>
Function extent = its .pdata entry, else up to the next public symbol. Same metrics as bytecmp.py."""
import difflib, glob, os, re, statistics, sys
import capstone, pefile

EMIT, DLL, MAP, PE = sys.argv[1:5]
name_va = {}
for p in glob.glob(os.path.join(EMIT, 'src', '*.c')):
    t = open(p, errors='replace').read()
    for m in re.finditer(r'^/\* (0x[0-9A-F]+)\s[^\n]*\n(?:(?:/\*|RM_GS\(|RM_PROBE\()[^\n]*\n)*[^\n]*?\b(\w+)\s*\(', t, re.M):   # RM_GS / RM_PROBE and their comments sit above the signature
        name_va[m.group(2)] = int(m.group(1), 16)
new = pefile.PE(DLL)
pdata = {}
for rf in getattr(new, 'DIRECTORY_ENTRY_EXCEPTION', []):
    pdata.setdefault(rf.struct.BeginAddress, rf.struct.EndAddress)
syms = []
for l in open(MAP, errors='replace'):
    m = re.match(r'\s*0001:[0-9a-f]+\s+(\S+)\s+([0-9a-f]{16})\s+f', l)
    if m: syms.append((int(m.group(2), 16) - new.OPTIONAL_HEADER.ImageBase, m.group(1)))
syms.sort()
stock = pefile.PE(PE, fast_load=True)
sizes = {}
for line in os.popen('"%s" funcs haloreach.dll --all 2>/dev/null' % os.environ.get('REVERSEME', 'reverseme')):
    m = re.match(r'\s+0x([0-9A-F]+)\s+\S+\s+\S+\s+(\d+) b', line)
    if m: sizes[int(m.group(1), 16)] = int(m.group(2))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
mn = lambda b: [i.mnemonic for i in md.disasm(b, 0)]
rows = []
for i, (rva, nm) in enumerate(syms):
    va = name_va.get(nm)
    if va is None or va not in sizes: continue
    end = pdata.get(rva) or (syms[i + 1][0] if i + 1 < len(syms) else rva)
    body = new.get_data(rva, end - rva).rstrip(b'\xcc')
    orig = stock.get_data(va - stock.OPTIONAL_HEADER.ImageBase, sizes[va])
    a, b = mn(orig), mn(body)
    rows.append(dict(va=va, orig=len(orig), new=len(body), ni=len(a),
                     sim=difflib.SequenceMatcher(None, a, b, autojunk=False).ratio() if a and b else 0.0))
import json
json.dump(rows, open(os.path.splitext(DLL)[0] + '.rows.json', 'w'))   # next to the dll, for a per-function join with bytecmp.py's rows.json
n = len(rows); sims = [r['sim'] for r in rows]
print('functions compared:', n)
print('code bytes: stock %d, rebuilt %d' % (sum(r['orig'] for r in rows), sum(r['new'] for r in rows)))
print('similarity median %.3f, insn-weighted %.3f' % (statistics.median(sims), sum(r['sim'] * r['ni'] for r in rows) / sum(r['ni'] for r in rows)))
for lo, hi in [(0, 20), (20, 60), (60, 200), (200, 1 << 30)]:
    b = [r['sim'] for r in rows if lo <= r['ni'] < hi]
    if b: print('  stock %d-%s insns: %6d fns, median sim %.3f' % (lo, hi if hi < 1 << 30 else '', len(b), statistics.median(b)))
