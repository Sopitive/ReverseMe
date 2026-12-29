"""Compare recompiled functions with the stock PE.

usage: python3 -I tools/emit/bytecmp.py <emit dir> <obj dir> <pe> [--module NAME] [--reverseme PATH]

  <emit dir>  a `reverseme emit` tree (its src/*.c name each function by the `/* 0x18... */` comment)
  <obj dir>   the compiled objects, .o or .obj (COFF), one section per function: MSVC `cl /c /Gy`
              (`make -C <emit dir>` of an `emit --target msvc` tree, or tools/msvc/build.py), or clang
              `-c -O2 -ffunction-sections -fms-extensions -fno-asynchronous-unwind-tables
              --target=x86_64-pc-windows-msvc` per src/*.c
  <pe>        the original binary
  --module    the module name `reverseme funcs` knows (default: the file name of <pe>)
  --reverseme the reverseme executable that gives the function sizes (default: $REVERSEME, else `reverseme`)
Writes rows.json next to <obj dir> (one object per function: va, name, orig, new, exact, exact_reloc, regs_only, sim,
ni_orig, ni_new -- `reverseme db <module> --import-bytecmp rows.json` loads it) and prints a summary.
The exact / reloc-masked match needs nothing beyond the standard library; capstone (optional) adds the
mnemonic similarity columns (docs/BYTECMP.md)."""
import difflib, glob, json, os, re, struct, sys, statistics
try:
    import capstone
except ImportError:   # the match columns do not need a disassembler; only `sim` does
    capstone = None

EMIT, OBJ, PE = sys.argv[1], sys.argv[2], sys.argv[3]
def _opt(k, d):
    return sys.argv[sys.argv.index(k) + 1] if k in sys.argv[4:] and sys.argv.index(k) + 1 < len(sys.argv) else d
MODULE = _opt('--module', os.path.basename(PE))
REVERSEME = _opt('--reverseme', os.environ.get('REVERSEME') or 'reverseme')

# name -> VA from the `/* 0x18... */` comment before each definition
name_va = {}
for p in glob.glob(os.path.join(EMIT, 'src', '*.c')):
    va = None
    for line in open(p, errors='replace'):
        m = re.match(r'/\* (0x[0-9A-F]+)\s', line)
        if m: va = int(m.group(1), 16); continue
        if va is not None:
            m = re.search(r'\b([A-Za-z_][A-Za-z0-9_]*)\s*\(', line)
            if m and not line.startswith((' ', '\t', '/', '#', 'RM_GS(', 'RM_PROBE(')):   # RM_GS / RM_PROBE: per-function frame hints above the signature
                name_va[m.group(1)] = va; va = None

def coff_functions(path):
    d = open(path, 'rb').read()
    _, nsec, _, symoff, nsym, opt, _ = struct.unpack_from('<HHIIIHH', d, 0)
    strtab = symoff + nsym * 18
    secs = []
    for i in range(nsec):
        o = 20 + opt + i * 40
        _, _, _, size, raw, rel, _, nrel, _, ch = struct.unpack_from('<8sIIIIIIHHI', d, o)
        relocs = [struct.unpack_from('<I', d, rel + k * 10)[0] for k in range(nrel)]
        secs.append((size, raw, ch, relocs))
    out = {}
    i = 0
    while i < nsym:
        o = symoff + i * 18
        nm = d[o:o + 8]
        if nm[:4] == b'\0\0\0\0':
            so = struct.unpack_from('<I', nm, 4)[0]
            nm = d[strtab + so:d.index(b'\0', strtab + so)]
        else:
            nm = nm.rstrip(b'\0')
        val, sec, typ, cls, naux = struct.unpack_from('<IhHBB', d, o + 8)
        if sec > 0 and (typ >> 4) == 2 and cls in (2, 3) and val == 0:   # a function at section start: external, or static (msvc file-local helpers)
            size, raw, ch, relocs = secs[sec - 1]
            if ch & 0x20:
                out[nm.decode(errors='replace')] = (d[raw:raw + size], relocs)
        i += 1 + naux
    return out

class _Pe:   # just enough PE to read bytes at an RVA (was pefile)
    def __init__(self, path):
        self.b = open(path, 'rb').read()
        e = struct.unpack_from('<I', self.b, 0x3C)[0]
        nsec, osz = struct.unpack_from('<H', self.b, e + 6)[0], struct.unpack_from('<H', self.b, e + 20)[0]
        self.base = struct.unpack_from('<Q', self.b, e + 24 + 24)[0]
        self.secs = [struct.unpack_from('<IIII', self.b, e + 24 + osz + 40 * i + 8) for i in range(nsec)]   # vsize, va, rawsize, raw
    def get_data(self, rva, n):
        for vs, va, rs, ra in self.secs:
            if va <= rva < va + max(vs, rs):
                o = rva - va; return self.b[ra + o:ra + min(o + n, rs)] + bytes(max(0, o + n - rs))
        return b''
pe = _Pe(PE)
img_base = pe.base
sizes = {}
for line in os.popen('"%s" funcs "%s" --all 2>/dev/null' % (REVERSEME, MODULE)):
    m = re.match(r'\s+0x([0-9A-F]+)\s+\S+\s+\S+\s+(\d+) b', line)
    if m: sizes[int(m.group(1), 16)] = int(m.group(2))

def masked(a, b, relocs):
    # equal once the 4-byte fields the object's relocations patch (call/jmp/rip-relative targets) are zeroed
    if len(a) != len(b): return False
    a, b = bytearray(a), bytearray(b)
    for r in relocs:
        a[r:r + 4] = b[r:r + 4] = bytes(len(a[r:r + 4]))
    return a == b

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64) if capstone else None
def mnems(b):
    return [i.mnemonic for i in md.disasm(b, 0)] if md else []

# "registers only": the same instructions with the same operands once every register name is reduced to its size class,
# branch / call targets are masked (code moves when an encoding grows a REX prefix) and RIP-relative displacements are
# masked (the relocation patches them). Stack offsets, immediates and memory shapes stay exact.
_REG = re.compile(r'\b(?:[re]?(?:ax|bx|cx|dx|si|di|bp|sp)|[abcd][lh]|(?:si|di|bp|sp)l|r(?:[89]|1[0-5])[dwb]?|[xyz]mm(?:[12]?[0-9]|3[01]))\b')
def _rclass(m):
    r = m.group(0)
    if r[0] in 'xyz': return r[0] + 'mm'
    if r.startswith('r') and (r[-1].isdigit() or r in ('rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'rsp')): return 'R64'
    if r.startswith('e') or r.endswith('d'): return 'R32'
    if r.endswith(('l', 'h', 'b')): return 'R8'
    return 'R16'
def norm(b):
    out = []
    for i in md.disasm(b, 0):
        ops = i.op_str
        if i.mnemonic == 'call' or i.mnemonic.startswith('j') or i.mnemonic.startswith('loop'):
            ops = 'T' if re.fullmatch(r'0x[0-9a-f]+', ops) else _REG.sub(_rclass, ops)
        else:
            ops = re.sub(r'rip \+ 0x[0-9a-f]+|rip - 0x[0-9a-f]+', 'rip+D', ops)
            ops = _REG.sub(_rclass, ops)
        out.append((i.mnemonic, ops))
    return out

rows = []
for o in glob.glob(os.path.join(OBJ, '*.o')) + glob.glob(os.path.join(OBJ, '*.obj')):
    for nm, (body, relocs) in coff_functions(o).items():
        va = name_va.get(nm)
        if va is None or va not in sizes: continue
        osz = sizes[va]
        orig = pe.get_data(va - img_base, osz)
        a, b = mnems(orig), mnems(body)
        sim = difflib.SequenceMatcher(None, a, b, autojunk=False).ratio() if a and b else 0.0
        ex = masked(orig, body, relocs)
        regs = True if ex else (None if not md else (len(a) == len(b) and a == b and norm(orig) == norm(body)))   # None: no capstone, not checked
        rows.append(dict(va=va, name=nm, orig=osz, new=len(body), exact=orig == body, exact_reloc=ex, regs_only=regs, sim=sim,
                         ni_orig=len(a), ni_new=len(b)))

json.dump(rows, open(os.path.join(os.path.dirname(OBJ), 'rows.json'), 'w'))
n = len(rows)
print('functions compared:', n)
if n == 0:   # nothing compiled (every file failed, or the objects are elsewhere): rows.json is empty, say so plainly
    print('no compiled function matched the tree: check that <obj dir> holds the compiled objects of <emit dir>')
    sys.exit(3)
print('byte-identical:', sum(r['exact'] for r in rows))
print('byte-identical outside relocation fields:', sum(r['exact_reloc'] for r in rows))
print('same instructions, registers only differ:', sum(bool(r['regs_only']) and not r['exact_reloc'] for r in rows) if md else 'not checked (needs capstone)')
tot_o, tot_n = sum(r['orig'] for r in rows), sum(r['new'] for r in rows)
print('total code bytes: stock %d, rebuilt %d (%.2fx)' % (tot_o, tot_n, tot_n / tot_o))
ratios = sorted(r['new'] / r['orig'] for r in rows if r['orig'])
print('size ratio rebuilt/stock: median %.2f, p10 %.2f, p90 %.2f' % (statistics.median(ratios), ratios[n // 10], ratios[9 * n // 10]))
sims = [r['sim'] for r in rows]
if not md:
    print('(capstone not installed: similarity columns skipped)'); sys.exit(0)
print('instruction-sequence similarity: mean %.3f, median %.3f' % (statistics.mean(sims), statistics.median(sims)))
for lo, hi in [(1.0, 1.01), (0.9, 1.0), (0.7, 0.9), (0.5, 0.7), (0.0, 0.5)]:
    k = sum(lo <= s < hi for s in sims)
    print('  sim %.1f-%.1f: %6d (%.1f%%)' % (lo, min(hi, 1.0), k, 100.0 * k / n))
wsim = sum(r['sim'] * r['ni_orig'] for r in rows) / max(1, sum(r['ni_orig'] for r in rows))
print('insn-weighted similarity: %.3f' % wsim)
for lo, hi in [(0, 20), (20, 60), (60, 200), (200, 1 << 30)]:
    b = [r['sim'] for r in rows if lo <= r['ni_orig'] < hi]
    if b: print('  stock %d-%s insns: %6d fns, median sim %.3f' % (lo, hi if hi < 1 << 30 else '', len(b), statistics.median(b)))
