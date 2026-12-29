"""RVAs reachable from a list through direct calls / tail jumps, to a depth (machfacts.py --only for a big binary).

    python3 -I tools/truthbench/closure.py <pe> <funcs.txt> <rvas.txt> [--depth 3]   -> comma-separated hex RVAs
"""
import sys
import pefile, capstone
from capstone import x86

sys.path.insert(0, __import__("os").path.join(__import__("os").path.dirname(__file__), "..", "emit"))
from machfacts import read_funcs  # noqa: E402

pe = pefile.PE(sys.argv[1], fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
size = {r - base if r >= base else r: s for r, s in read_funcs(sys.argv[2])}
depth = int(sys.argv[sys.argv.index("--depth") + 1]) if "--depth" in sys.argv else 3
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
seen = {int(l.split()[0], 16) for l in open(sys.argv[3]) if l.split() and not l.startswith("#")}
front = set(seen)
for _ in range(depth):
    nxt = set()
    for r in front:
        if r not in size:
            continue
        code = pe.get_data(r, min(size[r], 1 << 16))
        for i in md.disasm(code, base + r):
            if i.mnemonic in ("call", "jmp") and i.operands and i.operands[0].type == x86.X86_OP_IMM:
                t = i.operands[0].imm - base
                if t in size and t not in seen:
                    nxt.add(t)
    seen |= nxt
    front = nxt
print(",".join("%X" % r for r in sorted(seen)))
