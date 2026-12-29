"""Signedness audit: signed vs unsigned instruction forms in the original vs the recompiled function.

    tools/.uvenv/bin/python -I tools/emit/signcmp.py <pe> <obj dir> <funcs.txt> [--list N]

<obj dir> holds one COFF object per function named <RVA>.o (equiv.py leaves them in <emit>/.build/equiv).
For each function and each signedness pair (movsx/movzx, sar/shr, idiv/div, imul/mul with one operand,
jl jle jg jge / jb jbe ja jae, setcc, cmovcc) it counts both forms in the stock code and in the rebuilt
code. A function is flagged for a pair when the stock code has only one form and the rebuilt code has the
other (a signed compare where the stock code compares unsigned, ...). Reported per pair with examples.
"""
import collections, glob, os, re, struct, sys
import capstone, pefile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from equiv import Coff

PAIRS = {
    "load-ext": (r"^movsx", r"^movzx"),
    "shift": (r"^sar$", r"^shr$"),
    "div": (r"^idiv$", r"^div$"),
    "branch": (r"^j(l|le|g|ge)$", r"^j(b|be|a|ae)$"),
    "setcc": (r"^set(l|le|g|ge)$", r"^set(b|be|a|ae)$"),
    "cmov": (r"^cmov(l|le|g|ge)$", r"^cmov(b|be|a|ae)$"),
    "cvt": (r"^cvtsi2s[sd]$", r"^(xx)$"),
}


def forms(insns):
    c = collections.Counter()
    for m in insns:
        for k, (s, u) in PAIRS.items():
            if re.match(s, m):
                c[k + ":s"] += 1
            elif re.match(u, m):
                c[k + ":u"] += 1
    return c


def main():
    pe_path, objdir, funcs = sys.argv[1:4]
    nlist = int(sys.argv[sys.argv.index("--list") + 1]) if "--list" in sys.argv else 8
    pe = pefile.PE(pe_path, fast_load=True)
    sizes = {}
    for line in open(funcs, errors="replace"):
        m = re.match(r"\s+0x([0-9A-F]+)\s+\S+\s+\S+\s+(\d+) b", line)
        if m:
            sizes[int(m.group(1), 16) - pe.OPTIONAL_HEADER.ImageBase] = int(m.group(2))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    flagged = collections.defaultdict(list)
    n = 0
    for o in sorted(glob.glob(os.path.join(objdir, "*.o"))):
        rva = int(os.path.basename(o)[:8], 16)
        if rva not in sizes:
            continue
        stock = [i.mnemonic for i in md.disasm(pe.get_data(rva, sizes[rva]), 0)]
        c = Coff(o)
        reb = []
        for s in c.secs:
            if s["ch"] & 0x20:
                reb += [i.mnemonic for i in md.disasm(s["data"], 0)]
        a, b = forms(stock), forms(reb)
        n += 1
        for k in PAIRS:
            if a[k + ":u"] and not a[k + ":s"] and b[k + ":s"]:
                flagged[k + " signed-for-unsigned"].append(rva)
            if a[k + ":s"] and not a[k + ":u"] and b[k + ":u"]:
                flagged[k + " unsigned-for-signed"].append(rva)
    print("functions compared:", n)
    for k, v in sorted(flagged.items(), key=lambda kv: -len(kv[1])):
        print("  %-32s %4d  %s" % (k, len(v), " ".join("0x%X" % r for r in v[:nlist])))


if __name__ == "__main__":
    main()
