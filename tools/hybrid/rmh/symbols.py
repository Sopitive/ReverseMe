"""symbols: names -> original addresses (the emit tree's syms.tsv), the module's function list, compiler libcalls."""
import re

FUNC_LINE = re.compile(r"^\s*0x([0-9A-Fa-f]+)\s+(\S+)\s+\S+\+0x[0-9A-Fa-f]+\s+(\d+) b")
LIBCALLS = {"memcpy": ["memcpy"], "memset": ["memset"], "memmove": ["memmove"],
            "__chkstk": ["__chkstk", "_alloca_probe", "__alloca_probe"]}


def read_funcs(path, base):
    """[(rva, size, name)] from `reverseme funcs <module> --all`."""
    out = []
    for ln in open(path, errors="replace"):
        m = FUNC_LINE.match(ln)
        if m:
            out.append((int(m.group(1), 16) - base, int(m.group(3)), m.group(2).rstrip("?")))
    out.sort()
    return out


class Syms:
    def __init__(self, funcs):
        self.map, self.kind = {}, {}
        self.funcs = funcs
        names = {}
        for rva, size, nm in funcs:
            names.setdefault(nm, rva)
        self.libcalls = {}
        for sym, cands in LIBCALLS.items():
            for c in cands:
                if c in names:
                    self.libcalls[sym] = names[c]
                    break

    def load_tsv(self, path):
        for ln in open(path):
            if ln.startswith("#") or not ln.strip():
                continue
            n, r, k = ln.rstrip("\n").split("\t")
            self.map[n] = int(r, 16)
            self.kind[n] = k
        return self

    def lookup(self, name):
        if name == "__ImageBase":
            return 0
        if name in self.map:
            return self.map[name]
        if name in self.libcalls:
            return self.libcalls[name]
        if name.startswith("sub_") and re.fullmatch(r"sub_[0-9A-Fa-f]{9,}", name):
            return int(name[4:], 16) - self.base_hint
        return None

    base_hint = 0x180000000
