"""Module-definition file for a hybrid image: the original's export table with each export pointing at the symbol
the emitted tree gives that function.

    tools/.uvenv/bin/python -I tools/emit/exportsdef.py <original pe> <emit dir> <out.def>

<emit dir> holds bytes_syms.tsv or externs.h (`emit` writes the symbol of every function; for a name taken from
the name store it is the stored name, else sub_<VA>). Prints the entry point symbol on stdout (for
`lld-link /entry:`). Forwarded exports are kept as forwarders. Needs pefile."""
import os, re, sys
import pefile

pe_path, emit, out = sys.argv[1:4]
pe = pefile.PE(pe_path)
base = pe.OPTIONAL_HEADER.ImageBase
sym = {}
tsv = os.path.join(emit, "bytes_syms.tsv")
if os.path.exists(tsv):
    for l in open(tsv):
        a = l.rstrip("\n").split("\t")
        if len(a) >= 3 and a[2] in ("code", "chunk"):
            sym.setdefault(int(a[1], 16), a[0])
for m in re.finditer(r"^[^\n]*?\b([A-Za-z_][A-Za-z0-9_]*)\(.*?\);\s*/\* 0x([0-9A-Fa-f]+) \*/$", open(os.path.join(emit, "externs.h"), errors="replace").read(), re.M):
    sym.setdefault(int(m.group(2), 16) - base, m.group(1))
lines = ["LIBRARY %s" % os.path.basename(pe_path), "EXPORTS"]
miss = 0
for e in sorted(pe.DIRECTORY_ENTRY_EXPORT.symbols, key=lambda e: e.ordinal):
    name = e.name.decode() if e.name else None
    if e.forwarder:
        if name:
            lines.append("  %s=%s @%d" % (name, e.forwarder.decode(), e.ordinal))
        continue
    s = sym.get(e.address)
    if s is None:
        miss += 1
        continue
    lines.append("  %s=%s @%d%s" % (name, s, e.ordinal, "" if name else " NONAME") if name else "  %s @%d NONAME" % (s, e.ordinal))
open(out, "w").write("\n".join(lines) + "\n")
ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
print(sym.get(ep, "") if ep else "")
if miss:
    sys.stderr.write("%d exports have no symbol\n" % miss)
