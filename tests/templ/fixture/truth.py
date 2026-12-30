"""Ground truth of the template fixture: {rva (hex): [decorated names]} for every public function symbol of the PDB
(several names on one rva = identical code folded by /OPT:ICF).  Also writes <out>.names.json, the {tool, names:[{rva,name}]}
form `names import --from file` reads.
    python3 -I truth.py <dll> <pdb> <out.json>      needs llvm-pdbutil
"""
import json, re, struct, subprocess, sys

dll, pdb, out = sys.argv[1:4]
data = open(dll, "rb").read()
pe = struct.unpack_from("<I", data, 0x3C)[0]
nsec = struct.unpack_from("<H", data, pe + 6)[0]
opt = struct.unpack_from("<H", data, pe + 20)[0]
secs = []
for i in range(nsec):
    o = pe + 24 + opt + 40 * i
    vs, va = struct.unpack_from("<II", data, o + 8)
    secs.append((va, vs))
txt = subprocess.run(["llvm-pdbutil", "dump", "-publics", pdb], capture_output=True, text=True, check=True).stdout
res = {}
for m in re.finditer(r"S_PUB32 \[size = \d+\] `([^`]+)`\s*\n\s*flags = ([^,\n]*)[^\n]*addr = (\d+):(\d+)", txt):
    name, flags, seg, off = m.group(1), m.group(2), int(m.group(3)), int(m.group(4))
    if "function" not in flags: continue
    rva = secs[seg - 1][0] + off
    res.setdefault("0x%X" % rva, []).append(name)
json.dump(res, open(out, "w"), indent=0, sort_keys=True)
json.dump({"tool": "truth", "names": [{"rva": k, "name": n, "kind": "func"} for k, v in sorted(res.items()) for n in v]}, open(out + ".names.json", "w"))
print("truth: %d function address(es), %d name(s)" % (len(res), sum(len(v) for v in res.values())))
