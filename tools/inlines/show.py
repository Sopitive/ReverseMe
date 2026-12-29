"""Show a true site next to its template: python3 -I show.py gt.json dbg.exe <idx|inlinee> [n]"""
import json, sys, pefile, capstone
gt = json.load(open(sys.argv[1])); pe = pefile.PE(sys.argv[2]); t = pe.sections[0]; data = t.get_data(); base = t.VirtualAddress
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
names = {v: int(k) for k, v in gt["funcs"].items()}; sizes = {}
def dis(lo, hi):
    return [f"{i.address:6x}  {i.mnemonic:6s} {i.op_str}" for i in md.disasm(data[lo - base:hi - base], lo)]
want = sys.argv[3]; k = int(sys.argv[4]) if len(sys.argv) > 4 else 0
c = [s for s in gt["sites"] if s["inlinee"] == want and s["out_of_line"]][k:k + 1]
for s in c:
    print("SITE in", s["func"], hex(s["func_rva"]), s["ranges"], s["insns"])
    for lo, hi in s["ranges"]: print("\n".join(dis(lo, hi)))
    r = names[want]; fs = sorted(int(x) for x in gt["funcs"])
    nxt = [x for x in fs if x > r][0]
    print("TEMPLATE", want, hex(r)); print("\n".join(dis(r, nxt)))
