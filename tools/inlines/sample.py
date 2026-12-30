"""Print random detected sites side by side for hand checking:
    python3 -I sample.py <module.dll> det.json funcs.json N [seed] [conf] [min_len]
det.json: `reverseme inlines M --json`; funcs.json: `reverseme funcs M --all --json`."""
import json, random, sys, pefile, capstone
pe = pefile.PE(sys.argv[1]); det = json.load(open(sys.argv[2])); funcs = json.load(open(sys.argv[3]))["functions"]
n = int(sys.argv[4]); random.seed(int(sys.argv[5]) if len(sys.argv) > 5 else 1)
conf = int(sys.argv[6]) if len(sys.argv) > 6 else 2; minlen = int(sys.argv[7]) if len(sys.argv) > 7 else 8
size = {int(f["rva"], 16): f["size"] for f in funcs}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
def dis(a, b):
    return [f"{i.address - pe.OPTIONAL_HEADER.ImageBase:7x}  {i.mnemonic:6s} {i.op_str}" for i in md.disasm(pe.get_data(a, b - a), pe.OPTIONAL_HEADER.ImageBase + a)]
S = [s for s in det["sites"] if s["kind"] == "t" and s["conf"] == conf and s["len"] >= minlen]
for s in random.sample(S, min(n, len(S))):
    print("=" * 78)
    print(f"SITE func {s['func']:#x} region {s['start']:#x}..{s['end']:#x}  template {s['template']:#x} {s['template_name']}  matched {s['matched']}/{s['len']} skipped {s['skipped']} {s['bindings']}")
    print("-- region"); print("\n".join(dis(s["start"], s["end"])))
    print("-- template"); print("\n".join(dis(s["template"], s["template"] + min(size.get(s["template"], 64), 160))))
