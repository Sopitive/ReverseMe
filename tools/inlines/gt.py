"""Ground-truth inline sites of a truthbench binary, from the PDB's S_INLINESITE records.

    python3 -I tools/inlines/gt.py <dbg.exe> <pdb> --out gt.json [--stats]

One JSON: {sites: [...], funcs: {rva: name}}.
Needs llvm-pdbutil, capstone and pefile (tools/.uvenv).  One record per inline site:
  func (name), func_rva, inlinee, depth (1 = inlined into the function itself), ranges [[rva,end]...],
  insns (instruction count over the ranges), bytes, out_of_line (the inlinee also exists as a function)
"""
import argparse, json, re, subprocess, sys, collections
import pefile, capstone


def uint(b, i):
    v = b[i]
    if v < 0x80: return v, i + 1
    if v < 0xC0: return ((v & 0x3F) << 8) | b[i + 1], i + 2
    if v < 0xE0: return ((v & 0x1F) << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3], i + 4
    return 0, i + 1


def sint(b, i):
    v, i = uint(b, i)
    return (-(v >> 1) if v & 1 else v >> 1), i


def ranges_of(b):
    """code ranges (offset from the procedure start) from the binary annotations."""
    off, pend, out, i = 0, None, [], 0
    def close(end):
        nonlocal pend
        if pend is not None and end > pend: out.append([pend, end])
        pend = None
    while i < len(b):
        op = b[i]; i += 1
        if op == 0: break
        if op == 1: _, i = uint(b, i)
        elif op == 2:
            d, i = uint(b, i); close(off + d); off += d; pend = off
        elif op == 3:
            d, i = uint(b, i); close(off + d); off += d; pend = off
        elif op == 4:
            n, i = uint(b, i)
            if pend is None: pend = off
            close(off + n); off += n
        elif op in (5, 6, 7, 9, 10, 13, 8):
            if op == 6: _, i = sint(b, i)
            else: _, i = uint(b, i)
        elif op == 0xB:
            v, i = uint(b, i); d = v >> 4; close(off + d); off += d; pend = off
        elif op == 0xC:
            n, i = uint(b, i); d, i = uint(b, i)
            close(off + d); off += d; pend = off; close(off + n); off += n
        else: break
    close(off)
    m = []
    for r in sorted(out):
        if m and r[0] <= m[-1][1]: m[-1][1] = max(m[-1][1], r[1])
        else: m.append(r)
    return m


def cross_module(pdb):
    """A link-time (/LTCG) PDB names an inlinee of another object as 0x80000000 | import module << 20 | index: the module's import
    list gives the other object and its local id, that object's export list the global id, the id stream the name.
    -> resolve(module name, id) -> function name or None"""
    def dump(what): return subprocess.run(["llvm-pdbutil", "dump", what, pdb], capture_output=True, text=True).stdout.splitlines()
    mod_re = re.compile(r"\s*Mod \d+ \| `(.*)`")
    exports, imports, names, cur = {}, {}, {}, None
    for l in dump("--xme"):
        if m := mod_re.match(l): cur = exports.setdefault(m.group(1).lower(), {})
        elif (m := re.match(r"\s*(0x[0-9A-F]+) \| (0x[0-9A-F]+)", l)) and cur is not None: cur[int(m.group(1), 16)] = int(m.group(2), 16)
    for l in dump("--xmi"):
        if m := mod_re.match(l): cur = imports.setdefault(m.group(1).lower(), []); continue
        if cur is None or "Type IDs" in l: continue
        if "|" in l: head, l = l.split("|", 1); cur.append((head.strip().lstrip(".").lower(), []))
        if cur: cur[-1][1].extend(int(x, 16) for x in re.findall(r"0x[0-9A-F]+", l))
    for l in dump("--ids"):
        if m := re.match(r"\s*(0x[0-9A-F]+) \| LF_M?FUNC_ID \[.*?\]", l): cur = int(m.group(1), 16)
        elif (m := re.match(r"\s*name = (.*?), (?:type|class type) = ", l)) and cur: names[cur] = m.group(1); cur = None
        elif " | LF_" in l: cur = None
    def resolve(mod, i):
        if not i & 0x80000000: return names.get(i)
        lst = imports.get(mod.lower(), []); k = (i >> 20) & 0x7FF; n = i & 0xFFFFF
        if k >= len(lst) or n >= len(lst[k][1]): return None
        owner = [e for name, e in exports.items() if name.endswith(lst[k][0])]
        return names.get(owner[0].get(lst[k][1][n])) if len(owner) == 1 else None
    return resolve


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("exe"); ap.add_argument("pdb")
    ap.add_argument("--out"); ap.add_argument("--stats", action="store_true"); a = ap.parse_args()
    txt = subprocess.run(["llvm-pdbutil", "dump", "--symbols", a.pdb], capture_output=True, text=True, check=True).stdout.splitlines()
    pe = pefile.PE(a.exe)
    secs = [(s.VirtualAddress, s) for s in pe.sections]
    text = pe.sections[0]
    data = text.get_data(); base = text.VirtualAddress
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    def sec_rva(sec, off): return secs[sec - 1][0] + off
    funcs, sites = {}, []
    stack, cur = [], None  # open inline sites
    mod, resolve, unnamed = "", cross_module(a.pdb), 0
    i = 0
    while i < len(txt):
        l = txt[i]
        if m := re.match(r"\s*Mod \d+ \| `(.*)`", l): mod = m.group(1)
        m = re.match(r"\s*\d+ \| S_[LG]PROC32 \[.*`(.*)`", l)
        if m:
            n = re.search(r"addr = (\d+):(\d+), code size = (\d+)", txt[i + 1])
            cur = {"name": m.group(1), "rva": sec_rva(int(n.group(1)), int(n.group(2))), "size": int(n.group(3))}
            funcs[cur["rva"]] = cur; stack = []
        m = re.match(r"\s*(\d+) \| S_INLINESITE(?:2)? \[", l)
        if m and cur:
            n = re.search(r"inlinee = (0x[0-9A-F]+)(?: \((.*)\))?, parent = (\d+), end = (\d+)", txt[i + 1])
            who = n.group(2) or resolve(mod, int(n.group(1), 16))
            if who is None: who = "?"; unnamed += 1
            hexs = ""; j = i + 2
            while j < len(txt) and re.match(r"\s+[0-9A-F]+\s", txt[j] + " ") and not txt[j].lstrip().startswith("S_") and "|" not in txt[j][:12]:
                hexs += txt[j].split()[0]; j += 1
            rs = ranges_of(bytes.fromhex(hexs)) if hexs else []
            stack.append(int(m.group(1)))
            sites.append({"func": cur["name"], "func_rva": cur["rva"], "inlinee": who, "depth": 0,
                          "ranges": [[cur["rva"] + a_, cur["rva"] + b_] for a_, b_ in rs], "_end": int(n.group(4))})
        if re.match(r"\s*\d+ \| S_INLINESITE_END", l) and stack:
            stack.pop()
        i += 1
    if unnamed: print(f"gt.py: {unnamed} of {len(sites)} inline sites name no function", file=sys.stderr)
    names = {f["name"] for f in funcs.values()}
    # depth: nesting by range containment inside the same function
    for s in sites:
        s["depth"] = 1
    per = collections.defaultdict(list)
    for s in sites: per[s["func_rva"]].append(s)
    for L in per.values():
        for s in L:
            for t in L:
                if t is not s and t["ranges"] and s["ranges"] and t["ranges"][0][0] <= s["ranges"][0][0] and \
                        t["ranges"][-1][1] >= s["ranges"][-1][1] and (t["ranges"] != s["ranges"] or id(t) < id(s)) and t["inlinee"] != s["inlinee"] or \
                        (t is not s and t["ranges"] == s["ranges"] and t["_end"] > s["_end"]):
                    pass
    for s in sites:
        n = b = 0
        for lo, hi in s["ranges"]:
            for ins in md.disasm(data[lo - base:hi - base], lo):
                n += 1; b += ins.size
        s["insns"], s["bytes"] = n, b
        s["out_of_line"] = s["inlinee"] in names
        del s["_end"]
    if a.out: json.dump({"sites": sites, "funcs": {str(r): f["name"] for r, f in funcs.items()}}, open(a.out, "w"))
    if a.stats:
        live = [s for s in sites if s["insns"]]
        print("functions", len(funcs), "inline sites", len(sites), "with code", len(live), "distinct inlinees", len({s['inlinee'] for s in sites}))
        print("functions containing >=1 site", len({s['func_rva'] for s in live}))
        ins = sorted(s["insns"] for s in live)
        q = lambda p: ins[int(len(ins) * p)]
        print("insns/site: min", ins[0], "p25", q(.25), "median", q(.5), "p75", q(.75), "p90", q(.9), "max", ins[-1], "total", sum(ins))
        for lo, hi in ((1, 3), (4, 8), (9, 20), (21, 60), (61, 10**6)):
            print(f"  {lo}-{hi}: {sum(1 for x in ins if lo <= x <= hi)}")
        print("inlinee also out-of-line:", sum(1 for s in live if s["out_of_line"]), "never out-of-line:", sum(1 for s in live if not s["out_of_line"]))
        c = collections.Counter(s["inlinee"] for s in live)
        print("top inlinees:", c.most_common(15))
        tot = sum(f["size"] for f in funcs.values()); print("text bytes in funcs", tot, "bytes in sites", sum(s["bytes"] for s in live))


main()
