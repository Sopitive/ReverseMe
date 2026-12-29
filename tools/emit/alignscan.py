#!/usr/bin/env python3
"""alignscan.py -- static gate for the rebuilt DLL's SSE alignment faults.

Without AVX (the emit target is -msse4.2, legacy encoding), every instruction with an `xmmword ptr` memory
operand requires a 16-byte-aligned address -- except the explicitly unaligned moves (movups/movupd/movdqu/lddqu).
A misaligned one raises #GP, which wine reports as c0000005 with info[1] = -1.

  rip-relative operand  -> the target is known: misaligned = a guaranteed fault (the gate: must be 0)
  rsp/rbp-based         -> the compiler's own frame, aligned by it (not counted)
  any other base reg    -> unprovable statically: counted, so a build can be compared with the original

usage: alignscan.py <dll> [--map lld.map] [--list N]
"""
import re, subprocess, sys, bisect

UNALIGNED_OK = {"movups", "movupd", "movdqu", "lddqu"}
LINE = re.compile(r"^\s*([0-9a-f]+):\s+(\S+)\s+(.*?)(?:\s+# 0x([0-9a-f]+))?$")


def load_map(path, base):
    syms = []
    for ln in open(path, errors="replace"):
        p = ln.split()
        if len(p) >= 4 and re.fullmatch(r"[0-9a-f]{8}", p[0]) and re.match(r"[A-Za-z_]", p[-1]):
            syms.append((int(p[0], 16), p[-1]))
    syms.sort()
    return [a + base for a, _ in syms], [n for _, n in syms]


def main():
    a = sys.argv[1:]
    if not a:
        print(__doc__); return 2
    dll = a[0]
    mp = a[a.index("--map") + 1] if "--map" in a else None
    nlist = int(a[a.index("--list") + 1]) if "--list" in a else 20
    base = 0x180000000
    addrs, names = load_map(mp, base) if mp else ([], [])

    def sym(x):
        i = bisect.bisect_right(addrs, x) - 1
        return f"{names[i]}+0x{x - addrs[i]:X}" if i >= 0 else "?"

    p = subprocess.Popen(["llvm-objdump", "-d", "--no-show-raw-insn", "-M", "intel", "--section=.text", dll],
                         stdout=subprocess.PIPE, text=True, errors="replace")
    total = rip_bad = rip_ok = other = lea_bad = lea_ok = 0
    bad = []
    by_mn = {}
    # register -> image address it holds, from the last `lea reg, [rip + d] # 0xADDR` (cleared on any other write)
    lea = {}
    LEA = re.compile(r"^(r[a-z0-9]+), qword ptr \[rip")
    MEM = re.compile(r"\[([a-z0-9]+)(?: \+ ([a-z0-9]+)(?:\*(\d+))?)?(?: ([+-]) (0x[0-9a-f]+|\d+))?\]")
    for ln in p.stdout:
        if ln.endswith(">:\n") or not ln.strip():   # a new function / gap: forget register contents
            lea.clear()
            continue
        m = LINE.match(ln)
        if not m:
            continue
        ip, mn, ops, tgt = int(m.group(1), 16), m.group(2), m.group(3), m.group(4)
        dst = ops.split(",")[0].strip()
        if "xmmword ptr" not in ops:
            if mn == "lea" and tgt and "[rip" in ops:
                lea[dst] = int(tgt, 16)
            elif mn.startswith("j") or mn in ("call", "ret"):
                if mn != "call":
                    lea.clear()   # a join point may bring other values: stay sound
                else:
                    for r in ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11"):
                        lea.pop(r, None)
            elif dst in lea:
                lea.pop(dst, None)
            continue
        if mn in UNALIGNED_OK:
            continue
        total += 1
        mem = ops[ops.index("xmmword ptr"):]
        if "[rip" in mem and tgt:
            t = int(tgt, 16)
            if t & 15:
                rip_bad += 1
                by_mn[mn] = by_mn.get(mn, 0) + 1
                bad.append((ip, mn, t, "rip"))
            else:
                rip_ok += 1
            continue
        if "[rsp" in mem or "[rbp" in mem:
            continue
        mm = MEM.search(mem)
        known = None
        if mm:
            b, ix, sc, sg, d = mm.group(1), mm.group(2), mm.group(3), mm.group(4), mm.group(5)
            disp = (int(d, 0) if d else 0) * (-1 if sg == "-" else 1)
            # base or index holds a global; the other register's contribution is unknown but, for an indexed
            # vector access, normally a multiple of 16 -- so the global + displacement phase decides
            g = lea.get(b) if b in lea else (lea.get(ix) if ix in lea and (sc in (None, "1")) else None)
            if g is not None:
                known = g + disp
        if known is None:
            other += 1
        elif known & 15:
            lea_bad += 1
            by_mn[mn] = by_mn.get(mn, 0) + 1
            bad.append((ip, mn, known, "via lea"))
        else:
            lea_ok += 1
    p.wait()
    print(f"{dll}: {total} aligned-required xmmword memory operands")
    print(f"  rip-relative: {rip_ok} aligned, {rip_bad} MISALIGNED (guaranteed #GP)")
    print(f"  register holding a lea'd global: {lea_ok} aligned, {lea_bad} MISALIGNED (#GP unless the index offsets it)")
    print(f"  other base register (unprovable): {other}")
    if by_mn:
        print("  misaligned by mnemonic: " + ", ".join(f"{k} {v}" for k, v in sorted(by_mn.items(), key=lambda kv: -kv[1])))
    for ip, mn, t, how in bad[:nlist]:
        print(f"    0x{ip:X} {mn:8s} -> 0x{t:X} (&15={t & 15}, {how})  {sym(ip) if mp else ''}")
    return 1 if (rip_bad or lea_bad) else 0


if __name__ == "__main__":
    sys.exit(main())
