#!/usr/bin/env python3
"""floatconv.py <emit-dir> -- float values the rebuilt C converts to integers where the machine code copies bits.

Runs the tree's clang (uninit.py's flags) with -fsyntax-only -Wfloat-conversion over every source. dc writes every real
conversion as an explicit cast (cvttss2si -> `(int)f`), so an IMPLICIT float-to-integer conversion is the printer
assigning a float value to an integer-typed variable or memory: C converts the number, the original moved the register.
  `v36 = COERCE_FLOAT(v36) + v46;`   (v36 an int holding float bits: the sum truncated to an integer)
  `*(_UOWORD *)a1 = a2;`             (movss + movups: {a2, 0, 0, 0}; C called __fixunssfti -- sub_180165A3C)
Exit status 1 when anything is left.
"""
import os, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from uninit import flags


def main():
    if len(sys.argv) < 2:
        print(__doc__); return 2
    d = sys.argv[1]
    cmd = [f for f in flags(d) if not f.startswith("-Wuninitialized") and not f.startswith("-Wsometimes")] + ["-Wfloat-conversion"]
    srcs = sorted(os.path.join("src", f) for f in os.listdir(os.path.join(d, "src")) if f.endswith(".c"))
    if os.path.exists(os.path.join(d, "globals.c")): srcs.append("globals.c")
    run = lambda f: subprocess.run(cmd + [f], cwd=d, capture_output=True, text=True).stderr
    with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 8)) as ex: outs = list(ex.map(run, srcs))
    hits = sorted({(m.group(1), int(m.group(2)), m.group(3)) for o in outs
                   for m in re.finditer(r"^(\S+?):(\d+):\d+: warning: implicit conversion turns floating-point number into integer: ('[^']*' to '[^']*')", o, re.M)})
    cache, bad = {}, []
    for f, ln, what in hits:
        if f not in cache: cache[f] = open(os.path.join(d, f), errors="replace").read().split("\n")
        L = cache[f]
        va = next((int(h.group(1), 16) for k in range(ln - 1, -1, -1) for h in [re.match(r"/\* (0x[0-9A-Fa-f]+) ", L[k])] if h), 0)
        bad.append(f"{f}:{ln} in 0x{va:X}: {what}: {L[ln - 1].strip()[:80]}")
    print(f"floatconv: {len(bad)} implicit float-to-integer conversion(s)")
    for b in bad[:20]: print("  " + b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
