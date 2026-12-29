#!/usr/bin/env python3
"""uninit.py <emit-dir> -- locals the rebuilt C reads before anything writes them.

Runs the emit tree's own clang (TARGET_FLAGS / LANG_FLAGS from its Makefile, minus -w) with -fsyntax-only
-Wuninitialized -Wsometimes-uninitialized over every source. Each hit is a value the decompiler lost on the way in:
a parameter list that stopped short of what the callers pass (sub_1801939F8: 30 arguments cut to 24, args 25-30
turned into locals, one stored as the pointer at +0x170 that BipedInput_BuildAndValidateCommand dereferenced).

Not counted:
  * `vX = vX & vY` with `vY = 0` just before: MSVC's `and qword [rsp+N], 0` zeroing a slot (undef & 0 is 0).
  * functions in FAITHFUL below: verified that the original machine code reads the same unwritten frame slot.
Exit status 1 when anything is left.
"""
import os, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

# va -> why the original reads the slot unwritten too (checked by hand against the original's disassembly)
FAITHFUL = {
    0x1803636DC: "r10d > 3 path: `mov r12, [rsp+0xE0]` at 0x1803638D2 with nothing on that path writing [rsp+0xE0]",
}


def flags(d):
    mk = open(os.path.join(d, "Makefile")).read()
    get = lambda k: (re.search(r"^%s\s*=\s*(.*)$" % k, mk, re.M) or [None, ""])[1].split()
    cc = (get("CC") or ["clang"])[0]
    lang = [f for f in get("LANG_FLAGS") if f != "-w" and not f.startswith("-Wno-")]
    return [cc] + get("TARGET_FLAGS") + lang + ["-fsyntax-only", "-Wno-everything", "-Wuninitialized", "-Wsometimes-uninitialized"]


def main():
    if len(sys.argv) < 2:
        print(__doc__); return 2
    d = sys.argv[1]
    cmd = flags(d)
    srcs = sorted(os.path.join("src", f) for f in os.listdir(os.path.join(d, "src")) if f.endswith(".c"))
    if os.path.exists(os.path.join(d, "globals.c")): srcs.append("globals.c")
    run = lambda f: subprocess.run(cmd + [f], cwd=d, capture_output=True, text=True).stderr
    with ThreadPoolExecutor(max_workers=os.cpu_count() or 8) as ex: outs = list(ex.map(run, srcs))
    hits = set()
    for o in outs:
        for m in re.finditer(r"^(\S+?):(\d+):\d+: warning: variable '(\w+)' is (?:uninitialized|used uninitialized)[^\n]*", o, re.M):
            hits.add((m.group(1), int(m.group(2)), m.group(3)))
    cache, bad = {}, []
    for f, ln, var in sorted(hits):
        if f not in cache: cache[f] = open(os.path.join(d, f), errors="replace").read().split("\n")
        L = cache[f]; line = L[ln - 1]
        a = re.match(r"\s*(\w+) = \1 & (?:\(\w+\))?(\w+);", line)
        if a and a.group(1) == var and any(re.match(r"\s*%s = 0;" % a.group(2), L[k]) for k in range(max(0, ln - 6), ln - 1)):
            continue
        va = next((int(h.group(1), 16) for k in range(ln - 1, -1, -1) for h in [re.match(r"/\* (0x[0-9A-Fa-f]+) ", L[k])] if h), 0)
        if va in FAITHFUL: continue
        bad.append(f"{f}:{ln} in 0x{va:X}: '{var}': {line.strip()[:80]}")
    print(f"uninit: {len(bad)} uninitialised read(s)")
    for b in bad[:20]: print("  " + b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
