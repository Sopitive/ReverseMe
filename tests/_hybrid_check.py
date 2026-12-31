"""_hybrid_check.py <original.dll> <patched.dll> <map of the original> <function>... [--run EDITED] [--calls NAME]
What `hybrid` must keep true of the image it writes, read here independently of it: only the taken functions' bytes and the
headers / exception table changed, the exception table is sorted without overlaps, every unwind record decodes. --calls NAME:
the new code calls that function at its real address. --run EDITED: both images are loaded under wine and every taken function
called; all results equal except EDITED's, which must differ. Prints one `ok` / `FAIL` line each; exit 1 on a FAIL."""
import os, re, struct, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
args = sys.argv[1:]; opt = {}
for k in ("--run", "--calls"):
    if k in args: i = args.index(k); opt[k] = args[i + 1]; del args[i:i + 2]
orig, patched, mapfile, funcs = args[0], args[1], args[2], args[3:]; bad = 0
def check(what, good, more=""):
    global bad
    print(("ok    " if good else "FAIL  ") + what + ("" if good else "  " + str(more))); bad += not good
class PE:
    def __init__(s, path):
        s.b = b = open(path, "rb").read(); p = struct.unpack_from("<I", b, 60)[0]; n, o = struct.unpack_from("<H", b, p + 6)[0], struct.unpack_from("<H", b, p + 20)[0]
        s.base = struct.unpack_from("<Q", b, p + 48)[0]; s.pdata = struct.unpack_from("<II", b, p + 24 + 112 + 24); s.secs = []
        for i in range(n): q = p + 24 + o + 40 * i; s.secs.append((b[q:q + 8].rstrip(b"\0").decode(), *struct.unpack_from("<IIII", b, q + 8)))   # name, vsize, rva, rawsize, raw
    def at(s, rva, n):
        for _, _, va, rs, raw in s.secs:
            if va <= rva < va + rs: return s.b[raw + rva - va: raw + rva - va + n]
        return b""
    def table(s): return [struct.unpack_from("<III", s.at(s.pdata[0], s.pdata[1]), i) for i in range(0, s.pdata[1] - 11, 12)]
a, b = PE(orig), PE(patched)
sym = {m[1]: int(m[2], 16) - a.base for m in re.finditer(r"^\s*0001:[0-9a-fA-F]+\s+(\S+)\s+([0-9a-fA-F]{16})\s", open(mapfile).read(), re.M)}
starts = sorted(set(sym.values())); end = lambda r: next((x for x in starts if x > r), 1 << 32); own = [(sym[f], end(sym[f])) for f in funcs]
outside = [hex(va + i) for name, _, va, rs, raw in a.secs if name != ".pdata" for i in range(rs) if a.b[raw + i] != b.at(va + i, 1)[0] and not any(x <= va + i < y for x, y in own)]
check("only the taken functions' bytes changed", not outside, outside[:5])
check("every taken function changed", all(a.at(x, y - x) != b.at(x, y - x) for x, y in own))
t = b.table(); check(f"exception table: {len(t)} entries, sorted, no overlaps", len(t) >= len(a.table()) and all(p[1] <= q[0] for p, q in zip(t, t[1:])))
SLOTS = {0: 1, 2: 1, 3: 1, 4: 2, 5: 3, 8: 2, 9: 3, 10: 1}
def unwinds(u):
    h = b.at(u, 4)
    if len(h) < 4 or h[0] & 7 not in (1, 2): return False
    c, i, last = b.at(u + 4, h[2] * 2), 0, 255
    while i < h[2]:
        off, op = c[2 * i], c[2 * i + 1] & 15; n = (3 if c[2 * i + 1] >> 4 else 2) if op == 1 else SLOTS.get(op)
        if n is None or off > last or off > h[1]: return False
        last = off; i += n
    return i == h[2]
broken = [hex(x[0]) for x in t if not x[2] & 1 and not unwinds(x[2])]; check("every unwind record decodes", not broken, broken)
new = [s for s in b.secs if s[0] not in {x[0] for x in a.secs}]
if "--calls" in opt:
    hit = [va + i for _, _, va, rs, raw in new for i in range(rs - 4) if b.b[raw + i] == 0xE8 and va + i + 5 + struct.unpack_from("<i", b.b, raw + i + 1)[0] == sym[opt["--calls"]]]
    check(f"the new code calls {opt['--calls']} at its address", hit)
if "--run" in opt:
    d = os.path.dirname(os.path.abspath(patched)); host = os.path.join(d, "loadhost.exe")
    subprocess.run(["x86_64-w64-mingw32-gcc", "-O1", "-o", host, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools", "emit", "loadhost.c")], check=True)
    calls = {"ht_loop": ["@,40"], "ht_switch": ["%d,9" % k for k in range(10)], "ht_big": ["7,3,5", "3,7,2", "-900,40,6", "0,0,1", "5,900,3"], "ht_chain": ["@,40,%d" % k for k in range(8)]}   # every argument a function takes
    env = dict(os.environ, WINEPREFIX=os.environ.get("WINEPREFIX") or os.path.join(d, "wine"), WINEDEBUG="-all")
    def call(job):                                         # (the host takes 16 calls at most)
        r = subprocess.run(["wine", host, os.path.abspath(job[0])] + [x for c in calls.get(job[1], ["7"]) for x in ("--call", job[1] + ":" + c)], env=env, capture_output=True, text=True, timeout=150)
        return [l for l in r.stdout.splitlines() if l.startswith("call " + job[1] + "(")]
    call((orig, funcs[0]))                         # alone: it may have to create the prefix
    with ThreadPoolExecutor(4) as pool: got = [dict(zip(funcs, pool.map(call, [(dll, f) for f in funcs]))) for dll in (orig, patched)]
    for f in funcs:
        x, y = got[0][f], got[1][f]; check(f"{f}: " + ("the edit shows" if f == opt["--run"] else f"same results ({len(x)} calls)"), len(x) == len(calls.get(f, [0])) and len(x) == len(y) and (x != y) == (f == opt["--run"]), (x[:2], y[:2]))
sys.exit(bad > 0)
