#!/usr/bin/env python3
"""tests/patchfind.py <reverseme> <workdir> <tests>: see patchfind.sh."""
import json, os, re, struct, subprocess, sys, time
BIN, W, T = sys.argv[1:4]
bad = 0
def check(name, ok, info=""):
    global bad
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else ":\n" + str(info)[:3000])); bad += not ok
def sh(*c, **k):
    r = subprocess.run(c, capture_output=True, text=True, cwd=W, **k)
    if r.returncode: print("FAIL  build: " + " ".join(c) + "\n" + r.stdout + r.stderr); sys.exit(1)
    return r.stdout

# ---- build ---------------------------------------------------------------------------------------------------------------
open(f"{W}/k.def", "w").write("LIBRARY kernel32.dll\nEXPORTS\nGetTickCount\n")
sh("llvm-dlltool" if subprocess.run("command -v llvm-dlltool", shell=True, capture_output=True).returncode == 0 else os.path.join(os.path.dirname(os.environ["OBJDUMP"]), "llvm-dlltool"), "-m", "i386:x86-64", "-d", "k.def", "-l", "k.lib")
sh("clang", "-target", "x86_64-pc-windows-msvc", "-O1", "-ffreestanding", "-fno-builtin", "-fasynchronous-unwind-tables", "-w", "-c", f"{T}/patchfind_dll.c", "-o", "d.obj")
def link(out, *more): sh(os.environ["LLD"], "/dll", "/entry:start", "/base:0x180000000", "/out:" + out, "d.obj", "k.lib", *more)
link("plain.dll"); link("big.dll", "/filealign:4096"); link("merged.dll", "/filealign:4096", "/merge:.rdata=.text")

class Pe:
    def __init__(s, path):
        s.d = bytearray(open(path, "rb").read()); s.nt = struct.unpack_from("<I", s.d, 60)[0]; s.opt = s.nt + 24
        s.n = struct.unpack_from("<H", s.d, s.nt + 6)[0]; s.st = s.opt + struct.unpack_from("<H", s.d, s.nt + 20)[0]; s.base = struct.unpack_from("<Q", s.d, s.opt + 24)[0]; s.sec = []
        for i in range(s.n):
            o = s.st + 40 * i; vs, va, rs, rp = struct.unpack_from("<4I", s.d, o + 8); s.sec.append([bytes(s.d[o:o + 8]).rstrip(b"\0").decode(), vs, va, rs, rp, o])
        s.touched = []
    def off(s, rva):
        for n, vs, va, rs, rp, o in s.sec:
            if va <= rva < va + max(vs, rs): return rp + rva - va
        raise KeyError(hex(rva))
    def get(s, rva, n): o = s.off(rva); return bytes(s.d[o:o + n])
    def put(s, rva, b): o = s.off(rva); s.d[o:o + len(b)] = b; s.touched.append((rva, bytes(b)))
    def dir(s, i): return struct.unpack_from("<II", s.d, s.opt + 112 + 8 * i)
    def add(s, name, code):
        fa, sa = struct.unpack_from("<I", s.d, s.opt + 36)[0], 4096; n, vs, va, rs, rp, o = s.sec[-1]
        va = (va + max(vs, rs) + sa - 1) // sa * sa; rp = (len(s.d) + fa - 1) // fa * fa; raw = (len(code) + fa - 1) // fa * fa
        s.d += b"\0" * (rp - len(s.d)) + code + b"\0" * (raw - len(code)); o = s.st + 40 * s.n
        assert not any(s.d[o:o + 40]); struct.pack_into("<8sIIIIIIHHI", s.d, o, name, len(code), va, raw, rp, 0, 0, 0, 0, 0x60000020)
        s.n += 1; struct.pack_into("<H", s.d, s.nt + 6, s.n); struct.pack_into("<I", s.d, s.opt + 56, va + (len(code) + sa - 1) // sa * sa)
        s.sec.append([name.decode(), len(code), va, raw, rp, o]); return va
    def save(s, name): open(f"{W}/{name}", "wb").write(s.d); return name

def exports(p):
    e = p.dir(0)[0]; nn, = struct.unpack("<I", p.get(e + 24, 4)); af, an, ao = struct.unpack("<3I", p.get(e + 28, 12)); r = {}
    for i in range(nn):
        q, = struct.unpack("<I", p.get(an + 4 * i, 4)); s = p.get(q, 64).split(b"\0")[0].decode(); o, = struct.unpack("<H", p.get(ao + 2 * i, 2)); r[s] = struct.unpack("<I", p.get(af + 4 * o, 4))[0]
    return r
def code(file):   # function -> [(rva, size, text)]
    p = Pe(f"{W}/{file}"); ex = exports(p); order = sorted(ex.values()); r = {}
    allv = []
    for l in sh(os.environ["OBJDUMP"], "-d", "--x86-asm-syntax=intel", file).splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)\s*(.*)", l)
        if m: allv.append((int(m[1], 16) - p.base, len(m[2].split()), re.sub(r"\s+", " ", m[3])))
    for n, a in ex.items():
        nxt = min([x for x in order if x > a] + [1 << 31]); v = [i for i in allv if a <= i[0] < nxt]
        while v and v[-1][2].startswith(("int3", "nop", "add byte ptr [rax], al")): v.pop()
        r[n] = v
    return ex, r
rel = lambda at, to, op=b"\xE9": op + struct.pack("<i", to - at - 5)
def find(fn, pat, k=0): return [i for i in C[fn] if re.search(pat, i[2])][k]
def cover(fn, at, n):   # whole instructions from `at` that take up n bytes
    e = at
    for a, l, t in C[fn]:
        if a >= at and e - at < n: assert a == e; e = a + l
    return e - at

def run(*a, rc=0):
    r = subprocess.run([BIN, "patches", *a], capture_output=True, text=True, cwd=W, errors="replace")
    if r.returncode != rc: return {"patches": [], "file_changes": [], "error": r.stdout + r.stderr, "rc": r.returncode}
    return r.stdout + r.stderr if "--json" not in a else json.loads(r.stdout[r.stdout.index("{"):])
def names(j): return [(p["kind"], (p["function"] or {}).get("name"), int(p["rva"], 16), p["size"]) for p in j["patches"]]
def expect(title, got, want, changes=None):
    check(title, names(got) == sorted(want, key=lambda x: x[2]) and (changes is None or sorted({c["kind"] for c in got["file_changes"]}) == sorted(changes)), "want " + str(want) + "\ngot  " + str(names(got)) + "\n" + json.dumps(got, indent=1))

E, C = code("plain.dll"); plain = Pe(f"{W}/plain.dll")
text = next(s for s in plain.sec if s[0] == ".text"); tail = text[2] + text[1]; tail += -tail % 16
assert tail + 64 <= text[2] + text[3], "no room behind .text"
j = run("plain.dll", "--find", "--all", "--json"); expect("the plain file: nothing found", j, [], [])
j = run("plain.dll", "--against", "plain.dll", "--json"); expect("the plain file against itself", j, [], [])

# ---- each way of patching: (name, what it does) -> what --against has to say, what --find has to say -----------------------
HOOK = bytes.fromhex("4883EC28" "B807000000" "4883C428" "C3")
cases = {}
def case(f): cases[f.__name__] = f; return f
@case
def jump5(p):
    s = p.add(b".hook", HOOK); a = E["start5"]; n = cover("start5", a, 5); p.put(a, rel(a, s) + b"\x90" * (n - 5))
    w = [("redirect", "start5", a, n), ("added-code", None, s, len(HOOK))]; return w, w, "the whole function is redirected to .hook+0", ["section"]
@case
def jump14(p):
    a = E["start14"]; n = cover("start14", a, 14); p.put(a, b"\xFF\x25\0\0\0\0" + struct.pack("<Q", 0x7FFB12345678) + b"\x90" * (n - 14))
    w = [("redirect", "start14", a, n)]; return w, w, "redirected to 0x7FFB12345678", []
@case
def movjump(p):
    a = E["start14"]; n = cover("start14", a, 12); p.put(a, b"\x48\xB8" + struct.pack("<Q", 0x7FFB12345678) + b"\xFF\xE0" + b"\x90" * (n - 12))
    w = [("redirect", "start14", a, n)]; return w, w, "redirected to 0x7FFB12345678", []
@case
def to_neighbour(p):   # to another function of the same file: only what was overwritten gives it away
    a = E["hurt"]; n = cover("hurt", a, 5); p.put(a, rel(a, E["other"])); w = [("redirect", "hurt", a, n)]; return w, [("redirect", "hurt", a, None)], "the whole function is redirected to other", []
@case
def hot_patch(p):   # a short jump back to a long one in the free space before the function
    f = next(x for x in ("start5", "start14", "middle", "calls", "nopped", "checks", "trial") if p.get(E[x] - 5, 5) in (b"\xCC" * 5, b"\0" * 5))   # int3, or the end of a long nop
    a = E[f]; n = cover(f, a, 2)
    p.put(a - 5, rel(a - 5, E["other"])); p.put(a, b"\xEB\xF9")
    return [("added-code", None, a - 5, 5), ("redirect", f, a, n)], [("redirect", f, a, None), ("added-code", None, a - 5, 5)], "which jumps on to other", []
@case
def middle(p):   # a 5-byte jump to free space behind the code, which does the work of what was overwritten and comes back
    a, l, _ = find("middle", "0x12345|74565"); n = cover("middle", a, 5); old = p.get(a, n); cave = b"\x90\x90" + old
    cave += rel(tail + len(cave), a + n); p.put(a, rel(a, tail) + b"\x90" * (n - 5)); p.put(tail, cave)
    w = [("redirect", "middle", a, n), ("added-code", None, tail, len(cave))]; return w, w, "then goes on behind the jump", []
@case
def middle_gap(p):   # the same with the added code between functions, where only the way back tells
    g = text[2] + plain.d[text[4]:text[4] + text[3]].index(b"\xCC" * 64) + 16; a, l, _ = find("middle", "0x12345|74565"); n = cover("middle", a, 5); cave = p.get(a, n)
    cave += rel(g + len(cave), a + n); p.put(a, rel(a, g) + b"\x90" * (n - 5)); p.put(g, cave)
    w = [("redirect", "middle", a, n), ("added-code", None, g, len(cave))]; return w, w, "then goes on behind the jump", []
@case
def call_other(p):
    a, l, _ = find("calls", "^call"); p.put(a, rel(a, E["other"], b"\xE8")); return [("call-redirect", "calls", a, 5)], [], "call goes to other instead of helper", []
@case
def call_added(p):
    s = p.add(b".mod", HOOK); a, l, _ = find("calls", "^call", 1); p.put(a, rel(a, s, b"\xE8"))
    w = [("call-redirect", "calls", a, 5), ("added-code", None, s, len(HOOK))]; return w, w, "call goes to .mod+0", ["section"]
@case
def nop_call(p):
    k = next(i for i in range(3) if (find("nopped", "^call", i)[0] + 5) % 8); a = find("nopped", "^call", k)[0]; p.put(a, b"\x90" * 5)
    w = [("skip", "nopped", a, 5)]; return w, w, "skipped: call to ", []
@case
def constant(p):
    a, l, _ = find("checks", "^cmp .*(0x1234|4660)"); b = p.get(a, l); p.put(a, b.replace(b"\x34\x12", b"\x35\x12")); return [("constant", "checks", a, l)], [], "constant changed 0x1234 -> 0x1235", []
@case
def always(p):
    a, l, _ = find("checks", "^j(e|ne)"); b = p.get(a, l); p.put(a, b"\xEB" + b[1:] if l == 2 else b"\x90\xE9" + b[2:]); return [("branch", "checks", a, l)], [], "the condition was removed: always jumps", []
@case
def never(p):
    a, l, _ = find("checks", "^j(e|ne)"); p.put(a, b"\x90" * l); return [("branch", "checks", a, l)], None, "the condition was removed: never jumps", []
@case
def inverted(p):
    a, l, _ = find("checks", "^j(e|ne)"); b = bytearray(p.get(a, l)); b[l > 2] ^= 1; p.put(a, b); return [("branch", "checks", a, l)], [], "the condition was changed: j", []
@case
def returns(p):
    a = E["trial"]; new = bytes.fromhex("B801000000C3"); n = cover("trial", a, 6); p.put(a, new); w = [("return", "trial", a, n)]
    return w, [("return", "trial", a, None)], "the function returns at once with the value 1", []
@case
def two_numbers(p):   # two changes near each other stay two
    a, l, _ = find("middle", "0x12345|74565"); b = p.get(a, l); p.put(a, b.replace(b"\x45\x23", b"\x46\x23")); c, m, _ = find("middle", "0x54321|344865"); b = p.get(c, m); p.put(c, b.replace(b"\x21\x43", b"\x22\x43"))
    return [("constant", "middle", a, l), ("constant", "middle", c, m)], [], "constant changed 0x54321 -> 0x54322", []
@case
def leaf(p):
    a, l, _ = find("leaf", "9\\]?$"); b = p.get(a, l); p.put(a, b[:-1] + b"\x0A"); return [("constant", "leaf", a, l)], [], "changed 9 -> 0xA", []
@case
def data(p):
    o = p.d.index(struct.pack("<I", 100) , p.sec[2][4]); r = next(s[2] + o - s[4] for s in p.sec if s[4] <= o < s[4] + s[3]); p.put(r, struct.pack("<I", 250))
    o = p.d.index(struct.pack("<d", 2.5)); q = next(s[2] + o - s[4] for s in p.sec if s[4] <= o < s[4] + s[3]); p.put(q, struct.pack("<d", 9.0))
    o = p.d.index(b"difficulty: normal"); t = next(s[2] + o - s[4] for s in p.sec if s[4] <= o < s[4] + s[3]); p.put(t + 12, b"easy!!")
    return [("data", None, r, 4), ("data", None, q, None), ("data", None, t + 12, 6)], [], "value changed 0x64 -> 0xFA|text changed \"difficulty: normal\" -> \"difficulty: easy!!\"|as double: 2.5 -> 9", []
@case
def pointer(p):
    s = p.add(b".mod", HOOK); o = p.d.index(struct.pack("<Q", p.base + E["other"])); r = next(x[2] + o - x[4] for x in p.sec if x[4] <= o < x[4] + x[3]); p.put(r, struct.pack("<Q", p.base + s))
    w = [("pointer", None, r, 8), ("added-code", None, s, len(HOOK))]; return w, w, "pointer leads to .mod+0", ["section"]
@case
def entry(p):
    s = p.add(b".mod", HOOK); struct.pack_into("<I", p.d, p.opt + 16, s); w = [("added-code", None, s, len(HOOK))]; return w, w, "", ["entry", "section"]

def same(title, got, want, changes):
    want = [x if x[3] is not None else (x[0], x[1], x[2], next((g[3] for g in names(got) if g[2] == x[2]), 0)) for x in want]; expect(title, got, want, changes)
everything = Pe(f"{W}/plain.dll"); allw = []
for n, f in cases.items():
    p = Pe(f"{W}/plain.dll"); against, alone, words, changes = f(p); p.save(n + ".dll")
    j = run(n + ".dll", "--against", "plain.dll", "--json"); same(f"{n}: --against", j, against, changes)
    texts = " ".join(x["text"] for x in j["patches"]); check(f"{n}: says what it does", all(w in texts for w in words.split("|")), texts)
    check(f"{n}: the old and new bytes", all(x["new"].replace(" ", "") == bytes(p.get(int(x["rva"], 16), x["size"])).hex().upper() for x in j["patches"]) and all(x["old"] and x["old"] != x["new"] for x in j["patches"] if x["kind"] != "added-code"), j)
    if alone is not None:
        j = run(n + ".dll", "--find", "--json"); same(f"{n}: --find", j, alone, changes)
        check(f"{n}: --find is sure", all(x["confidence"] == "high" for x in j["patches"]), j)
for n in ("jump14", "middle", "call_other", "nop_call", "constant", "returns"): allw += cases[n](everything)[0]
everything.save("all.dll"); same("all at once: --against", run("all.dll", "--against", "plain.dll", "--json"), allw, [])
t = run("all.dll", "--against", "plain.dll"); check("the text list is by function", all(f"function {x}  (" in t for x in ("start14", "middle", "calls", "nopped", "checks", "trial")), t)
p = Pe(f"{W}/plain.dll"); v = find("calls", "^call")[0]; p.put(v, rel(v, E["other"], b"\xE8")); struct.pack_into("<I", p.d, p.sec[1][5] + 12, p.sec[1][2] + 0x100000); p.save("moved.dll")
r = run("moved.dll", "--against", "plain.dll", "--json"); check("another build is refused, not listed", r.get("rc") and "different builds" in r["error"], r)

# ---- a running process ----------------------------------------------------------------------------------------------------
def live(title, cmd, env, dll, winpid):
    global E, C
    E, C = code(dll); p = Pe(f"{W}/{dll}"); want = []; lines = []
    def put(a, b): lines.append(f"{a:x} {b if isinstance(b, str) else b.hex()}")
    a = find("calls", "^call")[0]; put(a, rel(a, E["other"], b"\xE8")); want.append(("call-redirect", "calls", a, 5))
    a = find("nopped", "^call")[0]; put(a, b"\x90" * 5); want.append(("skip", "nopped", a, 5))
    a = E["start5"]; n = cover("start5", a, 5); put(a, "@relay"); want.append(("redirect", "start5", a, n))
    a = find("checks", "^cmp")[0]; put(a, b"\xCC"); want.append(("breakpoint", "checks", a, C["checks"][[i[0] for i in C["checks"]].index(a)][1]))
    cell = struct.unpack("<I", p.get(p.dir(1)[0] + 16, 4))[0]; put(cell, "@memory"); want.append(("import", None, cell, 8))
    for run_no, (ls, w) in enumerate((([], []), (lines, want))):
        open(f"{W}/ch.txt", "w").write("\n".join(ls) + "\n"); tick = f"{W}/tick{run_no}"
        h = subprocess.Popen([*cmd, dll, "ch.txt", f"tick{run_no}"], cwd=W, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, start_new_session=True)
        try:
            l = h.stdout.readline(); pid = winpid(h) if l.startswith("ready") else 0
            if not pid: check(f"{title}: the test program runs", False, l); return
            j = run(dll, "--live", str(pid), "--json")
            if "error" in j: check(f"{title}: readable", False, j["error"]); return
            same(f"{title}, {'changed in memory' if w else 'unchanged'}", j, w, [])
            check(f"{title}: loaded at another address than the file says", int(j["base"], 16) != 0x180000000, j["base"])
            if w:
                t = {x["kind"]: x["text"] for x in j["patches"]}
                check(f"{title}: the jump is followed through the relay", "memory of no module), which leads to" in t["redirect"] and re.search(r"libc|GetTickCount", t["redirect"]), t)
                check(f"{title}: the import", "GetTickCount leads to" in t["import"] and "memory of no module" in t["import"], t)
            n0 = open(tick).read(); st = open(f"/proc/{pid}/status").read(); time.sleep(0.3); check(f"{title}: the program goes on, nothing is attached", open(tick).read() != n0 and "TracerPid:\t0" in st, st)
        finally: 
            subprocess.run(["kill", str(pid)] if l.startswith("ready") and pid else ["true"]); h.kill(); h.wait()
if sys.platform == "linux":
    sh("cc", "-O1", "-w", "-o", "host", f"{T}/patchfind_host.c")
    live("live (own loader)", ["./host"], dict(os.environ), "big.dll", lambda h: h.pid)
    live("live, import addresses inside the code section", ["./host"], dict(os.environ), "merged.dll", lambda h: h.pid)
    r = run("big.dll", "--live", "999999999", "--json"); check("no such process: a clear message", "there is no process" in r.get("error", ""), r)
    pre = os.environ.get("PF_PREFIX"); gcc = subprocess.run("command -v wine && command -v x86_64-w64-mingw32-gcc", shell=True, capture_output=True).returncode == 0
    if pre and gcc:
        sh("x86_64-w64-mingw32-gcc", "-O1", "-w", "-o", "pfhost.exe", f"{T}/patchfind_host.c"); sh("gcc", "-shared", "-fPIC", "-O1", "-o", "any.so", f"{T}/live_target/ptracer_any.c")
        def wpid(h):
            for q in os.listdir("/proc"):
                try:
                    if q.isdigit() and os.readlink(f"/proc/{q}/cwd") == os.path.realpath(W) and "pfhost.exe" in open(f"/proc/{q}/maps").read() and "plain.dll" in open(f"/proc/{q}/maps").read(): return int(q)
                except OSError: pass
            return 0
        live("live (Wine)", ["wine", "./pfhost.exe"], dict(os.environ, WINEPREFIX=pre, WINEDEBUG="-all", LD_PRELOAD=f"{W}/any.so"), "plain.dll", wpid)
    else: print("skipped: the Wine part (no wine, no mingw-w64 or no scratch prefix)")

# ---- damaged files: a clear end, whatever is in them --------------------------------------------------------------------------
import random
R = random.Random(5); src = open(f"{W}/middle.dll", "rb").read(); worst = ""
for i in range(60):
    d = bytearray(src)
    for _ in range(R.choice((1, 4, 30))): d[R.randrange(0x80, 0x400) if R.random() < .6 else R.randrange(len(d))] = R.choice((0, 0xFF, 0x7F, 0x80, R.randrange(256)))
    if i % 6 == 0: d = d[:R.randrange(len(d))]
    open(f"{W}/f.dll", "wb").write(d)
    for a in (["f.dll", "--find"], ["f.dll", "--against", "plain.dll"], ["plain.dll", "--against", "f.dll"]):
        try: r = subprocess.run([BIN, "patches", *a], capture_output=True, cwd=W, timeout=20)
        except subprocess.TimeoutExpired: worst = f"{i} {a}: hangs"; continue
        if r.returncode < 0 or r.returncode > 100 or b"runtime error" in r.stderr or b"Sanitizer" in r.stderr: worst = f"{i} {a}: {r.returncode} {r.stderr[-1500:]!r}"
check("damaged files", not worst, worst)
sys.exit(1 if bad else 0)
