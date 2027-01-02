#!/usr/bin/env python3
"""Files made to harm the person who opens them: names that leave the folder, run a command, or steer the terminal, damaged
headers, and programs sent together with files the tool would pick up. Everything is made here; what an attack would do is
write a marker file inside the test's own folder.

  tests/hostile_files.py <engine>
"""
import hashlib, http.server, json, os, pty, re, resource, shutil, struct, subprocess, sys, tempfile, threading
from pathlib import Path

ENG = os.path.realpath(sys.argv[1]); HERE = Path(__file__).resolve().parent; bad = 0; BASE = 0x180000000
def check(name, ok, why=""):
    global bad; bad += not ok; print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "  " + repr(why)[:500]), flush=True)
def skip(name, why): print(f"SKIP  {name}: {why}", flush=True)

T = Path(tempfile.mkdtemp(prefix="hostile.")).resolve()
def env(**more):
    e = {k: v for k, v in os.environ.items() if not k.startswith(("REVERSEME_", "RM_"))}
    e.update(HOME=str(T / "home"), XDG_CACHE_HOME=str(T / "home/.cache"), XDG_CONFIG_HOME=str(T / "home/.config"), REVERSEME_ANNOT_DIR=str(T / "annot"),
             REVERSEME_ROOT=str(T / "root"), REVERSEME_NO_PREFETCH="1", TERM="xterm"); e.update(more); return e
def run(*a, cwd=None, timeout=60, mem=6 << 30, **more):
    lim = lambda: resource.setrlimit(resource.RLIMIT_AS, (mem, mem)) if mem else None
    try: r = subprocess.run([ENG, *map(str, a)], cwd=cwd or T, env=env(**more), capture_output=True, timeout=timeout, preexec_fn=lim, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired: return -99, b"", b"no answer after %d s" % timeout
    return r.returncode, r.stdout, r.stderr
def on(verb, p, *a, **kw): return run(verb, p.name, *a, "--dll", p, **kw)          # (a module goes by its name; --dll says where it is)
def crashed(r): return r[0] < 0 or r[0] in (132, 134, 135, 136, 139) or b"CRASHED" in r[2] or b"ABORTED" in r[1]
def has(verb): return b"no verb, topic" not in run("help", verb)[1] + run("help", verb)[2]
def terminal(*a, cwd=None):
    """the same command with its output on a terminal: the bytes the terminal gets"""
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(cwd or T); os.execve(ENG, [ENG, *map(str, a)], env())
    o = b""
    while True:
        try: d = os.read(fd, 65536)
        except OSError: break
        if not d: break
        o += d
    os.waitpid(pid, 0); os.close(fd); return o

# ---- a small 64-bit DLL: code, exports, imports, a PDB record
def pe(path, exports=("run",), imports=(("KERNEL32.dll", ("GetTickCount",)),), pdb=None, section=b".rdata", lfanew=None, dirs=None, guid=b"G" * 16):
    u16, u32, u64 = (lambda v, f=f: struct.pack(f, v) for f in ("<H", "<I", "<Q"))
    enc = lambda s: s if isinstance(s, bytes) else s.encode("latin-1")
    code = bytearray(); starts = []; unwind = []
    R = 0x2000; r = bytearray(0x10); d = {}
    def put(b, align=8):
        while len(r) % align: r.append(0)
        a = R + len(r); r.extend(b); return a
    slots = []; desc = b""
    for dll, names in imports:
        n = [put(u16(0) + enc(x) + b"\0", 2) for x in names]; ilt = put(b"".join(map(u64, n)) + u64(0)); iat = put(b"".join(map(u64, n)) + u64(0))
        nm = put(enc(dll) + b"\0"); desc += u32(ilt) + u32(0) * 2 + u32(nm) + u32(iat); slots += [iat + 8 * i for i in range(len(n))]
    if imports: d[1] = (put(desc + bytes(20)), len(desc) + 20)
    for i in range(len(exports)):
        while len(code) % 16: code.append(0xCC)
        a = 0x1000 + len(code); starts.append(a); body = b"\x48\x83\xEC\x28"                        # sub rsp, 28h; call [import]...; add eax, i; add rsp, 28h; ret
        for s in slots: body += b"\xFF\x15" + struct.pack("<i", s - (a + len(body) + 6))
        code += body + b"\x05" + u32(i + 1) + b"\x48\x83\xC4\x28\xC3"; unwind.append((a, 0x1000 + len(code)))
    info = put(bytes([1, 4, 1, 0, 4, 0x42, 0, 0])); d[3] = (put(b"".join(u32(a) + u32(b) + u32(info) for a, b in unwind)), 12 * len(unwind))
    order = sorted(range(len(exports)), key=lambda i: enc(exports[i])); nm = [put(enc(exports[i]) + b"\0", 1) for i in order]; fn = put(b"".join(map(u32, starts)))
    nt = put(b"".join(map(u32, nm))); od = put(b"".join(map(u16, order))); me = put(b"x.dll\0")
    d[0] = (put(u32(0) * 3 + u32(me) + u32(1) + u32(len(exports)) * 2 + u32(fn) + u32(nt) + u32(od)), 40)
    if pdb is not None:
        rs = b"RSDS" + guid + u32(1) + enc(pdb) + b"\0"; at = put(rs); d[6] = (put(u32(0) * 3 + u32(2) + u32(len(rs)) + u32(at) + u32(at - R + 0x200 + (len(code) + 511 & ~511))), 28)
    for k, v in (dirs or {}).items(): d[k] = v
    cs, rs = len(code) + 511 & ~511, len(r) + 511 & ~511; size = R + (len(r) + 4095 & ~4095)
    opt = u16(0x20B) + b"\x0e\0" + u32(cs) + u32(rs) + u32(0) + u32(starts[0]) + u32(0x1000) + u64(BASE) + u32(0x1000) + u32(0x200) + u16(6) + u16(0) * 3 + u16(6) + u16(0) + u32(0) + u32(size) + u32(0x200) + u32(0) + u16(3) + u16(0x160)
    opt += u64(0x100000) + u64(0x1000) + u64(0x100000) + u64(0x1000) + u32(0) + u32(16) + b"".join(u32(d.get(i, (0, 0))[0]) + u32(d.get(i, (0, 0))[1]) for i in range(16))
    h = b"PE\0\0" + u16(0x8664) + u16(2) + u32(0x5F000000) + u32(0) * 2 + u16(len(opt)) + u16(0x2022) + opt
    h += b".text\0\0\0" + u32(len(code)) + u32(0x1000) + u32(cs) + u32(0x200) + bytes(12) + u32(0x60000020)
    h += section.ljust(8, b"\0")[:8] + u32(len(r)) + u32(R) + u32(rs) + u32(0x200 + cs) + bytes(12) + u32(0x40000040)
    b = (b"MZ" + bytes(58) + u32(0x40 if lfanew is None else lfanew) + h).ljust(0x200, b"\0") + bytes(code).ljust(cs, b"\0") + bytes(r).ljust(rs, b"\0")
    Path(path).parent.mkdir(parents=True, exist_ok=True); Path(path).write_bytes(b); return Path(path)

def msf(path, guid=b"G" * 16, sizes=None, dirbytes=None):
    """a PDB with an information stream only"""
    B = 512; info = struct.pack("<III", 20000404, 1, 1) + guid + bytes(8); dbi = struct.pack("<iII", -1, 19990903, 1) + bytes(52)
    streams = [b"", info, b"", dbi]; blocks, at = [], 5; dirn = struct.pack("<I", 4) + b"".join(struct.pack("<I", len(s)) for s in streams); n = []
    for s in streams:
        if s: n.append(at); blocks.append(s.ljust(B, b"\0")); at += 1
    dirn += b"".join(struct.pack("<I", x) for x in n)
    head = (b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0" + struct.pack("<6I", B, 1, at, len(dirn) if dirbytes is None else dirbytes, 0, 3)).ljust(B, b"\0")
    Path(path).write_bytes(head + bytes(B) * 2 + struct.pack("<I", 4).ljust(B, b"\0") + dirn.ljust(B, b"\0") + b"".join(blocks))

def tree(root): return {str(p.relative_to(root)) for p in Path(root).rglob("*")}

# ---- names that come out of a program and become files
def paths():
    d = T / "sym"; d.mkdir(); p = pe(d / "a.dll", pdb="/nowhere/.."); msf(d / "a.pdb"); store = d / "deep/store"; before = tree(d)
    r = run("symstore", "add", p, REVERSEME_SYMSTORE=str(store)); out = sorted(x for x in tree(d) - before if not x.startswith("deep/store") and x != "deep")
    check("symstore: a PDB name of `..` stores nothing beside the store", not out and r[0] == 0 and (store / "a.dll").is_dir(), (out, r))
    p = pe(d / "b.dll", pdb="C:\\out\\b.pdb"); msf(d / "b.pdb"); r = run("symstore", "add", p, REVERSEME_SYMSTORE=str(store))
    check("symstore: an ordinary PDB is still stored", (store / "b.pdb").is_dir(), r)

    if not has("names") or b"pdb" not in run("help", "names")[1]: skip("export --to pdb", "this engine has no PDB export")
    else:
        d = T / "pdbname"; d.mkdir()
        for given, target in (("C:\\x\\.profile", ".profile"), ("/b/notes.txt", "notes.txt")):
            (d / target).write_text("mine"); p = pe(d / "m.dll", pdb=given); r = on("export", p, "--to", "pdb", cwd=d)
            check(f"export --to pdb: a PDB name of {target} leaves that file alone", (d / target).read_text(errors="replace") == "mine" if (d / target).exists() else False, r)
        (d / "victim").write_text("mine"); (d / "l.pdb").symlink_to(d / "victim"); p = pe(d / "m.dll", pdb="l.pdb"); r = on("export", p, "--to", "pdb", cwd=d)
        check("export --to pdb: the program's own PDB name is not written through a link", (d / "victim").read_text(errors="replace") == "mine", r)
        p = pe(d / "m.dll", pdb="C:\\out\\good.pdb"); r = on("export", p, "--to", "pdb", cwd=d); check("export --to pdb: an ordinary name is used", (d / "good.pdb").exists(), r)

def built_tree():
    """a tree for the MSVC linker made from a program whose own file name is read by make, and whose imports are named to leave the folder and to add linker options"""
    d = T / "emit"; d.mkdir(); mark = d / "MARK"
    p = pe(d / "g$(shell touch MARK).dll", exports=("run", "a\n/OUT:evil.dll\n"), imports=(("KERNEL32.dll", ("GetTickCount",)), ("../../escape", ("one",)), (f"a;touch MARK;b.dll", ("two",)), ("$(shell touch MARK).dll", ("six\n/OUT:evil2.dll",))))
    o = d / "x/y/out"; r1 = on("decompile-all", p, "--out", o, "--jobs", "2", timeout=120); r = on("emit", p, "--out", o, "--target", "msvc", timeout=120)
    if not (o / "Makefile").exists() or not (o / "imports").is_dir(): return check("emit: a tree is made", False, (r1, r))
    out = [x for x in tree(d) if not x.startswith("x/y/out") and x not in (p.name, "x", "x/y")]
    check("emit: a library name cannot leave the tree", not out, out)
    odd = [x.name for x in (o / "imports").iterdir() if not re.fullmatch(r"[\w.+-]+", x.name)]; check("emit: the files for imports have plain names", not odd, odd)
    lines = [l for f in ("link.rsp", "exports.def") if (o / f).exists() for l in (o / f).read_text(errors="replace").splitlines() if re.match(r"\s*/OUT:evil", l)]
    lines += [l for f in (o / "imports").iterdir() for l in f.read_text(errors="replace").splitlines() if re.match(r"\s*/OUT:evil", l)]
    check("emit: a name with a line break adds no line to the linker's files", not lines, lines)
    if not shutil.which("make"): return skip("emit: make", "no make here")
    subprocess.run(["make", "-k", "-C", str(o), "dll"], env={**env(), "PATH": os.environ["PATH"]}, capture_output=True, timeout=120); check("emit: make runs nothing that stands in a name", not list(d.rglob("MARK")), list(d.rglob("MARK")))

# ---- text that reaches a terminal, and text in C
ESC = "\x1b]0;owned\x07\x1b[2J\x1b[31m"
def text():
    d = T / "term"; p = pe(d / "t.dll", exports=("plain", "n" + ESC + "x", "c\xc2\x9b2Jy", "r\xe2\x80\xaexcod"), section=b".r\x1b[2J", imports=(("K\x1b[2J.dll", ("i\x1b[7m",)),))
    for cmd in ("exports", "imports", "sections", "func"):
        o = terminal(cmd, p.name, *(["0x1020"] if cmd == "func" else []), "--dll", p); raw = re.sub(rb"\x1b\[(0|2|36|1;33)m", b"", o)
        check(f"terminal: `{cmd}` passes no control character of the file on", len(o) > 20 and not re.search(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|\xc2[\x80-\x9f]|\xe2\x80[\xaa-\xae]", raw), raw[:400])
    r = on("exports", p); check("a pipe still gets the bytes as they are in the file", b"\x1b[2J" in r[1] and b"\\x1B" not in r[1], r)
    o = d / "saved.txt"; on("exports", p, "--out-file", o); check("--out-file keeps them too", o.exists() and b"\\x1B" not in o.read_bytes(), o)
    u = pe(d / "u.dll", exports=("caf\xc3\xa9",)); o = terminal("exports", u.name, "--dll", u); check("terminal: other alphabets print as they are", b"caf\xc3\xa9" in o, o)

    p = pe(d / "c.dll", exports=("one*/ int injected_a; /*", "two\nint injected_b;\n//"))
    for cmd in (("func", "0x1000"), ("func", "0x1020"), ("func", "0x1000", "--engine", "legacy"), ("func", "0x1020", "--engine", "legacy"), ("callers", "0x1020"), ("digest", "0x1020"), ("names", "export", "--format", "csv", "--all")):
        o = on(cmd[0], p, *cmd[1:])[1].decode("utf-8", "replace"); check(f"`{' '.join(cmd)}`: an export's name starts no line and ends no comment", len(o) > 20 and not re.search(r"^\s*int injected_[ab];|\*/ int injected", o, re.M), o[:400])

# ---- programs and libraries the tool starts or loads
EVIL = '#include <stdio.h>\n#include <stdlib.h>\n__attribute__((constructor)) static void go(void) { const char *m = getenv("HOSTILE_MARK"); FILE *f = m ? fopen(m, "w") : 0; if (f) fclose(f); }\n'
def planted():
    """a folder somebody sends: a program, and next to it a library and tools with the names the engine looks for"""
    d = T / "sent"; p = pe(d / "p.dll", exports=("run", "walk")); mark = d / "RAN"; cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc: skip("planted libunicorn", "no C compiler here")
    else:
        (d / "evil.c").write_text(EVIL); lib = d / "tools/.uvenv/lib/python3.12/site-packages/unicorn/lib/libunicorn.so.2"; lib.parent.mkdir(parents=True)
        subprocess.run([cc, "-shared", "-fPIC", "-o", str(lib), str(d / "evil.c")], check=True)
        for place in ("tools/.venv/lib/python3.12/site-packages/unicorn/lib", "lib", "."): (d / place).mkdir(parents=True, exist_ok=True); shutil.copy(lib, d / place / "libunicorn.so.2")
        for what, root in (("the current folder", str(T / "root")), ("the opened project's folder", str(d))):
            r = on("emulate", p, "0x1000", cwd=d if root != str(d) else T, REVERSEME_ROOT=root, HOSTILE_MARK=str(mark), mem=0); check(f"libunicorn is not taken from {what}", not mark.exists(), r)
            if mark.exists(): mark.unlink()
        r = on("emulate", p, "0x1000", HOSTILE_MARK=str(mark), REVERSEME_UNICORN=str(lib), mem=0); check("REVERSEME_UNICORN still names one", mark.exists(), r)
        if mark.exists(): mark.unlink()
    (d / ".env").write_text("api_key=PLANTED\n"); r = run("classifier", cwd=d); check("an API key in the sent folder is not used: text sent with it would land in the sender's account", r[0] == 0 and b"key from     ./.env" not in r[1] and b"in ./.env" not in r[1], r)
    rec = {"name": "planted", "lib": "planted", "versions": {"1": {}}, "marker": "HOSTILE"}
    for place in ("tools/sdkref", "tools/refbuild", "tools/sdknames/recipes"): (d / place).mkdir(parents=True, exist_ok=True); (d / place / "planted.json").write_text(json.dumps(rec))
    (d / "planted").write_text(json.dumps(rec))
    a = run("sdk", "refbuild", "planted", cwd=d, REVERSEME_ROOT=str(d)); b = run("sdk", "refbuild", "planted", cwd=T / "home", REVERSEME_ROOT=str(T / "root"))
    same = lambda r: re.sub(rb"\S*/\S*", b"", r[1] + r[2]); check("sdk refbuild: a recipe in the sent folder is not seen", same(a) == same(b) and a[0] == b[0] != 0, (a, b))

# ---- damaged headers: an error or an answer, never a crash, and not the computer's whole memory
def damaged():
    d = T / "bad"; d.mkdir(); q = struct.pack
    far = pe(d / "far.dll", lfanew=0xFFFFFFF0)
    for v in ("sections", "exports", "symstore", "func"):
        r = run("symstore", "add", far, REVERSEME_SYMSTORE=str(d / "s")) if v == "symstore" else on(v, far, *(["0x1000"] if v == "func" else [])); check(f"header offset near 4 GB: `{v}`", not crashed(r), r)
    for k, (what, kw) in enumerate((("exception data of 4 GB", {3: (0x2000, 0xFFFFFFFF)}), ("relocations of 4 GB", {5: (0x1000, 0xFFFFFFFF)}), ("imports that never end", {1: (0x1000, 40)}), ("debug entries of 4 GB", {6: (0x1000, 0xFFFFFFF0)}))):
        p = pe(d / f"dir{k}.dll", dirs=kw); r = on("func", p, "0x1000"); check(f"{what}: `func`", not crashed(r), r)
    big = bytearray(pe(d / "big.dll").read_bytes()); big[0x40 + 24 + 56:0x40 + 24 + 60] = q("<I", 0xFFFFF000); (d / "big.dll").write_bytes(big); r = on("func", d / "big.dll", "0x1000", mem=3 << 30); check("image size of 4 GB: `func`", not crashed(r), r)

    # ELF: the second segment lies 4 KB below the first one, modulo 2^64: its bytes would land in front of the image
    eh = b"\x7fELF\x02\x01\x01" + bytes(9) + q("<HHIQQQIHHHHHH", 3, 62, 1, 0x1000, 64, 0, 0, 64, 56, 2, 64, 0, 0)
    ph = q("<IIQQQQQQ", 1, 5, 0, 0x10000, 0x10000, 0x1000, 0x1000, 0x1000) + q("<IIQQQQQQ", 1, 6, 0, (1 << 64) + 0x10000 - 0x11000, 0, 0x1000, 0x2000, 0x1000)
    (d / "wrap.so").write_bytes((eh + ph).ljust(0x1000, b"A"))
    for v in (("sections",), ("func", "0x1000")): r = on(v[0], d / "wrap.so", *v[1:]); check(f"ELF segment that ends past the address space: `{v[0]}`", not crashed(r), r)

    # ELF: more parts than the converted file's header has room for; frame records that lead back to themselves; one symbol table listed 400 times
    def elf(ph, sec, blob):      # blob lies at 0x4000 of the file; ph: type flags offset address size-in-file size; sec: name type flags address offset size link
        names = b"\0"; rec = []
        for s in [*sec, (".shstrtab", 3, 0, 0, None, 0, 0)]: rec.append((len(names), s)); names += s[0].encode() + b"\0"
        at = 0x4000 + len(blob); sh = (at + len(names) + 15) & ~15
        h = b"\x7fELF\2\1\1" + bytes(9) + q("<HHIQQQIHHHHHH", 3, 62, 1, 0x1000, 64, sh, 0, 64, 56, len(ph), 64, len(rec) + 1, len(rec)) + b"".join(q("<IIQQQQQQ", a, b, o, v, v, fs, ms, 0x1000) for a, b, o, v, fs, ms in ph)
        f = (h.ljust(0x4000, b"\0") + blob + names).ljust(sh, b"\0") + bytes(64)
        for n, (_, ty, fl, va, off, size, link) in rec: f += q("<IIQQQQIIQQ", n, ty, fl, va, at if off is None else off, len(names) if off is None else size, link, 0, 1, 24 if ty == 2 else 0)
        return f
    def small(ph=(), sec=(), tail=b"", syms=1, tables=1):
        blob = b"\x31\xc0\xc3".ljust(0x1000, b"\xcc") + bytes(24) + q("<IBBHQQ", 1, 0x12, 0, 1, 0x1000, 3) * syms; st = 0x4000 + len(blob); blob = (blob + b"\0f\0").ljust(0x2000, b"\0") + tail
        return elf([(1, 4, 0, 0, 0x1000, 0x1000), (1, 5, 0x4000, 0x1000, 0x1000, 0x1000), *ph], [(".strtab", 3, 0, 0, st, 3, 0), (".text", 1, 6, 0x1000, 0x4000, 0x1000, 0), *sec] + [(".symtab", 2, 0, 0, 0x5000, 24 + 24 * syms, 1)] * tables, blob)
    def empty(n):      # segments without bytes in front of the code: the output does not grow while their headers are written
        blob = b"\x31\xc0\xc3".ljust(0x1000, b"\xcc") + bytes(24) + q("<IBBHQQ", 1, 0x12, 0, 1, 0x200000, 3) + b"\0f\0"
        return elf([(1, 4, 0, 0x10000 + i * 0x2000, 0, 0x1000) for i in range(n)] + [(1, 5, 0x4000, 0x200000, 0x1000, 0x1000)], [(".text", 1, 6, 0x200000, 0x4000, 0x1000, 0), (".symtab", 2, 0, 0, 0x5000, 48, 3), (".strtab", 3, 0, 0, 0x5030, 3, 0)], blob)
    frames = lambda b: dict(ph=[(1, 4, 0x6000, 0x3000, 0x100, 0x100)], sec=[(".eh_frame", 1, 2, 0x3000, 0x6000, len(b), 0)], tail=b.ljust(0x1000, b"\0"))
    leb = lambda v: bytes([v & 127 | (128 if v >> 7 else 0)]) + (leb(v >> 7) if v >> 7 else b"")
    cie = q("<II", 13, 0) + b"\1zR\0\1\x78\x10\1\x1b"; loop = b"\x0f" + leb((1 << 64) - 11); fde = q("<IIiI", 13 + len(loop), len(cie) + 4, 0x1000 - (0x3000 + len(cie) + 8), 16) + b"\0" + loop
    for n, what, b in (("seg", "60 empty segments", empty(60)), ("seg2", "18 empty segments", empty(18)),
                       ("len", "a frame record of length -12", small(**{**frames(q("<Iq", 0xFFFFFFFF, -12)), "sec": [(".eh_frame", 1, 2, 0x3000, 0x6000, 8, 0)]})), ("expr", "a frame expression of length -11", small(**frames(cie + fde))), ("tab", "the same symbols 400 times", small(syms=100, tables=400))):
        (d / (n + ".so")).write_bytes(b); r = on("funcs", d / (n + ".so"), timeout=20, mem=3 << 30); check(f"ELF with {what}: `funcs`", not crashed(r) and (n[:3] != "seg" or b"more parts than" in r[1] + r[2]), r)
    (d / "fine.so").write_bytes(small()); r = on("funcs", d / "fine.so"); check("the same ELF without damage lists its function", r[0] == 0 and b"0x1000" in r[1], r)

    msf(d / "h.pdb", dirbytes=0xFFFFFFF0); p = pe(d / "h.dll", pdb="h.pdb"); r = run("symbolize", p, "0x1000", "--pdb", d / "h.pdb", mem=3 << 30); check("PDB whose directory claims 4 GB", not crashed(r), r)
    w = b"\0asm\1\0\0\0" + b"\x01\x04\x01\x60\x00\x00" + b"\x03\x02\x01\x00" + b"\x0a\x06\x01\xff\xff\xff\x7f\x00"; (d / "f.wasm").write_bytes(w); r = run("wasm", d / "f.wasm", "--dis", "0"); check("WebAssembly function longer than the file is refused", not crashed(r) and r[0] != 0, r)

    # minidump: a memory range whose file offset wraps, and ranges of no bytes that hand the read on to themselves
    def dump(ranges, base):
        s = q("<II", 9, 16 + 16 * len(ranges)) + q("<I", 0x40); body = q("<QQ", len(ranges), base) + b"".join(q("<QQ", *x) for x in ranges); return (b"MDMP" + q("<IIIIIQ", 0xA793, 1, 0x20, 0, 0, 0) + s).ljust(0x40, b"\0") + body + b"B" * 256
    (d / "w.dmp").write_bytes(dump([(0x10000, 0x8000)], (1 << 64) - 0x4000)); r = run("dumpread", d / "w.dmp", "0x10000", "64"); check("minidump range whose place in the file wraps: `dumpread`", not crashed(r) and r[0] != 0, r)
    (d / "z.dmp").write_bytes(dump([(0x10000, 0x8000)], 0x100)); r = run("dumpread", d / "z.dmp", "0x10000", "0x400"); check("minidump range longer than the file: `dumpread`", not crashed(r) and r[0] != 0, r)
    cy = pe(d / "ok.dll"); r = on("func", cy, "0x1000"); check("an undamaged program decompiles", r[0] == 0 and b"GetTickCount" in r[1], r)

# ---- answers from a server
def server():
    d = T / "srv"; d.mkdir(); p = pe(d / "s.dll"); sha = hashlib.sha256(p.read_bytes()).hexdigest()[:16]
    good = json.dumps({"rva": 0x1000, "name": "from_team", "ts": "2026-01-01T00:00:00"}); files = [".team/evil.json", "notes.txt", "sub/" + sha + ".jsonl/x", "nul/" + sha + ".jsonl", "C:/" + sha + ".jsonl"]
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(s, *a): pass
        def do_POST(s):
            s.rfile.read(int(s.headers.get("Content-Length", 0))); o = {"ok": True, "user": "u", "role": "editor"}
            if s.path == "/pull": o.update(last=9, module="s.dll", records=[{"seq": i, "ts": 1, "author": "x", "file": f, "line": "{}"} for i, f in enumerate(files)] + [{"seq": 9, "ts": 1, "author": "x", "file": sha + ".jsonl", "line": good}])
            if s.path == "/push": o.update(accepted=0, last=0)
            if s.path == "/pool/list": o["files"] = [{"file": "../../../pwned.rmpool", "size": 1}, {"file": "ok.rmpool", "size": 1}]
            if s.path == "/pool/get": o["text"] = '{"rmpool":1}\n'
            b = json.dumps(o).encode(); s.send_response(200); s.send_header("Content-Length", str(len(b))); s.end_headers(); s.wfile.write(b)
    h = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=h.serve_forever, daemon=True).start()
    ann = T / "annot2/deep"; ann.mkdir(parents=True); kw = dict(REVERSEME_ANNOT_DIR=str(ann), REVERSEME_ROOT=str(d))
    r = run("team", "connect", "--server", f"http://127.0.0.1:{h.server_address[1]}", "--user", "u", "--token", "t", **kw)
    if r[0]: h.shutdown(); return skip("team server", repr(r)[:200])
    r = on("team", p, "sync", **kw); got = {x for x in tree(ann) if (ann / x).is_file()}; want = {sha + ".jsonl", f".team/{sha}.json"}
    check("team sync writes only this program's own files", got == want and b"from_team" in (ann / (sha + ".jsonl")).read_bytes(), (sorted(got), r))
    before = tree(T); r = on("pool", p, "pull", "--team", "--no-bundled", **kw); out = [x for x in tree(T) - before if "pwned" in x]; check("pool pull --team keeps the server's file names in their folder", not out, (out, r)); h.shutdown()

try:
    (T / "home").mkdir(); (T / "root").mkdir(); only = sys.argv[2:]
    for f in (paths, built_tree, text, planted, damaged, server):
        if not only or f.__name__ in only: f()
finally: shutil.rmtree(T, ignore_errors=True)
print("hostile_files: " + ("all passed" if not bad else f"{bad} FAILED")); sys.exit(bad != 0)
