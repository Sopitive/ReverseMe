"""Ground truth per function of a truthbench binary, from its PDB, its machine code and its source.

    python3 -I tools/truthbench/truth.py <dbg.exe> <pdb> <src dir> --out truth.json

Needs llvm-pdbutil (dump -modules -symbols -types -l), capstone and pefile (tools/.uvenv).
Only functions of the corpus's own object files are kept (CRT start-up code has no source here).
One record per function RVA (hex string key):
  name, module, size, file, lines [first, last]
  sig     {ret: T, params: [T...], variadic, noreturn, method}  at the ABI: a method's `this` and a
          hidden struct-return pointer are parameters; T = {kind: void|int|float|ptr|struct|other,
          size, signed, name}
  calls   [{site, target, callee, nargs, variadic}]  direct calls and tail jumps from the machine code;
          nargs = the callee's ABI parameter count (None for imports)
  icalls  [{site, nargs, slot}]  indirect calls: nargs from the PDB call-site type (S_CALLSITEINFO),
          slot = the vtable byte offset of `call [reg+disp]` (None for `call reg`)
  imports [names]  CRT imports called (`call [__imp_X]`)
  structs {name: [[offset, size, field], ...]}  struct types reachable from the parameters and locals
  src     {loops, switches, ifs, gotos, lines, consts [ints], strings [str]}  from the source text,
          constants and strings filtered to the ones the machine code holds
"""
import argparse, json, os, re, struct, subprocess, sys
import pefile, capstone
from capstone import x86

BUILTIN = {
    "void": ("void", 0, False), "int": ("int", 4, True), "unsigned": ("int", 4, False), "long": ("int", 4, True),
    "unsigned long": ("int", 4, False), "short": ("int", 2, True), "unsigned short": ("int", 2, False),
    "char": ("int", 1, True), "signed char": ("int", 1, True), "unsigned char": ("int", 1, False),
    "__int64": ("int", 8, True), "unsigned __int64": ("int", 8, False), "bool": ("int", 1, False),
    "wchar_t": ("int", 2, False), "char16_t": ("int", 2, False), "char32_t": ("int", 4, False),
    "float": ("float", 4, True), "double": ("float", 8, True), "long double": ("float", 8, True),
    "HRESULT": ("int", 4, True), "std::nullptr_t": ("ptr", 8, False),
}


def pdbutil(args):
    return subprocess.run(["llvm-pdbutil", "dump"] + args, capture_output=True, text=True, check=True).stdout


def parse_types(text):
    """type index -> {kind: LF_X, name, attrs...} from `dump -types`."""
    recs, cur = {}, None
    for line in text.splitlines():
        m = re.match(r"\s*0x([0-9A-F]+) \| (LF_\w+) \[size = \d+\](?: `(.*)`)?", line)
        if m:
            cur = {"kind": m.group(2), "name": m.group(3) or "", "body": [], "fields": []}
            recs[int(m.group(1), 16)] = cur
            continue
        if cur is None:
            continue
        f = re.match(r"\s*- (LF_\w+)\s*(.*)$", line)
        if f:
            cur["fields"].append([f.group(1), f.group(2).strip().strip("[]")])
        elif cur["fields"] and line.startswith("             "):
            cur["fields"][-1][1] += " " + line.strip()
        else:
            cur["body"].append(line.strip())
    for r in recs.values():
        b = " ".join(r["body"])
        r["b"] = b
        for key, pat in (("ret", r"return type = 0x([0-9A-F]+)"), ("plist", r"param list = 0x([0-9A-F]+)"),
                         ("referent", r"referent = 0x([0-9A-F]+)"), ("flist", r"field list[:=] 0x([0-9A-F]+)"),
                         ("elem", r"element type[:=] 0x([0-9A-F]+)"), ("utype", r"underlying type = 0x([0-9A-F]+)"),
                         ("btype", r"\btype = 0x([0-9A-F]+)"), ("thist", r"this type = 0x([0-9A-F]+)")):
            m = re.search(pat, b)
            if m:
                r[key] = int(m.group(1), 16)
        m = re.search(r"sizeof (\d+)", b) or re.search(r"size: (\d+)", b)
        if m:
            r["size"] = int(m.group(1))
        m = re.search(r"# args = (\d+)", b)
        if m:
            r["nargs"] = int(m.group(1))
        if r["kind"] == "LF_ARGLIST":
            r["args"] = []
            for ln in r["body"]:
                m = re.match(r"0x([0-9A-F]+)(?: \(.*?\))?: ", ln)
                if m:
                    r["args"].append(int(m.group(1), 16))
                elif ln.startswith("<no type>"):
                    r["args"].append(-1)          # `...`
        r["fwd"] = "forward ref" in b
    return recs


SIMPLE = {0x03: ("void", 0, False, "void"), 0x08: ("int", 4, True, "HRESULT"), 0x10: ("int", 1, True, "signed char"),
          0x20: ("int", 1, False, "unsigned char"), 0x70: ("int", 1, True, "char"), 0x68: ("int", 1, True, "__int8"),
          0x69: ("int", 1, False, "unsigned __int8"), 0x11: ("int", 2, True, "short"), 0x21: ("int", 2, False, "unsigned short"),
          0x72: ("int", 2, True, "__int16"), 0x73: ("int", 2, False, "unsigned __int16"), 0x12: ("int", 4, True, "long"),
          0x22: ("int", 4, False, "unsigned long"), 0x74: ("int", 4, True, "int"), 0x75: ("int", 4, False, "unsigned"),
          0x13: ("int", 8, True, "__int64"), 0x23: ("int", 8, False, "unsigned __int64"), 0x76: ("int", 8, True, "__int64"),
          0x77: ("int", 8, False, "unsigned __int64"), 0x40: ("float", 4, True, "float"), 0x41: ("float", 8, True, "double"),
          0x42: ("float", 8, True, "long double"), 0x30: ("int", 1, False, "bool"), 0x71: ("int", 2, False, "wchar_t"),
          0x7A: ("int", 2, False, "char16_t"), 0x7B: ("int", 4, False, "char32_t")}


class Types:
    def __init__(self, recs):
        self.r = recs
        self.byname = {}
        self.want = set()
        for i, t in recs.items():
            if t["kind"] in ("LF_STRUCTURE", "LF_CLASS", "LF_UNION") and not t["fwd"] and t["name"]:
                self.byname.setdefault(t["name"], i)

    def full(self, i):
        t = self.r.get(i)
        if t and t["kind"] in ("LF_STRUCTURE", "LF_CLASS", "LF_UNION") and t["fwd"]:
            return self.byname.get(t["name"], i)
        return i

    def info(self, i, depth=0):
        """{kind, size, signed, name, pointee (type index)}"""
        if i < 0x1000:
            mode, base = (i >> 8) & 0xF, i & 0xFF
            if mode:
                b = SIMPLE.get(base, ("other", 0, False, "?"))
                return {"kind": "ptr", "size": 8, "signed": False, "name": b[3] + "*", "pointee": base}
            b = SIMPLE.get(base)
            if not b:
                return {"kind": "other", "size": 0, "signed": False, "name": "0x%X" % i}
            return {"kind": b[0], "size": b[1], "signed": b[2], "name": b[3]}
        t = self.r.get(i)
        if t is None or depth > 20:
            return {"kind": "other", "size": 0, "signed": False, "name": "0x%X" % i}
        k = t["kind"]
        if k == "LF_MODIFIER":
            return self.info(t["referent"], depth + 1)
        if k == "LF_POINTER":
            ref = self.info(t["referent"], depth + 1)
            return {"kind": "ptr", "size": 8, "signed": False, "name": ref["name"] + "*", "pointee": self.full(t["referent"])}
        if k == "LF_ENUM":
            u = self.info(t.get("utype", 0x74), depth + 1)
            return dict(u, name=t["name"])
        if k in ("LF_STRUCTURE", "LF_CLASS", "LF_UNION"):
            ft = self.r.get(self.full(i), t)
            return {"kind": "struct", "size": ft.get("size", 0), "signed": False, "name": t["name"], "tidx": self.full(i)}
        if k == "LF_ARRAY":
            return {"kind": "struct", "size": t.get("size", 0), "signed": False, "name": "array"}
        if k in ("LF_PROCEDURE", "LF_MFUNCTION"):
            return {"kind": "func", "size": 8, "signed": False, "name": "fn"}
        if k == "LF_BITFIELD":
            return self.info(t["btype"], depth + 1)
        return {"kind": "other", "size": 0, "signed": False, "name": k}

    def abi(self, i):
        """ABI view of a parameter or return value: a struct of 1/2/4/8 bytes is an int, others go by pointer."""
        x = self.info(i)
        if x["kind"] == "struct":
            if x["size"] in (1, 2, 4, 8):
                return {"kind": "int", "size": x["size"], "signed": False, "name": x["name"]}
            return {"kind": "ptr", "size": 8, "signed": False, "name": x["name"] + "*", "byref": True}
        return {k: v for k, v in x.items() if k in ("kind", "size", "signed", "name")}

    def sig(self, i):
        """ABI signature of an LF_PROCEDURE / LF_MFUNCTION."""
        t = self.r.get(i)
        if t is None or t["kind"] not in ("LF_PROCEDURE", "LF_MFUNCTION"):
            return None
        args = self.r.get(t.get("plist"), {}).get("args", [])
        variadic = bool(args) and args[-1] == -1
        args = [a for a in args if a != -1]
        params = [self.abi(a) for a in args]
        method = t["kind"] == "LF_MFUNCTION" and "thist" in t
        ri = self.info(t.get("ret", 3))
        ret = self.abi(t.get("ret", 3))
        hidden = ri["kind"] == "struct" and (ret.get("byref") or (method and ri["size"] > 0))
        if hidden:
            ret = {"kind": "ptr", "size": 8, "signed": False, "name": ri["name"] + "*"}
            params.insert(0, dict(ret))
        if method:
            params.insert(0, {"kind": "ptr", "size": 8, "signed": False, "name": "this"})
        return {"ret": ret, "params": params, "variadic": variadic, "method": method, "hidden_ret": bool(hidden)}

    def layout(self, i, seen=None, base=0, out=None, prefix=""):
        """[[offset, size, name]] of a struct's fields, nested structs flattened (their own offset too)."""
        out = [] if out is None else out
        seen = set() if seen is None else seen
        i = self.full(i)
        t = self.r.get(i)
        if t is None or i in seen or t["kind"] not in ("LF_STRUCTURE", "LF_CLASS", "LF_UNION"):
            return out
        seen = seen | {i}
        fl = self.r.get(t.get("flist"))
        if not fl:
            return out
        for kind, body in fl["fields"]:
            if kind == "LF_BCLASS":
                m = re.search(r"type = 0x([0-9A-F]+).*offset = (\d+)", body)
                if m:
                    self.layout(int(m.group(1), 16), seen, base + int(m.group(2)), out, prefix)
            elif kind == "LF_VFUNCTAB":
                out.append([base, 8, prefix + "__vftable"])
            elif kind == "LF_MEMBER":
                m = re.search(r"name = `(.*?)`, Type = 0x([0-9A-F]+).*offset = (\d+)", body)
                if not m:
                    continue
                ti, off = int(m.group(2), 16), base + int(m.group(3))
                x = self.info(ti)
                out.append([off, x["size"], prefix + m.group(1)])
                if x["kind"] == "struct" and "tidx" in x:
                    self.layout(x["tidx"], seen, off, out, prefix + m.group(1) + ".")
        return out

    # ---- argument type descriptors (the structure-aware arena: tools/truthbench/arena.py) ----
    def desc(self, i, depth=0):
        """JSON descriptor of a type: {k: int|float|ptr|arr|struct|func|other, sz, sg, to, n, el, sid}.
        A struct is {k: struct, sid: <type index hex>} and its fields live in the struct table."""
        x = self.info(i)
        if i >= 0x1000:
            t = self.r.get(i)
            if t and t["kind"] == "LF_MODIFIER":
                return self.desc(t["referent"], depth + 1)
            if t and t["kind"] == "LF_BITFIELD":
                return self.desc(t["btype"], depth + 1)
            if t and t["kind"] == "LF_ENUM":
                return self.desc(t.get("utype", 0x74), depth + 1)
            if t and t["kind"] == "LF_POINTER":
                rt = self.r.get(t["referent"])
                while rt and rt["kind"] == "LF_MODIFIER":
                    rt = self.r.get(rt["referent"])
                if rt and rt["kind"] in ("LF_PROCEDURE", "LF_MFUNCTION"):
                    return {"k": "ptr", "sz": 8, "to": {"k": "func"}}
                to = self.desc(t["referent"], depth + 1) if depth < 6 else {"k": "other", "sz": 0}
                return {"k": "ptr", "sz": 8, "to": to}
            if t and t["kind"] == "LF_ARRAY":
                el = self.desc(t["elem"], depth + 1)
                esz = el.get("sz") or 1
                return {"k": "arr", "sz": t.get("size", 0), "n": t.get("size", 0) // max(1, esz), "el": el}
            if x["kind"] == "struct" and "tidx" in x:
                self.want.add(x["tidx"])
                return {"k": "struct", "sz": x["size"], "sid": "%X" % x["tidx"], "name": x["name"]}
        elif x["kind"] == "ptr":
            pt = SIMPLE.get(x.get("pointee", 0), ("other", 0, False, "?"))
            return {"k": "ptr", "sz": 8, "to": {"k": pt[0], "sz": pt[1], "sg": pt[2]}}
        return {"k": x["kind"], "sz": x["size"], "sg": x["signed"]}

    def members(self, i, base=0, seen=None):
        """[{off, name, d}] direct members of a struct (base classes spliced in), nested structs kept as one member."""
        out, seen = [], set() if seen is None else seen
        i = self.full(i)
        t = self.r.get(i)
        if t is None or i in seen or t["kind"] not in ("LF_STRUCTURE", "LF_CLASS", "LF_UNION"):
            return out
        fl = self.r.get(t.get("flist"))
        for kind, body in (fl["fields"] if fl else []):
            if kind == "LF_BCLASS":
                m = re.search(r"type = 0x([0-9A-F]+).*offset = (\d+)", body)
                if m:
                    out += self.members(int(m.group(1), 16), base + int(m.group(2)), seen | {i})
            elif kind == "LF_VFUNCTAB":
                out.append({"off": base, "name": "__vftable", "d": {"k": "ptr", "sz": 8, "to": {"k": "func"}}})
            elif kind == "LF_MEMBER":
                m = re.search(r"name = `(.*?)`, Type = 0x([0-9A-F]+).*offset = (\d+)", body)
                if m:
                    out.append({"off": base + int(m.group(3)), "name": m.group(1), "d": self.desc(int(m.group(2), 16))})
        return out

    def struct_table(self):
        """{sid: {name, size, union, fields}} for every struct a descriptor mentioned (transitively)."""
        tab = {}
        while True:
            todo = [i for i in sorted(self.want) if "%X" % i not in tab]
            if not todo:
                return tab
            for i in todo:
                t = self.r[i]
                tab["%X" % i] = {"name": t["name"], "size": t.get("size", 0), "union": t["kind"] == "LF_UNION",
                                 "fields": self.members(i)}

    def param_descs(self, i):
        """Descriptors aligned with sig(i)['params'] (hidden struct-return and `this` included)."""
        t = self.r.get(i)
        if t is None or t["kind"] not in ("LF_PROCEDURE", "LF_MFUNCTION"):
            return []
        args = [a for a in self.r.get(t.get("plist"), {}).get("args", []) if a != -1]
        out = []
        for a in args:
            x = self.info(a)
            out.append({"k": "ptr", "sz": 8, "to": self.desc(a)} if x["kind"] == "struct" and x["size"] not in (1, 2, 4, 8)
                       else self.desc(a))
        ri = self.info(t.get("ret", 3))
        method = t["kind"] == "LF_MFUNCTION" and "thist" in t
        if ri["kind"] == "struct" and (ri["size"] not in (1, 2, 4, 8) or (method and ri["size"] > 0)):
            out.insert(0, {"k": "ptr", "sz": 8, "to": {"k": "other", "sz": 0}})
        if method:
            out.insert(0, self.desc(t["thist"]))
        return out


def parse_symbols(text):
    """[{name, module, sec, off, size, type, noreturn, params:[type], locals:[type], csi:[(sec, off, type)]}]"""
    procs, mod, cur, depth = [], None, None, 0
    rec = None
    for line in text.splitlines():
        m = re.match(r"\s*Mod \d+ \| `(.*)`", line)
        if m:
            mod, cur = m.group(1), None
            continue
        h = re.match(r"\s*\d+ \| (S_\w+) \[size = \d+\](?: `(.*)`)?", line)
        if h:
            rec = h.group(1)
            if rec in ("S_GPROC32", "S_LPROC32"):
                cur = {"name": h.group(2), "module": mod, "params": [], "locals": [], "csi": [], "noreturn": False,
                       "inlines": 0}
                procs.append(cur)
                depth = 0
            elif cur is not None:
                if rec in ("S_INLINESITE", "S_BLOCK32"):
                    depth += 1
                    cur["inlines"] += rec == "S_INLINESITE"
                elif rec == "S_INLINESITE_END":
                    depth -= 1
                elif rec == "S_END":
                    if depth > 0:
                        depth -= 1
                    else:
                        cur = None
            continue
        if cur is None:
            continue
        b = line.strip()
        if rec in ("S_GPROC32", "S_LPROC32"):
            m = re.search(r"addr = (\d+):(\d+), code size = (\d+)", b)
            if m:
                cur["sec"], cur["off"], cur["size"] = int(m.group(1)), int(m.group(2)), int(m.group(3))
            m = re.search(r"type = `0x([0-9A-F]+)", b)
            if m:
                cur["type"] = int(m.group(1), 16)
                cur["noreturn"] = "noreturn" in b
        elif rec in ("S_LOCAL", "S_REGREL32") and depth == 0:
            m = re.search(r"type ?= ?0x([0-9A-F]+)", b)
            if m:
                ti = int(m.group(1), 16)
                if rec == "S_LOCAL" and "flags = param" in b:
                    cur["params"].append(ti)
                elif rec == "S_LOCAL" or "flags" not in b:
                    cur["locals"].append(ti)
        elif rec == "S_CALLSITEINFO":
            m = re.search(r"type = 0x([0-9A-F]+).*addr = (\d+):(\d+)", b)
            if m:
                cur["csi"].append((int(m.group(2)), int(m.group(3)), int(m.group(1), 16)))
    return procs


def parse_lines(text):
    """{(sec, off): (file, [lines])} per contiguous block of `dump -l`."""
    out, f, key = {}, None, None
    for line in text.splitlines():
        if re.match(r"\s*Mod \d+", line):
            continue
        m = re.match(r"^([A-Za-z]:\\.*?|/.*?) \(MD5", line.strip())
        if m:
            f = m.group(1)
            continue
        m = re.match(r"\s*(\d+):([0-9A-F]+)-([0-9A-F]+), line/addr entries", line)
        if m:
            key = (int(m.group(1)), int(m.group(2), 16))
            out[key] = (f, [])
            continue
        if key and re.match(r"\s*\d+ [0-9A-F]{8}", line):
            out[key][1].extend(int(x) for x in re.findall(r"(\d+) [0-9A-F]{8}", line))
    return out


class Machine:
    def __init__(self, exe):
        self.pe = pefile.PE(exe)
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.secs = [(s.VirtualAddress, s.Misc_VirtualSize, s.get_data()) for s in self.pe.sections]
        self.iat = {}
        for e in getattr(self.pe, "DIRECTORY_ENTRY_IMPORT", []):
            for imp in e.imports:
                if imp.name:
                    self.iat[imp.address - self.base] = imp.name.decode()
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True

    def rva(self, sec, off):
        return self.secs[sec - 1][0] + off

    def read(self, rva, n):
        for va, vs, d in self.secs:
            if va <= rva < va + max(vs, len(d)):
                return d[rva - va:rva - va + n]
        return b""

    def cstr(self, rva):
        b = self.read(rva, 512)
        k = b.find(b"\0")
        if k <= 0:
            return None
        try:
            s = b[:k].decode("utf-8")
        except UnicodeDecodeError:
            return None
        return s if all(c.isprintable() or c in "\t\n\r" for c in s) else None

    def scan(self, rva, size, starts):
        """calls, tail jumps, indirect calls, imports, immediates and string references of one function."""
        out = {"calls": [], "icalls": [], "imports": [], "imms": set(), "strs": set()}
        code = self.read(rva, size)
        for i in self.md.disasm(code, self.base + rva):
            site = i.address - self.base
            ops = i.operands
            if i.mnemonic in ("call", "jmp") and ops:
                o = ops[0]
                if o.type == x86.X86_OP_IMM:
                    t = o.imm - self.base
                    if i.mnemonic == "call" or (t in starts and not rva <= t < rva + size):
                        out["calls"].append((site, t, i.mnemonic == "jmp"))
                    continue
                if o.type == x86.X86_OP_MEM and o.mem.base == x86.X86_REG_RIP:
                    cell = i.address + i.size + o.mem.disp - self.base
                    if cell in self.iat:
                        out["imports"].append((site, self.iat[cell], i.mnemonic == "jmp"))
                        continue
                if i.mnemonic == "call":
                    slot = o.mem.disp if o.type == x86.X86_OP_MEM and o.mem.base not in (0, x86.X86_REG_RIP) else None
                    out["icalls"].append((site, slot))
                continue
            for o in ops:
                if o.type == x86.X86_OP_IMM:
                    out["imms"].add(o.imm & 0xFFFFFFFFFFFFFFFF)
                elif o.type == x86.X86_OP_MEM and o.mem.base == x86.X86_REG_RIP:
                    a = i.address + i.size + o.mem.disp - self.base
                    s = self.cstr(a)
                    if s:
                        out["strs"].add(s)
                    for w in (4, 8):
                        b = self.read(a, w)
                        if len(b) == w and i.mnemonic.startswith(("movs", "adds", "subs", "muls", "divs", "comis", "ucomis", "cmp", "mov")):
                            out["imms"].add(int.from_bytes(b, "little"))
                            v = struct.unpack("<f" if w == 4 else "<d", b)[0]
                            if v == v and abs(v) < 1e15:
                                out["imms"].add(("f", round(v, 6)))
        return out


STR_RE = re.compile(r'"((?:[^"\\\n]|\\.)*)"')
NUM_RE = re.compile(r"(?<![\w.])(0[xX][0-9a-fA-F]+|\d+\.\d*(?:[eE][-+]?\d+)?[fF]?|\d+[eE][-+]?\d+[fF]?|\d+)([uUlL]*)(?![\w.])")
CHR_RE = re.compile(r"'(\\.|[^'\\])'")
ESC = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\\": "\\", "'": "'", '"': '"', "a": "\a", "b": "\b", "f": "\f", "v": "\v"}


def unescape(s):
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            n = s[i + 1]
            if n == "x":
                m = re.match(r"[0-9a-fA-F]+", s[i + 2:])
                out.append(chr(int(m.group(0), 16)) if m else "x")
                i += 2 + (len(m.group(0)) if m else 0)
                continue
            if n.isdigit():
                m = re.match(r"[0-7]{1,3}", s[i + 1:])
                out.append(chr(int(m.group(0), 8)))
                i += 1 + len(m.group(0))
                continue
            out.append(ESC.get(n, n))
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def strip_comments(t):
    t = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), t, flags=re.S)
    return re.sub(r"//[^\n]*", "", t)


def source_facts(text, mach):
    t = strip_comments(text)
    strs = []
    for m in STR_RE.finditer(t):
        strs.append(unescape(m.group(1)))
    code = STR_RE.sub('""', t)
    code = CHR_RE.sub(lambda m: str(ord(unescape(m.group(1))[:1] or "\0")), code)
    consts = set()
    for m in NUM_RE.finditer(code):
        tok = m.group(1)
        if re.match(r"0[xX]", tok):
            v = int(tok, 16)
        elif re.search(r"[.eE]", tok):
            v = ("f", round(float(tok.rstrip("fF")), 6))
        else:
            v = int(tok, 8) if len(tok) > 1 and tok.startswith("0") and tok.isdigit() and "8" not in tok and "9" not in tok else int(tok)
        if isinstance(v, int) and v in (0, 1):
            continue
        consts.add(v)
    imms = mach["imms"]
    keep = []
    for v in consts:
        if isinstance(v, tuple):
            if v in imms and v[1] not in (0.0, 1.0):
                keep.append(v[1])
        elif v in imms or (-v) & 0xFFFFFFFF in imms or (-v) & 0xFFFFFFFFFFFFFFFF in imms:
            keep.append(v)
    lines = [l for l in t.splitlines() if l.strip() and l.strip() not in ("{", "}")]
    return {"loops": len(re.findall(r"\b(for|while)\s*\(", code)) - len(re.findall(r"}\s*while\s*\(", code)) +
                     len(re.findall(r"\bdo\b", code)),
            "switches": len(re.findall(r"\bswitch\s*\(", code)), "ifs": len(re.findall(r"\bif\s*\(", code)),
            "gotos": len(re.findall(r"\bgoto\b", code)), "lines": len(lines),
            "consts": sorted(keep, key=lambda x: (isinstance(x, float), x)),
            "strings": sorted(s for s in set(strs) if s in mach["strs"])}


def linux_path(p, src_dir):
    """The PDB's Z:\\... source path -> a path under <src dir> (the checkout may have moved)."""
    p = p.replace("\\", "/")
    k = p.find("/truthbench/src/")
    if k >= 0:
        return os.path.join(src_dir, p[k + len("/truthbench/src/"):])
    return p[2:] if re.match(r"[A-Za-z]:", p) else p


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("exe"); ap.add_argument("pdb"); ap.add_argument("src")
    ap.add_argument("--out", required=True)
    ap.add_argument("--argtypes", help="also write the parameter type descriptors + struct table (arena.py's input)")
    ap.add_argument("--funcs", help="also write every function of the PDB (procs + function publics) in "
                                    "`reverseme funcs --all` format, for machfacts.py and the equivalence harness")
    a = ap.parse_args()
    ty = Types(parse_types(pdbutil(["-types", a.pdb])))
    procs = parse_symbols(pdbutil(["-symbols", a.pdb]))
    lines = parse_lines(pdbutil(["-l", a.pdb]))
    mach = Machine(a.exe)
    ours = [p for p in procs if "\\obj\\" in (p["module"] or "") and "size" in p and p["size"] > 0]
    allp = {mach.rva(p["sec"], p["off"]): p for p in procs if "size" in p}
    pubs = {}
    for m in re.finditer(r"S_PUB32 \[size = \d+\] `(.*?)`\s*flags = [^,]*function[^,]*, addr = (\d+):(\d+)",
                         pdbutil(["-publics", a.pdb])):
        pubs.setdefault(mach.rva(int(m.group(2)), int(m.group(3))), m.group(1))
    starts = set(allp)
    srccache, out, argdescs = {}, {}, {}
    for p in ours:
        rva = mach.rva(p["sec"], p["off"])
        sig = ty.sig(p.get("type", 0))
        if sig is None:
            continue
        sig["noreturn"] = p["noreturn"]
        argdescs["%X" % rva] = ty.param_descs(p.get("type", 0))
        m = mach.scan(rva, p["size"], starts)
        calls = []
        for site, tgt, tail in m["calls"]:
            q = allp.get(tgt)
            qs = ty.sig(q.get("type", 0)) if q else None
            corpus = bool(q) and "\\obj\\" in (q["module"] or "")
            calls.append({"site": site, "target": tgt, "callee": q["name"] if q else pubs.get(tgt), "tail": tail,
                          "nargs": len(qs["params"]) if qs and corpus and not qs["variadic"] else None,
                          "variadic": bool(qs and qs["variadic"]), "corpus": corpus})
        csi = {mach.rva(s, o): t for s, o, t in p["csi"]}
        icalls = []
        for site, slot in m["icalls"]:
            t, n = csi.get(site), None
            for _ in range(4):
                r = ty.r.get(t) if t is not None else None
                if r and r["kind"] == "LF_POINTER":
                    t = r["referent"]
                    continue
                break
            s = ty.sig(t) if t is not None else None
            icalls.append({"site": site, "slot": slot, "nargs": len(s["params"]) if s and not s["variadic"] else None})
        structs = {}
        for ti in p["params"] + p["locals"]:
            x = ty.info(ti)
            if x["kind"] == "ptr" and isinstance(x.get("pointee"), int) and x["pointee"] >= 0x1000:
                x = ty.info(x["pointee"])
            if x["kind"] == "struct" and "tidx" in x and x["name"] not in structs:
                lay = ty.layout(x["tidx"])
                if lay:
                    structs[x["name"]] = lay
        blk = lines.get((p["sec"], p["off"]))
        file, lo, hi, src = None, 0, 0, {}
        if blk and blk[1]:
            file = linux_path(blk[0], a.src)
            lo, hi = min(blk[1]), max(blk[1])
            if file not in srccache:
                srccache[file] = open(file, errors="replace").read().splitlines() if os.path.exists(file) else []
            text = "\n".join(srccache[file][max(0, lo - 1):hi])
            src = source_facts(text, m)
        out["%X" % rva] = {"name": p["name"], "module": os.path.basename((p["module"] or "").replace("\\", "/")),
                           "size": p["size"], "file": os.path.relpath(file, a.src) if file else None, "lines": [lo, hi],
                           "sig": sig, "calls": calls, "icalls": icalls,
                           "imports": [{"site": s, "name": n, "tail": t} for s, n, t in m["imports"]],
                           "structs": structs, "inlines": p["inlines"], "src": src}
    json.dump(out, open(a.out, "w"), indent=0)
    if a.argtypes:
        json.dump({"params": argdescs, "structs": ty.struct_table()}, open(a.argtypes, "w"), indent=0)
    if a.funcs:
        sizes = {r: p["size"] for r, p in allp.items()}
        text_end = max(va + vs for va, vs, _ in mach.secs[:1])
        st = sorted(set(sizes) | set(pubs))
        for k, r in enumerate(st):
            if r not in sizes:
                sizes[r] = min((st[k + 1] if k + 1 < len(st) else text_end) - r, 0x10000)
        with open(a.funcs, "w") as f:
            f.write("// funcs from the PDB: %d\n" % len(st))
            for r in st:
                f.write("  0x%X  %s  x+0x%X  %d b\n" % (mach.base + r, re.sub(r"\s", "_", (allp.get(r) or {}).get("name") or pubs.get(r) or "f"), r, sizes[r]))
    print("truth: %d functions (%d procs in the PDB) -> %s" % (len(out), len(procs), a.out))


if __name__ == "__main__":
    main()
