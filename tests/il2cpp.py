#!/usr/bin/env python3
"""Unity IL2CPP: writes a small made-up game (GameAssembly.dll + global-metadata.dat) in every layout of the format and
checks what `il2cpp` reads from it, that --apply reaches `func`, and that damaged or protected files are refused.

  tests/il2cpp.py <engine>
  REVERSEME_IL2CPP=<folder> tests/il2cpp.py <engine>    also real builds: every GameAssembly.dll with a .pdb next to it
"""
import json, os, re, struct, subprocess, sys, tempfile
from pathlib import Path

ENG = sys.argv[1]; BASE = 0x180000000; bad = 0
u8, u16, u32, u64 = (lambda v, f=f: struct.pack(f, v) for f in ("<B", "<H", "<I", "<Q"))
def i32(v): return struct.pack("<i", v)

def check(name, ok, why=""):
    global bad; bad += not ok; print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "  " + str(why)[:600]))

VOID, BOOL, I4, R4, STR, VALUE, CLASS, VAR, GENERIC, OBJ, ARRAY = 1, 2, 8, 0xC, 0xE, 0x11, 0x12, 0x13, 0x15, 0x1C, 0x1D
# name, namespace, kind, parent, flags, fields (name, type, attributes, offset, value), methods (name, returns, parameters, flags, slot)
CLASSES = [
 ("Object", "System", OBJ, None, 0x100001, [], [("Equals", "bool", [("other", "object")], 0x1C6, 0), ("GetHashCode", "int", [], 0x1C6, 2), ("ToString", "string", [], 0x1C6, 3)]),
 ("ValueType", "System", CLASS, "object", 0x100081, [], []),
 ("String", "System", STR, "object", 0x100101, [("m_length", "int", 1, 16, None), ("Empty", "string", 0x36, 0, None)], []),
 ("Int32", "System", I4, "ValueType", 0x100109, [("m_value", "int", 1, 16, None)], []),
 ("Boolean", "System", BOOL, "ValueType", 0x100109, [("m_value", "bool", 1, 16, None)], []),
 ("Single", "System", R4, "ValueType", 0x100109, [("m_value", "float", 1, 16, None)], []),
 ("Void", "System", VOID, "ValueType", 0x100109, [], []),
 ("Player", "Game", CLASS, "object", 0x100001, [("health", "float", 1, 16, None), ("name", "string", 6, 24, None), ("lives", "int", 6, 32, None), ("bag", "Box<int>", 6, 40, None), ("Count", "int", 0x16, 0, None),
    ("Best", "Player", 0x16, 8, None), ("Limit", "int", 0x8056, 0, -100), ("Title", "string", 0x8056, 0, "a \"b\"")],
    [(".ctor", "void", [], 0x1886, -1), ("Hit", "bool", [("damage", "int"), ("by", "Player")], 0x86, -1), ("ToString", "string", [], 0xC6, 3), ("Reset", "void", [("to", "int")], 0x96, -1), ("Top", "int", [], 0x96, -1)]),
 ("Mood", "Game", VALUE, "ValueType", 0x100101, [("value__", "int", 0x606, 16, None), ("Calm", "Mood", 0x8056, 0, 0), ("Angry", "Mood", 0x8056, 0, 70000)], []),
 ("Box`1", "Game", CLASS, "object", 0x100001, [("item", "T", 1, 0, None), ("full", "bool", 1, 0, None), ("next", "Box<T>", 1, 0, None)], [("Get", "T", [], 0x86, -1)]),
]
IMAGES = [("mscorlib.dll", 0, 7), ("Game.dll", 7, 3)]
TEXTS = ["Hello, world", "caf\u00e9 \"quoted\"\n"]

class Data:
    def __init__(s, va): s.va = va; s.b = bytearray()
    def add(s, d, align=8):
        while len(s.b) % align: s.b.append(0)
        a = s.va + len(s.b); s.b += d; return a

def pack_uint(v): return u8(v) if v < 128 else u16(0x80 | v >> 8 | (v & 255) << 8) if v < 0x4000 else bytes([0xC0 | v >> 24, v >> 16 & 255, v >> 8 & 255, v & 255])
def pack_int(v): return pack_uint(v * 2 if v >= 0 else -v * 2 - 1)

def build(d, V, old=None, spoil=None):
    """V: format; old: '24.0' or '24.1' for the two layouts with one table of all methods"""
    wide = V >= 38; ro, rw = Data(BASE + 0x2000), Data(BASE + 0x20000); code = bytearray(); fn = []
    statics, vtable = (0xB8, 0x130) if V == 24 else (0xB8, 0x138) if V < 100 else (0xA0, 0x138) if V < 108 else (0x98, 0x130)
    names, strings = {}, bytearray(b"\0")
    def S(n):
        if n not in names: names[n] = len(strings); strings.extend(n.encode() + b"\0")
        return names[n] if n else 0
    # ---- types
    order = ["void", "bool", "int", "float", "string", "object", "ValueType", "Player", "Mood", "Box", "T", "Box<int>", "Box<T>"]; cls = {"void": 6, "bool": 4, "int": 3, "float": 5, "string": 2, "object": 0, "ValueType": 1, "Player": 7, "Mood": 8, "Box": 9}
    kind = {"void": VOID, "bool": BOOL, "int": I4, "float": R4, "string": STR, "object": OBJ, "ValueType": CLASS, "Player": CLASS, "Mood": VALUE, "Box": CLASS}
    addr, tindex, tlist = {}, {}, []
    def T(n, attr=0):
        if (n, attr) in tindex: return tindex[n, attr]
        if n == "T": k, v = VAR, 0
        elif n.startswith("Box<"):
            inner = T(n[4:-1]); inst = ro.add(u64(1) + u64(ro.add(u64(tlist[inner])))); addr[n] = inst
            k, v = GENERIC, ro.add(u64(9 if V < 27 else tlist[T("Box")]) + u64(inst) + u64(0) + u64(0))
        else: k, v = kind[n], cls[n]
        top = 1 << 31 if V >= 29 and k == VALUE else 0
        tlist.append(ro.add(u64(v) + u32(attr | k << 16 | top) + u32(0))); tindex[n, attr] = len(tlist) - 1; return len(tlist) - 1
    for n in order: T(n)
    # ---- code: each method a few bytes of its own; Hit reads a static field, Reset makes virtual calls
    slots = []                                                       # (address, kind, index)
    def slot(k, i): a = rw.add(u64(0)); slots.append((a, k, i)); return a
    s_text = [slot(5, i) for i in range(2)]; s_cls = slot(1, T("Player")); s_box = slot(1, T("Box<int>")); s_meth = slot(3, 5); s_field = slot(4, 0)
    def func(body):
        while len(code) % 16: code.append(0xCC)
        a = BASE + 0x1000 + len(code); code.extend(body(a) if callable(body) else body); return a
    # the runtime's helpers, and the flag a method sets once what it needs is loaded; `shared` stands for an inlined method's flag
    own, shared, number = rw.add(u64(0)), rw.add(u64(0)), rw.add(u64(0)); init, null, index = (func(bytes([0xB8, n]) + b"\0\0\0\xC3") for n in (1, 2, 3))
    def load(a): return b"\x48\x8D\x0D" + i32(s_cls - (a + 7)) + b"\xE8" + i32(init - (a + 12)) if V >= 27 else b"\x8B\x0D" + i32(number - (a + 6)) + b"\xE8" + i32(init - (a + 11))
    def once(a, flag): n = 12 if V >= 27 else 11; return b"\x80\x3D" + i32(flag - (a + 7)) + b"\0\x75" + u8(n + 7) + load(a + 9) + b"\xC6\x05" + i32(flag - (a + 9 + n + 7)) + b"\x01"
    def top(a): x = b"\x48\x83\xEC\x28" + once(a + 4, own); x += once(a + len(x), shared); return x + static_read(a + len(x))[:-1] + b"\x48\x83\xC4\x28\xC3"
    def checks(a): x = once(a, own + 4); t = a + len(x) + 11; return x + b"\x48\x85\xC9\x74\x06\x3B\xD0\x73\x08\xC3\x90" + b"\xE8" + i32(null - (t + 5)) + b"\xCC" + b"\xE8" + i32(index - (t + 11)) + b"\xCC"
    def static_read(a): return b"\x48\x8B\x05" + i32(s_cls - (a + 7)) + b"\x48\x8B\x80" + u32(statics) + b"\x8B\x40\x08\xC3"
    def virtual(a): return b"\x48\x83\xEC\x28" + once(a + 4, shared) + b"\x48\x8B\xD9\x48\x8B\x03" + b"".join(b"\x48\x8B\x90" + u32(vtable + 16 * k + 8) + b"\xFF\x90" + u32(vtable + 16 * k) + b"\x48\x8B\x03" for k in (0, 2, 3)) + b"\x48\x83\xC4\x28\xC3"
    health = b"\x8B\x41\x20\x2B\xC2\x89\x41\x20\x85\xC0\x0F\x9E\xC0\xC3"          # lives -= damage; return lives <= 0
    methods, params, fields, values, blob, mi = [], [], [], [], bytearray(b"\0" * 4), 0
    for c, (n, ns, k, parent, fl, fs, ms) in enumerate(CLASSES):
        for f in fs:
            v = f[4]
            if v is not None:
                values.append((len(fields), T("string" if isinstance(v, str) else "int"), len(blob)))
                blob += ((pack_int(len(v.encode())) if V >= 29 else i32(len(v.encode()))) + v.encode()) if isinstance(v, str) else pack_int(v) if V >= 29 else i32(v)
            fields.append((f[0], T(f[1], f[2]), f[3], c))
        img = 0 if c < 7 else 1
        for m in ms:
            body = {"Hit": health, "Reset": virtual, "Top": top}.get(m[0], b"\x33\xC0" + b"\x90" * len(methods) + b"\xC3"); at = 0 if n == "Box`1" else methods[1]["va"] if (n, m[0]) == ("Object", "ToString") else func(b"\x33\xC0\xC3" if (n, m[0]) == ("Object", "GetHashCode") else (lambda a: once(a, shared) + body) if (n, m[0]) == ("Player", "ToString") else body)      # equal code, merged
            methods.append(dict(name=m[0], c=c, ret=T(m[1]), p=len(params), np=len(m[2]), flags=m[3], slot=m[4] & 0xFFFF, img=img, va=at)); fn.append(at)
            params += [(p, T(t)) for p, t in m[2]]
    for _ in range(9): func(static_read); func(checks)
    generic_fn = func(b"\x8B\x41\x10\xC3" + b"\x90" * 20)
    per = [0, 0]
    for m in methods: per[m["img"]] += 1; m["token"] = 0x06000000 | per[m["img"]]
    # ---- the metadata file
    idx = (lambda n, big=False: (lambda v: u8(v & 255))) if wide else (lambda n, big=False: i32)
    ix = idx(0); on = lambda ver: ix if V >= ver else i32
    iT = iC = iG = ix; iP = on(39); iE = on(104); iM = on(105); iF = on(106)
    parts = []
    def part(recs, count=None): parts.append((b"".join(recs) if isinstance(recs, list) else bytes(recs), len(recs) if count is None else count))
    td, tr, at = b"", [], 0
    for t in TEXTS: e = t.encode(); tr.append((u32(len(e)) if V < 35 else b"") + u32(len(td))); td += e
    if V >= 35: tr.append(u32(len(td)))
    part(tr); part(td); strings_at = len(parts); part([]); part([]); part([])
    a24 = i32(-1) if old == "24.0" else b""
    part([u32(S(m["name"])) + iC(m["c"]) + iT(m["ret"]) + (u32(0x08000000) if V >= 31 else b"") + iP(m["p"] if m["np"] else -1) + a24 + iG(-1) + (i32(sum(1 for q in methods[:i] if q["va"]) if m["va"] else -1) + i32(-1) * 2 + i32(-1) + i32(0) if old else b"") + u32(m["token"]) + u16(m["flags"]) + u16(0) + u16(m["slot"]) + u16(m["np"]) for i, m in enumerate(methods)])
    part([]); part([iF(f) + iT(t) + iF(o) for f, t, o in values]); part(blob); part([])
    part([u32(S(n)) + u32(0x08000001 + i) + a24 + iT(t) for i, (n, t) in enumerate(params)]); part([u32(S(f[0])) + iT(f[1]) + a24 + u32(0x04000001 + i) for i, f in enumerate(fields)])
    part([iG(0) + u32(S("T")) + u32(0) + u32(0)]); part([]); part([i32(9) + (u16(1) + u8(0) if V >= 106 else i32(1) + i32(0)) + iF(0)])
    part([]); part([]); part([]); part([iT(0) + i32(0)])               # the last: interface offsets, whose size tells the width of a type index
    cl, f0, m0 = [], 0, 0
    for c, (n, ns, k, parent, fl, fs, ms) in enumerate(CLASSES):
        bits = 1 if k in (I4, BOOL, R4, VOID, VALUE) else 0; bits |= 2 if n == "Mood" else 0; own = next(q for q, v in cls.items() if v == c)
        cl.append(u32(S(n)) + u32(S(ns)) + a24 + iT(T(own)) + (i32(T(own)) if V < 27 else b"") + iT(-1) + iT(T(parent) if parent else -1) + (i32(-1) if V < 35 else b"") + (i32(-1) + i32(0) if old else b"") + iG(0 if n == "Box`1" else -1) + u32(fl)
                  + iF(f0 if fs else -1) + iM(m0 if ms else -1) + iE(-1) + iE(-1) + iE(-1) + iE(-1) + i32(-1) + iE(-1) + u16(len(ms)) + u16(0) + u16(len(fs)) + u16(0) * 5 + u32(bits) + u32(0x02000001 + c)); f0 += len(fs); m0 += len(ms)
    part(cl)
    if V >= 104: part([])
    if old: part([])
    part([u32(S(n)) + i32(i) + iC(first) + u32(cnt) + iC(-1) + u32(0) + iM(-1) + u32(1) + (b"" if old == "24.0" else i32(0) + u32(0)) + (i32(0) * 2 + u32(0) + iC(-1) + u32(0) if V >= 108 else b"") for i, (n, first, cnt) in enumerate(IMAGES)])
    part([])
    if V < 27: part([]); part([u32(i) + u32(k << 29 | v) for i, (a, k, v) in enumerate(slots)])
    part([iT(T("Player")) + iF(4)]); [part([]) for _ in range(6)]
    if V >= 27: part([])
    part([])
    if V >= 108: part([iM(8) + u8(0)]); part([]); part([]); part([u8(0) + u8(0) + u8(0)]); [part([]) for _ in range(5)]
    parts[strings_at] = (bytes(strings), len(strings)); es = 12 if wide else 8; h = u32(0xFAB11BAF) + i32(V); at = 8 + es * len(parts); body = b""
    for b, n in parts: h += u32(at + len(body)) + u32(len(b)) + (u32(n) if wide else b""); body += b + b"\0" * (-len(b) % 4)
    meta = h + body
    # ---- the program's tables
    if V >= 27:
        for a, k, v in slots: struct.pack_into("<Q", rw.b, a - rw.va, (k - (V >= 108 and k > 1)) << 29 | v << 1 | 1)
    inst = ro.add(u64(addr["Box<int>"])); tl = ro.add(b"".join(map(u64, tlist))); n = len(CLASSES); f0 = 0; fo, sz = [], []
    size = {"Player": 48, "String": 24, "Mood": 20, "Int32": 20, "Boolean": 17, "Single": 20, "Object": 16, "ValueType": 16, "Void": 17}
    for c in CLASSES: fo.append(ro.add(b"".join(i32(f[3]) for f in c[5])) if c[5] and c[0] != "Box`1" else 0); sz.append(ro.add(u32(size.get(c[0], 0)) + i32(-1) + u32(16 if c[0] == "Player" else 0) + u32(0)))
    offs, sizes = ro.add(b"".join(map(u64, fo))), ro.add(b"".join(map(u64, sz))); pair = lambda a, b: u64(a) + u64(b)
    spec = ro.add(i32(8) + i32(0) + i32(-1)); table = ro.add(i32(0) * 3 + (i32(-1) if V >= 29 else b"")); usages = ro.add(b"".join(u64(a) for a, _, _ in slots))
    rw.add(u64(0x1234567)); rw.add(pair(1, inst) + pair(1, inst) + (pair(1, table) if V < 108 else b"") + pair(len(tlist), tl) + (pair(1, spec) if V < 108 else b"") + pair(n, offs) + pair(n, sizes) + (pair(len(slots), usages) if V < 27 else pair(0, 0)))
    gen = pair(0, 0) + pair(1, ro.add(u64(generic_fn)))
    if old: code_reg = pair(sum(map(bool, fn)), ro.add(b"".join(u64(f) for f in fn if f))) + gen + pair(0, 0) * 5
    else:
        mods = [ro.add(u64(ro.add(nm.encode() + b"\0")) + u64(per[i]) + u64(ro.add(b"".join(u64(m["va"]) for m in methods if m["img"] == i))) + u64(0) * 14) for i, (nm, _, _) in enumerate(IMAGES)]
        code_reg = gen + (u64(0) if V >= 29 else b"") + pair(0, 0) * 4 + pair(2, ro.add(b"".join(map(u64, mods))))
    rw.add(code_reg)
    # ---- the program file
    secs, raw, out = [(b".text", 0x1000, code, 0x60000020), (b".rdata", 0x2000, ro.b, 0x40000040), (b".data", 0x20000, rw.b, 0xC0000040)], 0x400, b""; hdr = b""
    for nm, va, b, ch in secs: pad = bytes(b) + b"\0" * (-len(b) % 0x200); hdr += nm.ljust(8, b"\0") + u32(len(b)) + u32(va) + u32(len(pad)) + u32(raw + len(out)) + b"\0" * 12 + u32(ch); out += pad
    opt = u16(0x20B) + b"\0" * 14 + u32(0x1000) + u32(0x1000) + u64(BASE) + u32(0x1000) + u32(0x200) + u16(6) + u16(0) + u32(0) + u16(6) + u16(0) + u32(0) + u32(0x21000) + u32(0x400) + u32(0) + u16(2) + u16(0x160) + u64(0x100000) + u64(0x1000) + u64(0x100000) + u64(0x1000) + u32(0) + u32(16) + b"\0" * 128
    pe = (b"MZ" + b"\0" * 58 + u32(0x80)).ljust(0x80, b"\0") + b"PE\0\0" + u16(0x8664) + u16(3) + u32(0) * 3 + u16(len(opt)) + u16(0x2022) + opt + hdr
    md = Path(d, "Game_Data/il2cpp_data/Metadata"); md.mkdir(parents=True, exist_ok=True); Path(d, "GameAssembly.dll").write_bytes(pe.ljust(0x400, b"\0") + out); (md / "global-metadata.dat").write_bytes(spoil(meta) if spoil else meta)
    return dict(methods=methods, generic=generic_fn, texts=s_text, cls=s_cls, box=s_box, meth=s_meth, field=s_field, own=own, shared=shared)

def run(*a, env=None, code=0):
    r = subprocess.run([ENG, *map(str, a)], capture_output=True, text=True, errors="replace", env=env, timeout=120); return r.returncode, r.stdout, r.stderr

def made_up(tmp):
    for V, old in ((24, "24.0"), (24, "24.1"), (24, None), (27, None), (29, None), (31, None), (35, None), (38, None), (39, None), (104, None), (105, None), (106, None), (107, None), (108, None)):
        d = Path(tmp, f"g{old or V}"); d.mkdir(); w = build(d, V, old); dll, tag = d / "GameAssembly.dll", f"format {old or V}: "
        rc, o, e = run("il2cpp", dll, "--funcs", "--types", "--strings", "--globals", "--json")
        try: j = json.loads(o)
        except ValueError: check(tag + "readable", False, (rc, o[:200], e)); continue
        fn = {int(f["va"], 16): f for f in j["funcs"]}; m = {(x["c"], x["name"]): x["va"] for x in w["methods"]}
        want = {m[7, ".ctor"]: "Game::Player::_ctor", m[7, "Hit"]: "Game::Player::Hit", m[7, "ToString"]: "Game::Player::ToString", m[0, "Equals"]: "System::Object::Equals", w["generic"]: "Game::Box<int>::Get"}
        check(tag + "functions", all(fn.get(a, {}).get("name") == n for a, n in want.items()) and len(j["funcs"]) == 9, {hex(a): (fn.get(a, {}).get("name"), n) for a, n in want.items() if fn.get(a, {}).get("name") != n} or len(fn))
        check(tag + "declarations", fn[m[7, "Hit"]]["declaration"] == "public bool Hit(int damage, Player by)" and fn[m[7, "Reset"]]["declaration"] == "public static void Reset(int to)" and fn[m[7, "ToString"]]["declaration"] == "public override string ToString()", [fn[m[7, k]].get("declaration") for k in ("Hit", "Reset", "ToString")])
        t = {x["name"]: x for x in j["types"]}; p = {f["name"]: f for f in t["Game.Player"]["fields"]}
        check(tag + "fields", [p[k].get("offset") for k in ("health", "name", "lives", "bag", "Count", "Best")] == [16, 24, 32, 40, 0, 8] and p["bag"]["type"] == "Box<int>" and p["Best"]["static"] and t["Game.Player"]["size"] == 48, p)
        check(tag + "constants", p["Limit"].get("value") == "-100" and p["Title"].get("value") == '"a \\"b\\""' and [f.get("value") for f in t["Game.Mood"]["fields"]] == ["0", "70000"] and t["Game.Mood"]["is"] == "enum", (p["Limit"], p["Title"], t["Game.Mood"]))
        check(tag + "texts", [(s["text"], int(s["va"], 16)) for s in j["strings"]] == list(zip(TEXTS, w["texts"])), j["strings"])
        g = {int(x["va"], 16): x["holds"] for x in j["globals"]}; check(tag + "globals", (g.get(w["cls"]), g.get(w["box"]), g.get(w["meth"]), g.get(w["field"])) == ("class Game.Player", "class Game.Box<int>", "method Game::Player::ToString", "field Game.Player.Count"), g)
        h = run("il2cpp", dll, "--c", "--match", "Player")[1]; box = h[h.find("struct Game_Box_int {"):]; st, vt = (0xB8, 0x130) if V == 24 else (0xB8, 0x138) if V < 100 else (0xA0, 0x138) if V < 108 else (0x98, 0x130)
        check(tag + "C layouts", re.search(r"int32_t item; // \+0x10 .*\n.*uint8_t full; // \+0x14 .*\n.*_pad_15\[3\];\n.*struct Game_Box_int \*next; // \+0x18", box) and f"struct Game_Player_statics *static_fields; // +0x{st:X}" in h and f"void *ToString; // +0x{vt + 48:X}" in h, h)
        store = d / "store"; store.mkdir(); env = dict(os.environ, REVERSEME_ANNOT_DIR=str(store)); rc, o, e = run("il2cpp", dll, "--apply", env=env)
        rc2, c, e2 = run("func", "GameAssembly.dll", hex(m[7, "Hit"]), "--dll", dll, env=env); check(tag + "--apply reaches func", rc == 0 and "Player::Hit" in c and "->lives" in c and "damage" in c, (rc, e, o[-300:], c, e2))
        rc2, c, e2 = run("func", "GameAssembly.dll", hex(m[7, "Top"]), "--dll", dll, env=env); check(tag + "static fields by name", "static_fields->Best" in c, (c, e2))
        lines = [json.loads(l) for f in store.glob("*.jsonl") for l in f.read_text().splitlines() if l.startswith("{")]; named = {x.get("name") for x in lines}
        check(tag + "a method's own flag", "Game_Player_Top_loaded" in c, c); check(tag + "an inlined copy's flag gets no method's name", sum(str(x).endswith("_loaded") for x in named) == 1, sorted(x for x in named if x and "_loaded" in x))
        helpers = {"il2cpp_codegen_initialize_" + ("runtime_metadata" if V >= 27 else "method"), "il2cpp_codegen_raise_null_reference_exception", "il2cpp_codegen_raise_index_out_of_range_exception"}; check(tag + "the runtime's helpers", helpers <= named, helpers - named)
        rc2, c, e2 = run("func", "GameAssembly.dll", hex(m[0, "ToString"]), "--dll", dll, env=env); check(tag + "merged code is not given one method's name", "return_0(" in c, (c, e2)); n = "".join(f.read_text() for f in store.glob("*.jsonl")); check(tag + "and says whose it is", "System::Object::GetHashCode, System::Object::ToString" in n, n[:800])
        rc2, c, e2 = run("func", "GameAssembly.dll", hex(m[7, "Reset"]), "--dll", dll, env=env); check(tag + "virtual calls by name", "ToString" in c or "Reset" in c, (c, e2))
        for f in store.glob("*.jsonl"): f.write_text(f.read_text().replace("Game_Player_Top_loaded", "Older_guess_loaded").replace("Game::Player::Hit", "Game::Player::Older"))
        run("tag", "GameAssembly.dll", hex(m[7, "Reset"]), "--name", "my_name", env=env); rc, o, e = run("il2cpp", dll, "--apply", env=env); n = "".join(f.read_text() for f in store.glob("*.jsonl")).splitlines(); last = {}
        for x in map(json.loads, (l for l in n if l.startswith("{"))): last[x.get("rva", x.get("addr"))] = x.get("name", last.get(x.get("rva", x.get("addr"))))
        check(tag + "applying again renews its own names, not yours", rc == 0 and "Game::Player::Hit" in last.values() and "my_name" in last.values() and not any("Older" in str(x) for x in last.values()), (o[-600:], e))

def refused(tmp):
    noise = bytes((i * 197 + (i >> 8) * 91 + 13) & 255 for i in range(70000))
    for name, spoil, say in (("encrypted", lambda b: noise, "encrypted"), ("cut off", lambda b: b[:len(b) // 2], "damaged"), ("another header", lambda b: b[:8] + u32(300) + b[12:], "header"), ("a format to come", lambda b: b[:4] + i32(140) + b[8:], "format 140")):
        d = Path(tmp, "r" + name.replace(" ", "")); d.mkdir(); build(d, 31, spoil=spoil); rc, o, e = run("il2cpp", d / "GameAssembly.dll"); check("refused, " + name, rc == 2 and say in e, (rc, o, e))
    a, b = Path(tmp, "g31"), Path(tmp, "g106"); rc, o, e = run("il2cpp", a / "GameAssembly.dll", b / "Game_Data/il2cpp_data/Metadata/global-metadata.dat"); check("another build's metadata", rc in (0, 2), (rc, e))
    lone = Path(tmp, "lone"); lone.mkdir(); (lone / "GameAssembly.dll").write_bytes((a / "GameAssembly.dll").read_bytes()); rc, o, e = run("il2cpp", lone / "GameAssembly.dll"); check("no metadata", rc == 2 and "global-metadata.dat" in e, (rc, e))
    # any single damaged byte: an answer or a refusal, never a crash
    d = Path(tmp, "fuzz"); d.mkdir(); build(d, 108); f = d / "Game_Data/il2cpp_data/Metadata/global-metadata.dat"; good = f.read_bytes(); worst = []
    for i in range(0, len(good), max(1, len(good) // 150)):
        f.write_bytes(good[:i] + bytes([good[i] ^ 0xFF]) + good[i + 1:]); rc, _, e = run("il2cpp", d / "GameAssembly.dll", "--types", "--c")
        if rc not in (0, 2): worst.append((i, rc, e[-200:]))
    check("damaged bytes never crash it", not worst, worst[:3])

def real(folder):
    """every function and global of real builds against the names in their PDB"""
    esc = lambda s: re.sub(r"[^A-Za-z0-9]", "", s.replace("<", "U3C").replace(">", "U3E").replace(", ", "U2C").replace(",", "U2C")).lower()
    for dll in sorted(Path(folder).rglob("GameAssembly.dll")):
        pdb = dll.with_suffix(".pdb"); rc, o, e = run("il2cpp", dll, "--funcs", "--globals", "--json"); check(f"real, {dll.parent.name}: readable", rc == 0, e)
        if rc or not pdb.is_file(): continue
        base = 0x180000000; j = json.loads(o)
        for what, flag, rows in (("functions", "--funcs", [(f["va"], f["name"]) for f in j["funcs"]]), ("globals", "--globals", [(g["va"], g["holds"].split(" ")[0]) for g in j["globals"]])):
            sym = {}
            for l in run("pdb", pdb, flag)[1].splitlines():
                m = re.match(r"\s*0x([0-9A-Fa-f]+)\s+(.*)", l)
                if m: sym.setdefault(int(m[1], 16) + base, []).append(esc(m[2]))
            at, wrong = {}, []
            for a, n in rows: at.setdefault(int(a, 16), []).append(n)
            for a, ns in at.items():
                keys = [{'"': "stringliteral", "class": "typeinfovar", "type": "0var", "method": "methodvar", "field": "fieldinfovar", "data": ""}.get(n[:1] if n[:1] == '"' else n, "?") if what == "globals" else esc(re.sub(r"<[^<>]*(<[^<>]*(<[^<>]*(<[^<>]*>[^<>]*)*>[^<>]*)*>[^<>]*)*>$", "", n).rsplit("::", 1)[-1]) for n in ns]
                if not any(k in s for k in keys for s in sym.get(a, [])): wrong.append((hex(a), ns[0], sym.get(a, ["no symbol"])[0][:80]))
            check(f"real, {dll.parent.name}: {len(at)} {what} against the PDB", not wrong and len(at) > 100, (len(wrong), wrong[:3]))

with tempfile.TemporaryDirectory(prefix="il2cpp.") as tmp:
    made_up(tmp); refused(tmp)
    if os.environ.get("REVERSEME_IL2CPP"): real(os.environ["REVERSEME_IL2CPP"])
print("FAILED: %d" % bad if bad else "all passed"); sys.exit(bool(bad))
