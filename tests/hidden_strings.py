"""tests/hidden_strings.py gen <enc.h>  |  check <reverseme> <dir> <dll>...  (see hidden_strings.sh)"""
import json, random, subprocess, sys

STACK = {"s_bytes": "bytes.example.com", "s_volatile": "Volatile parts", "s_wide": "Wide stack text", "s_pieces": "C:\\Windows\\pieces.dat", "s_pointer": "behind pointer"}
LOOP = {"l_xor1": "single byte key text", "l_xorn": "several byte key text", "l_add": "added constant text", "l_rot": "rotated bits text", "l_wide": "wide loop text",
        "l_inplace": "decoded in place", "l_behind": "behind a condition"}
DEC = {"c_xor1": ["first shared text"], "c_xor2": ["https://second.example/path"], "c_xor3": ["third.dll", "Software\\Fourth\\Run"], "c_index": ["number zero", "number one", "GET /two HTTP/1.1"],
       "c_wrapper": ["through a wrapper", "wrapped again"], "c_rc4": ["protected by a cipher", "second cipher text"], "c_wide": ["wide shared text"],
       "c_table": ["entry alpha", "entry bravo", "entry charlie"], "c_pointer": ["called by pointer"]}
WIDE = {"s_wide", "l_wide", "c_wide"}


def gen(path):
    z = lambda s: s.encode() + b"\0"
    rows = {}
    rows["e_xor1"] = [c ^ 0x5A for c in z(LOOP["l_xor1"])]
    k = [0x91, 0x22, 0xE7, 0x08, 0x6D]
    rows["e_xorn"] = [c ^ k[i % 5] for i, c in enumerate(z(LOOP["l_xorn"]))]
    rows["e_add"] = [(c - 0x35) & 255 for c in z(LOOP["l_add"])]
    rows["e_rot"] = [(c >> 3 | c << 5) & 255 for c in z(LOOP["l_rot"])]
    rows["e_inplace"] = [c ^ ((0x80 + i) & 255) for i, c in enumerate(z(LOOP["l_inplace"]))]
    rows["e_behind"] = [c ^ 0xC3 for c in z(LOOP["l_behind"])]
    xor = lambda s, key: [c ^ ((key + i) & 255) for i, c in enumerate(z(s))]
    for n, s, key in (("e_d1", DEC["c_xor1"][0], 0x11), ("e_d2", DEC["c_xor2"][0], 0xA7), ("e_d3", DEC["c_xor3"][0], 0x3C), ("e_d4", DEC["c_xor3"][1], 0xFE),
                      ("e_t1", DEC["c_table"][0], 0x51), ("e_t2", DEC["c_table"][1], 0x51), ("e_t3", DEC["c_table"][2], 0x51), ("e_w1", DEC["c_wrapper"][0], 0x66), ("e_w2", DEC["c_wrapper"][1], 0x66)):
        rows[n] = xor(s, key)

    rows["e_p"] = [~c & 255 for c in z(DEC["c_pointer"][0])]

    def rc4(key, data):
        s = list(range(256)); j = 0; out = []
        for i in range(256): j = (j + s[i] + key[i % len(key)]) & 255; s[i], s[j] = s[j], s[i]
        i = j = 0
        for c in data: i = (i + 1) & 255; j = (j + s[i]) & 255; s[i], s[j] = s[j], s[i]; out.append(c ^ s[(s[i] + s[j]) & 255])
        return out
    rows["e_r1"] = rc4(b"k3y!", z(DEC["c_rc4"][0])); rows["e_r2"] = rc4(b"other", z(DEC["c_rc4"][1]))
    table, offs = [], [0]
    for s in DEC["c_index"]: table += [(c + 0x61 + i) & 255 for i, c in enumerate(z(s))]; offs.append(len(table))
    rows["e_table"] = table
    rnd = random.Random(7); rows["e_noise"] = [rnd.randrange(256) for _ in range(700)]
    with open(path, "w") as f:
        for n, v in rows.items(): f.write("%sunsigned char %s[] = { %s };\n" % ("" if n == "e_inplace" else "const ", n, ",".join(map(str, v))))
        f.write("const int e_offs[] = { %s };\n" % ",".join(map(str, offs)))
        for n, s, key in (("e_wide", LOOP["l_wide"], 0x4B1D), ("e_dw", DEC["c_wide"][0], 0x7777)):
            f.write("const unsigned short %s[] = { %s };\n" % (n, ",".join(str(c ^ key) for c in z(s))))


def run(engine, dll, *extra):
    p = subprocess.run([engine, "strings", dll.rsplit("/", 1)[-1], "--dll", dll, "--hidden", "--json", "--jobs", "2", *extra], capture_output=True, text=True, timeout=250)
    if p.returncode: print("FAIL  %s: exit %d: %s" % (dll, p.returncode, p.stderr[-400:])); sys.exit(1)
    return json.loads(p.stdout)


def exports(path):
    d = open(path, "rb").read(); u = lambda o, n=4: int.from_bytes(d[o:o + n], "little")
    nt = u(60); secs = [(u(o + 12), u(o + 8), u(o + 20)) for o in (nt + 24 + u(nt + 20, 2) + i * 40 for i in range(u(nt + 6, 2)))]
    off = lambda r: next(r - v + p for v, s, p in secs if v <= r < v + s)
    e = off(u(nt + 24 + 112)); names, ords, funcs = off(u(e + 32)), off(u(e + 36)), off(u(e + 28)); out = {}
    for i in range(u(e + 24)):
        o = off(u(names + 4 * i)); out[d[o:d.index(b"\0", o)].decode()] = u(funcs + 4 * u(ords + 2 * i, 2))
    return d, out


def check(engine, dlls):
    bad = 0; tot = {"found": 0, "missed": 0, "false": 0, "plain": 0}
    want = [(f, t, "stack") for f, t in STACK.items()] + [(f, t, "loop") for f, t in LOOP.items()] + [(f, t, "decoder") for f, v in DEC.items() for t in v]
    for dll in dlls:
        r = run(engine, dll); data, exp = exports(dll); rev = {v: k for k, v in exp.items()}; n = dict.fromkeys(tot, 0); notes = []
        if not r["emulator"]: print("SKIP  loop and decoder: " + r["emulator_note"])
        rows = [(rev.get(int(s["function_rva"], 16), "?"), s) for s in r["strings"]]; used = set()
        for f, t, kind in want:
            if (t.encode("utf-16le") if f in WIDE else t.encode()) + b"\0" in data: n["plain"] += 1; continue     # the compiler stored it as it is
            hit = [i for i, (g, s) in enumerate(rows) if s["text"] == t and s["encoding"] == ("utf16" if f in WIDE else "ascii")]
            if not hit and kind != "stack" and not r["emulator"]: continue          # unrolled loops are found without it, the rest is not
            used.update(hit); n["found" if hit else "missed"] += 1
            if not hit: notes.append("missed %s in %s" % (t, f)); continue
            here = [rows[i] for i in hit if rows[i][0] == f]
            if not here: notes.append("WRONG FUNCTION for %s: %s, not %s" % (t, [rows[i][0] for i in hit], f)); bad = 1
            for g, s in here:
                if s["kind"] == "decoder" and not rev.get(int(s["decoder_rva"], 16), "?").startswith("d_"): notes.append("WRONG DECODER for " + t); bad = 1
                if not 0 < int(s["rva"], 16) - exp[f] < 4096 and int(s["rva"], 16) != exp[f]: notes.append("WRONG ADDRESS for " + t); bad = 1
        for i, (g, s) in enumerate(rows):
            if i not in used: n["false"] += 1; notes.append("false %s %s %r in %s" % (s["kind"], s["confidence"], s["text"], g))
        for k in tot: tot[k] += n[k]
        print("%-16s found %2d  missed %d  false %d  (stored plainly by the compiler: %d)" % (dll.rsplit("/", 1)[-1], n["found"], n["missed"], n["false"], n["plain"]))
        for x in notes: print("      " + x)
    print("total: found %(found)d, missed %(missed)d, false %(false)d, plain %(plain)d" % tot)
    return bad or tot["missed"] or tot["false"] or not tot["found"]


if sys.argv[1] == "gen": gen(sys.argv[2])
else: sys.exit(1 if check(sys.argv[2], sys.argv[3:]) else 0)
