# tests/live_data.py <reverseme> <workdir> <chain> <wineprefix or ""> [--big] -- see live_data.sh
import json, os, re, signal, subprocess, sys, time
B, W, EXE, PREFIX = sys.argv[1:5]; BIG = "--big" in sys.argv
PE = EXE.endswith(".exe"); MOD = os.path.basename(EXE)
fails = n = 0
def check(name, ok, info=""):
    global fails
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else ": " + str(info)[:600]), flush=True)
    fails += not ok
print("== " + MOD)
srv = subprocess.Popen([B, "live-server"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
def call(cmd, **kw):
    global n; n += 1
    srv.stdin.write(json.dumps(dict(kw, cmd=cmd, id=n)) + "\n"); srv.stdin.flush()
    signal.alarm(60); ln = srv.stdout.readline(); signal.alarm(0)
    if not ln: print("FAIL  the server ended during " + cmd); sys.exit(1)
    return json.loads(ln)
def start(*args):
    log = W + "/target.log"; open(log, "w").close()
    env = {"WINEPREFIX": PREFIX, "WINEDEBUG": "-all"} if PE else {}
    pid = call("launch", argv=(["wine"] if PE else []) + [EXE, *args], env=env, cwd=W, log=log)["pid"]
    for _ in range(600):
        t = open(log).read()
        if "hp " in t and t.endswith("\n"): break
        time.sleep(0.05)
    a = {k: int(v, 16) for k, v in re.findall(r"(\w+) (?:0x)?([0-9A-Fa-f]+)\n", t)}
    time.sleep(0.2); r = call("attach", pid=pid)
    if not r["ok"] or "hp" not in a: print("FAIL  cannot start the target", r, t); sys.exit(1)
    return pid, a
def wait():
    while True:
        s = call("ptr_status")
        if not s["running"]: return s
        time.sleep(0.02)
def paths(limit=2000):
    v = []
    while True:
        r = call("ptr_results", offset=len(v), limit=limit); v += r["items"]
        if not r["items"] or len(v) >= r["count"] or len(v) >= 60000: return v
def sym(name):
    for ln in subprocess.run(["x86_64-w64-mingw32-nm" if PE else "nm", EXE], capture_output=True, text=True).stdout.splitlines():
        f = ln.split()
        if len(f) == 3 and f[2] == name: return int(f[0], 16) - (0x140000000 if PE else 0)
WORLD = sym("g_world"); RIGHT = "%s+%X -> +18 -> +48 -> +2C" % (MOD, WORLD)
value = lambda e, t="4bytes": call("values", items=[{"addr": e, "type": t}])["values"][0]["value"]

# ---- pointer scan
pid, a1 = start()
# a pointer on the way may also lead to the target directly by accident: the right path must be found all the same
call("write", addr=hex(a1["world"] + 0x30), hex=(a1["hp"] - 0x10).to_bytes(8, "little").hex())
r = call("ptr_scan", addr=hex(a1["hp"]), depth=4, max_offset=0x400); s = wait(); p1 = paths()
by = {p["path"]: p for p in p1}
check("run 1: the right path is found: " + RIGHT, r["ok"] and not s["error"] and RIGHT in by, (s, p1[:5]))
check("run 1: nothing was cut by a limit", not s["notes"], s["notes"])
check("run 1: every path leads to the value now", p1 and all(p["now"] and int(p["now"], 16) == a1["hp"] for p in p1), [p for p in p1 if p["now"] != hex(a1["hp"])][:3])
check("run 1: short paths come first", [p["steps"] for p in p1] == sorted(p["steps"] for p in p1))
check("run 1: no path twice", len(by) == len(p1))
acc = ["%s+%X -> +" % (MOD, sym("g_noise") + 8 * i) for i in range(8)]
check("run 1: the accidental paths are there too (8 pointers near the value)", all(any(p["path"].startswith(x) and p["steps"] == 1 for p in p1) for x in acc), p1[:10])
check("the path as an address expression reads the value", RIGHT in by and value(by[RIGHT]["expr"]) == "1338", by.get(RIGHT))
L = W + "/paths.txt"
check("the list is saved", call("ptr_save", path=L)["count"] == len(p1))
call("kill"); time.sleep(0.3)
pid, a2 = start()
check("run 2: the value is somewhere else", a1["hp"] != a2["hp"], (a1, a2))
expr = by.get(RIGHT, {}).get("expr", "0")
check("run 2: the path of run 1 gives the right address and value", value(expr) == "1338" and int(call("resolve", expr=expr)["addr"], 16) == a2["hp"], (value(expr), expr))
call("ptr_clear"); r = call("ptr_load", path=L)
check("the saved list loads back", r["ok"] and r["count"] == len(p1) and [p["path"] for p in paths()] == [p["path"] for p in p1], r)
r = call("ptr_rescan", addr="0x7000000"); s = wait()
check("rescan with a wrong address: says so and keeps the list", "unchanged" in s["error"] and s["count"] == len(p1), s)
call("ptr_rescan", addr=hex(a2["hp"])); s = wait(); p2 = paths()
left = {p["path"] for p in p2}
check("rescan: the right path stays, the accidental ones go (%d of %d left)" % (len(p2), len(p1)), RIGHT in left and len(p2) < len(p1) and all(int(p["now"], 16) == a2["hp"] for p in p2), (s, p2[:5]))
direct = [p for p in p2 if any(p["path"].startswith(x) for x in acc)]
check("rescan: the accidental pointers are gone (an offset can come up twice: at most 2 of 8)", len([p for p in direct if p["steps"] == 1]) <= 2, direct)
# limits and refusals
call("ptr_scan", addr=hex(a2["hp"]), depth=6, max_offset=0x1000, max_paths=5); s = wait()
check("a path limit is reported and kept to", s["count"] == 5 and any("limit of 5 paths" in x for x in s["notes"]), s)
call("ptr_scan", addr=hex(a2["hp"]), depth=1, max_offset=0x400); s = wait()
check("fewer steps: only direct pointers", s["count"] and all(p["steps"] == 1 for p in paths()), s)
call("ptr_scan", addr="%s+%X" % (MOD, WORLD)); s = wait()
check("an address inside a module needs no path", s["count"] == 1 and "no pointers are needed" in s["notes"][0] and paths()[0]["path"] == "%s+%X" % (MOD, WORLD), s)
call("ptr_scan", addr="0x10"); s = wait(); check("an unreadable address is refused", "not readable" in s["error"], s)
r = call("ptr_scan", addr=hex(a2["hp"]), depth=99); check("a depth out of range is refused with the range", not r["ok"] and "from 1 to 12" in r["error"], r)
good = open(L).read().splitlines()
for what, text in (("not a list", "hello\n"), ("a module number out of range", "\n".join(good[:1] + ["module 1000 1 x", "7 10 8"]) + "\n"), ("text for a number", "\n".join(good[:1] + ["module 1000 1 x", "0 10 zz"]) + "\n"),
                   ("too many steps", "\n".join(good[:1] + ["module 1000 1 x", "0" + " 1" * 40]) + "\n"), ("a negative offset", "\n".join(good[:1] + ["module 1000 1 x", "0 10 -8"]) + "\n"), ("an endless line", good[0] + "\n" + "1" * 9000), ("nothing", "")):
    open(W + "/bad.txt", "w").write(text); r = call("ptr_load", path=W + "/bad.txt")
    check("a damaged list is refused: " + what, not r["ok"] and call("ptr_status")["count"] == 1, r)

# ---- structure view
ADDR = {"player": "[[%s+%X]+18]" % (MOD, WORLD), "stats": "[[[%s+%X]+18]+48]" % (MOD, WORLD)}
def view(addr, type="", **opened): return call("struct_view", addr=addr, type=type, open={k.replace("_", "/"): v for k, v in opened.items()})
def edit(op, **kw): return call("struct_edit", op=op, **kw)
v = view(ADDR["player"])
row = {x["off"]: x for x in v["rows"]}
check("raw view: 8 bytes a row with each reading", v["ok"] and row[0]["i64"] == "1001" and row[0]["hex"] == "E903000000000000" and "f32a" in row[0], v)
check("raw view: a pointer and what it leads to", int(row[0x48].get("ptr", "0"), 16) == a2["stats"] and row[0x48]["leads"] and row[0x48]["expandable"], row[0x48])
check("raw view: text", view(ADDR["stats"])["rows"][1]["text"] == "player1.", view(ADDR["stats"])["rows"][1])
t = call("struct_view", addr="[%s+%X]" % (MOD, WORLD))["rows"][0]
check("raw view: a pointer to text shows the text", '"the chain world"' in t.get("leads", ""), t)
check("no types yet", call("struct_types")["all"] == 0)
r = view(ADDR["player"], "s_player"); check("an unknown type: the message says what to do", not r["ok"] and "create the type first" in r["error"], r)
ok = [edit("new", owner="s_stats", size=0x38), edit("new", owner="s_player", size=0x70),
      edit("set", owner="s_player", off=0x48, name="stats", type="s_stats *"), edit("set", owner="s_player", off=8, name="next", type="struct s_player *"),
      edit("set", owner="s_player", off=0, name="serial", type="uint64_t"), edit("set", owner="s_player", off=0x50, name="team", type="int16_t"),
      edit("set", owner="s_stats", off=8, name="name", type="char[16]"), edit("set", owner="s_stats", off=0x18, name="speed", type="float"),
      edit("set", owner="s_stats", off=0x1C, name="pos", type="float[3]"), edit("set", owner="s_stats", off=0x2C, name="hp", type="int"), edit("set", owner="s_stats", off=0x30, name="ticks", type="uint32_t")]
check("create two types and their fields", all(x["ok"] for x in ok), ok)
v = view(ADDR["player"], "s_player", **{"48": 0, "48_1C": 0, "8": 0}); rows = {x["path"]: x for x in v["rows"]}
got = {k: rows.get(k, {}).get("value") for k in ("0", "50", "48/8", "48/18", "48/1C/[1]", "48/2C", "8/0")}
check("the tree: fields by name, through pointers, arrays", got == {"0": "1001", "50": "-1", "48/8": '"player1"', "48/18": "3.5", "48/1C/[1]": "-0.5", "48/2C": "1338", "8/0": "1002"}, (got, v))
check("the gaps show as raw rows", rows.get("r10", {}).get("kind") == "raw" and rows["r10"]["owner"] == "s_player", rows.get("r10"))
x1 = int(rows["48/30"]["value"]); time.sleep(0.2); x2 = int({x["path"]: x for x in view(ADDR["player"], "s_player", **{"48": 0})["rows"]}["48/30"]["value"])
check("values are live", x2 > x1, (x1, x2))
for what, kw, want in (("does not fit", dict(op="set", owner="s_stats", off=0x34, type="uint64_t"), "larger first"), ("covers another field", dict(op="set", owner="s_stats", off=0x28, name="x", type="uint64_t"), "cover hp"),
                       ("a name used twice", dict(op="set", owner="s_stats", off=0x2C, name="speed"), "already has"), ("a name that is no name", dict(op="set", owner="s_stats", off=0x2C, name="a b"), "letters"),
                       ("itself by value", dict(op="set", owner="s_stats", off=0, type="s_stats"), "contain itself"), ("a huge array", dict(op="set", owner="s_stats", off=0, type="int[4000000000]"), "are left"),
                       ("an unknown type", dict(op="set", owner="s_stats", off=0x2C, type="nope"), "create the type"), ("cutting off fields", dict(op="resize", owner="s_stats", size=8), "need 0x34"),
                       ("changed meanwhile", dict(op="set", owner="s_stats", off=0x2C, name="y", was_name="old", was_type="int"), "somewhere else"), ("a second type of that name", dict(op="new", owner="s_stats", size=8), "exists")):
    r = call("struct_edit", **kw); check("refused, with the reason: " + what, not r["ok"] and want in r["error"], r)
r = edit("set", owner="s_stats", off=0x2C, name="health", type="uint16_t", was_name="hp", was_type="int"); rows = {x["path"]: x for x in view(ADDR["stats"], "s_stats")["rows"]}
check("change a field's name and type: the rest of it becomes a gap", r["ok"] and rows["2C"]["name"] == "health" and rows["2C"]["value"] == "1338" and "r2E" in rows, (r, rows.keys()))
r = edit("set", owner="s_stats", off=0x28, name="wide", type="uint64_t", replace=True)
check("replacing what a larger type covers, when asked", r["ok"] and "health" in r["note"], r)
edit("delete", owner="s_stats", off=0x28); edit("set", owner="s_stats", off=0x2C, name="hp", type="int")
check("a type applied to a global", call("struct_apply", addr="%s+%X" % (MOD, WORLD), type="s_player *")["ok"] and call("struct_at", addr="%s+%X" % (MOD, WORLD)).get("type") == "s_player *")
if PE:   # the same store: what the decompiler's side has, and what it imports
    cli = lambda *a: subprocess.run([B, "types", MOD, *a, "--dll", EXE], capture_output=True, text=True).stdout
    h = cli("user-header"); check("`types user-header` prints the types made here", "struct s_stats {" in h and "int hp; // +0x2C" in h and "s_stats *stats; // +0x48" in h, h)
    check("`types applied` has the global", "s_player *" in cli("applied"))
    open(W + "/w.h", "w").write(h + "\n#pragma pack(push, 1)\nstruct s_world { const char *title; uint32_t count, flags; s_player *players[4]; union { void *user; uint64_t raw; }; };\n#pragma pack(pop)\n_Static_assert(offsetof(struct s_world, count) == 8, \"\");\n")
    o = cli("import", W + "/w.h"); v = view("[%s+%X]" % (MOD, WORLD), "s_world", **{"10": 0, "10_[1]": 0}); rows = {x["path"]: x for x in v.get("rows", [])}
    check("a header imported with `types import` shows at once", rows.get("10/[1]/0", {}).get("value") == "1001" and '"the chain world"' in rows["0"]["leads"], (o, v))
    un = [x for x in v["rows"] if x["name"] in ("user", "raw")]
    check("an unnamed union's members stand in the struct", len(un) == 2 and un[0]["owner"] == un[1]["owner"] == "s_world@30#0" and [x["nth"] for x in un] == [0, 1], un)
    r = edit("set", owner="s_world@30#0", off=0, nth=1, name="bits"); h = cli("user-header")
    check("... and can be renamed", r["ok"] and "bits; // +0x0" in h and "user; // +0x0" in h, (r, h))
    r = edit("set", owner="s_world", off=8, name="players_n")
    js = cli("user-header", "--json"); open(W + "/w.json", "w").write(js); o = cli("import", W + "/w.json")
    check("an edited set still imports: the header's layout checks follow the edit", r["ok"] and "assert(s) checked, 0 mismatch" in o and not " 0 assert(s)" in o and "stored" in o, o)
    call("struct_apply", addr="%s+%X" % (MOD, WORLD), type="s_world *")
    f = subprocess.run([B, "func", MOD, "0x%X" % (0x140000000 + sym("world_count")), "--dll", EXE], capture_output=True, text=True).stdout
    check("the decompiler prints a field under the name given here", "->players_n" in f, f[-600:])
call("kill")

# ---- time and memory on a large program, and that it is never stopped
def big(mb):
    pid, a = start(str(mb))
    rss = lambda p, k="VmRSS": int(re.search(k + r":\s+(\d+)", open("/proc/%d/status" % p).read()).group(1)) // 1024
    gap = hex(a["hp"] + 8); base = rss(srv.pid); size = rss(pid); out = {}
    def quiet(): call("set_value", addr=gap, type="4bytes", value="0"); time.sleep(1); return int(value(gap))
    idle = quiet(); call("set_value", addr=gap, type="4bytes", value="0")
    top = 0; states = set(); t0 = time.time()
    call("ptr_scan", addr=hex(a["hp"]), depth=5, max_offset=0x400)
    while True:
        top = max(top, rss(srv.pid)); states.add(open("/proc/%d/stat" % pid).read().rsplit(")", 1)[1].split()[0]); s = call("ptr_status")
        if not s["running"]: break
        time.sleep(0.005)
    g = int(value(gap))
    print("info  program %d MB; %d pointers kept, %.2f s, %d MB more in the server (own count %d MB), %d paths, notes %s; longest round idle %d us, while scanning %d us, states %s"
          % (size, s["pointers"], s["secs"], top - base, s["memory"] >> 20, s["count"], s["notes"], idle, g, sorted(states)))
    ps = {p["path"] for p in paths()}
    check("%d MB: the right path is found" % mb, RIGHT in ps, s)
    check("%d MB: the program is never stopped" % mb, not states & {"T", "t"} and g < max(50000, idle * 20), (states, g, idle))
    check("%d MB: memory stays under the limit" % mb, top - base < 1024 + 150 and s["memory"] <= 1 << 30, (top - base, s["memory"]))
    call("ptr_scan", addr=hex(a["hp"]), depth=5, max_mb=16, threads=1); s = wait()
    check("%d MB: a memory limit says what was not searched" % mb, any("memory limit (16 MB)" in x for x in s["notes"]), s)
    call("ptr_scan", addr=hex(a["hp"]), depth=12, max_offset=0x7FFFFFFF, max_paths=20000000, seconds=1); t0 = time.time(); s = wait()
    check("%d MB: a search without an end is ended by a limit, which is named (%.1f s)" % (mb, time.time() - t0), any("time limit (1 s)" in x or "memory limit (1024 MB)" in x for x in s["notes"]) and time.time() - t0 < 10, s)
    call("ptr_scan", addr=hex(a["hp"]), depth=12, max_offset=0x7FFFFFFF, max_paths=20000000); time.sleep(0.15); t0 = time.time(); call("ptr_cancel"); s = wait()
    check("%d MB: cancel ends it (%.1f s)" % (mb, time.time() - t0), any("cancelled" in x for x in s["notes"]) and time.time() - t0 < 4, s)
    call("kill")
if not PE: big(1200 if BIG else 64)
srv.stdin.close(); srv.wait(20)
print("%d failed" % fails); sys.exit(1 if fails else 0)
