#!/usr/bin/env python3
# tests/live_target/engine_test.py <reverseme> [workdir] [--part NAME] -- the live-server engine against
# tests/live_target/rmtarget.exe under wine (WINEPREFIX: $RM_TEST_WINEPREFIX, default ~/.cache/reverseme-instr/wineprefix;
# never a Proton prefix): scanner-adjacent memory verbs, the debugger (conditional breakpoint before arming, all-stop,
# registers, step into / over / out, run to cursor, log breakpoints, what-writes, set register, detach clean), scripts,
# freeze / unfreeze, exceptions, start under the debugger, saved breakpoints.
# <reverseme> may be the Windows build (reverseme.exe): it runs under the same wine, and the same checks go through its
# Windows backend (src/win/OsWin.cpp, src/win/DebugWin.cpp).
# On Windows itself it runs natively, without wine (mingw-w64 has to be on the PATH).
# The parts do not depend on each other; without --part they run at the same time, each with its own server, target
# and store. Builds rmtarget.exe with x86_64-w64-mingw32-gcc into workdir (default a temp dir). Exit 1 on any FAIL.
import json, subprocess, sys, time, os, tempfile
import glob, queue, shutil, struct, threading
PARTS = ["debug", "scripts", "exceptions", "startup", "stripped", "threads", "views", "tools", "record", "record-elf", "queued", "agent"]
args = sys.argv[1:]; PART = None
if args: args[0] = os.path.abspath(args[0])
sys.stdout.reconfigure(line_buffering=True)
if "--part" in args: i = args.index("--part"); PART = args[i + 1]; del args[i:i + 2]
S = os.path.abspath(args[1]) if len(args) > 1 else tempfile.mkdtemp(prefix="rm-live-")
if not PART:
    run = []
    if not args[0].lower().endswith(".exe"): PARTS.remove("agent")   # the injected agent DLL is the Windows build's
    else: PARTS.remove("record-elf"); PARTS.remove("queued")   # a Linux program: the Linux build only
    for x in PARTS:
        d = os.path.join(S, "part-" + x); os.makedirs(d, exist_ok=True)
        run.append((x, subprocess.Popen([sys.executable, os.path.abspath(__file__), args[0], d, "--part", x], stdout=open(os.path.join(d, "log.txt"), "w"), stderr=subprocess.STDOUT)))   # a file: a target left behind would hold a pipe open
    bad = 0
    until = time.time() + 50   # a part normally takes about ten seconds
    for x, pr in run:
        late = ""
        try: pr.wait(max(1, until - time.time()))
        except subprocess.TimeoutExpired: pr.kill(); pr.wait(); late = "FAIL  the part did not finish in time\n"
        out = open(os.path.join(S, "part-" + x, "log.txt"), errors="replace").read() + late
        print("== " + x); print(out, end="" if out.endswith("\n") else "\n")
        bad += pr.returncode != 0
    print("\n%d of %d parts failed" % (bad, len(run))); sys.exit(1 if bad else 0)
WIN = args[0].lower().endswith(".exe")
NATIVE = os.name == "nt"
WINE = ["wine"] if WIN and not NATIVE else []
GCC = shutil.which("x86_64-w64-mingw32-gcc") or "gcc"
NM = shutil.which("x86_64-w64-mingw32-nm") or "nm"
def W(path): return path.replace("/", "\\") if NATIVE else "Z:" + path.replace("/", "\\") if WIN else path   # a path as the engine sees it
# labels / comments / saved breakpoints go to a scratch store, never the user's (the server inherits this)
ANNOT = tempfile.mkdtemp(prefix="rm-live-annot-")
os.environ["REVERSEME_ANNOT_DIR"] = W(ANNOT)
src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rmtarget.c")
subprocess.run([GCC, "-O1", "-o", S + "/rmtarget.exe", src], check=True)
# offsets of the target's symbols (image base 0x140000000), so a change to rmtarget.c moves nothing here
OFF = {}
for ln in subprocess.run([NM, S + "/rmtarget.exe"], capture_output=True, text=True, check=True).stdout.splitlines():
    f = ln.split()
    if len(f) == 3: OFF[f[2]] = int(f[0], 16) - 0x140000000
A4, CNT, ROOT = "rmtarget.exe+%x" % OFF["add4"], "rmtarget.exe+%x" % OFF["g_counter"], "rmtarget.exe+%x" % OFF["g_root"]
SC, CNT2 = "rmtarget.exe+%x" % OFF["scaled"], "rmtarget.exe+%x" % OFF["g_counter2"]
MODE = "rmtarget.exe+%x" % (OFF["g_ctl"] + 8)
HANDLED = "rmtarget.exe+%x" % (OFF["g_ctl"] + 16)
PREFIX = os.environ.get("RM_TEST_WINEPREFIX", os.path.expanduser("~/.cache/reverseme-instr/wineprefix"))
if WINE: os.environ.update(WINEPREFIX=PREFIX, WINEDEBUG="-all")
srv = subprocess.Popen(WINE + [args[0], "live-server"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
answers = queue.Queue()
def reader():
    for ln in srv.stdout: answers.put(ln)
    answers.put("")
threading.Thread(target=reader, daemon=True).start()
def launch(program, **kw):
    if WIN: return call("launch", argv=[W(program)], cwd=W(S), log=W(S + "/target.log"), **kw)
    env = {"WINEPREFIX": PREFIX, "WINEDEBUG": "-all"}
    if PART == "tools":   # the CLI is not the target's parent: under ptrace_scope 1 the target has to allow it (ptracer_any.c)
        so = S + "/ptracer_any.so"; subprocess.run(["gcc", "-shared", "-fPIC", "-o", so, os.path.join(os.path.dirname(src), "ptracer_any.c")], check=True); env["LD_PRELOAD"] = so
    return call("launch", argv=["wine", program], env=env, cwd=S, **kw)
def end(pid):   # the target of this part, by the engine (a Windows pid means nothing here) or directly
    if WIN: call("kill")
    else: os.kill(pid, 9)
def finish():
    srv.stdin.close(); srv.wait(20)
    shutil.rmtree(ANNOT, ignore_errors=True)
    print("%d failed" % fails); sys.exit(1 if fails else 0)
n = 0; fails = 0
def call(cmd, **kw):
    global n; n += 1
    kw.update(cmd=cmd, id=n); srv.stdin.write(json.dumps(kw) + "\n"); srv.stdin.flush()
    try: ln = answers.get(timeout=20)
    except queue.Empty:
        print("FAIL  no answer to %s within 20 s" % cmd); srv.kill(); sys.exit(1)
    if not ln: print("FAIL  the server ended during %s" % cmd); sys.exit(1)
    return json.loads(ln)
def check(name, ok, info=""):
    global fails
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else ": " + str(info)[:300]))
    if not ok: fails += 1
def wait_state(want, secs=10):
    end = time.time() + secs
    while time.time() < end:
        s = call("dbg_status")
        if s.get("state") == want: return s
        time.sleep(0.05)
    return call("dbg_status")

def counter():
    return int(call("values", items=[{"addr": CNT, "type": "8bytes"}])["values"][0]["value"])
def counter2():
    return int(call("values", items=[{"addr": CNT2, "type": "8bytes"}])["values"][0]["value"])
def first_mnem(at):
    return call("disasm", addr=at, count=1)["insns"][0]["mnem"]
def mapped(addr):
    a = int(addr, 16) if addr else 0
    return any(int(r["base"], 16) <= a < int(r["base"], 16) + r["size"] for r in call("regions")["regions"])
def script_round(kind, tag):
    # a template at scaled(i) = i * g_scale + g_bias; the cave zeroes rcx first, so it returns g_bias (0x77) while on.
    # Under Wine nothing is free within 2 GB of the exe: the memory is far, the jump in is 14 bytes, and scaled's
    # RIP-relative loads are rewritten through a scratch register.
    orig = first_mnem(SC)
    t = call("aa_template", addr=SC, kind=kind)
    check(tag + "template: " + kind, t["ok"] and t["kind"] == kind and ("aobscanmodule" in t["script"]) == (kind == "aob"), t)
    sc = t["script"].replace("// your code here", "xor ecx,ecx")
    ck = call("aa_check", script=sc)
    check(tag + "check: valid, with the block it writes and an allocation", ck["ok"] and ck["valid"] and ck["blocks"] and ck["allocs"], (ck, sc))
    check(tag + "check writes nothing", first_mnem(SC) == orig, first_mnem(SC))
    en = call("aa_enable", script=sc); time.sleep(0.8)
    check(tag + "enable: the jump is in and scaled returns g_bias", en["ok"] and first_mnem(SC) == "jmp" and counter2() == 0x77, (en, first_mnem(SC), counter2()))
    mem = en["allocs"][0]["addr"] if en.get("allocs") else ""
    check(tag + "the allocation is mapped", mapped(mem), mem)
    if kind == "aob":
        rs = call("resolve", expr="INJECT_%X" % OFF["scaled"])
        check(tag + "registersymbol: the name resolves anywhere", rs["ok"] and int(rs["addr"], 16) == int(call("resolve", expr=SC)["addr"], 16), rs)
    ds = call("aa_disable", script=en.get("script", 0)); time.sleep(0.8)
    c2 = counter2()
    check(tag + "disable: the original bytes are back and scaled computes again", ds["ok"] and first_mnem(SC) == orig and c2 != 0x77, (ds, first_mnem(SC), c2))
    if kind == "aob":
        check(tag + "unregistersymbol: the name is gone", not call("resolve", expr="INJECT_%X" % OFF["scaled"])["ok"])
    time.sleep(2.6)
    check(tag + "dealloc: the memory is unmapped after the grace period", mem and not mapped(mem), mem)
def start():
    l = launch(S + "/rmtarget.exe")
    if WIN: time.sleep(1.5); return l["pid"]
    for _ in range(60):
        time.sleep(0.3)
        p = [x for x in call("procs")["procs"] if x["name"].lower() == "rmtarget.exe" and x["pid"] == l["pid"]]
        if p: break
    time.sleep(1.0)
    return l["pid"]
if PART in ("debug", "scripts", "exceptions", "views", "tools", "agent"):
    pid = start()
    pr = [x["name"].lower() for x in call("procs")["procs"] if x["pid"] == pid]
    check("the process list has the target", pr == ["rmtarget.exe"], pr)
    check("attach", call("attach", pid=pid)["ok"])
    add4 = int(call("resolve", expr=A4)["addr"], 16)
if PART == "debug":
    a = call("dbg_attach"); check("debugger attaches (seize all threads)", a["ok"], a)
    bad = call("bp_add", kind="sw", addr=A4, cond="rcx ==")
    check("a broken condition is refused before arming", not bad["ok"] and "condition" in bad["error"] and call("bp_list")["bps"] == [], bad)
    b = call("bp_add", kind="sw", addr=A4, cond="(rcx & 3) == 0 && rdx == 10")
    check("conditional breakpoint armed", b["ok"] and b["bp"]["armed"], b)
    s = wait_state("stopped")
    check("it breaks, all threads stopped, at add4", s["state"] == "stopped" and int(s["rip"], 16) == add4 and all(t["stopped"] for t in s["threads"]), s)
    r = call("dbg_regs"); rg = r["regs"]
    check("registers: the arguments of add4(i, 0x10, 0x20, 0x30) and the condition held", int(rg["rdx"],16) == 0x10 and int(rg["r8"],16) == 0x20 and int(rg["r9"],16) == 0x30 and int(rg["rcx"],16) % 4 == 0, rg)
    cs = call("callstack")
    fr = [f["where"] for f in cs.get("frames", [])]
    check("call stack at add4: add4, main, the CRT start, down to ntdll!RtlUserThreadStart (all unwound)", cs["ok"] and len(fr) >= 5 and int(cs["frames"][0]["pc"], 16) == add4 and fr[-1].startswith("ntdll.dll!RtlUserThreadStart") and all(f["how"] in ("rip", "unwind") for f in cs["frames"]), fr)
    d = call("disasm", addr=A4, count=6)
    check("disassembly at the breakpoint shows the original byte (not int3)", d["ok"] and d["insns"][0]["mnem"] != "int3", d["insns"][:2])
    call("dbg_step", kind="into"); s1 = call("dbg_status")
    check("step into moves one instruction", int(s1["rip"],16) == add4 + d["insns"][0]["size"], s1["rip"])
    call("dbg_step", kind="over"); s2 = call("dbg_status")
    check("step over moves on", int(s2["rip"],16) > int(s1["rip"],16), s2["rip"])
    o = call("dbg_step", kind="out"); s3 = wait_state("stopped")
    check("step out returns into the caller", o["ok"] and not (add4 <= int(s3["rip"],16) < add4 + 0x20), (o, s3["rip"], s3["reason"]))
    ev = call("dbg_eval", expr=CNT); check("expressions: module+offset", ev["ok"] and int(ev["value"],16) == add4 - OFF["add4"] + OFF["g_counter"], ev)
    call("bp_remove", bp=b["bp"]["id"])
    lg = call("bp_add", kind="sw", addr=A4, action="log", log="add4 i={rcx} r8={r8}")
    call("dbg_continue")
    time.sleep(1.2)
    lines = call("dbg_log", since=0)["lines"]
    hits = [x for x in lines if x.startswith("add4 i=")]
    check("a log breakpoint logs without stopping", len(hits) >= 3 and call("dbg_status")["state"] == "running" and "r8=20" in hits[-1], hits[-3:])
    call("bp_remove", bp=lg["bp"]["id"])
    w = call("bp_add", kind="write", addr=CNT, size=8, action="count")
    time.sleep(1.2)
    acc = call("bp_accessors", bp=w["bp"]["id"])
    check("what writes this address: the instruction that stores the counter", w["ok"] and acc["ok"] and acc["accessors"] and acc["accessors"][0]["count"] >= 3 and "mov" in acc["accessors"][0]["text"], (w, acc))
    call("bp_remove", bp=w["bp"]["id"])
    call("dbg_pause"); s = call("dbg_status"); check("pause stops every thread", s["state"] == "stopped" and all(t["stopped"] for t in s["threads"]), s)
    call("dbg_run_to", addr=A4); s = wait_state("stopped")
    check("run to cursor", int(s["rip"],16) == add4 and "run to" in s["reason"], s)
    sr = call("dbg_set_reg", name="rcx", value="1000"); r2 = call("dbg_regs")
    check("set a register", sr["ok"] and int(r2["regs"]["rcx"],16) == 0x1000, (sr, r2["regs"]["rcx"]))
    # ---- assembler and patches (phase 3) ----
    call("dbg_continue")
    base = add4 - OFF["add4"]
    asm = lambda text, at=A4: call("assemble", addr=at, text=text)
    a1 = asm("mov eax, 2A; ret")
    check("assemble: hex by default, two lines", a1["ok"] and a1["bytes"] == "B82A000000C3", a1)
    a2 = asm("mov eax, #100")
    check("assemble: #decimal", a2["ok"] and a2["bytes"] == "B864000000", a2)
    a3 = asm("jmp rmtarget.exe+1598")
    jb = bytes.fromhex(a3["bytes"]) if a3["ok"] else b""
    dest = (add4 + 2 + int.from_bytes(jb[1:2], "little", signed=True)) if jb[:1] == b"\xEB" else (add4 + 5 + int.from_bytes(jb[1:5], "little", signed=True)) if jb[:1] == b"\xE9" else None
    check("assemble: jmp to a module+offset name lands there (short or near)", dest == base + 0x1598, a3)
    a4 = asm("mov rax, [%s]" % CNT)
    d4 = int.from_bytes(bytes.fromhex(a4["bytes"][6:14]), "little", signed=True) if a4["ok"] else None
    check("assemble: a far absolute [address] becomes RIP-relative", a4["ok"] and a4["bytes"][:6] == "488B05" and add4 + 7 + d4 == base + OFF["g_counter"], a4)
    a5 = asm("db 90 'AB' 0")
    check("assemble: db bytes and text", a5["ok"] and a5["bytes"] == "90414200", a5)
    bad = asm("mov eax, [rcx")
    check("assemble: an error names the line", not bad["ok"] and "line 1" in bad["error"], bad)
    pt = call("patch", addr=A4, text="mov eax, 2A; ret")
    check("patch: written, the rest of the last instruction filled with nops", pt["ok"] and pt["patch"]["now"].startswith("B82A000000C3"), pt)
    time.sleep(0.8)
    cv = int(call("values", items=[{"addr": CNT, "type": "8bytes"}])["values"][0]["value"])
    check("the patched add4 returns 42: the counter is 42", cv == 0x2A, cv)
    pl = call("patches")
    check("the patch list has it with the original bytes", pl["ok"] and len(pl["patches"]) == 1 and pl["patches"][0]["orig"] != pl["patches"][0]["now"], pl)
    out = os.path.join(S, "rmtarget-patched.exe")
    sp = call("save_patched", module="rmtarget.exe", path=W(out))
    raw = open(out, "rb").read() if sp.get("ok") else b""
    # the file offset of +158d: .text raw pointer + (rva - va)
    lfa = struct.unpack_from("<I", raw, 0x3C)[0] if raw else 0
    ok_file = False
    if raw:
        nsec = struct.unpack_from("<H", raw, lfa + 6)[0]; opt = struct.unpack_from("<H", raw, lfa + 20)[0]; sh = lfa + 24 + opt
        for i in range(nsec):
            va, rsz, rptr = struct.unpack_from("<III", raw, sh + 40 * i + 12)
            if va <= OFF["add4"] < va + rsz: ok_file = raw[rptr + OFF["add4"] - va: rptr + OFF["add4"] - va + 6].hex().upper() == "B82A000000C3"
    check("save patched file: the patch is in the copy at the right file offset", sp.get("ok") and sp["applied"] == 1 and ok_file, sp)
    un = call("patch_undo", patch=pl["patches"][0]["id"])
    time.sleep(0.8)
    cv2 = int(call("values", items=[{"addr": CNT, "type": "8bytes"}])["values"][0]["value"])
    check("undo the patch: add4 counts again", un["ok"] and cv2 != 0x2A and call("patches")["patches"] == [], (un, cv2))
    bp2 = call("bp_add", kind="sw", addr=A4, action="count")
    pb = call("patch", addr=A4, text="nop")
    check("patching over a breakpoint is refused", not pb["ok"] and "breakpoint" in pb["error"], pb)
    call("bp_remove", bp=bp2["bp"]["id"])
    call("dbg_detach"); time.sleep(0.5); v1 = counter(); time.sleep(0.6)
    check("detached while running: the program runs on", counter() > v1, v1)
    end(pid); finish()
if PART == "scripts":
    check("debugger attaches", call("dbg_attach")["ok"])
    # auto-assembler scripts with the debugger attached (the remote mmap goes through its thread)
    script_round("aob", "[debugger] ")
    bad = call("aa_check", script="[ENABLE]\nalloc(m,100)\nm:\n  jmp nowhere\n[DISABLE]\ndealloc(m)\n")
    check("check: an unknown name is an error on its line", bad["ok"] and not bad["valid"] and bad["errors"][0]["line"] == 4 and "nowhere" in bad["errors"][0]["msg"], bad)
    bad2 = call("aa_check", script="[ENABLE]\nlabel(back)\n%s:\n  jmp back\n[DISABLE]\n" % A4)
    check("check: a label nothing places is an error", bad2["ok"] and not bad2["valid"] and "back" in bad2["errors"][0]["msg"], bad2)
    call("dbg_detach")
    # and without it (a short seize for each system call)
    script_round("code", "[no debugger] ")
    # freeze / unfreeze on a variable the program never writes: after unfreeze a new value must stay
    call("freeze", key="r", addr=ROOT, type="4bytes", value="1234"); time.sleep(0.3)
    f1 = call("values", items=[{"addr": ROOT, "type": "4bytes"}])["values"][0]["value"]
    call("unfreeze", key="r"); call("set_value", addr=ROOT, type="4bytes", value="99"); time.sleep(0.4)
    f2 = call("values", items=[{"addr": ROOT, "type": "4bytes"}])["values"][0]["value"]
    check("freeze holds a value; unfreeze really stops it (a later write stays)", f1 == "1234" and f2 == "99", (f1, f2))
    # references: intermodular calls through the import table, named by the target's exports; every use of an address
    def refs(**kw):
        st = call("refs_start", **kw)
        while st.get("ok") and call("refs_status")["running"]: time.sleep(0.05)
        return call("refs_results", count=1000)["rows"] if st.get("ok") else st
    rc = refs(module="rmtarget.exe", kind="calls")
    check("references: calls to other modules include kernel32.dll!Sleep", any(r["value"] == "kernel32.dll!Sleep" for r in rc), rc[:3])
    ra = refs(module="rmtarget.exe", kind="constant", value=CNT)
    check("references: the counter's address is used by exactly the lea and the store in main", len(ra) == 2 and any(r["text"].startswith("mov qword ptr [rip") for r in ra), ra)
    # a script without sections: disabling puts back what it wrote
    sl = call("aa_enable", script="%s:\n  dd 1234\n" % ROOT)
    f3 = call("values", items=[{"addr": ROOT, "type": "4bytes"}])["values"][0]["value"]
    call("aa_disable", script=sl.get("script", 0))
    f4 = call("values", items=[{"addr": ROOT, "type": "4bytes"}])["values"][0]["value"]
    check("a script without [ENABLE]/[DISABLE]: written, and put back on disable", sl["ok"] and f3 == str(0x1234) and f4 == "99", (sl, f3, f4))
    v1 = int(call("values", items=[{"addr": CNT, "type": "8bytes"}])["values"][0]["value"]); time.sleep(0.6)
    v2 = int(call("values", items=[{"addr": CNT, "type": "8bytes"}])["values"][0]["value"])
    check("after detach the program runs on (counter moves) and the code is clean", v2 > v1 and call("disasm", addr=A4, count=1)["insns"][0]["mnem"] != "int3", (v1, v2))
    end(pid); finish()
if PART == "exceptions":
    # ---- exceptions (the debugger catches what Wine hands to the program at ntdll!KiUserExceptionDispatcher) ----
    FR = int(call("resolve", expr="rmtarget.exe+%x" % OFF["fault_read"])["addr"], 16)
    def handled(): return int(call("values", items=[{"addr": HANDLED, "type": "8bytes"}])["values"][0]["value"])
    def trigger(m): call("set_value", addr=MODE, type="4bytes", value=str(m))
    at = call("dbg_attach")
    check("debugger attaches with the exception hooks in place", at["ok"] and "exceptions" not in at, at)
    rules = call("dbg_exceptions")
    check("exception rules: access violation breaks, C++ exceptions are logged", any(r["code"] == "0xC0000005" and r["action"] == "break" for r in rules["rules"]) and any(r["code"] == "0xE06D7363" and r["action"] == "log" for r in rules["rules"]), rules)
    seq = call("dbg_status")["log_next"]
    trigger(3); time.sleep(0.8)
    out = [x for x in call("dbg_log", since=seq)["lines"] if "debug output" in x]
    check("OutputDebugString: its text in the log, the program runs on", out and "hello from OutputDebugString" in out[0] and call("dbg_status")["state"] == "running", out)
    h0 = handled(); trigger(2); st = wait_state("stopped")
    ex = st.get("exception", {})
    check("RaiseException(E0000001) breaks where it is raised, with the code", st["state"] == "stopped" and ex.get("code") == "0xE0000001" and ex.get("mode") == "raised", st)
    cs = call("callstack")
    fr = [f["where"] for f in cs.get("frames", [])]
    check("its call stack: RtlRaiseException, RaiseException, then the program", cs["ok"] and (WIN or "RtlRaiseException" in fr[0]) and any("!RaiseException" in x for x in fr[:3]) and any(x.startswith("rmtarget.exe!") for x in fr), fr)
    call("dbg_continue"); time.sleep(0.6)
    check("continue: the program's handler gets it", handled() == h0 + 1 and call("dbg_status")["state"] == "running", (h0, handled()))
    h0 = handled(); trigger(1); st = wait_state("stopped")
    ex = st.get("exception", {})
    check("an access violation stops AT the faulting instruction (registers restored)", st["state"] == "stopped" and ex.get("code") == "0xC0000005" and ex.get("desc") == "reading 0x0" and int(st["rip"], 16) == FR and ex.get("mode") == "at the instruction", st)
    call("dbg_continue"); time.sleep(0.6)
    check("continue passes it to the program: its handler recovers", handled() == h0 + 1 and call("dbg_status")["state"] == "running", (h0, handled()))
    h0 = handled(); trigger(1); st = wait_state("stopped")
    sk = call("dbg_exc_skip")
    check("skip moves past the faulting instruction", sk["ok"] and int(sk["rip"], 16) == FR + 2, sk)
    call("dbg_continue"); time.sleep(0.6)
    check("... and the program never sees the exception", handled() == h0 and call("dbg_status")["state"] == "running", (h0, handled()))
    call("dbg_exceptions", rules={"C0000005": "log"}, unhandled=True)
    seq = call("dbg_status")["log_next"]; h0 = handled(); trigger(1); time.sleep(0.8)
    lg = [x for x in call("dbg_log", since=seq)["lines"] if "C0000005" in x]
    check("a 'log' rule: logged, passed, no stop", lg and "passed to the program" in lg[0] and handled() == h0 + 1 and call("dbg_status")["state"] == "running", lg)
    trigger(4); st = wait_state("stopped")
    ex = st.get("exception", {})
    check("a crash nobody handles stops as unhandled (even with access violations logged)", st["state"] == "stopped" and ex.get("chance") == "unhandled" and ex.get("code") == "0xC0000005" and ex.get("desc") == "reading 0x10", st)
    cs = call("callstack")
    check("the crash's call stack starts at the faulting instruction", cs["ok"] and int(cs["frames"][0]["pc"], 16) == FR and any(f["where"].startswith("rmtarget.exe!") for f in cs["frames"][1:]), [f["where"] for f in cs.get("frames", [])])
    end(pid); finish()
if PART == "startup":
    # ---- startup and sessions ----
    def launch_debug(at_entry):
        return launch(S + "/rmtarget.exe", debug=True, break_at_entry=at_entry, exe=W(S + "/rmtarget.exe"))
    l2 = launch_debug(True)
    st = wait_state("stopped", 20)
    ENTRY = int(call("resolve", expr="rmtarget.exe+%x" % OFF["mainCRTStartup"])["addr"], 16)   # Wine relocates it (ASLR)
    check("launch under the debugger: stops at the program's entry point (mainCRTStartup)", l2["ok"] and st["state"] == "stopped" and st["reason"] == "entry point" and int(st["rip"], 16) == ENTRY, (l2, st.get("reason"), st.get("rip")))
    mods = [m["name"] for m in call("modules")["modules"]]
    check("at the entry point the program and its imports are mapped", "rmtarget.exe" in mods and "kernel32.dll" in mods and "ucrtbase.dll" in mods, mods)
    b2 = call("bp_add", kind="sw", addr=A4, cond="rdx == 10")
    add4 = int(call("resolve", expr=A4)["addr"], 16)
    sess = glob.glob(ANNOT + "/live/*.breakpoints.json")
    saved = open(sess[0]).read() if sess else ""
    check("a breakpoint is saved for its module file (module + rva, with its condition)", b2["ok"] and '"rva":"0x%X"' % OFF["add4"] in saved and "rdx == 10" in saved, saved)
    call("dbg_continue"); st = wait_state("stopped")
    check("... and it hits", st["state"] == "stopped" and int(st["rip"], 16) == add4, st.get("reason"))
    call("dbg_exceptions", break_on_load="version")
    call("bp_enable", bp=b2["bp"]["id"], on=False)
    call("dbg_continue"); time.sleep(0.3)
    call("set_value", addr=MODE, type="4bytes", value="5")
    st = wait_state("stopped")
    check("break on module load: stops after LoadLibrary(version.dll), the module mapped", st["reason"] == "module loaded: version.dll" and any(m["name"] == "version.dll" for m in call("modules")["modules"]), st.get("reason"))
    call("bp_enable", bp=b2["bp"]["id"], on=True)
    call("dbg_exceptions", break_on_load="")
    pid2 = l2["pid"]; call("dbg_detach"); end(pid2); time.sleep(0.5)
    # a new run: no stop at the entry, the saved breakpoint is restored before the program's code runs
    l3 = launch_debug(False)
    st = wait_state("stopped", 20)
    check("relaunched: the saved breakpoint is back and stops the program at add4 (rdx == 10)", st["state"] == "stopped" and int(st["rip"], 16) == int(call("resolve", expr=A4)["addr"], 16) and "breakpoint" in st["reason"], (st.get("reason"), st.get("rip"), call("dbg_log", since=0)["lines"][-5:]))
    bl = call("bp_list")["bps"]
    check("... restored with its condition", len(bl) == 1 and bl[0]["cond"] == "rdx == 10", bl)
    call("bp_remove", bp=bl[0]["id"])
    check("removing it empties the saved session", '"breakpoints":[]' in open(sess[0]).read(), open(sess[0]).read())
    call("dbg_detach"); end(l3["pid"]); finish()
if PART == "stripped":
    # a module whose sections Wine copied into anonymous memory (a stripped build: no section the file maps at its end):
    # the module is still the whole image (SizeOfImage), so its code decompiles
    subprocess.run([GCC, "-O1", "-s", "-o", S + "/rmstripped.exe", src], check=True)
    raw = open(S + "/rmstripped.exe", "rb").read()
    lfa = struct.unpack_from("<I", raw, 0x3C)[0]; size_of_image = struct.unpack_from("<I", raw, lfa + 24 + 56)[0]
    l4 = launch(S + "/rmstripped.exe")
    time.sleep(3.0)
    call("attach", pid=l4["pid"])
    m = [x for x in call("modules")["modules"] if x["name"] == "rmstripped.exe"]
    check("a module is its whole image (SizeOfImage), not only the pages Wine mapped from the file", m and int(m[0]["end"], 16) - int(m[0]["base"], 16) == size_of_image, (m, hex(size_of_image)))
    last = int(m[0]["base"], 16) + size_of_image - 0x10 if m else 0
    rs = call("resolve", expr="0x%X" % last)
    dz = call("decompile", addr="rmstripped.exe+%x" % OFF["add4"])
    check("... an address near its end resolves inside it, and its code decompiles", rs["ok"] and dz["ok"] and dz["module"] == "rmstripped.exe", (rs, str(dz)[:200]))
    end(l4["pid"]); finish()
if PART == "threads":
    # eight threads that never stop calling the same two functions: breakpoints, pauses, steps and detaching under load
    subprocess.run([GCC, "-O1", "-o", S + "/spin_mt.exe", os.path.join(os.path.dirname(src), "spin_mt.c")], check=True)
    sym = {f[2]: int(f[0], 16) - 0x140000000 for f in (x.split() for x in subprocess.run([NM, S + "/spin_mt.exe"], capture_output=True, text=True).stdout.splitlines()) if len(f) == 3}
    inner = "spin_mt.exe+%x" % sym["inner"]
    pid = launch(S + "/spin_mt.exe")["pid"]; time.sleep(1.5)
    check("attach", call("attach", pid=pid)["ok"])
    # the profiler, without a debugger
    p = call("profile_start", hz=200, dur=2)
    end_t = time.time() + 10
    while p["ok"] and call("profile_status")["running"] and time.time() < end_t: time.sleep(0.1)
    res = call("profile_result")
    top = res.get("top", ""); st = call("profile_status")
    check("profile: samples of the busy threads, named by function start and called from the thread's entry", p["ok"] and res["samples"] > 300 and "%x" % sym["inner"] in top.lower() and any(l.count(";") >= 2 and "%x" % sym["middle"] in l.lower() for l in res["collapsed"].splitlines()), (p, st, top[:600]))
    a = call("dbg_attach"); check("debugger attaches", a["ok"] and a["threads"] >= 8, a)
    b = call("bp_add", kind="sw", addr=inner, action="log", log="inner x={rcx}")
    time.sleep(1.5)
    n1 = call("bp_list")["bps"][0]["hits"]; time.sleep(0.5); n2 = call("bp_list")["bps"][0]["hits"]
    check("a breakpoint every thread hits keeps counting", n1 > 50 and n2 > n1, (n1, n2))
    ok = True
    for i in range(12):
        ok = ok and call("dbg_pause")["ok"]; s0 = call("dbg_status")
        ok = ok and s0["state"] == "stopped" and all(t["stopped"] for t in s0["threads"])
        ok = ok and call("dbg_step", kind="into")["ok"] and call("dbg_continue")["ok"]
    check("pause, step, continue twelve times with that breakpoint set", ok and call("dbg_status")["state"] == "running", call("dbg_status"))
    # threads stopped with a hit still queued: each is shown on the instruction, and steps from there
    two = call("disasm", addr=inner, count=2)["insns"]; start, after = (int(str(x["addr"]), 0) for x in two)
    call("dbg_continue"); inside = []; bad = []; queued = 0
    for i in range(12):
        time.sleep(0.02); s0 = call("dbg_pause"); s0 = call("dbg_status")
        for t in s0["threads"]:
            at = int(t["rip"], 16)
            if at == start + 1: inside.append(t)
            if at != start: continue
            queued += 1
            s = call("dbg_step", kind="into", tid=t["tid"]); r = [x for x in call("dbg_status")["threads"] if x["tid"] == t["tid"]][0]
            if not s["ok"] or int(r["rip"], 16) != after: bad.append((s, r))
        call("dbg_continue")
    n1 = call("bp_list")["bps"][0]["hits"]; time.sleep(0.5); n2 = call("bp_list")["bps"][0]["hits"]; st = call("dbg_status")
    check("a thread whose hit is queued is shown on the breakpoint and steps one instruction", not inside and not bad and queued > 0, (queued, inside[:2], bad[:2]))
    check("and the program runs on", st["state"] == "running" and n2 > n1, (n1, n2, st))
    call("bp_remove", bp=b["bp"]["id"])
    if WINE: print("SKIP  a hardware execute breakpoint counts on every thread: the Windows debugger hangs here under Wine (GetThreadContext / VirtualQueryEx never return); it works on Windows")
    else:
        hw = call("bp_add", kind="hw", addr=inner, action="count"); time.sleep(0.5)
        h1 = call("bp_list")["bps"][0]["hits"]
        check("a hardware execute breakpoint counts on every thread", hw["ok"] and h1 > 20, (hw, h1))
        call("bp_remove", bp=hw["bp"]["id"])
        # taken away while hits are on their way: a trap nobody claims would end the program
        for i in range(40):
            hw = call("bp_add", kind="hw", addr=inner, action="count"); time.sleep(0.03); call("bp_remove", bp=hw["bp"]["id"])
        st = call("dbg_status"); check("hardware breakpoints set and removed forty times under load: the program is alive", st["state"] == "running", st)
    b = call("bp_add", kind="sw", addr=inner); wait_state("stopped"); s1 = call("dbg_status")
    check("it breaks in one thread, all are stopped", s1["state"] == "stopped" and all(t["stopped"] for t in s1["threads"]), s1)
    r1 = [call("dbg_regs", tid=t["tid"])["ok"] for t in s1["threads"]]
    check("every thread's registers are readable", all(r1), r1)
    ok = True
    for i in range(5): call("dbg_continue"); ok = ok and wait_state("stopped")["state"] == "stopped"
    check("continue stops at the next thread's hit, five times", ok, call("dbg_status"))
    for i in range(3):   # detach while hits are on their way: a stray int3 would kill the program
        call("dbg_continue"); call("dbg_detach"); time.sleep(0.3)
        alive = any(x["pid"] == pid for x in call("procs")["procs"])
        call("dbg_attach"); call("bp_add", kind="sw", addr=inner, action="count"); time.sleep(0.2)
    call("dbg_detach"); time.sleep(0.5)
    p = call("profile_start", hz=100, dur=0.5); end_t = time.time() + 6
    while p["ok"] and call("profile_status")["running"] and time.time() < end_t: time.sleep(0.1)
    check("detached in the middle of hits, three times: the program is alive and computing", alive and any(x["pid"] == pid for x in call("procs")["procs"]) and call("profile_status")["samples"] > 20, call("profile_status"))
    end(pid); finish()
if PART == "views":
    th = call("threads")["threads"]
    check("threads without a debugger: each with a stack pointer and pc", th and all(int(t["sp"] or "0", 16) and int(t["pc"] or "0", 16) for t in th if t["state"] != "R"), th)
    mm = call("memmap")["regions"]
    tx = [x for x in mm if x["module"] == "rmtarget.exe" and ".text" in x["section"]]
    check("memory map: the program's .text is executable, its file named", tx and "x" in tx[0]["perm"] and any("rmtarget.exe" in x["path"] for x in mm), tx)
    ds = [x for x in mm if x["module"] == "rmtarget.exe" and ".data" in x["section"].split(",")]
    check("memory map: a thread's stack is named", any(x["info"].startswith("stack of thread") for x in mm), len(mm))
    ro = [x for x in mm if x["module"] == "rmtarget.exe" and ".rdata" in x["section"]][0]
    wr = call("protect", addr=ro["base"], size=0x1000, perm="rw-")
    now = [x for x in call("regions")["regions"] if int(x["base"], 16) <= int(ro["base"], 16) < int(x["base"], 16) + x["size"]][0]
    check("set page rights: .rdata becomes writable", wr["ok"] and now["perm"][:2] == "rw", (wr, now))
    sy = call("symbols", module="rmtarget.exe")["symbols"]; k32 = [x for x in sy if x["kind"] == "import" and x["name"] == "Sleep"]
    check("symbols: the import table with its targets", k32 and int(k32[0]["target"], 16), k32)
    call("dbg_attach"); call("dbg_pause")
    cs = [f["where"] for f in call("callstack").get("frames", [])]
    check("the call stack of a thread that sleeps reaches main", any(x.startswith("rmtarget.exe!") for x in cs), cs)
    # the thread that counts: thread ids are in no order on Windows, so the first one may be a system worker
    tids = [t["tid"] for t in call("dbg_status")["threads"]]
    mine = [t for t in tids if any(f["where"].startswith("rmtarget.exe!") for f in call("callstack", tid=t).get("frames", []))]
    check("one thread runs the program's own code", len(mine) == 1, (tids, mine)); print("threads", tids, "main", mine)
    call("dbg_continue")
    t0 = mine[0]; call("dbg_suspend", tid=t0, on=True); time.sleep(0.4); c1 = counter(); time.sleep(0.6); c2 = counter()
    call("dbg_suspend", tid=t0, on=False); time.sleep(0.6); c3 = counter()
    check("suspend one thread: it stays put; resumed it goes on", c1 == c2 and c3 > c2, (tids, t0, c1, c2, c3))
    call("scan_first", type="8bytes", value=str(0xC0FFEE))
    while call("scan_status").get("running"): time.sleep(0.05)
    rs = call("results", count=100)
    check("scan: the known constant is found in the program's data", any(int(x["addr"], 16) == add4 - OFF["add4"] + OFF["g_inner"] + 16 for x in rs["items"]), str(rs)[:300])
    call("kill"); time.sleep(0.5)
    check("kill ends the target", not any(x["pid"] == pid for x in call("procs")["procs"]))
    finish()
def cli(*a, t=40):
    p = subprocess.run(WINE + [args[0]] + list(a), capture_output=True, text=True, errors="replace", timeout=t, cwd=S)
    return p.returncode, p.stdout.replace("\r", ""), p.stderr
if PART == "tools":
    rc, out, er = cli("whowrites", str(pid), CNT, "8", "--dur", "2")
    check("whowrites: one writer, main's store of the counter, with the values", rc == 0 and "by 1 distinct writer" in out and "mov" in out and "wrote:" in out, (rc, out, er[-300:]))
    v1 = counter(); time.sleep(0.6); check("... and the program runs on", counter() > v1)
    if WIN:   # a variable written all the time: a hit is on its way whenever the watch starts or ends
        subprocess.run([GCC, "-O1", "-o", S + "/rmstorm.exe", os.path.join(os.path.dirname(src), "storm.c")], check=True)
        st = subprocess.Popen(WINE + [S + "/rmstorm.exe"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        p3, a3 = st.stdout.readline().split(); bad = ""
        for i in range(5):
            try: rc, out, er = cli("whowrites", p3, a3, "8", "--dur", "0.3", "--max-hits", "100", t=8)
            except subprocess.TimeoutExpired: bad = "round %d: whowrites does not end" % i; break
            time.sleep(0.2)
            if rc or st.poll() is not None: bad = "round %d: rc %s, program %s, %s" % (i, rc, st.poll(), er[-200:]); break
        check("whowrites on a variable written all the time: it ends, the program runs on, five times", not bad, bad); st.kill()
    rc, out, er = cli("dump", str(pid), "t.dmp")
    raw = open(S + "/t.dmp", "rb").read() if os.path.exists(S + "/t.dmp") else b""
    kinds = []
    if raw[:4] == b"MDMP":
        n_, rva_ = struct.unpack_from("<II", raw, 8); kinds = [struct.unpack_from("<I", raw, rva_ + 12 * i)[0] for i in range(n_)]
    check("dump: a minidump with threads, modules and all memory (the program's data is in it)", rc == 0 and {3, 4, 9} <= set(kinds) and b"RMCTL01" in raw and b"INNER-OK" in raw, (rc, kinds, len(raw), out, er[-300:]))
    if raw: os.remove(S + "/t.dmp")
    subprocess.run([GCC, "-O1", "-o", S + "/spin.exe", os.path.join(os.path.dirname(src), "spin.c")], check=True)
    p2 = launch(S + "/spin.exe")["pid"]; time.sleep(1.0)
    rc, out, er = cli("profile", str(p2), "--dur", "2", "--hz", "200", "--out", "prof")
    check("profile: the busy function tops the table, the session is written", rc == 0 and "spin.exe!" in out and all(os.path.getsize(os.path.join(S, "prof", x)) for x in ("top.txt", "collapsed.txt", "flame.svg")), (rc, out[:500], er[-300:]))
    check("attach to it", call("attach", pid=p2)["ok"]); call("kill"); call("attach", pid=pid); call("kill"); finish()
if PART == "queued":   # a hit the kernel still holds back when the thread answers the request to stop
    subprocess.run(["gcc", "-O1", "-no-pie", "-pthread", "-o", S + "/hits", os.path.join(os.path.dirname(src), "hits.c")], check=True)
    at = next(int(l.split()[0], 16) for l in subprocess.run(["nm", S + "/hits"], capture_output=True, text=True, check=True).stdout.splitlines() if l.endswith(" inner"))
    pid = call("launch", argv=[S + "/hits"], cwd=S)["pid"]; time.sleep(0.3)
    check("attach", call("attach", pid=pid)["ok"]); a = call("dbg_attach"); check("debugger attaches", a["ok"], a)
    b = call("bp_add", kind="sw", addr=hex(at), action="log", log="x"); on = inside = pauses = 0; until = time.time() + 6
    while time.time() < until:
        call("dbg_pause"); pauses += 1
        for t in call("dbg_status")["threads"]: on += int(t["rip"], 16) == at; inside += int(t["rip"], 16) == at + 1
        call("dbg_continue"); time.sleep(0.002)
    n1 = call("bp_list")["bps"][0]["hits"]; time.sleep(0.3); n2 = call("bp_list")["bps"][0]["hits"]
    check("paused again and again: no thread is shown inside the breakpoint's instruction", on > 0 and not inside, (pauses, on, inside)); check("and the hits go on", n2 > n1, (n1, n2))
    until = time.time() + 6; n = 0; a = {"ok": True}
    while time.time() < until and a["ok"]:
        call("dbg_detach"); n += 1; time.sleep(0.01); a = call("dbg_attach")
        if a["ok"] and n % 2: call("bp_remove", bp=b["bp"]["id"])
        if a["ok"]: b = call("bp_add", kind="sw", addr=hex(at), action="log", log="x"); time.sleep(0.01)
    alive = a["ok"] and all(x not in open("/proc/%d/stat" % pid).read().rsplit(")", 1)[1].split()[0] for x in "ZX")
    check("detached again and again while hits arrive: the program lives", alive and n > 20, (n, a)); call("kill"); finish()
if PART in ("record", "record-elf"):   # stepping backwards, and where a value came from, against what the program really did
    shutil.copy(os.path.join(os.path.dirname(src), "recwalk.c"), S)
    ELF = PART == "record-elf"; MOD = "recwalk" if ELF else "recwalk.exe"
    subprocess.run(["gcc" if ELF else GCC, "-O1", "-o", S + "/" + MOD, S + "/recwalk.c"], check=True)
    RO = {}
    for ln in subprocess.run(["nm" if ELF else NM, S + "/" + MOD], capture_output=True, text=True, check=True).stdout.splitlines():
        f = ln.split()
        if len(f) == 3: RO[f[2]] = int(f[0], 16) - (0 if ELF else 0x140000000)
    R = lambda name, plus=0: "0x%x" % (base + RO[name] + plus) if ELF else MOD + "+%x" % (RO[name] + plus)   # module names are Windows modules only
    pid = (call("launch", argv=[S + "/" + MOD], cwd=S) if ELF else launch(S + "/" + MOD))["pid"]; time.sleep(3 if WINE or not (WIN or ELF) else 1)
    check("attach", call("attach", pid=pid)["ok"])
    base = min(int(x.split("-")[0], 16) for x in open("/proc/%d/maps" % pid) if x.rstrip().endswith("/" + MOD)) if ELF else int(call("resolve", expr=MOD)["addr"], 16)
    a = call("dbg_attach"); check("debugger attaches", a["ok"], a)
    rnd = call("bp_add", kind="sw", addr=R("one_round")); s = wait_state("stopped")
    check("it stops at one_round", int(s["rip"], 16) == base + RO["one_round"], s)
    lo = base + min(RO[x] for x in ("g_src", "g_dst", "g_fact", "g_rounds", "g_tick", "g_buf", "g_fsum")); SPAN = 0x100
    def regs():
        r = call("dbg_regs"); f = {k: v for k, v in r["flags"].items() if k != "tf"}
        return {k: v for k, v in r["regs"].items() if k != "rflags"}, f, r["xmm"]
    def rd(at, n, sure=False):
        r = call("read", addr="0x%x" % at, size=n)
        return (r["hex"], r.get("unsure", 0)) if sure else r["hex"]
    def snap():
        g = regs(); return g, rd(lo, SPAN), rd(int(g[0]["rsp"], 16) - 0x20, 0x60)
    def pos(): return call("dbg_status")["rec"]
    i0 = int(regs()[0]["rcx"], 16)
    # the truth: every register, the globals and the top of the stack, read at each step before anything goes backwards
    truth = [snap()]; STEPS = 90
    first = pos()["size"]
    for _ in range(STEPS): call("dbg_step", kind="into"); truth.append(snap())
    p = pos(); check("each step is recorded without asking for it", p["size"] == first + STEPS and not p["past"], (first, p))
    bad = []
    for k in list(range(STEPS - 1, -1, -1)):
        b = call("rec_back", kind="into"); now = snap()
        if not b["ok"] or now != truth[k]: bad.append((k, [x for x in now[0][0] if now[0][0][x] != truth[k][0][0][x]], now[1] == truth[k][1], now[2] == truth[k][2]))
    check("stepping back %d times: registers, flags, xmm, globals and stack are what they were" % STEPS, not bad, bad[:4])
    check("a recorded moment cannot be changed", not call("write", addr=R("g_src"), hex="00")["ok"] and not call("dbg_set_reg", name="rax", value="1")["ok"])
    bad = []
    for k in range(1, STEPS + 1):
        call("dbg_step", kind="into")
        if snap() != truth[k]: bad.append(k)
    check("stepping forwards again reaches every state, and now", not bad and not pos()["past"], (bad[:4], pos()))
    call("bp_remove", bp=rnd["bp"]["id"])

    # record a whole round by itself
    rnd = call("bp_add", kind="sw", addr=R("one_round")); call("dbg_continue"); s = wait_state("stopped")
    i = int(regs()[0]["rcx"], 16); ret = int.from_bytes(bytes.fromhex(rd(int(regs()[0]["rsp"], 16), 8)), "little")
    began = pos()["size"]; old = rd(lo, SPAN); t0 = time.time()
    call("rec_start", until="return"); s = wait_state("stopped", 20); took = time.time() - t0
    p = s["rec"]; live = snap()
    check("record until the function returns: it stands behind the call", int(s["rip"], 16) == ret and p["size"] - began > 150, (s["rip"], hex(ret), s["reason"], p))
    print("      %d steps in %.2f s" % (p["size"] - began, took))
    q = lambda name, n=8: int.from_bytes(bytes.fromhex(rd(base + RO[name], n)), "little")
    check("the round's results are there", q("g_src") == i * 7 and q("g_dst") == i * 7 and q("g_fact") == 120 and q("g_buf", 4) == i & 0xFFFFFFFF, (i, q("g_src"), q("g_dst"), q("g_fact")))

    # where did g_dst come from: through carry's local, g_src and rax to the multiplication in compute
    o = call("rec_origin", addr=R("g_dst"), size=8); ch = o.get("chain", [])
    inside = lambda a, f, n=0x60: base + RO[f] <= int(a, 16) < base + RO[f] + n
    check("where g_dst came from: carry, the stack, g_src, ... computed in compute", len(ch) >= 5 and inside(ch[0]["rip"], "carry") and any("%X" % (base + RO["g_src"]) in c["what"] for c in ch)
          and ch[-1]["kind"] == "computed" and inside(ch[-1]["rip"], "compute", 0x20) and all(int(c["value"], 16) == i * 7 for c in ch), ch)
    call("rec_goto", pos=ch[-1]["pos"]); g = regs()[0]
    check("going there shows compute(i) about to do it", int(g["rip"], 16) == int(ch[-1]["rip"], 16) and int(g["rcx"], 16) == i, g)
    check("... and g_src still has the value from before", rd(base + RO["g_src"], 8, True)[0] == old[(base + RO["g_src"] - lo) * 2:][:16])
    call("rec_goto")
    o = call("rec_origin", addr=R("g_tick"), size=4); ch = o.get("chain", [])
    if ELF: check("where g_tick came from: worked out in the program from what the C library wrote", ch and ch[-1]["kind"] == "computed", ch)
    else: check("where g_tick came from: a call that was not recorded", ch and ch[-1]["kind"] == "call", ch)
    o = call("rec_origin", addr=R("g_buf", 4 * 7), size=4); ch = o.get("chain", [])
    check("where g_buf[7] came from: fill", ch and inside(ch[0]["rip"], "fill"), ch)

    # backwards to breakpoints and over calls
    fb = call("bp_add", kind="sw", addr=R("fill")); b = call("rec_back", kind="run"); s = call("dbg_status")
    check("run back to a breakpoint: fill's first instruction, with its argument", int(s["rip"], 16) == base + RO["fill"] and int(regs()[0]["rcx"], 16) == i and s["rec"]["past"], (b, s["rip"]))
    unsure = rd(base + RO["g_buf"], 64, True)
    check("... g_buf there is the last round's, and known for certain although a call ran unrecorded later", unsure[0] == old[(base + RO["g_buf"] - lo) * 2:][:128] and unsure[1] == 0, unsure)
    call("dbg_continue"); check("continue in the recording ends at now, the program did not move", not pos()["past"] and snap() == live, pos())
    call("bp_remove", bp=fb["bp"]["id"])
    wb = call("bp_add", kind="write", addr=R("g_buf", 4 * 9), size=4, cond="dword:[%s] == .%d" % (R("g_buf", 4 * 9), i + 9)); b = call("rec_back", kind="run"); s = call("dbg_status")
    check("run back to a write: just after g_buf[9] got its value, g_buf[10] not yet", inside(s["rip"], "fill") and q("g_buf", 40) >> 288 == i + 9 and rd(base + RO["g_buf"] + 40, 4) == old[(base + RO["g_buf"] + 40 - lo) * 2:][:8], (b, wb))
    call("bp_remove", bp=wb["bp"]["id"])
    out = call("rec_back", kind="out"); s = call("dbg_status"); d = call("disasm", addr=s["rip"], count=2)["insns"]
    check("back out: at the call of fill in one_round", d[0]["mnem"] == "call" and inside(s["rip"], "one_round", 0xC0), (s["rip"], d))
    at = pos()["pos"]; call("dbg_step", kind="over"); s = call("dbg_status")
    check("over it, forwards", int(s["rip"], 16) == int(d[1]["addr"], 16) and s["rec"]["pos"] > at + 16, s["rip"])
    call("rec_back", kind="over"); check("over it, backwards: the same place", pos()["pos"] == at, (pos(), at))
    ls = call("rec_list", **{"from": at, "count": 3})["steps"]
    check("the list has the instructions with what they changed", ls[0]["text"].startswith("call") and ls[0]["mem"] and ls[0]["mem"][0]["write"] and "rsp" in ls[0]["regs"], ls[:1])

    # what a function was called with, seen from its middle and from inside a call it made
    call("rec_goto"); o = call("rec_origin", addr=R("g_dst"), size=8)["chain"]; call("rec_goto", pos=o[0]["pos"])
    e = call("rec_entry", addr=R("carry")); e2 = call("rec_entry", addr=R("fill"))
    check("carry was called with (&g_dst, &g_src); another function's start is not claimed", e["ok"] and [int(x, 16) for x in e["regs"][:2]] == [base + RO["g_dst"], base + RO["g_src"]] and e["pos"] < o[0]["pos"] and not e2["ok"], (e, e2))
    call("rec_goto"); e = call("rec_entry", addr=R("one_round"))
    check("the function that returned is left: its start is not claimed", not e["ok"], e)

    # recursion: over the inner call from the first round of fact()
    call("rec_goto"); call("bp_remove", bp=rnd["bp"]["id"])
    fb = call("bp_add", kind="sw", addr=R("fact"), cond="rcx == 5"); call("dbg_continue"); wait_state("stopped"); call("bp_remove", bp=fb["bp"]["id"])
    for _ in range(12):
        s = call("dbg_status")
        if call("disasm", addr=s["rip"], count=1)["insns"][0]["mnem"] == "call": break
        call("dbg_step", kind="into")
    sp = int(regs()[0]["rsp"], 16); call("dbg_step", kind="over"); wait_state("stopped"); g = regs()[0]
    check("step over a recursive call ends in the same round of the function", int(g["rsp"], 16) == sp and int(g["rax"], 16) == 24, (hex(sp), g["rsp"], g["rax"]))
    b = call("rec_back", kind="over"); g = regs()[0]
    check("... and one step back is before the call", int(g["rsp"], 16) == sp and call("disasm", addr=g["rip"], count=1)["insns"][0]["mnem"] == "call", g)
    call("rec_goto")
    # a breakpoint that cannot be moved to a bad address stays where it was, and still hits
    mv = call("bp_add", kind="sw", addr=R("fsum")); no = call("bp_update", bp=mv["bp"]["id"], kind="sw", addr="0x10")
    call("dbg_continue"); s = wait_state("stopped", 3)
    check("a breakpoint whose move is refused stays armed at its old address", not no["ok"] and s["state"] == "stopped" and int(s["rip"], 16) == base + RO["fsum"], (no, s["state"], s["rip"]))
    call("bp_remove", bp=mv["bp"]["id"])
    # a log breakpoint and a break while recording; pause; across a continue
    lg = call("bp_add", kind="sw", addr=R("compute"), action="log", log="compute {rcx}"); st = call("bp_add", kind="sw", addr=R("tick")); n0 = call("dbg_status")["log_next"]
    call("rec_start", follow="module"); s = wait_state("stopped", 20)
    check("recording stops at a breakpoint", int(s["rip"], 16) == base + RO["tick"] and "recording" in s["reason"], s)
    call("dbg_continue"); s = wait_state("stopped"); lines = call("dbg_log", since=n0)["lines"]
    check("the next hit, after running freely", int(s["rip"], 16) == base + RO["tick"] and any(x.startswith("compute ") for x in lines), (s["rip"], lines[-4:]))
    r1 = rd(base + RO["g_rounds"], 8, True); b = call("rec_back", kind="into"); r0 = rd(base + RO["g_rounds"], 8, True)
    check("back across it: the stop before, and what memory held there is marked as not certain", call("dbg_status")["rip"] == s["rip"] and r1[1] == 0 and r0[1] == 8, (r1, r0))
    call("rec_goto"); call("bp_remove", bp=lg["bp"]["id"]); call("bp_remove", bp=st["bp"]["id"])
    call("rec_start", follow="module", max=100000000); time.sleep(0.6); run = call("dbg_status"); call("dbg_pause"); s = wait_state("stopped")
    check("pause ends a recording", s["state"] == "stopped" and run["rec"]["on"] and not s["rec"]["on"] and s["rec"]["size"] >= run["rec"]["size"], (run["rec"], s["rec"], s["reason"]))
    call("dbg_detach"); r1 = q("g_rounds"); time.sleep(0.6); r2 = q("g_rounds")
    check("detached: the program runs on", r2 > r1, (r1, r2))
    end(pid); finish()
if PART == "agent":
    def ok_(rc, out): return rc == 0 and "ERR" not in out   # an error reply still exits 0
    rc, out, er = cli("attach", str(pid)); check("agent: attach injects the DLL", ok_(rc, out), (rc, out, er))
    rc, out, er = cli("status"); check("agent: status", ok_(rc, out) and str(pid) in out, (rc, out, er))
    rc, out, er = cli("read", CNT.replace("exe+", "exe+0x"), "8"); check("agent: read", ok_(rc, out) and out.strip(), (rc, out, er))
    inner = "rmtarget.exe+0x%x" % (OFF["g_inner"])
    rc, out, er = cli("read", inner, "16"); check("agent: read shows the tag's bytes", ok_(rc, out) and "49 4e 4e 45 52" in out.lower().replace("  ", " ") or "INNER-OK" in out, (rc, out, er))
    rc, out, er = cli("hook", "rmtarget.exe+0x%x" % OFF["add4"]); check("agent: hook a function", ok_(rc, out), (rc, out, er)); time.sleep(0.8)
    rc, out, er = cli("getlogs"); check("agent: the hook logs calls", ok_(rc, out) and len(out.strip().splitlines()) >= 2, (rc, out, er))
    rc, out, er = cli("unhook", "rmtarget.exe+0x%x" % OFF["add4"]); v1 = counter(); time.sleep(0.6)
    check("agent: unhook, and the program runs on", ok_(rc, out) and counter() > v1, (rc, out, er))
    rc, out, er = cli("callnow", "rmtarget.exe+0x%x" % OFF["ret42"]); check("agent: call a function (returns 42)", ok_(rc, out) and ("2a" in out.lower() or "42" in out), (rc, out, er))
    rc, out, er = cli("detach"); v1 = counter(); time.sleep(0.6); check("agent: detach, and the program runs on", ok_(rc, out) and counter() > v1, (rc, out, er))
    call("kill"); finish()
