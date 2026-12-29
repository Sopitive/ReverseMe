#!/usr/bin/env python3
# tests/live_target/engine_test.py <reverseme> [workdir] -- the live-server engine against tests/live_target/rmtarget.exe
# under wine (WINEPREFIX: $RM_TEST_WINEPREFIX, default ~/.cache/reverseme-instr/wineprefix; never a Proton prefix):
# scanner-adjacent memory verbs, the debugger (conditional breakpoint before arming, all-stop, registers, step into /
# over / out, run to cursor, log breakpoints, what-writes, set register, detach clean), freeze / unfreeze.
# Builds rmtarget.exe with x86_64-w64-mingw32-gcc into workdir (default a temp dir). Exit 1 on any FAIL.
import json, subprocess, sys, time, os, tempfile
S = sys.argv[2] if len(sys.argv) > 2 else tempfile.mkdtemp(prefix="rm-live-")
# labels / comments / saved breakpoints go to a scratch store, never the user's (the server inherits this)
ANNOT = tempfile.mkdtemp(prefix="rm-live-annot-")
os.environ["REVERSEME_ANNOT_DIR"] = ANNOT
srv = subprocess.Popen([sys.argv[1], "live-server"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rmtarget.c")
subprocess.run(["x86_64-w64-mingw32-gcc", "-O1", "-o", S + "/rmtarget.exe", src], check=True)
# offsets of the target's symbols (image base 0x140000000), so a change to rmtarget.c moves nothing here
OFF = {}
for ln in subprocess.run(["x86_64-w64-mingw32-nm", S + "/rmtarget.exe"], capture_output=True, text=True, check=True).stdout.splitlines():
    f = ln.split()
    if len(f) == 3: OFF[f[2]] = int(f[0], 16) - 0x140000000
A4, CNT, ROOT = "rmtarget.exe+%x" % OFF["add4"], "rmtarget.exe+%x" % OFF["g_counter"], "rmtarget.exe+%x" % OFF["g_root"]
SC, CNT2 = "rmtarget.exe+%x" % OFF["scaled"], "rmtarget.exe+%x" % OFF["g_counter2"]
PREFIX = os.environ.get("RM_TEST_WINEPREFIX", os.path.expanduser("~/.cache/reverseme-instr/wineprefix"))
n = 0; fails = 0
def call(cmd, **kw):
    global n; n += 1
    kw.update(cmd=cmd, id=n); srv.stdin.write(json.dumps(kw) + "\n"); srv.stdin.flush()
    return json.loads(srv.stdout.readline())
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
l = call("launch", argv=["wine", S + "/rmtarget.exe"], env={"WINEPREFIX": PREFIX, "WINEDEBUG": "-all"}, cwd=S)
pid = None
for _ in range(60):
    time.sleep(0.3)
    p = [x for x in call("procs")["procs"] if x["name"].lower() == "rmtarget.exe" and x["pid"] >= l["pid"]]
    if p: pid = p[0]["pid"]; break
time.sleep(1.0)
check("attach", call("attach", pid=pid)["ok"])
a = call("dbg_attach"); check("debugger attaches (seize all threads)", a["ok"], a)
add4 = int(call("resolve", expr=A4)["addr"], 16)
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
sp = call("save_patched", module="rmtarget.exe", path=out)
raw = open(out, "rb").read() if sp.get("ok") else b""
# the file offset of +158d: .text raw pointer + (rva - va)
import struct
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
# ---- exceptions (the debugger catches what Wine hands to the program at ntdll!KiUserExceptionDispatcher) ----
MODE = "rmtarget.exe+%x" % (OFF["g_ctl"] + 8)
HANDLED = "rmtarget.exe+%x" % (OFF["g_ctl"] + 16)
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
check("its call stack: RtlRaiseException, RaiseException, then the program", cs["ok"] and "RtlRaiseException" in fr[0] and any("!RaiseException" in x for x in fr[:3]) and any(x.startswith("rmtarget.exe!") for x in fr), fr)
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
os.kill(pid, 9)

# ---- startup and sessions ----
import glob, shutil
def launch_debug(at_entry):
    return call("launch", argv=["wine", S + "/rmtarget.exe"], env={"WINEPREFIX": PREFIX, "WINEDEBUG": "-all"}, cwd=S, debug=True, break_at_entry=at_entry, exe=S + "/rmtarget.exe")
l2 = launch_debug(True)
st = wait_state("stopped", 20)
ENTRY = 0x140000000 + OFF["mainCRTStartup"]
check("launch under the debugger: stops at the program's entry point (mainCRTStartup)", l2["ok"] and st["state"] == "stopped" and st["reason"] == "entry point" and int(st["rip"], 16) == ENTRY, (l2, st.get("reason"), st.get("rip")))
mods = [m["name"] for m in call("modules")["modules"]]
check("at the entry point the program and its imports are mapped", "rmtarget.exe" in mods and "kernel32.dll" in mods and "ucrtbase.dll" in mods, mods)
b2 = call("bp_add", kind="sw", addr=A4, cond="rdx == 10")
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
pid2 = l2["pid"]; call("dbg_detach"); os.kill(pid2, 9); time.sleep(0.5)
# a new run: no stop at the entry, the saved breakpoint is restored before the program's code runs
l3 = launch_debug(False)
st = wait_state("stopped", 20)
check("relaunched: the saved breakpoint is back and stops the program at add4 (rdx == 10)", st["state"] == "stopped" and int(st["rip"], 16) == add4 and "breakpoint" in st["reason"], (st.get("reason"), st.get("rip"), call("dbg_log", since=0)["lines"][-5:]))
bl = call("bp_list")["bps"]
check("... restored with its condition", len(bl) == 1 and bl[0]["cond"] == "rdx == 10", bl)
call("bp_remove", bp=bl[0]["id"])
check("removing it empties the saved session", '"breakpoints":[]' in open(sess[0]).read(), open(sess[0]).read())
call("dbg_detach"); os.kill(l3["pid"], 9)
# a module whose sections Wine copied into anonymous memory (a stripped build: no section the file maps at its end):
# the module is still the whole image (SizeOfImage), so its code decompiles
subprocess.run(["x86_64-w64-mingw32-gcc", "-O1", "-s", "-o", S + "/rmstripped.exe", src], check=True)
raw = open(S + "/rmstripped.exe", "rb").read()
lfa = struct.unpack_from("<I", raw, 0x3C)[0]; size_of_image = struct.unpack_from("<I", raw, lfa + 24 + 56)[0]
l4 = call("launch", argv=["wine", S + "/rmstripped.exe"], env={"WINEPREFIX": PREFIX, "WINEDEBUG": "-all"}, cwd=S)
time.sleep(3.0)
call("attach", pid=l4["pid"])
m = [x for x in call("modules")["modules"] if x["name"] == "rmstripped.exe"]
check("a module is its whole image (SizeOfImage), not only the pages Wine mapped from the file", m and int(m[0]["end"], 16) - int(m[0]["base"], 16) == size_of_image, (m, hex(size_of_image)))
last = int(m[0]["base"], 16) + size_of_image - 0x10 if m else 0
rs = call("resolve", expr="0x%X" % last)
dz = call("decompile", addr="rmstripped.exe+%x" % OFF["add4"])
check("... an address near its end resolves inside it, and its code decompiles", rs["ok"] and dz["ok"] and dz["module"] == "rmstripped.exe", (rs, str(dz)[:200]))
call("detach"); os.kill(l4["pid"], 9)
shutil.rmtree(ANNOT, ignore_errors=True)
print("\n%d failed" % fails)
