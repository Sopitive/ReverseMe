#!/usr/bin/env python3
"""tests/detour.py <reverseme> <workdir>: the C of a patched function is the C of the plain one plus what the patch added.
One function is written out by hand and patched in each usual way; needs clang and lld-link."""
import os, re, subprocess, sys

BIN, W = os.path.abspath(sys.argv[1]), sys.argv[2]
os.makedirs(W, exist_ok=True)
bad = 0
def check(name, ok, info=""):
    global bad
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else ":\n" + str(info)))
    bad += not ok

names = []
def fn(name, mid, unwind=True):
    """The function; `mid` stands where `mov dword ptr [rcx+4], 0x1234` is in the plain one."""
    names.append(name)
    u = (lambda s: s) if unwind else (lambda s: "")
    return f"""
  .p2align 4, 0xcc
  .globl {name}
{name}:
{u(f".seh_proc {name}")}
  push rbx
  {u(".seh_pushreg rbx")}
  sub rsp, 32
  {u(".seh_stackalloc 32")}
  {u(".seh_endprologue")}
  mov rbx, rcx
  lea eax, [rdx+rdx*2]
  mov [rcx], eax
{mid}
{name}_back:
  add [rbx+8], edx
  mov ecx, edx
  call helper
  add eax, [rbx+4]
  add rsp, 32
  pop rbx
  ret
  {u(".seh_endproc")}
"""
def cave(name, back, body=None):
    return f"  .p2align 4, 0xcc\n{name}_cave:\n" + (body or "  mov dword ptr [rbx+4], 0x1234\n  mov dword ptr [rbx+0x10], 0x7777\n") + back + "\n"
J = "  .byte 0xe9\n  .long {}-.-4\n"                       # jmp rel32
ABS = "  .byte 0xff,0x25,0,0,0,0\n  .quad {}\n"           # jmp [rip+0]
text = ".intel_syntax noprefix\n.text\n.globl helper\nhelper:\n  imul eax, ecx, 7\n  ret\n"
text += fn("plain", "  mov dword ptr [rcx+4], 0x1234")
far = ""
def style(name, there, back, unwind=True, same=False, body=None):
    global text, far
    text += fn(name, there.format(name + "_cave") + "  nop\n  nop\n", unwind)
    c = cave(name, back.format(name + "_back"), body)
    if same: text += c
    else: far += c
style("jmp_same_section", J, J, same=True)
style("jmp_new_section", J, J)
style("jmp_no_unwind", J, J, unwind=False)
style("abs_rip", ABS, ABS)
style("mov_jmp", "  movabs rax, offset {}\n  jmp rax\n", J)
style("mov_push_ret", "  movabs rax, offset {}\n  push rax\n  ret\n", "  movabs rax, offset {}\n  push rax\n  ret\n")
style("push_xchg_ret", "  push rax\n  movabs rax, offset {}\n  xchg [rsp], rax\n  ret\n", J)
style("called", "  .byte 0xe8\n  .long {}-.-4\n", "  ret")
style("relay", J, J, body="  jmp 1f\n  int3\n1: mov dword ptr [rbx+4], 0x1234\n  mov dword ptr [rbx+0x10], 0x7777\n")
style("branch", J, J, body="  mov dword ptr [rbx+4], 0x1234\n  test edx, edx\n  je 2f\n  mov dword ptr [rbx+0x10], 0x7777\n2:\n")
# the address as a 32-bit push and a write of the upper half (the value is put in after linking)
text += fn("push_ret", "  push 0x11223344\n  mov dword ptr [rsp+4], 1\n  ret")
far += cave("push_ret", J.format("push_ret_back"))
names += ["hooked", "trampoline", "tail", "outside", "twice", "short"]
text += """
  .p2align 4, 0xcc
  .globl hooked
hooked:
.seh_proc hooked
  .byte 0xe9
  .long replacement-.-4
hooked_rest:
  sub rsp, 32
  .seh_stackalloc 32
  .seh_endprologue
  mov rbx, rcx
  mov dword ptr [rcx+12], 0x55
  mov ecx, edx
  call helper
  add rsp, 32
  pop rbx
  ret
.seh_endproc
  .p2align 4, 0xcc
  .globl tail
tail:
.seh_proc tail
  sub rsp, 40
  .seh_stackalloc 40
  .seh_endprologue
  mov ecx, edx
  call helper
  mov ecx, eax
  add rsp, 40
  jmp leaf
.seh_endproc
  .p2align 4, 0xcc
  .globl outside
outside:
.seh_proc outside
  .seh_endprologue
  movabs rax, 0x7ffb12345678
  jmp rax
.seh_endproc
# a helper that works on its callers' rbx: called twice, so it is no added code
  .p2align 4, 0xcc
  .globl twice
twice:
.seh_proc twice
  push rbx
  .seh_pushreg rbx
  sub rsp, 32
  .seh_stackalloc 32
  .seh_endprologue
  mov rbx, rcx
  call shared
  call shared
  add rsp, 32
  pop rbx
  ret
.seh_endproc
# a whole function that ends in a tail call is not hooked
  .p2align 4, 0xcc
  .globl short
short:
.seh_proc short
  .seh_endprologue
  xor ecx, ecx
  jmp leaf
.seh_endproc
  .p2align 4, 0xcc
shared:
  add dword ptr [rbx+4], 3
  ret
  .p2align 4, 0xcc
leaf:
  lea eax, [rcx+rcx*4]
  ret
"""
far += """
  .p2align 4, 0xcc
  .globl trampoline
trampoline:
  push rbx
  nop
  nop
  nop
  nop
""" + ABS.format("hooked_rest") + """
  .p2align 4, 0xcc
replacement:
.seh_proc replacement
  sub rsp, 40
  .seh_stackalloc 40
  .seh_endprologue
  mov dword ptr [rcx], 0x9999
  call trampoline
  add rsp, 40
  ret
.seh_endproc
"""
open(f"{W}/p.s", "w").write(text + '\n.section .patch,"xr"\n' + far)
def sh(*c):
    r = subprocess.run(c, capture_output=True, text=True, cwd=W)
    if r.returncode: print("FAIL  build: " + " ".join(c) + "\n" + r.stdout + r.stderr); sys.exit(1)
sh("clang", "-target", "x86_64-pc-windows-msvc", "-c", "p.s", "-o", "p.obj")
sh("lld-link", "/dll", "/noentry", "/base:0x180000000", "/out:p.dll", "/map:p.map", "p.obj", *["/export:" + n for n in names])
d = bytearray(open(f"{W}/p.dll", "rb").read())
at = d.index(b"\x68\x44\x33\x22\x11"); va = None
for l in open(f"{W}/p.map"):
    m = re.search(r"push_ret_cave\s+([0-9a-f]{16})", l)
    if m: va = int(m[1], 16)
if va is None:   # (static symbols are not in every lld's map: the cave is the last 0x7777 before the trampoline)
    from struct import unpack_from
    pe = unpack_from("<I", d, 60)[0]; n = unpack_from("<H", d, pe + 6)[0]; so = pe + 24 + unpack_from("<H", d, pe + 20)[0]
    for i in range(n):
        vs, v, rs, rp = unpack_from("<4I", d, so + 40 * i + 8)
        if d[so + 40 * i:so + 40 * i + 6] == b".patch":
            q = d.rindex(bytes.fromhex("c7431077770000"), rp, rp + rs); va = 0x180000000 + v + q - 7 - rp
d[at + 1:at + 5] = (va & 0xFFFFFFFF).to_bytes(4, "little"); assert va >> 32 == 1
open(f"{W}/p.dll", "wb").write(d)

env = dict(os.environ, REVERSEME_ANNOT_DIR=f"{W}/annot", REVERSEME_NO_PREFETCH="1", REVERSEME_NO_CACHE="1")
def c_of(f, *more):
    r = subprocess.run([BIN, "func", "p.dll", f, "--dll", f"{W}/p.dll", *more], capture_output=True, text=True, env=env)
    return r.stdout
def body(t, name):
    t = re.sub(r"//.*", "", t[t.find("{"):])
    return [re.sub(r"\s+", " ", x).strip().replace(name, "F") for x in t.splitlines() if x.strip()]
plain = body(c_of("plain"), "plain")
check("the plain function", len(plain) == 6, c_of("plain"))
for n in names:
    if n in ("plain", "hooked", "trampoline", "tail", "outside", "twice", "short"): continue
    t = c_of(n); b = body(t, n)
    add = [x for x in b if "0x7777" in x]; rest = [x for x in b if "0x7777" not in x and not x.startswith("if ( a2")]
    check(f"{n}: the whole function with the added line", len(add) == 1 and rest == plain and ("if ( a2 != 0 )" in " ".join(b)) == (n == "branch"), t)
    check(f"{n}: says what was patched", t.count("// patched: ") == 1 and "shown in place" in t, t)
t = c_of("hooked"); check("hooked: goes to the replacement and says so", "// hooked: " in t and len(body(t, "hooked")) == 3 and "return sub_" in t, t)
t = c_of("trampoline"); check("trampoline: the original function", "0x55" in t and "0x9999" not in t and "// the original code of " in t, t)
t = c_of("tail"); check("a tail call stays a call", re.search(r"return sub_\w+\(sub_\w+\(a2\)\)|return sub_\w+\(", t) and "patched" not in t and "* 4" not in t and "* 5" not in t, t)
t = c_of("outside"); check("a jump out of the file is a call of that address", "0x7FFB12345678" in t.upper().replace("0X", "0x") and "__indirect_jump" not in t and "patched" not in t, t)
t = c_of("twice"); check("a helper with two callers stays a call", t.count("sub_") >= 2 and "patched" not in t, t)
t = c_of("short"); check("a short function with a tail call is not called hooked", "hooked" not in t and "patched" not in t and "sub_" in t, t)
# the C does what the machine code does (the emulator; skipped without libunicorn)
r = subprocess.run([BIN, "func", "p.dll", "jmp_new_section", "--dll", f"{W}/p.dll", "--check"], capture_output=True, text=True, env=env)
if "unicorn" in (r.stdout + r.stderr).lower() and "equivalent" not in r.stdout.lower(): print("skipped: the emulator check (no libunicorn)")
else:
    for n in names:
        if n in ("outside", "twice"): continue   # (the emulator stands in for calls, and this helper changes its caller's data)
        r = subprocess.run([BIN, "func", "p.dll", n, "--dll", f"{W}/p.dll", "--check"], capture_output=True, text=True, env=env)
        check(f"{n}: same behaviour as the code", r.returncode == 0, (r.stdout + r.stderr)[-1500:])
sys.exit(1 if bad else 0)
