#!/usr/bin/env python3
"""tests/varloc.py <reverseme> <workdir>: where `func --linemap` says each printed variable is.
Code whose registers are written out by hand (so the right places are known), then compiled code run in the emulator:
at every instruction each place has to hold the variable's value (`func --check --vars`; needs libunicorn, else skipped)."""
import glob, json, os, re, subprocess, sys

BIN, W = os.path.abspath(sys.argv[1]), sys.argv[2]
os.makedirs(W, exist_ok=True)
bad = 0
def check(name, ok, info=""):
    global bad
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else ": " + str(info)))
    bad += not ok

ASM = r"""
.intel_syntax noprefix
.text
.globl ext
ext: ret
# v = ext(a1) kept in rbx; rbx is given another use after the variable's last one
.globl reuse
.def reuse; .scl 2; .type 32; .endef
reuse:
.seh_proc reuse
  push rbx
  .seh_pushreg rbx
  sub rsp, 0x20
  .seh_stackalloc 0x20
  .seh_endprologue
  call qword ptr [rip + fp]
reuse_1:
  mov ebx, eax
reuse_2:
  mov ecx, eax
  call qword ptr [rip + fp]
reuse_3:
  add eax, ebx
reuse_4:
  mov rbx, qword ptr [rip + fp]
reuse_5:
  mov ecx, eax
  call rbx
reuse_6:
  add rsp, 0x20
  pop rbx
  ret
.seh_endproc
# the old value of a loop variable stays in r9 after the variable itself has moved on
.globl stale
.def stale; .scl 2; .type 32; .endef
stale:
  mov eax, 1
stale_1:
  mov r9d, eax
  lea eax, [rax + rax*2 + 1]
stale_2:
  mov dword ptr [rcx], r9d
  mov dword ptr [rcx + 4], eax
  add rcx, 8
  dec edx
  jne stale_1
stale_3:
  ret
# the count is in rcx and r8d; `rep stosb` counts rcx down while it is still the current instruction
.globl fill
.def fill; .scl 2; .type 32; .endef
fill:
.seh_proc fill
  push rdi
  .seh_pushreg rdi
  .seh_endprologue
  mov rdi, rcx
  movzx r8d, byte ptr [rdx]
  xor eax, eax
  mov ecx, r8d
fill_1:
  rep stosb
fill_2:
  mov eax, r8d
  pop rdi
  ret
.seh_endproc
.data
.globl fp
fp: .quad ext
"""
C = r"""
int _fltused; typedef unsigned long long u64; typedef unsigned u32;
__declspec(dllexport) __declspec(noinline) int leaf(int a, int b) { return a * 7 + (b ^ 0x55); }
__declspec(dllexport) int spill(int *p, int n, int a, int b, int c, int d) {
  int s = 0, x = a, y = b, z = c, w = d, q = n * 3;
  for (int i = 0; i < (n & 15); ++i) { int t = leaf(p[i], x); s += t; x += y ^ t; y += z; z -= w; w ^= q; q += leaf(s, i); }
  return s + x + y + z + w + q;
}
__declspec(dllexport) float mix(const float *p, int n, float k) {
  float s = 0, m = p[0];
  for (int i = 0; i < (n & 15); ++i) { float v = p[i] * k; if (v > m) m = v; s += v; }
  return s * m;
}
__declspec(dllexport) u64 hash(const unsigned char *p, u64 n) {
  u64 h = 0xcbf29ce484222325ull, prev = 0;
  for (u64 i = 0; i < (n & 31); ++i) { prev = h; h = (h ^ p[i]) * 0x100000001b3ull; if (h & 1) h += prev; }
  return h ^ prev;
}
__declspec(dllexport) int pick(int a, int b, int c) {
  int r; if (a < b) { r = leaf(a, c); if (r > 100) c += r; } else { r = leaf(b, c) + a; b = r * c; }
  return leaf(r, c) + b;
}
__declspec(dllexport) void sink(int *p);
__declspec(dllexport) int array(int *in, int n) {
  int buf[8]; for (int i = 0; i < 8; ++i) buf[i] = in[i] + n;
  sink(buf);
  return buf[n & 7] + buf[0];
}
__declspec(dllexport) __declspec(noinline) void sink(int *p) { p[0] ^= 1; }
"""
def sh(*a): subprocess.run(a, check=True, cwd=W)
open(W + "/a.s", "w").write(ASM); open(W + "/c.c", "w").write(C)
T = ["clang", "--target=x86_64-pc-windows-msvc"]
sh(*T, "-c", "a.s", "-o", "a.obj")
LINK = ["lld-link", "/dll", "/noentry", "/nodefaultlib", "/dynamicbase:no", "/base:0x180000000"]
sh(*LINK, "/out:a.dll", "a.obj", "/export:reuse", "/export:stale", "/export:fill", "/map:a.map")
for o in ("O1", "O2"):
    sh(*T, "-" + o, "-ffreestanding", "-fno-builtin", "-mno-stack-arg-probe", "-c", "c.c", "-o", o + ".obj")
    sh(*LINK, "/out:" + o + ".dll", o + ".obj")

os.makedirs(W + "/.reverseme", exist_ok=True); os.environ["REVERSEME_ROOT"] = W
open(W + "/.reverseme/dllpaths.txt", "w").write("".join("%s\t%s/%s\n" % (m, W, m) for m in ("a.dll", "O1.dll", "O2.dll")))
def run(*a): return subprocess.run([BIN, *a], cwd=W, capture_output=True, text=True)
def linemap(m, f):
    r = run("func", m, f, "--linemap"); rows = [json.loads(l) for l in r.stdout.splitlines() if l.startswith("{")]
    return [x["text"] for x in rows if x["t"] == "line"], next((x["vars"] for x in rows if x["t"] == "vars"), []), r.stdout[:300] + r.stderr[:300]
def at(v, a): return next((p for lo, hi, p, *low in v["at"] if int(lo, 16) <= a < int(hi, 16)), None)
labels = {}
obj = subprocess.run(["llvm-nm", "a.obj"], cwd=W, capture_output=True, text=True, check=True).stdout
for l in obj.splitlines():
    f = l.split()
    if len(f) == 3 and f[1] in "tT": labels[f[2]] = 0x180001000 + int(f[0], 16)

text, vs, info = linemap("a.dll", "0x%X" % (labels["reuse"] - 0x180000000))
kept = [v for v in vs if at(v, labels["reuse_3"]) == "rbx"]
check("a value kept in rbx over a call is there after it", len(kept) == 1, (text, vs, info))
if kept:
    k = kept[0]
    check("before it is set there is no place", at(k, labels["reuse"]) is None, k)
    check("nor once the register holds something else", at(k, labels["reuse_5"]) is None and at(k, labels["reuse_6"]) is None, k)
    check("`mov ebx, eax` kept only the low half of an 8-byte variable: the place says so", k["size"] == 8 and [r[3:] for r in k["at"] if r[2] == "rbx"] == [[4]], k)
text, vs, info = linemap("a.dll", "0x%X" % (labels["stale"] - 0x180000000))
loop = [v for v in vs if at(v, labels["stale_1"]) in ("rax", "r9")]
check("the loop's variable is in eax at the top of the loop", any(at(v, labels["stale_1"]) == "rax" for v in loop), (text, vs, info))
two = [(at(v, labels["stale_2"]), v["name"]) for v in vs if at(v, labels["stale_2"]) in ("rax", "r9")]
check("after the next value is computed, the old one and the new one are two variables in r9 and eax", len(two) == 2 and len(set(two)) == 2 and two[0][1] != two[1][1], vs)
text2, vs2, info = linemap("a.dll", "0x%X" % (labels["fill"] - 0x180000000))
now = [at(v, labels["fill_1"]) for v in vs2]
check("while `rep stosb` runs, the count is read from r8 and nothing from rcx or rdi", "r8" in now and not {"rcx", "rdi"} & set(now), (text2, vs2, info))
names = {n for v in vs for n in re.findall(r"^\w+", v["name"])}
check("every listed variable is in the text", all(re.search(r"\b%s\b" % n, "\n".join(text)) for n in names), names)

uni = os.environ.get("REVERSEME_UNICORN") or next(iter(glob.glob(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../tools/.uvenv/lib/python*/site-packages/unicorn/lib/libunicorn.so.2"))), "")
if uni: os.environ["REVERSEME_UNICORN"] = uni
places = 0
for m, fs in (("a.dll", ("reuse", "stale", "fill")), ("O1.dll", ("spill", "mix", "hash", "pick", "array")), ("O2.dll", ("spill", "mix", "hash", "pick", "array"))):
    for f in fs:
        r = run("func", m, f, "--check", "--vars", "--seeds", "6"); o = r.stdout + r.stderr
        if "unicorn" in o.lower() and "error" in o.lower(): print("skip  the emulator check: no libunicorn"); sys.exit(1 if bad else 0)
        g = re.search(r"variables: (\d+) with (\d+) place\(s\); read (\d+) time\(s\), (\d+) wrong", o)
        check("%s %s: every place holds its variable (%s)" % (m, f, g.group(0) if g else "?"), bool(g) and int(g.group(3)) > 0 and int(g.group(4)) == 0, o[:900])
        places += int(g.group(3)) if g else 0
check("enough was read to mean something", places > 2000, places)
sys.exit(1 if bad else 0)
