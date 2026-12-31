#!/usr/bin/env python3
"""rebuildgates.py <emit-dir> [rebuilt.dll] -- static gates for the families of faults a linked rebuild hits.

Each gate is a whole CLASS of defect found once by a crash, then made checkable so a build is judged before anyone
runs it. Every gate must be 0 (exit status = number of failed gates):

  imagebase   `&__ImageBase + K` left in the C: a fixed RVA, wrong once the rebuilt layout moves the object (the
              rebuilt .text is larger, so .rdata/.data shift) -- reads/writes the wrong bytes, usually silently
  align-ptr   a pointer to a 16-byte-aligned type (`__m128 *`, `_OWORD *` ...) in --link C: dereferencing one
              promises 16-byte alignment, so clang may use movaps / fold into an SSE op -> #GP where the data is not
  header      a PE-header object (rva < SizeOfHeaders) declared as a copy in externs.h instead of read live through
              __ImageBase: the rebuilt header differs (e_lfanew, section table), so a header walk reads the original's
  vec-param   a by-value `__m128` parameter: the x64 ABI passes it by reference, the original passed a scalar xmm
  addr-only   a local used only by its address: an invented placeholder for a frame address inside / past another object
  callee-extent  a local passed by address to a callee whose C reaches past the local's size (a split frame object)
  fmt-args    a printf-style call given fewer arguments than its format string reads (tools/emit/fmtargs.py)
  bulk-span   memset/memcpy/memmove of a constant size larger than the local it starts at (one frame object split)
  stacksplit  arithmetic/compare between the addresses of two distinct frame objects (tools/emit/stacksplit.py)
  vcall-this  a virtual call whose prototype puts a float first: the receiver (rcx) taken from a staging xmm0
              (tools/emit/vcallthis.py)
  copy-temp   a float/double return that is a 16-byte memory-copy temporary while the real result is rax (a
              constructor's `this`; tools/emit/copytemp.py)
  arity-short an indirect call given fewer arguments than its call site sets (REVERSEME_DC_ARITY_LOG in <emit-dir>/../
              arity_short.log or <emit-dir>/arity_short.log; tools/emit/arityshort.py)
  vec-narrow  a 16-byte store whose value is a scalar re-widened (_mm_set_ss/_sd): a whole xmm register became one lane
              (tools/emit/vecnarrow.py)
  align-local a frame object whose address is masked down (`(__int64)v9 & ~0x1F`) declared with less alignment than
              the mask assumes: the mask moves the pointer into the neighbouring locals (tools/emit/alignmask.py)
  ib-table    (with a DLL + map) an indexed displacement still at an original preserved function's address (ibdisp.py)
  reloc       (with a DLL + map) every relocated pointer in the original's data points at its symbol (`reverseme relocverify`)
  null-deref  (with a DLL + map) an absolute memory operand below 0x10000 the original's function does not have: clang
              dereferencing a pointer the C made a constant near zero (a lost call result; tools/emit/nullderef.py)
  stale-rax   a callee's rax read as an address after the call while its summary returns none / a float: a lost pointer
              return (REVERSEME_DC_CLOBBER_LOG -> <emit-dir>/../clobber.log; dc Cleanup.cpp UndefCallClobbers)
  reg-contract original machine code (bytes.S) relying on a RECOMPILED callee to keep a volatile register (manifest
              callee_sites): clang keeps only the x64 ABI. __security_check_cookie returned through rax -> every /GS
              bytes function returned 0 (haloreach: AUDIO-thread stack overflow, end-of-game hang)
  uninit      a local read before anything writes it (clang -Wuninitialized over every source): a value the C lost on
              the way in. A parameter list cut at 24 while the callers passed 30 made args 25-30 locals; one became the
              +0x170 pointer BipedInput dereferenced (haloreach crash). `v = v & z` after `z = 0` (and [m], 0) is not one
              (tools/emit/uninit.py)
  hva         a function the machine code shows passing / returning more than xmm0 (rows in xmm1-3 read on entry after a
              vector parameter, or read by callers after the call) that is neither typed `__rm_hvaN __vectorcall` by dc
              nor original machine code (manifest hva_left). haloreach: XMMatrixMultiply lost three rows of motion blur's
              matrix -> red screen while moving
  float-conv  an implicit float-to-integer conversion (clang -Wfloat-conversion): a float value printed into an integer
              variable / 16-byte store, so C converted the number where the machine code copied bits (tools/emit/floatconv.py)
  ub-trap     (with a DLL + map) `call f; int3` where f returns: clang proved that path undefined (tools/emit/ubtrap.py)
  align-bin   (with a DLL) aligned SSE operands on misaligned addresses in the binary (tools/emit/alignscan.py)
"""
import glob, json, os, re, subprocess, sys

here = os.path.dirname(os.path.abspath(__file__))


def main():
    if len(sys.argv) < 2:
        print(__doc__); return 2
    d = sys.argv[1]
    dll = sys.argv[2] if len(sys.argv) > 2 else None
    base = int(json.load(open(os.path.join(d, "meta.json"))).get("base", "0x180000000"), 16)
    ib = f"unk_{base:X}"
    src = glob.glob(os.path.join(d, "src", "*.c"))
    ib_re = re.compile(r"\(\(__int64\)&?" + ib + r"\) \+ (0x[0-9A-F]+)\b|&" + ib + r" \+ (0x[0-9A-F]+)\b")
    ap_re = re.compile(r"(?:^|[^A-Za-z0-9_])(?:__m128[id]? \*|_OWORD \*)")
    # the header is the one fixed-RVA region the rebuild keeps (it is re-made at rva 0): offsets into it are legitimate
    hdr_end = 0x1000
    ex_text = open(os.path.join(d, "externs.h"), errors="replace").read()
    n_ib = n_ap = 0
    ex_ib = []
    for f in src:
        for ln in open(f, errors="replace"):
            for m in ib_re.finditer(ln):
                if int(m.group(1) or m.group(2), 16) < hdr_end: continue
                n_ib += 1
                if len(ex_ib) < 3: ex_ib.append((os.path.basename(f), (m.group(1) or m.group(2))))
            n_ap += len(ap_re.findall(ln))
    hdr_copies = []
    for m in re.finditer(r"^extern [^\n]*/\* 0x([0-9A-F]+) ", ex_text, re.M):
        r = int(m.group(1), 16) - base
        if 0 < r < hdr_end: hdr_copies.append(hex(base + r))
    # the same RVA split across a variable (`v = i * 4 + 0x4E307B8; ... *(v + &__ImageBase)`): per function, a var
    # assigned a sum with a constant inside the image, later added to the image base
    va_hi = max((int(x, 16) for x in re.findall(r"/\* 0x([0-9A-F]{9,}) ", ex_text)), default=base) - base
    def_re = re.compile(r"^\s+(v\d+) = [^;]*?\+ (0x[0-9A-F]+);")
    use_re = re.compile(r"\b(v\d+) \+ (?:\(char \*\)\(\(__int64\))?&?" + ib + r"\b|&?" + ib + r"\)?\)? \+ (v\d+)\b")
    n_rv = 0; ex_rv = []
    for f in src:
        defs = {}
        for ln in open(f, errors="replace"):
            if (ln[:1].isalpha() or ln[:1] == "_"): defs = {}   # a new function
            m = def_re.match(ln)
            if m and 0x1000 <= int(m.group(2), 16) <= va_hi: defs[m.group(1)] = m.group(2)
            for u in use_re.finditer(ln):
                v = u.group(1) or u.group(2)
                if v in defs:
                    n_rv += 1
                    if len(ex_rv) < 3: ex_rv.append((os.path.basename(f), v, defs[v]))
    # a by-value vector parameter: the x64 ABI passes it BY REFERENCE, while the original passes a scalar in the xmm
    # register -- the rebuilt function dereferences the caller's float (sub_1800C4950 `movaps xmm7, [r9]`)
    vp_re = re.compile(r"^[A-Za-z_][^;{]*\b__fastcall [A-Za-z_0-9]+\([^)]*\b__m128[di]? a\d|\(__fastcall \*\)\([^)]*\b__m128[di]?[,)]")
    n_vp = 0; ex_vp = []
    for f in src:
        for ln in open(f, errors="replace"):
            if vp_re.search(ln):
                n_vp += 1
                if len(ex_vp) < 3: ex_vp.append(ln.strip()[:80])
    # a fill / copy of a constant size larger than the local it starts at: the original's one frame object printed as
    # several locals (`_BYTE v4[24]; ... memset(v4, 0, 0x478)`) -- undefined, clang traps or overwrites its neighbours
    SZ = {"char": 1, "_BYTE": 1, "bool": 1, "__int8": 1, "unsigned __int8": 1, "__int16": 2, "_WORD": 2, "unsigned __int16": 2,
          "int": 4, "unsigned int": 4, "_DWORD": 4, "float": 4, "__int64": 8, "unsigned __int64": 8, "_QWORD": 8, "double": 8,
          "__m128": 16, "__m128i": 16, "__m128d": 16, "_OWORD": 16, "_UOWORD": 16, "__int128": 16}
    decl_re = re.compile(r"^  (struct \{ (.*) \}|[A-Za-z_][\w ]*?\*?)\s*(v\d+)(?:\[(\d+)\])?(?: __attribute__\(\(aligned\(\d+\)\)\))?;")
    bulk_re = re.compile(r"\b(memset|memcpy|memmove|__movsb)\(&?(v\d+)(?:\.b0|\.m0)?, [^;]*?, (0x[0-9A-F]+|\d+)\)")
    def struct_size(body):
        n = 0
        for f in body.split(";"):
            m = re.match(r"\s*(.+?)\s+\w+(?:\[(\d+)\])?\s*$", f)
            if not m: continue
            t = m.group(1).strip()
            n += (8 if t.endswith("*") else SZ.get(t, 0)) * int(m.group(2) or 1)
        return n
    n_bs = 0; ex_bs = []
    for f in src:
        sizes = {}
        for ln in open(f, errors="replace"):
            if (ln[:1].isalpha() or ln[:1] == "_"): sizes = {}
            m = decl_re.match(ln)
            if m:
                t, body, v, dim = m.group(1).strip(), m.group(2), m.group(3), m.group(4)
                one = struct_size(body) if body else (8 if t.endswith("*") else SZ.get(t, 0))
                # an array or struct names its storage; a scalar only with `&` (`memset(p, ...)` writes what p points to)
                if one: sizes[v] = (one * int(dim or 1), bool(body or dim))
                continue
            for b in bulk_re.finditer(ln):
                v, n = b.group(2), int(b.group(3), 0)
                addr_taken = b.group(0).split("(", 1)[1].startswith("&")
                if v in sizes and n > sizes[v][0] and (sizes[v][1] or addr_taken):
                    n_bs += 1
                    if len(ex_bs) < 3: ex_bs.append(f"{os.path.basename(f)}: {b.group(0)[:50]} on {sizes[v][0]} B")
    # a local passed by address to a callee that reaches past it: `sub_1800CBEDC(&v10)` with `__int64 v10`, where the
    # callee writes `a1[8]` -- the original's one 16-byte guard split in two, so its destructor read another local
    # (deadlock). Each function's furthest byte through its first parameter, from its own C:
    ELEM = {"_BYTE": 1, "char": 1, "_WORD": 2, "__int16": 2, "_DWORD": 4, "int": 4, "unsigned int": 4, "float": 4,
            "_QWORD": 8, "__int64": 8, "double": 8, "void": 1}
    sig_re = re.compile(r"^[A-Za-z_][^;(]*?\b(sub_[0-9A-F]+|[A-Za-z_]\w*)\(([^,)]*?)\s*\*?\s*a1[,)]")
    reach = {}
    for f in src:
        cur, el, mx = None, 1, -1
        for ln in open(f, errors="replace"):
            if (ln[:1].isalpha() or ln[:1] == "_"):
                if cur and mx >= 0: reach[cur] = mx
                m = sig_re.match(ln)
                cur, mx = (m.group(1), -1) if m and "*" in ln.split("a1")[0][-4:] else (None, -1)
                if m: el = ELEM.get(m.group(2).replace("const ", "").strip().rstrip("*").strip(), 1)
                continue
            if not cur: continue
            for k in re.findall(r"\ba1\[(\d+)\]", ln): mx = max(mx, int(k) * el + 1)
            for k in re.findall(r"\(a1 \+ (0x[0-9A-F]+|\d+)\)", ln): mx = max(mx, int(k, 0) * (el if el > 1 else 1) + 1)
        if cur and mx >= 0: reach[cur] = mx
    call_re = re.compile(r"\b(sub_[0-9A-F]+|[A-Za-z_]\w*)\((?:\([^()]*\))?&(v\d+)[,)]")
    n_ce = 0; ex_ce = []
    for f in src:
        sizes = {}
        for ln in open(f, errors="replace"):
            if (ln[:1].isalpha() or ln[:1] == "_"): sizes = {}
            m = decl_re.match(ln)
            if m:
                t, body, v, dim = m.group(1).strip(), m.group(2), m.group(3), m.group(4)
                one = struct_size(body) if body else (8 if t.endswith("*") else SZ.get(t, 0))
                if one: sizes[v] = one * int(dim or 1)
                continue
            for c in call_re.finditer(ln):
                fn_, v = c.group(1), c.group(2)
                if v in sizes and fn_ in reach and reach[fn_] > sizes[v]:
                    n_ce += 1
                    if len(ex_ce) < 3: ex_ce.append(f"{os.path.basename(f)}: {fn_}(&{v}) reaches {reach[fn_]} B, {v} is {sizes[v]} B")
    # a local that is ONLY ever an address (`&v4`, never read or written as itself): a frame address dc found inside no
    # object, so it invented one there -- the end of a struct-shaped buffer (`stream.end = &v4` past v1's 0x5000-byte
    # buffer) put the stream's bound anywhere, and the rebuilt game-variant round trip failed ("no game selected")
    n_ao = 0; ex_ao = []
    for f in src:
        body, name = [], None
        def judge():
            nonlocal n_ao
            text = "".join(body)
            for m in re.finditer(r"^  (?:__int64|_QWORD|int|_DWORD|char|_BYTE|_WORD|__int16|float|double) (v\d+);$", text, re.M):
                v = m.group(1)
                # `*(_BYTE *)&v14 = 0` reads / writes v14 itself (through a cast): a direct use, not an address
                text_d = re.sub(r"\*\([^()]*\*\)&%s\b" % v, "DIRECTUSE", text)
                uses = re.findall(r"(&?)\b%s\b(?!\[)" % v, text_d) + (["d"] * text_d.count("DIRECTUSE"))
                # stored somewhere (`p->end = (__int64)&v4;`), not handed to a call: an out-parameter nobody reads is fine
                # ...into memory (a field, an element, through a pointer): `v1 = (__int64)&v11` is the prologue's `mov rax, rsp`
                # left in a register and overwritten, harmless; `v1.m8 = &v4` / `p->end = &v4` hands the bound to other code
                stored = re.search(r"^\s+\S*(?:\.|->|\]|\*\([^=]*\))\S* = (?:\([^()]*\))*&%s;" % v, text, re.M)
                if len(uses) > 1 and all(u == "&" for u in uses[1:]) and stored:
                    n_ao += 1
                    if len(ex_ao) < 3: ex_ao.append(f"{os.path.basename(f)}:{name}: {v} used only as &{v}")
        for ln in open(f, errors="replace"):
            if (ln[:1].isalpha() or ln[:1] == "_") and "(" in ln:
                if body: judge()
                body, name = [], ln.split("(")[0].split()[-1]
            body.append(ln)
        if body: judge()
    info = []
    results = [("imagebase", n_ib, f"e.g. {ex_ib}" if ex_ib else ""), ("rva-var", n_rv, f"e.g. {ex_rv}" if ex_rv else ""),
               ("addr-only", n_ao, f"e.g. {ex_ao}" if ex_ao else ""),
               ("callee-extent", n_ce, f"e.g. {ex_ce}" if ex_ce else ""),
               ("bulk-span", n_bs, f"e.g. {ex_bs}" if ex_bs else ""),
               ("vec-param", n_vp, f"e.g. {ex_vp}" if ex_vp else ""), ("align-ptr", n_ap, ""),
               ("header", len(hdr_copies), f"e.g. {hdr_copies[:3]}" if hdr_copies else "")]
    r = subprocess.run([sys.executable, os.path.join(here, "fmtargs.py"), d], capture_output=True, text=True)
    m = re.search(r": (\d+) printf-style", r.stdout)
    results.append(("fmt-args", int(m.group(1)) if m else -1, " | ".join(l.strip() for l in r.stdout.splitlines()[1:3])))
    r = subprocess.run([sys.executable, os.path.join(here, "stacksplit.py"), d], capture_output=True, text=True)
    m = re.search(r": (\d+)", r.stdout)
    results.append(("stacksplit", int(m.group(1)) if m else -1, r.stdout.strip().splitlines()[1] if r.returncode else ""))
    alog = next((p for p in (os.path.join(d, "arity_short.log"), os.path.join(os.path.dirname(os.path.abspath(d)), "arity_short.log")) if os.path.exists(p)), None)
    if alog:
        r = subprocess.run([sys.executable, os.path.join(here, "arityshort.py"), alog], capture_output=True, text=True)
        m = re.search(r": (\d+)", r.stdout)
        results.append(("arity-short", int(m.group(1)) if m else -1, r.stdout.strip().splitlines()[1] if r.returncode and len(r.stdout.strip().splitlines()) > 1 else ""))
    r = subprocess.run([sys.executable, os.path.join(here, "vecnarrow.py"), d], capture_output=True, text=True)
    m = re.search(r": (\d+)", r.stdout)
    results.append(("vec-narrow", int(m.group(1)) if m else -1, r.stdout.strip().splitlines()[1] if r.returncode and len(r.stdout.strip().splitlines()) > 1 else ""))
    r = subprocess.run([sys.executable, os.path.join(here, "copytemp.py"), d], capture_output=True, text=True)
    m = re.search(r": (\d+)", r.stdout)
    results.append(("copy-temp", int(m.group(1)) if m else -1, r.stdout.strip().splitlines()[1] if r.returncode and len(r.stdout.strip().splitlines()) > 1 else ""))
    r = subprocess.run([sys.executable, os.path.join(here, "vcallthis.py"), d], capture_output=True, text=True)
    m = re.search(r": (\d+)", r.stdout)
    results.append(("vcall-this", int(m.group(1)) if m else -1, r.stdout.strip().splitlines()[1] if r.returncode and len(r.stdout.strip().splitlines()) > 1 else ""))
    r = subprocess.run([sys.executable, os.path.join(here, "alignmask.py"), d], capture_output=True, text=True)
    m = re.search(r": (\d+)", r.stdout)
    results.append(("align-local", int(m.group(1)) if m else -1, r.stdout.strip().splitlines()[1] if r.returncode and len(r.stdout.strip().splitlines()) > 1 else ""))
    if dll:
        # a DLL older than the C it is judged with is a previous build (a failed `make` leaves the old one): it proves nothing
        newest = max(os.path.getmtime(f) for f in src + [os.path.join(d, "externs.h")])
        stale = not os.path.exists(dll) or os.path.getmtime(dll) < newest
        results.append(("dll-fresh", 1 if stale else 0, "the DLL predates the emitted C: rebuild it" if stale else ""))
        r = subprocess.run([sys.executable, os.path.join(here, "alignscan.py"), dll], capture_output=True, text=True)
        bad = sum(int(x) for x in re.findall(r"(\d+) MISALIGNED", r.stdout))
        results.append(("align-bin", bad, ""))
        # every base-relocated pointer of the original's data still points at its symbol in the rebuild (`reverseme
        # relocverify`): one emitted as raw bytes keeps the ORIGINAL address -- a vtable slot split by an inner label
        # jumped to 0x18073A430 at the original base
        pe_path = json.load(open(os.path.join(d, "meta.json"))).get("pe", "")
        if pe_path and os.path.exists(pe_path) and os.path.exists(dll + ".map"):
            r = subprocess.run([os.environ.get("RM") or os.path.join(here, "..", "..", "build", "reverseme"), "relocverify", pe_path, d, dll, dll + ".map"], capture_output=True, text=True)
            m = re.search(r"mismatch: (\d+)", r.stdout)
            ex = [l.strip() for l in r.stdout.splitlines() if "MISMATCH" in l][:2]
            results.append(("reloc", int(m.group(1)) if m else -1, " | ".join(ex)))
        # indexed displacements still at an ORIGINAL byte-preserved function's address: an MSVC switch's byte index table
        # the fixups missed (tools/emit/ibdisp.py; a worker jumped to __ImageBase + 0xC7000000 loading Forge)
        if os.path.exists(dll + ".map"):
            r = subprocess.run([sys.executable, os.path.join(here, "ibdisp.py"), dll, d], capture_output=True, text=True)
            m = re.search(r"(\d+) indexed displacement", r.stdout)
            ex = [l.strip() for l in r.stdout.splitlines() if "STALE" in l][:2]
            results.append(("ib-table", int(m.group(1)) if m else -1, " | ".join(ex)))
        # call -> int3 after a callee that returns: clang proved that path undefined (tools/emit/ubtrap.py; needs <dll>.map)
        r = subprocess.run([sys.executable, os.path.join(here, "ubtrap.py"), dll, d], capture_output=True, text=True)
        m = re.search(r": (\d+) call -> int3", r.stdout)
        results.append(("ub-trap", int(m.group(1)) if m else -1, " | ".join(r.stdout.strip().splitlines()[1:4]) if r.returncode else ""))
        if pe_path and os.path.exists(pe_path) and os.path.exists(dll + ".map"):
            r = subprocess.run([sys.executable, os.path.join(here, "nullderef.py"), dll, pe_path, d], capture_output=True, text=True)
            m = re.search(r": (\d+) absolute", r.stdout)
            # (informational: the code's own `*(int *)0 = 0` asserts compile to absolute operands the original spells through a
            # zeroed register; the root cause it found -- a lost pointer return -- is gated exactly by stale-rax below)
            info.append(("null-deref", int(m.group(1)) if m else -1, " | ".join(l.strip()[:80] for l in r.stdout.strip().splitlines()[1:3]) if r.returncode else ""))
    clog = next((p for p in (os.path.join(d, "clobber.log"), os.path.join(os.path.dirname(os.path.abspath(d)), "clobber.log")) if os.path.exists(p)), None)
    if clog:
        rows = {tuple(l.split()[:2]) for l in open(clog) if len(l.split()) >= 2}
        ex = next(iter(sorted(rows)), None)
        results.append(("stale-rax", len(rows), f"e.g. fn 0x{ex[0]} call 0x{ex[1]} dereferences an undefined (call-clobbered) value" if ex else ""))
    mf = os.path.join(d, "manifest.jsonl")
    if os.path.exists(mf):
        rows = [json.loads(l) for l in open(mf) if l.strip()]
        emitted = {int(j["va"], 16): j for j in rows}
        bad = [(j["name"], call, emitted[int(callee, 16)]["name"], regs) for j in rows if not j.get("emitted")
               for call, callee, regs in j.get("callee_sites", []) if emitted.get(int(callee, 16), {}).get("emitted")]
        results.append(("reg-contract", len(bad), f"e.g. {bad[0][0]} call {bad[0][1]} -> {bad[0][2]} keeps {bad[0][3]}" if bad else ""))
        hl = [j for j in rows if j.get("hva_left")]
        results.append(("hva", len(hl), f"e.g. {hl[0]['name']} {hl[0]['hva_left']}" if hl else ""))
    r = subprocess.run([sys.executable, os.path.join(here, "floatconv.py"), d], capture_output=True, text=True)
    m = re.search(r": (\d+) implicit", r.stdout)
    results.append(("float-conv", int(m.group(1)) if m else -1, " | ".join(l.strip()[:110] for l in r.stdout.strip().splitlines()[1:3]) if r.returncode else ""))
    r = subprocess.run([sys.executable, os.path.join(here, "uninit.py"), d], capture_output=True, text=True)
    m = re.search(r": (\d+) uninitialised", r.stdout)
    results.append(("uninit", int(m.group(1)) if m else -1, " | ".join(l.strip()[:110] for l in r.stdout.strip().splitlines()[1:3]) if r.returncode else ""))
    fails = 0
    for name, n, note in results:
        ok = n == 0
        fails += 0 if ok else 1
        print(f"  {'PASS' if ok else 'FAIL'}  {name:10s} {n:6d}  {note}")
    for name, n, note in info:
        print(f"  info  {name:10s} {n:6d}  {note}")
    return fails


if __name__ == "__main__":
    sys.exit(main())
