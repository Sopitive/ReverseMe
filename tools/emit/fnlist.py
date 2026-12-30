"""List of leaf functions for the native differential host (tests/emit_bytes_fn.c).

    python3 -I tools/emit/fnlist.py <original pe> <tree dir> <link map (lld-link /map)> <funcs.txt> [--max N] [--only-c] > list.tsv

funcs.txt is `reverseme funcs <module> --all`. Picks functions the machine code makes pure: no call, no jump out of
the function, no RIP-relative data access, no gs: segment use, no indirect jump, at most 1500 bytes; the number of
integer arguments is read off the prototype in externs.h (at most 4; a float/double/vector parameter drops the function).
--calls also lists functions that call other pure functions of the module (direct calls and tail jumps, transitively; no import,
indirect call or segment access; RIP-relative data is allowed), --nonleaf only those. With --only-c only functions the tree emitted as C (manifest.jsonl "emitted") are listed. Output: name, original rva,
rebuilt rva (from the link map), argument count, width in bits of the returned value (0 = void, nothing compared;
a narrower result leaves the upper bits of rax undefined, so only its width is compared), one letter per argument
(p pointer, q 64-bit, d 32-bit: the host gives pointers scratch memory and 32-bit parameters a zero-extended value). Needs pefile and capstone."""
import json, os, re, sys
import capstone, pefile

pe_path, tree, mapf, funcs = sys.argv[1:5]
mx = int(sys.argv[sys.argv.index("--max") + 1]) if "--max" in sys.argv else 10**9
only_c = "--only-c" in sys.argv
pe = pefile.PE(pe_path, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
img = pe.get_memory_mapped_image()
sizes = {}
for l in open(funcs, errors="replace"):
    m = re.match(r"\s+0x([0-9A-F]+)\s+\S+\s+\S+\s+(\d+) b", l)
    if m:
        sizes[int(m.group(1), 16) - base] = int(m.group(2))
msym = {}
for l in open(mapf, errors="replace"):
    m = re.match(r"\s*[0-9A-Fa-f]{4}:[0-9A-Fa-f]{8}\s+(\S+)\s+([0-9A-Fa-f]{16})", l)
    if m:
        msym[m.group(1)] = int(m.group(2), 16) - base
proto = {}
for m in re.finditer(r"^(.*?)\b([A-Za-z_][A-Za-z0-9_]*)\((.*?)\);\s*/\* 0x([0-9A-Fa-f]+) \*/", open(os.path.join(tree, "externs.h"), errors="replace").read(), re.M):
    proto[int(m.group(4), 16) - base] = (m.group(2), m.group(3), m.group(1))
emitted = set()
name_of = {}
for l in open(os.path.join(tree, "manifest.jsonl")):
    j = json.loads(l)
    r = int(j["rva"], 16)
    name_of[r] = j.get("name")
    if j.get("emitted"):
        emitted.add(r)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
X = capstone.x86
RAXW = {X.X86_REG_AL: 8, X.X86_REG_AH: 8, X.X86_REG_AX: 16, X.X86_REG_EAX: 32, X.X86_REG_RAX: 64}


def result_width(insns):
    """Width in bits of the part of rax that every path to a `ret` defines (forward dataflow, minimum over paths; 8 for a result
    only written with al, 0 when some path returns the caller's rax untouched): the prototype may say __int64 for a function the
    code treats as bool, and the bits above are then whatever the caller left there."""
    idx = {i.address: k for k, i in enumerate(insns)}
    out = [None] * len(insns)
    succ = []
    for k, i in enumerate(insns):
        nx = []
        if i.mnemonic == "ret":
            pass
        elif i.mnemonic == "jmp":
            if i.operands[0].imm in idx:
                nx = [idx[i.operands[0].imm]]
        else:
            if k + 1 < len(insns):
                nx.append(k + 1)
            if i.mnemonic.startswith("j") and i.operands and i.operands[0].imm in idx:
                nx.append(idx[i.operands[0].imm])
        succ.append(nx)
    best = None
    work = [(0, 0)]
    while work:
        k, w = work.pop()
        if out[k] is not None and out[k] <= w:
            continue
        out[k] = w
        i = insns[k]
        wr = [RAXW[r] for r in i.regs_access()[1] if r in RAXW]
        if i.mnemonic in ("cdqe", "call"):
            wr.append(64)
        nw = max(wr) if wr else w
        if wr and i.mnemonic.startswith("cmov"):
            nw = min(nw, w)   # a conditional move may leave the old value
        if i.mnemonic == "ret":
            best = nw if best is None else min(best, nw)
        for nk in succ[k]:
            work.append((nk, nw))
    return 64 if best is None else best


X_IMM = capstone.x86.X86_OP_IMM
CALLS = "--calls" in sys.argv         # also functions that call other pure functions of the module
NONLEAF = "--nonleaf" in sys.argv     # only those
_memo = {}


def analyse(r, limit):
    """(ok, callees, insns): the function at r makes no import / indirect call, no segment access, no jump out of itself (a tail
    jmp to another function counts as a call); without --calls any call is a fault. Memoised."""
    if r in _memo:
        return _memo[r]
    sz = sizes.get(r, 0)
    if not sz or sz > limit:
        _memo[r] = (False, (), [])
        return _memo[r]
    insns = list(md.disasm(img[r:r + sz], base + r))
    callees = []
    ok = True
    for i in insns:
        if i.mnemonic in ("syscall", "int", "ud2", "hlt"):
            ok = False; break
        if i.mnemonic == "call" or (i.mnemonic == "jmp" and i.operands and i.operands[0].type == X_IMM and not (r <= i.operands[0].imm - base < r + sz)):
            if not CALLS or not i.operands or i.operands[0].type != X_IMM:
                ok = False; break
            callees.append(i.operands[0].imm - base)
            continue
        if i.mnemonic.startswith("j") and i.operands and i.operands[0].type != X_IMM:
            ok = False; break
        if i.mnemonic.startswith("j") and i.operands:
            t = i.operands[0].imm - base
            if not (r <= t < r + sz):
                ok = False; break
        for o in i.operands:
            if o.type == capstone.x86.X86_OP_MEM and (o.mem.segment != 0 or (o.mem.base == capstone.x86.X86_REG_RIP and not CALLS)):
                ok = False; break
        if not ok:
            break
    _memo[r] = (ok, tuple(callees), insns)
    return _memo[r]


def closure_ok(r, depth=0, seen=None):
    seen = seen if seen is not None else set()
    if r in seen:
        return True
    seen.add(r)
    ok, callees, _ = analyse(r, 3000 if depth else 1500)
    if not ok or depth > 6 or len(seen) > 40:
        return False
    return all(closure_ok(c, depth + 1, seen) for c in callees)


n = 0
for r in sorted(proto):
    if n >= mx:
        break
    name, params, ret = proto[r]
    if only_c and r not in emitted:
        continue
    sz = sizes.get(r, 0)
    if not sz or sz > 1500 or name not in msym:
        continue
    ps = [p.strip() for p in params.split(",")] if params.strip() not in ("", "void") else []
    if len(ps) > 4 or any(re.search(r"float|double|__m128|\.\.\.", p) for p in ps) or re.search(r"float|double|__m128|struct", ret):
        continue
    ok, callees, insns = analyse(r, 1500)
    if ok and callees:
        ok = closure_ok(r)
    if NONLEAF and not callees:
        ok = False
    if ok:
        rt = re.sub(r"__fastcall|__cdecl|\bconst\b|\bunsigned\b|\bsigned\b", "", ret).strip()
        bits = 0 if rt == "void" else 8 if re.fullmatch(r"(char|_BYTE|bool|_BOOL1|__int8)", rt) else 16 if re.fullmatch(r"(__int16|short|_WORD)", rt) else 32 if re.fullmatch(r"(int|long|_DWORD|__int32)", rt) else 64
        if bits:
            try:
                bits = min(bits, result_width(insns))
            except KeyError:
                pass
        kinds = "".join("p" if "*" in p else "q" if "__int64" in p or "long long" in p else "d" for p in ps)
        print("%s\t%x\t%x\t%d\t%d\t%s" % (name, r, msym[name], len(ps), bits, kinds or "-"))
        n += 1
