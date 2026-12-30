"""Machine-level facts about every function of a PE, independent of dc (an oracle for dc's summaries).

    tools/.uvenv/bin/python -I tools/emit/machfacts.py <pe> <funcs.txt> --out facts.json [--imports <sha16>.dcsum]

<funcs.txt> is `reverseme funcs <module> --all` output. Per function (by RVA):
  livein   argument registers (rcx rdx r8 r9 xmm0-3) whose entry value some path reads, interprocedurally
           (a direct call/tail jump reads what the callee's livein says; a spill of an argument register
           into its own home slot is not a read, a reload of the untouched home slot is)
  writes   registers some path writes (interprocedural; kills at call sites)
  retzx    every path to `ret` leaves the upper 32 bits of rax zero (its last full write is 32-bit)
  retw     the widest last write to rax over those paths (1, 2, 4, 8; a callee's full rax is 8; 0: no path
           writes rax, the entry value is returned)
--imports: an import thunk (`jmp [iat]`) and a `call [iat]` read what dc's import table says.
--icall-reads: an indirect call or jump reads rcx rdx r8 r9 (an upper bound: "maybe read").
Approximations (under-report reads, never invent one): an indirect call or an unknown import reads no
argument register; a jump table's targets are the blocks of the function extent no edge reaches.
"""
import json, os, re, sys
import capstone
from capstone import x86

ARGS = ["rcx", "rdx", "r8", "r9", "xmm0", "xmm1", "xmm2", "xmm3"]
VOLATILE = {"rax", "rcx", "rdx", "r8", "r9", "r10", "r11"} | {"xmm%d" % i for i in range(6)}
GPR = {}
for full, names in {
    "rax": "rax eax ax al ah", "rbx": "rbx ebx bx bl bh", "rcx": "rcx ecx cx cl ch", "rdx": "rdx edx dx dl dh",
    "rsi": "rsi esi si sil", "rdi": "rdi edi di dil", "rbp": "rbp ebp bp bpl", "rsp": "rsp esp sp spl"}.items():
    for i, n in enumerate(names.split()):
        GPR[n] = (full, [8, 4, 2, 1, 1][i])
for k in range(8, 16):
    for suf, w in (("", 8), ("d", 4), ("w", 2), ("b", 1)):
        GPR["r%d%s" % (k, suf)] = ("r%d" % k, w)


def canon(name):
    if name in GPR:
        return GPR[name]
    m = re.match(r"[xyz]mm(\d+)$", name)
    if m:
        return ("xmm" + m.group(1), 16)
    return (None, 0)


ZERO_IDIOM = {"xor", "sub", "pxor", "xorps", "xorpd", "vpxor", "vxorps", "vxorpd", "sbb"}


class Image:
    def __init__(self, path):
        import pefile
        self.pe = pefile.PE(path, fast_load=True)
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.text = [(s.VirtualAddress, s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData), s.get_data())
                     for s in self.pe.sections if s.Characteristics & 0x20000000]
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True
        self.cache = {}

    def insn(self, rva):
        if rva in self.cache:
            return self.cache[rva]
        for lo, hi, data in self.text:
            if lo <= rva < hi:
                off = rva - lo
                for i in self.md.disasm(data[off:off + 16], self.base + rva, 1):
                    self.cache[rva] = i
                    return i
        self.cache[rva] = None
        return None


def mem_ops(i):
    return [o for o in i.operands if o.type == x86.X86_OP_MEM]


def regs_rw(i):
    """(reads, writes) as {canonical: width} for a plain instruction (zero idioms read nothing)."""
    try:
        r, w = i.regs_access()
    except capstone.CsError:
        return {}, {}
    reads, writes = {}, {}
    for x in r:
        c, wd = canon(i.reg_name(x))
        if c:
            reads[c] = max(reads.get(c, 0), wd)
    for x in w:
        c, wd = canon(i.reg_name(x))
        if c:
            writes[c] = max(writes.get(c, 0), wd)
    ops = i.operands
    if i.mnemonic in ZERO_IDIOM and len(ops) == 2 and all(o.type == x86.X86_OP_REG for o in ops) and ops[0].reg == ops[1].reg:
        reads = {}
    if len(ops) == 2 and ops[0].type == x86.X86_OP_REG and ops[1].type == x86.X86_OP_IMM and (
            (i.mnemonic == "or" and ops[1].imm & ((1 << (8 * ops[0].size)) - 1) == (1 << (8 * ops[0].size)) - 1) or
            (i.mnemonic == "and" and ops[1].imm == 0)):
        reads.pop(canon(i.reg_name(ops[0].reg))[0], None)   # `or r, -1` / `and r, 0` set r
    return reads, writes


def branch_target(i):
    if i.operands and i.operands[0].type == x86.X86_OP_IMM:
        return i.operands[0].imm
    return None




AMASK = {r: 1 << k for k, r in enumerate(ARGS)}
ICALL_READS = False   # --icall-reads: an indirect call / jump reads rcx rdx r8 r9 (an upper bound)


def amask(regs):
    m = 0
    for r in regs:
        m |= AMASK.get(r, 0)
    return m


class Fn:
    """Instruction-level CFG of one function plus per-instruction gen/kill templates."""
    def __init__(self, img, rva, size, entries, iat):
        base = img.base
        self.rva = rva
        lo, hi = rva, rva + max(size, 1)
        sweep = []
        a = lo
        while a < hi:
            i = img.insn(a)
            if i is None:
                break
            sweep.append(a)
            a += i.size
        # orphans: instructions right after an unconditional jmp/ret inside the extent (jump-table targets)
        orphans = []
        for k in range(1, len(sweep)):
            p = img.insn(sweep[k - 1])
            if p.mnemonic in ("jmp", "ret") and img.insn(sweep[k]).mnemonic != "int3":
                orphans.append(sweep[k])
        direct = set()   # an orphan some direct branch of the extent names is reached by it, not through a jump table
        for a in sweep:
            i = img.insn(a)
            if i.group(capstone.CS_GRP_JUMP) and branch_target(i) is not None:
                direct.add(branch_target(i) - base)
        orphans = [o for o in orphans if o not in direct]
        self.table_jmps = set()   # the indirect jumps whose guessed targets are `orphans`
        self.ins = {}     # rva -> (kind, succs, info)
        work, seen = [lo], set()
        while work and len(seen) < 30000:
            a = work.pop()
            if a in seen:
                continue
            seen.add(a)
            i = img.insn(a)
            if i is None:
                self.ins[a] = ("stop", [], None)
                continue
            m, nxt = i.mnemonic, a + i.size
            t = branch_target(i)
            t = t - base if t is not None else None
            mem = mem_ops(i)
            if m == "ret" or m in ("int3", "ud2", "hlt"):
                self.ins[a] = ("ret" if m == "ret" else "stop", [], i)
                continue
            if m == "jmp":
                if t is not None and (t not in entries or t == rva):
                    self.ins[a] = ("plain", [t], i); work.append(t)
                elif t is not None:
                    self.ins[a] = ("tail", [], i, t)
                elif mem and mem[0].mem.base == x86.X86_REG_RIP and (nxt + mem[0].mem.disp) in iat:
                    self.ins[a] = ("itail", [], i)
                elif orphans and (not mem or mem[0].mem.index != 0):
                    self.ins[a] = ("plain", list(orphans), i); work.extend(orphans); self.table_jmps.add(a)
                else:
                    self.ins[a] = ("itail", [], i)
                continue
            if i.group(capstone.CS_GRP_JUMP):   # jcc / loop / jrcxz
                succ = [nxt] + ([t] if t is not None else [])
                self.ins[a] = ("plain", succ, i); work.extend(succ)
                continue
            stop_after = False
            nx = img.insn(nxt)
            if nx is None or nx.mnemonic == "int3" or (nxt in entries and nxt != rva):
                stop_after = True
            if m == "call":
                if t is not None and t in entries:
                    self.ins[a] = ("call", [] if stop_after else [nxt], i, t)
                else:
                    self.ins[a] = ("icall", [] if stop_after else [nxt], i)
                if not stop_after:
                    work.append(nxt)
                continue
            self.ins[a] = ("plain", [] if stop_after else [nxt], i)
            if not stop_after:
                work.append(nxt)
        self.callees = sorted({v[3] for v in self.ins.values() if v[0] in ("call", "tail")})
        self.has_icall = any(v[0] in ("icall", "itail") for v in self.ins.values())
        self._home()
        self._templates()

    def _home(self):
        """rsp delta (from entry) per instruction, and which home slots only ever hold their own argument."""
        delta = {self.rva: (0, ())}
        order = [self.rva]
        for a in order:
            d, alias = delta[a]
            v = self.ins.get(a)
            if v is None or v[2] is None:
                continue
            i = v[2]
            m = i.mnemonic
            ops = i.operands
            nd, nal = d, dict(alias)
            if d is not None:
                if m == "push":
                    nd = d - 8
                elif m == "pop":
                    nd = d + 8
                elif m in ("sub", "add") and ops[0].type == x86.X86_OP_REG and ops[0].reg == x86.X86_REG_RSP:
                    nd = d - ops[1].imm if (m == "sub" and ops[1].type == x86.X86_OP_IMM) else (d + ops[1].imm if ops[1].type == x86.X86_OP_IMM else None)
                elif m == "call":
                    nd = d
                else:
                    _, w = regs_rw(i)
                    if "rsp" in w:
                        nd = None
                    for r in list(nal):
                        if r in w:
                            del nal[r]
                    if m == "mov" and ops[0].type == x86.X86_OP_REG and ops[1].type == x86.X86_OP_REG and ops[1].reg == x86.X86_REG_RSP:
                        nal[canon(i.reg_name(ops[0].reg))[0]] = d
                    if m == "lea" and ops[1].mem.base == x86.X86_REG_RSP and ops[1].mem.index == 0:
                        nal[canon(i.reg_name(ops[0].reg))[0]] = d + ops[1].mem.disp
            for s in v[1]:
                if s not in delta:
                    delta[s] = (nd, tuple(sorted(nal.items())))
                    order.append(s)
        self.delta = delta
        # home slot k (entry rsp + 8 + 8k): spills of argument k, any other store, address taken
        self.homeacc = {}   # rva -> ("spill"|"load"|"other", k)
        bad = set()
        for a, (d, alias) in delta.items():
            v = self.ins.get(a)
            if v is None or v[2] is None or d is None:
                continue
            i = v[2]
            al = dict(alias)
            for o in mem_ops(i):
                b = canon(i.reg_name(o.mem.base))[0] if o.mem.base else None
                if o.mem.index or b is None:
                    continue
                base_d = d if b == "rsp" else al.get(b)
                if base_d is None:
                    continue
                off = base_d + o.mem.disp
                if off not in (8, 16, 24, 32):
                    continue
                k = off // 8 - 1
                if i.mnemonic == "lea":
                    bad.add(k); continue
                if o.access & capstone.CS_AC_WRITE:
                    src = [x for x in i.operands if x.type == x86.X86_OP_REG]
                    if i.mnemonic.startswith("mov") and src and canon(i.reg_name(src[0].reg))[0] in (ARGS[k], ARGS[4 + k]):
                        self.homeacc[a] = ("spill", k)
                    else:
                        bad.add(k)
                else:
                    self.homeacc[a] = ("load", k)
        self.homebad = bad

    def _templates(self):
        self.t = {}       # rva -> [gen, kill, callee|None, writes:set, raxw]
        self.own_writes = set()
        self.home_reads = 0
        for a, v in self.ins.items():
            kind, i = v[0], v[2]
            if i is None:
                self.t[a] = [0, 0, None, set(), 0]
                continue
            r, w = regs_rw(i)
            r.pop("rsp", None); w.pop("rsp", None); r.pop("rip", None)
            gen, kill = amask(r), amask(w)
            h = self.homeacc.get(a)
            if h and h[0] == "spill":     # storing an argument into its own home slot reads nothing yet
                gen &= ~(AMASK[ARGS[h[1]]] | AMASK[ARGS[4 + h[1]]])
            elif h and h[1] not in self.homebad and any(v == ("spill", h[1]) for v in self.homeacc.values()):
                # the reload of a spilled argument reads its ENTRY value (calls in between do not matter)
                dst = canon(i.reg_name(i.operands[0].reg))[0] if i.operands and i.operands[0].type == x86.X86_OP_REG else ""
                self.home_reads |= AMASK[ARGS[4 + h[1]]] if dst.startswith("xmm") else AMASK[ARGS[h[1]]]
            callee = v[3] if kind in ("call", "tail") else None
            if kind in ("call", "tail"):
                gen, kill, w = 0, 0, {}
            elif kind == "icall":
                kill = amask(VOLATILE)
                w = dict.fromkeys(VOLATILE, 8)
                if ICALL_READS:
                    gen |= 0xF
            elif kind == "itail" and ICALL_READS:
                gen |= 0xF
            self.own_writes |= set(w)
            self.t[a] = [gen, kill, callee, set(w), w.get("rax", 0)]

    def livein(self, F):
        """Backward liveness of the argument registers; F[callee] = (livein mask, writes set)."""
        out = {}
        order = list(self.ins)
        live_at = {a: 0 for a in order}
        changed = True
        while changed:
            changed = False
            for a in reversed(order):
                kind, succ = self.ins[a][0], self.ins[a][1]
                gen, kill, callee = self.t[a][0], self.t[a][1], self.t[a][2]
                o = 0
                for s in succ:
                    if a in self.table_jmps:
                        continue   # guessed jump-table targets: what they read is not known to be an argument (under-report)
                    o |= live_at.get(s, 0)
                if callee is not None:
                    li, wr = F.get(callee, (0, VOLATILE))
                    gen = li
                    kill = amask(wr) if kind == "call" else 0xFF
                    if kind == "tail":
                        o = 0
                v = gen | (o & ~kill)
                if v != live_at[a]:
                    live_at[a] = v
                    changed = True
        return live_at.get(self.rva, 0) | self.home_reads

    def retfacts(self, R):
        """(upper 32 bits of rax zero on every ret, widest last write to rax) ; R[callee] = (zx, w)."""
        st = {self.rva: (False, 0)}     # 0: rax still holds its entry value
        work = [self.rva]
        zx_all, w_all, any_ret = True, 0, False
        while work:
            a = work.pop()
            zx, lw = st[a]
            kind, succ = self.ins[a][0], self.ins[a][1]
            t = self.t[a]
            if kind in ("call", "tail"):
                czx, cw = R.get(t[2], (False, 8))
                if cw:                       # a callee that never writes rax passes ours through
                    zx, lw = czx, cw
            elif kind in ("icall", "itail"):
                zx, lw = False, 8
            elif t[4]:
                lw = t[4]
                if t[4] == 4:
                    zx = True
                elif t[4] == 8:
                    i = self.ins[a][2]
                    zx = i.mnemonic in ("movzx",)
            if kind in ("ret", "tail", "itail"):
                any_ret = True
                zx_all &= zx
                w_all = max(w_all, lw)
                continue
            for s in succ:
                old = st.get(s)
                new = (zx, lw) if old is None else (old[0] and zx, max(old[1], lw))
                if new != old:
                    st[s] = new
                    work.append(s)
        return (zx_all if any_ret else False, w_all if any_ret else 0)


    def returns(self, RET):
        """Some path from the entry reaches a `ret` (or a tail jump to a function that returns); RET[callee] = it returns.
        A call to a function that never returns ends the path (the code after it is dead, or an int3)."""
        seen, work = {self.rva}, [self.rva]
        while work:
            a = work.pop()
            kind, succ = self.ins[a][0], self.ins[a][1]
            if kind in ("ret", "itail"):
                return True
            if kind == "tail":
                if RET.get(self.ins[a][3], True):
                    return True
                continue
            if kind == "call" and not RET.get(self.ins[a][3], True):
                continue
            for s in succ:
                if s not in seen:
                    seen.add(s)
                    work.append(s)
        return False


def read_funcs(path):
    out = []
    for line in open(path, errors="replace"):
        m = re.match(r"\s+0x([0-9A-F]+)\s+\S+\s+\S+\s+(\d+) b", line)
        if m:
            out.append((int(m.group(1), 16), int(m.group(2))))
    return out


def iat_cells(img):
    pe = img.pe
    d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[12]
    return set(range(d.VirtualAddress, d.VirtualAddress + d.Size, 8))


def analyse(pe_path, funcs, only=None, dcsum=None):
    img = Image(pe_path)
    img.noreturn = lambda rva: False
    base = img.base
    entries = {r - base if r >= base else r for r, _ in funcs}
    iat = iat_cells(img)
    fns = {}
    for r, sz in funcs:
        r = r - base if r >= base else r
        if only is not None and r not in only:
            continue
        try:
            fns[r] = Fn(img, r, sz, entries, iat)
        except Exception as e:   # undecodable extent
            print("skip 0x%X: %s" % (r, e), file=sys.stderr)
    # writes: own writes plus every callee's (fixed before liveness so kills stay fixed)
    W = {r: set(f.own_writes) | (VOLATILE if f.has_icall else set()) for r, f in fns.items()}
    changed = True
    while changed:
        changed = False
        for r, f in fns.items():
            n = len(W[r])
            for c in f.callees:
                W[r] |= W.get(c, VOLATILE)
            changed |= len(W[r]) != n
    # import thunks (`jmp [iat]`) and direct `call [iat]`: the import's parameters per dc's import table
    ext = {}
    if dcsum:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from argaudit import read_dcsum
        sums = read_dcsum(dcsum)
        for r, f in fns.items():
            kinds = [v[0] for v in f.ins.values()]
            if kinds == ["itail"] and r in sums and sums[r]["known"]:
                m = 0
                for k, p in enumerate(sums[r]["params"][:4]):
                    m |= AMASK[ARGS[4 + k] if p["float"] else ARGS[k]]
                if sums[r]["variadic"]:
                    m |= 0xF
                ext[r] = m
                mem = mem_ops(f.ins[r][2])
                cell = r + f.ins[r][2].size + mem[0].mem.disp if mem and mem[0].mem.base == x86.X86_REG_RIP else None
                if cell is not None:
                    ext[("cell", cell)] = r
    for r, f in fns.items():
        for a, v in list(f.ins.items()):
            if v[0] == "icall" and v[2] is not None:
                mem = mem_ops(v[2])
                if mem and mem[0].mem.base == x86.X86_REG_RIP and ("cell", a + v[2].size + mem[0].mem.disp) in ext:
                    t = ext[("cell", a + v[2].size + mem[0].mem.disp)]
                    f.ins[a] = ("call", v[1], v[2], t)
                    f.t[a][2] = t
                    f.t[a][0] = f.t[a][1] = 0
    L = {r: ext.get(r, 0) for r in fns}
    R = {r: (True, 0) for r in fns}
    # __security_check_cookie (`cmp rcx, [__security_cookie]; jne`): returns with rax untouched (its failure
    # path never returns)
    cookie = set()
    for r in fns:
        b = bytes(img.insn(r).bytes) if img.insn(r) else b""
        nx = img.insn(r + len(b)) if b else None
        if b[:3] == bytes.fromhex("483b0d") and nx is not None and nx.mnemonic in ("jne", "bnd jne"):
            cookie.add(r)
    for _ in range(50):
        F = {r: (L[r], W[r]) for r in fns}
        nL = {r: (ext[r] if r in ext else f.livein(F)) for r, f in fns.items()}
        nR = {r: ((False, 0) if r in cookie else f.retfacts(R)) for r, f in fns.items()}
        if nL == L and nR == R:
            break
        L = {r: L[r] | nL[r] for r in fns}
        R = nR
    # noret: no path returns, a call to such a function ending the path (`return lua_error(L)` where lua_error ends in a
    # noreturn call): a stub that returns for it is not what the machine does. Least fixed point of "returns".
    RET = {r: False for r in fns}
    for _ in range(100):
        nxt = {r: f.returns(RET) for r, f in fns.items()}
        if nxt == RET:
            break
        RET = nxt
    out = {}
    for r in fns:
        out["%X" % r] = {"livein": [a for a in ARGS if L[r] & AMASK[a]], "writes": sorted(W[r] & (VOLATILE | {"rax"})),
                         "retzx": R[r][0], "retw": R[r][1]}
        if not RET[r]:
            out["%X" % r]["noret"] = True
    return out


def main():
    a = sys.argv[1:]
    out = a[a.index("--out") + 1] if "--out" in a else None
    only = None
    if "--only" in a:
        only = {int(x, 16) for x in a[a.index("--only") + 1].split(",")}
    dcsum = a[a.index("--imports") + 1] if "--imports" in a else None
    global ICALL_READS
    ICALL_READS = "--icall-reads" in a
    facts = analyse(a[0], read_funcs(a[1]), only, dcsum)
    if out:
        json.dump(facts, open(out, "w"))
    else:
        for k, v in facts.items():
            print(k, v)


if __name__ == "__main__":
    main()
