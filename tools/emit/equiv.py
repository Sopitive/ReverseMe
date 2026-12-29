"""Compiled-C vs machine-code equivalence: run each emitted function beside the original in Unicorn.

    tools/.uvenv/bin/python -I tools/emit/equiv.py <emit dir> <pe> --facts facts.json --dcsum <sha16>.dcsum
        [--sample N --seed S | --list rvas.txt | --rva 0xA,0xB] [--seeds K] [--clang clang] [--jobs J]
        [--out rows.jsonl] [--verbose]

<emit dir> is a tree after `decompile-all` + `emit --compile`: each function's unit `.build/fn/<RVA>.c` is
compiled with clang -O2 for x86_64-pc-windows-msvc (the flags emit's build files carry), its COFF object
is loaded next to the original image, and both are called with the same seeded world K times:

  inputs   rcx rdx r8 r9 and the stack argument slots: mostly pointers into a 4 MiB arena whose 8-byte
           cells are themselves mostly pointers (else small ints, 0, -1, 32-bit noise); other registers:
           any machine word; xmm: small floats; .bss is seeded like the arena; gs:[0x58] -> a TLS array
  calls    never executed: every call into another function (or an import) is a stub that records the
           target and the argument registers the CALLEE reads (machfacts.py liveness, machine truth, not
           dc's summary) and returns a seeded rax/xmm0 (rax zero-extended when the callee's code always
           ends with a 32-bit write or dc's summary returns 4 bytes), clobbering the registers it writes
  compare  rax (all 64 bits), xmm0 (low 64 bits when dc's summary returns a float), the call sequence
           with those arguments (stack arguments when dc's callee summary has them), every byte written
           outside the stack, faults

A function is `eq` when every seed agrees. Otherwise its class is the first difference: ret-upper (rax
equal in the low 32 bits, or in the written width), ret, xmm0, call-count, call-target,
call-arg-<reg>[-upper], mem, fault-rebuilt (a seed where only the original faults is skipped), noreturn, nocompile, noload, uncheckable (every
seed faulted on both sides or timed out). Soft classes, counted as equivalent: ~ret-unused (rax differs and
dc says void), ~ret-undef (the original returns its entry rax/xmm0 untouched, i.e. an undefined value),
~ret-upper-undef (the original's last write to rax is al/ax: the low bytes agree, the rest are leftovers);
~ret-upper-narrow (the emitted C returns 1/2 bytes and they agree: the rest is undefined to a C caller).
Seeds where both sides fault are skipped (at most 4K drawn). Frame addresses compare equal (frames are laid
out differently); call arguments are compared at the width dc's callee summary gives them.
--listed-only stubs only the callees externs.h lists by address and runs any other one natively (the view of
a harness that maps call targets through externs.h; 0.2.3 dropped __chkstk there). --perturb-unread gives the
rebuilt run other values in the argument registers the original never reads (machfacts livein): a difference
is the rebuilt code using an argument the original does not.
Caches (under --cache, default .reverseme/cache/<sha16 of the pe>/equiv/<harness key>/; --no-cache turns them off):
the harness key hashes this script, --facts, --dcsum, --seeds and the mode flags. orig/<RVA>.pkl keeps the original
side's outcome per seed (deterministic: the image, the seeded world and the stubs only), so a rerun emulates the
rebuilt side alone; row/<RVA>.json keeps the verdict keyed by the compiled object's bytes and what its external
symbols resolve to, so a function whose rebuilt code did not change is not run at all; a unit whose source hash
matches its object is not recompiled. --out rows are written as they finish (an interrupted run keeps them).
Limits: callee memory effects are not modelled except an 8-byte fill of an out-parameter in the caller's
frame; a vcall's arguments are not compared (no machine truth for an unknown target); the /GS cookie check
and __chkstk are invisible; 400k basic blocks per run.
"""
import argparse, collections, json, math, os, random, re, struct, subprocess, sys, hashlib
import pefile
from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_64, UC_HOOK_BLOCK, UC_HOOK_MEM_WRITE, UC_PROT_ALL
from unicorn.x86_const import *

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from argaudit import read_dcsum

CFLAGS = ["-target", "x86_64-pc-windows-msvc", "-fms-extensions", "-std=gnu17", "-flax-vector-conversions=all",
          "-fno-builtin", "-fwrapv", "-fno-strict-aliasing", "-fno-delete-null-pointer-checks", "-ferror-limit=0", "-fno-color-diagnostics", "-O2", "-msse4.2", "-mpopcnt", "-w",
          "-ffunction-sections", "-fno-asynchronous-unwind-tables"]
ARENA, ARENA_SZ = 0x20000000000, 4 << 20
STACK, STACK_SZ = 0x10000000, 1 << 20
TEB = 0x30000000
STUBS = 0x17E000000          # within rel32 reach of the image and the object region
RET_MAGIC = 0x50000000
ARGREG = [UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9]
ARGS = ["rcx", "rdx", "r8", "r9", "xmm0", "xmm1", "xmm2", "xmm3"]
XMM = [UC_X86_REG_XMM0 + i for i in range(16)]
REGN = {"rax": UC_X86_REG_RAX, "rcx": UC_X86_REG_RCX, "rdx": UC_X86_REG_RDX, "r8": UC_X86_REG_R8, "r9": UC_X86_REG_R9,
        "r10": UC_X86_REG_R10, "r11": UC_X86_REG_R11}
OTHER = [UC_X86_REG_RBX, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_R10, UC_X86_REG_R11,
         UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15, UC_X86_REG_RAX]
M64 = (1 << 64) - 1
ORIG_CACHE_MAX = 4096
FN_BUDGET_S = 20.0      # wall seconds per function (both sides, every seed): past it the seeds compared so far decide   # entries (written bytes + calls) above which an original-side outcome is not cached
# CRT imports returning int (their code ends in a 32-bit write: the upper half of rax is zero)
INT_IMPORTS = {"memcmp", "strcmp", "strncmp", "wcscmp", "wcsncmp", "stricmp", "wcsicmp", "strnicmp", "wcsnicmp", "rand",
               "toupper", "tolower", "towupper", "towlower", "atoi", "wtoi", "isalpha", "isdigit", "isspace", "iswspace",
               "sprintfs", "swprintfs", "vsnprintf", "vsprintfs", "localtime64s", "gmtime64s"}   # key() spelling


def _proto_int_imports():
    """Imports whose prototype (src/dc/ImportProtos.cpp, the table dc itself uses) returns an int-sized value: their stub's
    rax is zero-extended, as the callee's final 32-bit write leaves it."""
    out = set()
    try:
        for line in open(os.path.join(HERE, "..", "..", "src", "dc", "ImportProtos.cpp"), errors="replace"):
            m = re.match(r"^(\w+)!?:\s+([iukhcb])\s", line)
            if m:
                out.add(key(m.group(1)))
    except OSError:
        pass
    return out


COOKIE = 0x2B992DDFA232      # MSVC's default /GS cookie (the image's initial __security_cookie)


def key(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


INT_IMPORTS |= _proto_int_imports()


def word(rng, ptr_bias=True):
    k = rng.randrange(10)
    if k == 0: return 0
    if k == 1: return 1
    if k == 2: return M64
    if k == 3: return rng.randrange(2, 64)
    if k == 4: return rng.getrandbits(32)
    if k == 5: return rng.getrandbits(64)
    return ARENA + (1 << 20) + rng.randrange(0, (2 << 20) // 16) * 16   # a pointer, mid-arena


def arg_word(rng):
    """An incoming argument: mostly a pointer (most functions dereference most of their arguments), else a
    small int, 0, -1 or 32-bit noise."""
    k = rng.randrange(20)
    return (ARENA + (1 << 20) + rng.randrange(0, (2 << 20) // 16) * 16 if k < 14 else rng.randrange(2, 64) if k < 16 else
            0 if k == 16 else M64 if k == 17 else rng.getrandbits(32))


PURE_MATH = {"sqrtf", "sqrt"}   # imports with no side effects whose result the harness computes (_libc)


def ret_word(rng):
    """A callee's seeded rax: mostly a pointer (results are dereferenced far more often than not)."""
    return word(rng) if rng.randrange(10) < 3 else ARENA + (1 << 20) + rng.randrange(0, (2 << 20) // 16) * 16


def fbits(rng):
    k = rng.randrange(4)
    v = [0.0, 1.0, -2.5, rng.uniform(-1000, 1000)][k]
    return struct.unpack("<I", struct.pack("<f", v))[0] | (struct.unpack("<I", struct.pack("<f", rng.uniform(-10, 10)))[0] << 32)


def arena_page(seed, page):
    """The seeded content of one arena / .bss page (generated on first touch): 8-byte cells that are mostly
    pointers into the arena (so pointer chains resolve), else small ints, -1 or 32-bit noise."""
    rng = random.Random((seed << 32) ^ page ^ 0x5EED)
    b = bytearray(4096)
    for off in range(0, 4096, 8):
        k = rng.randrange(20)
        v = (ARENA + rng.randrange(0, (ARENA_SZ - 0x10000) // 16) * 16 if k < 12 else
             rng.randrange(16) if k < 16 else M64 if k == 16 else rng.getrandbits(32))
        struct.pack_into("<Q", b, off, v)
    return bytes(b)


class Coff:
    """Sections, symbols and relocations of a COFF object (clang -c for x86_64-pc-windows-msvc)."""
    def __init__(self, path):
        d = open(path, "rb").read()
        _, nsec, _, symoff, nsym, opt, _ = struct.unpack_from("<HHIIIHH", d, 0)
        strtab = symoff + nsym * 18
        self.secs = []
        for i in range(nsec):
            o = 20 + opt + i * 40
            name, _, _, size, raw, rel, _, nrel, _, ch = struct.unpack_from("<8sIIIIIIHHI", d, o)
            name = name.rstrip(b"\0").decode(errors="replace")
            if name.startswith("/"):
                so = int(name[1:])
                name = d[strtab + so:d.index(b"\0", strtab + so)].decode(errors="replace")
            data = d[raw:raw + size] if raw and not ch & 0x80 else bytes(size)
            relocs = [struct.unpack_from("<IIH", d, rel + k * 10) for k in range(nrel)]
            self.secs.append(dict(name=name, data=data, ch=ch, relocs=relocs, size=size))
        self.syms = []
        i = 0
        while i < nsym:
            o = symoff + i * 18
            nm = d[o:o + 8]
            if nm[:4] == b"\0\0\0\0":
                so = struct.unpack_from("<I", nm, 4)[0]
                nm = d[strtab + so:d.index(b"\0", strtab + so)]
            else:
                nm = nm.rstrip(b"\0")
            val, sec, typ, cls, naux = struct.unpack_from("<IhHBB", d, o + 8)
            self.syms.append((nm.decode(errors="replace"), val, sec, typ, cls))
            for _ in range(naux):
                self.syms.append(None)
            i += 1 + naux


def externs_map(path):
    """C name -> VA for every function and data object externs.h declares (`/* 0xVA */` comments)."""
    out = {}
    for line in open(path, errors="replace"):
        m = re.search(r"/\* 0x([0-9A-F]+)\b", line)
        if not m:
            continue
        decl = re.sub(r"__attribute__\(\((?:[^()]|\([^()]*\))*\)\)", "", line[:m.start()])   # `x __attribute__((aligned(4)));` names x
        n = re.search(r"\b([A-Za-z_]\w*)\s*(\(|\[|;)", decl.replace("__fastcall", "").replace("__cdecl", ""))
        if n:
            out[n.group(1)] = int(m.group(1), 16)
    return out


class World:
    def __init__(self, pe_path, facts, sums, funcs):
        pe = pefile.PE(pe_path)
        self.base = pe.OPTIONAL_HEADER.ImageBase
        self.size = (pe.OPTIONAL_HEADER.SizeOfImage + 0xFFFF) & ~0xFFFF
        img = bytearray(self.size)
        img[:len(pe.header)] = pe.header
        for s in pe.sections:
            d = s.get_data()
            img[s.VirtualAddress:s.VirtualAddress + len(d)] = d
        self.facts, self.sums = facts, sums
        # imports: IAT cell -> name key; each cell points at its own stub
        self.cell_key, self.stub_key, self.ord_cell = {}, {}, {}
        k = 0
        for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            for imp in e.imports:
                nm = imp.name.decode() if imp.name else "%s_Ord%d" % (e.dll.decode(), imp.ordinal)
                cell = imp.address - self.base
                stub = STUBS + 16 * k
                k += 1
                struct.pack_into("<Q", img, cell, stub)
                self.cell_key[cell] = key(nm)
                if imp.import_by_ordinal:   # pefile names ordinals of known DLLs (ntohl); the C says WS2_32_dll_Ord14
                    self.ord_cell[key("%s_Ord%d" % (e.dll.decode(), imp.ordinal))] = cell
                self.stub_key[stub] = ("imp", key(nm))
        self.img = bytes(img)
        self.uc = uc = Uc(UC_ARCH_X86, UC_MODE_64)
        uc.mem_map(self.base, self.size, UC_PROT_ALL)
        uc.mem_write(self.base, self.img)
        # .bss (a writable section's pages past its file data) holds run-time state, zero in the file:
        # seeded like the arena, page by page on first touch
        self.bss = []
        for sec in pe.sections:
            if sec.Characteristics & 0x80000000:
                lo = (sec.VirtualAddress + sec.SizeOfRawData + 0xFFF) & ~0xFFF
                hi = (sec.VirtualAddress + sec.Misc_VirtualSize) & ~0xFFF
                if hi > lo:
                    uc.mem_unmap(self.base + lo, hi - lo)
                    self.bss.append((self.base + lo, self.base + hi))
        self.obj_base = self.base + self.size + 0x100000
        self.obj_next = self.obj_base
        self.obj_size = 64 << 20
        uc.mem_map(self.obj_base, self.obj_size, UC_PROT_ALL)
        uc.mem_map(STACK, STACK_SZ, UC_PROT_ALL)
        uc.mem_map(TEB, 0x10000, UC_PROT_ALL)
        uc.mem_map(STUBS, 0x100000, UC_PROT_ALL)
        uc.mem_write(STUBS, b"\xc3" * 0x100000)
        uc.mem_map(RET_MAGIC, 0x1000, UC_PROT_ALL)
        uc.mem_write(RET_MAGIC, b"\xf4" * 0x1000)
        # thunks `jmp [iat]` are the import itself
        self.entries = set()
        self.thunk = {}
        for r, _ in funcs:
            r = r - self.base if r >= self.base else r
            self.entries.add(r)
            b = self.img[r:r + 13]
            if b == bytes.fromhex("4883ec104c8914244c895c2408"):
                self.thunk[r] = ("libc", "__chkstk")          # size in rax, preserves every register
            if b[:3] == bytes.fromhex("483b0d") and (b[7:9] == b"\xf2\x75" or b[7] == 0x75):
                self.thunk[r] = ("libc", "cookie")            # __security_check_cookie: dc drops the /GS check
            if b[:2] == b"\xff\x25":
                cell = r + 6 + struct.unpack_from("<i", b, 2)[0]
                if cell in self.cell_key:
                    self.thunk[r] = ("imp", self.cell_key[cell])
        # a .pdata entry whose unwind info CHAINS to another (UNW_FLAG_CHAININFO) is an out-of-line piece of that function
        # (MSVC moves cold branches away), not a function: the original's `jb piece` runs it, it is no call to stub
        # (sub_180274FAC's third arm at +0x1CC was stubbed: the original returned early, the rebuilt ran it -> a hard fault)
        pd_rva, pd_size = 0, 0
        try:
            d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
            pd_rva, pd_size = d.VirtualAddress, d.Size
        except Exception:
            pass
        self.pieces = set()
        for o in range(pd_rva, pd_rva + pd_size - 11, 12):
            b, e, u = struct.unpack_from("<III", self.img, o)
            if 0 < u < self.size and (self.img[u] >> 3) & 4 and b in self.entries:
                self.pieces.add(b)
        self.entries -= self.pieces
        self.ret_reads = {}   # "RVA" -> widest part of rax any caller reads (retreaders.py; --ret-reads)
        self.uc.hook_add(UC_HOOK_BLOCK, self._block)
        self.uc.hook_add(UC_HOOK_MEM_WRITE, self._write)
        from unicorn import UC_HOOK_MEM_UNMAPPED, UC_HOOK_INTR
        self.uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._unmapped)
        self.uc.hook_add(UC_HOOK_INTR, self._intr)   # #DE (idiv by 0 / overflow), int3, ud2: a fault
        self.arena_pages = set()
        self.planner = None     # arena.make_planner(...): typed objects behind struct-pointer arguments (truthbench)
        self._pc, self._wid = {}, 0
        self.overlay = {}       # arena page address -> [(offset, bytes)] planted for the current run
        self.extra_sym = {}
        self.ctx0 = self.uc.context_save()   # a clean CPU (restored per run: an exception leaves state behind)

    def load(self, coff, own_name, own_va, sym_va):
        """Place an object's sections in the object region and apply its relocations. Returns {symbol: VA}."""
        addr = {}
        for i, s in enumerate(coff.secs):
            if s["name"].startswith((".debug", ".pdata", ".xdata", ".llvm", ".drectve")) or s["ch"] & 0x800:
                continue
            a = (self.obj_next + 63) & ~63
            if a + s["size"] > self.obj_base + self.obj_size:
                raise MemoryError("object region full")
            addr[i + 1] = a
            self.obj_next = a + s["size"]
        defined, unresolved = {}, set()
        for sy in coff.syms:
            if sy and sy[2] > 0 and sy[2] in addr and sy[4] in (2, 3):
                defined.setdefault(sy[0], addr[sy[2]] + sy[1])
        for i, s in enumerate(coff.secs):
            if (i + 1) not in addr:
                continue
            data = bytearray(s["data"])
            for off, si, typ in s["relocs"]:
                sy = coff.syms[si]
                nm, val, sec = sy[0], sy[1], sy[2]
                if nm == own_name:
                    tgt = own_va                     # recursion goes to the original entry (a stub)
                elif sec > 0 and sec in addr:
                    tgt = addr[sec] + val
                elif nm.startswith("__imp_"):
                    tgt = self._imp_cell(nm[6:])
                elif nm in sym_va:
                    tgt = sym_va[nm]
                else:
                    tgt = self._import_stub(nm)   # `asinf(x)` called by name: the import the original calls through its cell
                    if tgt is None:
                        tgt = self._extra(nm)
                        unresolved.add(nm)
                P = addr[i + 1] + off
                if typ == 1:
                    struct.pack_into("<Q", data, off, (tgt + struct.unpack_from("<q", data, off)[0]) & M64)
                elif typ == 2:
                    struct.pack_into("<I", data, off, (tgt + struct.unpack_from("<i", data, off)[0]) & 0xFFFFFFFF)
                elif typ == 3:
                    struct.pack_into("<I", data, off, (tgt - self.base) & 0xFFFFFFFF)
                elif 4 <= typ <= 9:
                    v = tgt + struct.unpack_from("<i", data, off)[0] - (P + 4 + (typ - 4))
                    if not -(1 << 31) <= v < (1 << 31):
                        raise ValueError("rel32 out of range for " + nm)
                    struct.pack_into("<i", data, off, v)
            self.uc.mem_write(addr[i + 1], bytes(data))
        return defined, unresolved

    def _import_stub(self, name):
        if not hasattr(self, "_key_cell"):
            self._key_cell = {v: c for c, v in self.cell_key.items()}
        c = self._key_cell.get(key(name))
        return struct.unpack_from("<Q", self.img, c)[0] if c is not None else None

    def _imp_cell(self, name):
        k = key(name)
        if not hasattr(self, "_key_cell"):
            self._key_cell = {v: c for c, v in self.cell_key.items()}
        c = self._key_cell.get(k)
        if c is None and k in self.ord_cell:
            return self.base + self.ord_cell[k]
        if c is not None:
            return self.base + c
        return self._extra("__imp_" + name, cell=True)

    def _extra(self, name, cell=False):
        """A symbol neither the object nor externs.h defines: a recorded stub (or a cell pointing at one)."""
        if name in self.extra_sym:
            return self.extra_sym[name]
        n = len(self.extra_sym)
        stub = STUBS + 0x80000 + 16 * n
        self.stub_key[stub] = ("libc", name) if name in ("memcpy", "memset", "memmove", "__chkstk") else ("unres", name)
        if cell:   # a pointer cell for `call [__imp_X]`
            c = STUBS + 0xC0000 + 8 * n
            self.uc.mem_write(c, struct.pack("<Q", stub))
            self.extra_sym[name] = c
        else:
            self.extra_sym[name] = stub
        return self.extra_sym[name]

    # ---- hooks ----
    def _unmapped(self, uc, access, address, size, value, ud):
        if self.lazy(address):
            for a in range(address & ~0xFFF, (address + max(size, 1) - 1 & ~0xFFF) + 1, 0x1000):
                if a not in self.arena_pages and self.lazy(a):
                    uc.mem_map(a, 0x1000, UC_PROT_ALL)
                    uc.mem_write(a, self.page_bytes(a))
                    self.arena_pages.add(a)
            return True
        from unicorn import UC_MEM_FETCH_UNMAPPED
        if access == UC_MEM_FETCH_UNMAPPED:   # a call through a seeded non-pointer: a stub, then resume
            self._call(("ind", address), None)
            self.resume = True
            return False
        self.fault = address
        return False

    def _intr(self, uc, intno, ud):
        # recorded as a fault; execution goes on at the return magic (an emu_stop() here leaves the
        # exception pending and the next run double-faults without calling this hook)
        if self.intr is None:
            self.intr = intno
        uc.reg_write(UC_X86_REG_RIP, RET_MAGIC)

    def _write(self, uc, access, address, size, value, ud):
        if STACK <= address < STACK + STACK_SZ:
            return
        for a in range(address, address + size):
            self.written.add(a)
        if not (self.base <= address < self.base + self.size) and not (TEB <= address < TEB + 0x10000) and not self.lazy(address):
            # a wild write (a random index past the table) into the object region: undone after the run, or the next
            # run reads what this one wrote
            for a in range(address, address + size):
                if a not in self.undo:
                    try:
                        self.undo[a] = bytes(uc.mem_read(a, 1))
                    except UcError:
                        pass

    def _block(self, uc, address, size, ud):
        self.blocks += 1
        if self.blocks > 400000:
            self.timeout = True
            uc.emu_stop()
            return
        if address == RET_MAGIC:
            uc.emu_stop()
            return
        if STUBS <= address < STUBS + 0x100000:
            self._call(self.stub_key.get(address, ("stub", address)), None)
            return
        if ARENA <= address < ARENA + ARENA_SZ or TEB <= address < TEB + 0x10000:   # a call through a seeded pointer
            self._call(("ind", address), None)
            return
        r = address - self.base
        if 0 <= r < self.size and r in self.entries:
            if r == self.cur_rva and self.side == "orig":
                if not self.started or uc.reg_read(UC_X86_REG_RSP) == self.entry_rsp:
                    self.started = True
                    return
            if self.img[r:r + 2] == b"\xff\xe0":
                return   # the CFG dispatch nop (`jmp rax`): the call is to the function in rax, which the next block records
            self._call(self.thunk.get(r, ("fn", r)), r)

    def _rng(self, n):
        return random.Random("%d:%X:%d" % (self.seed, self.cur_rva, n))

    def _livein(self, k, rva):
        if k[0] == "fn":
            f = self.facts.get("%X" % rva)
        elif k[0] == "imp":
            f = self.imp_facts.get(k[1])
        else:
            f = None
        return f["livein"] if f else []

    def _call(self, k, rva):
        uc = self.uc
        rsp = uc.reg_read(UC_X86_REG_RSP)
        ret = struct.unpack("<Q", uc.mem_read(rsp, 8))[0]
        # a pure math import is computed, not stubbed: MSVC calls the `sqrtf` import only on its negative-input path (errno),
        # clang inlines sqrtss -- a stubbed result made the two sides diverge after it (30 of 37 "new" divergences)
        if k[0] == "imp" and k[1] in PURE_MATH:
            k = ("libc", k[1])
        if k[0] == "libc":
            self._libc(k[1])
        else:
            n = len(self.calls)
            live = self._livein(k, rva)
            args = []
            s = self.sums.get(rva) if rva is not None else None
            if k[0] == "imp" and s is None:
                s = self.sums.get(self.imp_rva.get(k[1]))
            # the width the callee reads: dc's parameter size where it has the slot, else all 64 bits
            def width(j, flt):
                if s and j < len(s["params"]) and s["params"][j]["float"] == flt and s["params"][j]["size"] in (1, 2, 4):
                    return (1 << (8 * s["params"][j]["size"])) - 1
                return M64
            # a register that still holds what the previous callee's stub left in it was never set by this function: the
            # callee reads a leftover (an optional argument, an LTCG convention), not a value either side computes
            gb = self.garbage
            for j, reg in enumerate(("rcx", "rdx", "r8", "r9")):
                v = uc.reg_read(REGN[reg])
                args.append(v & width(j, False) if reg in live and gb.get(reg) != v else None)
            for j in range(4):
                v = uc.reg_read(XMM[j])
                if "xmm%d" % j in live and gb.get("xmm%d" % j) != v:
                    args.append(v & width(j, True))
                else:
                    args.append(None)
            nstack = max(0, len(s["params"]) - 4) if s and not s["variadic"] else 0
            for j in range(min(nstack, 16)):
                p = s["params"][4 + j]
                m = (1 << (8 * p["size"])) - 1 if p["size"] in (1, 2, 4) else M64   # a dword store leaves the slot's upper half
                args.append(None if p["unread"] else struct.unpack("<Q", uc.mem_read(rsp + 0x28 + 8 * j, 8))[0] & m)
            self.calls.append((k, args))
            self.full.append([uc.reg_read(REGN[r]) if r in live else None for r in ("rcx", "rdx", "r8", "r9")])
            if len(self.calls) > 400:
                self.timeout = True
                uc.emu_stop()
                return
            if (s and s["noReturn"]) or (k[0] == "fn" and (self.facts.get("%X" % rva) or {}).get("noret")):   # (machfacts noret: no path of it returns)
                self.noreturn = True
                uc.emu_stop()
                return
            rng = self._rng(n)
            f = self.facts.get("%X" % rva) if k[0] == "fn" else self.imp_facts.get(k[1])
            rax = ret_word(rng)
            if (f and f["retzx"]) or (s and s["retSize"] == 4 and not s["retFloat"]) or (k[0] == "imp" and k[1] in INT_IMPORTS):
                rax &= 0xFFFFFFFF   # a 32-bit result (machine: every path; or dc's summary) zero-extends
            # an out-parameter in the caller's frame (`_time64(&t)`): the callee fills its first 8 bytes
            outs = [uc.reg_read(REGN[r]) for r in ("rcx", "rdx", "r8", "r9")]
            for j, reg in enumerate(("rcx", "rdx", "r8", "r9")):
                v = outs[j]
                if (reg in live or (k[0] != "fn" and not live)) and STACK <= v < STACK + STACK_SZ - 8:
                    # two out-parameters closer than 8 bytes (two ints of one frame struct): each callee store is its own width
                    gap = min([o - v for o in outs if STACK <= o < STACK + STACK_SZ and 0 < o - v < 8] or [8])
                    uc.mem_write(v, struct.pack("<Q", random.Random("%d:%X:%d:out%d" % (self.seed, self.cur_rva, n, j)).getrandbits(64))[:gap])
            for j in range(min(nstack, 16)):   # an out-parameter passed on the stack (the 8th, 9th argument of a long call)
                if s["params"][4 + j]["unread"]:
                    continue
                v = struct.unpack("<Q", uc.mem_read(rsp + 0x28 + 8 * j, 8))[0]
                if STACK <= v < STACK + STACK_SZ - 8:
                    uc.mem_write(v, struct.pack("<Q", random.Random("%d:%X:%d:out%d" % (self.seed, self.cur_rva, n, 4 + j)).getrandbits(64)))
            wr = f["writes"] if f else ["rcx", "rdx", "r8", "r9", "r10", "r11"] + ["xmm%d" % i for i in range(6)]
            for reg in wr:
                if reg in REGN and reg != "rax":
                    v = rng.getrandbits(64)
                    uc.reg_write(REGN[reg], v)
                    self.garbage[reg] = v
                elif reg.startswith("xmm") and reg != "xmm0":
                    v = fbits(rng) | fbits(rng) << 64
                    uc.reg_write(XMM[int(reg[3:])], v)
                    self.garbage[reg] = v
            if f is None or "rax" in f["writes"]:   # a callee that never writes rax leaves the caller's
                uc.reg_write(UC_X86_REG_RAX, rax)
            if f is None or "xmm0" in f["writes"]:
                v = fbits(rng) | fbits(rng) << 64
                uc.reg_write(XMM[0], v)
                self.garbage["xmm0"] = v
            if f and f["retw"] in (1, 2):
                self.narrow.add((rax, f["retw"]))   # only al/ax of this rax is the callee's
        uc.reg_write(UC_X86_REG_RSP, rsp + 8)
        uc.reg_write(UC_X86_REG_RIP, ret)

    def _libc(self, name):
        uc = self.uc
        if name in PURE_MATH:   # the x86 result: sqrtss / sqrtsd. A NaN input comes back as ITSELF with the quiet bit set
            x = uc.reg_read(XMM[0])  # (FFFFFFFF stays FFFFFFFF); only a negative non-NaN input gives the default NaN
            if name in ("sqrtf",):
                b = x & 0xFFFFFFFF
                f = struct.unpack("<f", struct.pack("<I", b))[0]
                r = (b | 0x00400000) if f != f else 0xFFC00000 if f < 0 else struct.unpack("<I", struct.pack("<f", math.sqrt(f)))[0]
            else:
                b = x & M64
                f = struct.unpack("<d", struct.pack("<Q", b))[0]
                r = (b | 0x0008000000000000) if f != f else 0xFFF8000000000000 if f < 0 \
                    else struct.unpack("<Q", struct.pack("<d", math.sqrt(f)))[0]
            uc.reg_write(XMM[0], r)
            return
        a, b, n = (uc.reg_read(r) for r in ARGREG[:3])
        if name in ("memcpy", "memmove", "memset") and n < (1 << 24):
            self._touch(a, n)
            self.written.update(x for x in range(a, a + n) if not STACK <= x < STACK + STACK_SZ)
            if name != "memset":
                self._touch(b, n)
        if name in ("memcpy", "memmove") and n < (1 << 24):
            uc.mem_write(a, bytes(uc.mem_read(b, n)))
            uc.reg_write(UC_X86_REG_RAX, a)
        elif name == "memset" and n < (1 << 24):
            uc.mem_write(a, bytes([b & 0xFF]) * n)
            uc.reg_write(UC_X86_REG_RAX, a)

    def same_literal(self, x, y):
        """x an image address, y in the rebuilt object's data: the same 32 bytes (a string literal dc printed)."""
        if not (self.base <= x < self.base + self.size - 32 and self.obj_base <= y < self.obj_next):
            return False
        orig = self.img[x - self.base:x - self.base + 32]
        k = orig.find(b"\0")
        n = k + 1 if k > 0 else 16   # a C string up to its terminator, else 16 bytes of constant data
        # L"wide": characters with a zero high byte, up to the 2-byte terminator. (A C string followed by one
        # padding NUL -- "Sl\0\0", "__name\0\0" -- is not wide: its odd bytes are characters.)
        i = 0
        while i + 1 < 32 and orig[i] != 0 and orig[i + 1] == 0:
            i += 2
        if i >= 2 and i + 1 < 32 and orig[i] == 0 and orig[i + 1] == 0 and k % 2 == 1:
            n = i + 2
        try:
            return bytes(self.uc.mem_read(y, n)) == orig[:n]
        except UcError:
            return False

    def lazy(self, a):
        """Memory generated on first touch: the arena and .bss."""
        return ARENA <= a < ARENA + ARENA_SZ or any(lo <= a < hi for lo, hi in self.bss)

    def _touch(self, a, n):
        for p in range(a & ~0xFFF, a + n, 0x1000):
            if self.lazy(p) and p not in self.arena_pages:
                self.uc.mem_map(p, 0x1000, UC_PROT_ALL)
                self.uc.mem_write(p, self.page_bytes(p))
                self.arena_pages.add(p)

    def page_bytes(self, a):
        """The content of the lazy page at `a` for this run: the seeded page with the planted objects on top."""
        pg = a & ~0xFFF
        if self._pc.get("key") != self._wid:
            self._pc = {"key": self._wid}
        data = self._pc.get(pg)
        if data is None:
            data = arena_page(self.seed, (a - ARENA) >> 12)
            ov = self.overlay.get(pg)
            if ov:
                data = bytearray(data)
                for off, b in ov:
                    data[off:off + len(b)] = b
                data = bytes(data)
            self._pc[pg] = data
        return data

    def plant(self, mem):
        """Index planted writes [(addr, bytes)] by arena page, in write order."""
        self.overlay = {}
        for addr, data in mem:
            while data:
                pg = addr & ~0xFFF
                n = min(len(data), pg + 0x1000 - addr)
                self.overlay.setdefault(pg, []).append((addr - pg, data[:n]))
                addr, data = addr + n, data[n:]

    def initial_byte(self, a):
        if self.lazy(a):
            return self.page_bytes(a)[a & 0xFFF]
        if self.base <= a < self.base + self.size:
            return self.img[a - self.base]
        if ARENA <= a < ARENA + ARENA_SZ:
            return self.page_bytes(a)[a & 0xFFF]
        if TEB <= a < TEB + 0x10000:
            return self.teb[a - TEB]
        return 0

    def run(self, rva, entry, side, seed):
        """One call of the function at `entry` in the seeded world `seed`. Returns the observable outcome."""
        uc = self.uc
        self.seed, self.cur_rva, self.side = seed, rva, side
        self.calls, self.written, self.blocks, self.narrow, self.full = [], set(), 0, set(), []
        self.undo = {}
        self.garbage = {}
        self.timeout = self.noreturn = self.started = False
        self.fault = None
        self.intr = None
        rng = random.Random("%d:%X:world" % (seed, rva))
        top = STACK + STACK_SZ - 0x8000
        rsp = top - 8
        self.entry_rsp = rsp
        frame = bytearray(rng.randbytes(0x400))
        struct.pack_into("<Q", frame, 0, RET_MAGIC)
        for j in range(20):
            struct.pack_into("<Q", frame, 0x28 + 8 * j, arg_word(rng))
        plan = self.planner(seed, rva) if self.planner else None
        self.overlay = {}
        self._wid += 1
        if plan:
            self.plant(plan[0])
            for j, v in plan[1].items():
                if j >= 4:
                    struct.pack_into("<Q", frame, 0x28 + 8 * (j - 4), v)
        uc.mem_write(STACK + STACK_SZ - 0x48000, bytes(0x40000))
        uc.mem_write(rsp, bytes(frame))
        self.teb = bytearray(random.Random("%d:teb" % seed).randbytes(0x10000))
        struct.pack_into("<Q", self.teb, 0x30, TEB)
        struct.pack_into("<Q", self.teb, 0x58, ARENA + 0x1000)
        uc.context_restore(self.ctx0)
        uc.mem_write(TEB, bytes(self.teb))
        uc.msr_write(0xC0000101, TEB)
        for r in OTHER:
            uc.reg_write(r, word(rng))
        for r in ARGREG:
            uc.reg_write(r, arg_word(rng))
        for j, v in (plan[1].items() if plan else ()):
            if j < 4:
                uc.reg_write(ARGREG[j], v)
        for j in range(16):
            uc.reg_write(XMM[j], fbits(rng) | fbits(rng) << 64)
        if side == "rebuilt" and getattr(self, "perturb", False):   # argument registers the original never reads: other values
            f = self.facts.get("%X" % rva)
            prng = random.Random("%d:%X:perturb" % (seed, rva))
            for j, nm in enumerate(ARGS):
                if f is not None and nm not in f["livein"]:
                    uc.reg_write(ARGREG[j] if j < 4 else XMM[j - 4], arg_word(prng) if j < 4 else fbits(prng))
        uc.reg_write(UC_X86_REG_RSP, rsp)
        uc.reg_write(UC_X86_REG_EFLAGS, 0x202)
        f0 = self.facts.get("%X" % rva)
        if f0 is not None:   # an argument register the function never reads holds the caller's leftover: passed on unchanged it is no value
            for j, nm in enumerate(ARGS):
                if nm not in f0["livein"]:
                    self.garbage[nm] = uc.reg_read(ARGREG[j] if j < 4 else XMM[j - 4])
        out = {"rax0": uc.reg_read(UC_X86_REG_RAX), "xmm00": uc.reg_read(XMM[0]), "args": [uc.reg_read(r) for r in ARGREG]}
        pc = entry
        while True:
            self.resume = False
            try:
                uc.emu_start(pc, RET_MAGIC, count=4000000)
            except UcError as e:
                if self.resume and not self.timeout and not self.noreturn:
                    pc = uc.reg_read(UC_X86_REG_RIP)
                    if pc != RET_MAGIC:
                        continue
                elif not self.resume:
                    rip = uc.reg_read(UC_X86_REG_RIP)
                    out["fault"] = "%s @rip %X (entry%+X)" % (e, rip, rip - getattr(self, "own_entry", 0))
            break
        if self.intr is not None:
            out["fault"] = "interrupt %d" % self.intr
        elif "fault" not in out and not self.noreturn and uc.reg_read(UC_X86_REG_RIP) != RET_MAGIC:
            self.timeout = True   # emu_start gave up at its instruction budget: not a result (a huge loop count in a long-running function)
        if self.timeout:
            out["timeout"] = True
        out["noreturn"] = self.noreturn
        out["rax"] = uc.reg_read(UC_X86_REG_RAX)
        out["xmm0"] = uc.reg_read(XMM[0])
        out["calls"] = self.calls
        out["full"] = self.full
        out["narrow"] = self.narrow
        mem = {}
        for a in self.written:
            try:
                mem[a] = uc.mem_read(a, 1)[0]
            except UcError:
                pass
        out["mem"] = mem
        # restore: image pages written, arena pages unmapped
        pages = {a & ~0xFFF for a in self.written if self.base <= a < self.base + self.size and not self.lazy(a)}
        for p in pages:
            uc.mem_write(p, self.img[p - self.base:p - self.base + 0x1000])
        for a, b in self.undo.items():
            uc.mem_write(a, b)
        for p in self.arena_pages:
            uc.mem_unmap(p, 0x1000)
        self.arena_pages = set()
        return out


def instack(v):
    return STACK <= v < STACK + STACK_SZ


def fnan(bits, w):
    if w == 4:
        return (bits & 0x7F800000) == 0x7F800000 and bits & 0x7FFFFF
    return (bits & 0x7FF0000000000000) == 0x7FF0000000000000 and bits & 0xFFFFFFFFFFFFF


def compare(A, B, s, world):
    """First observable difference between the original (A) and the rebuilt (B) run, '' if none, None to skip."""
    if A.get("timeout") or B.get("timeout"):
        return None
    fa, fb = "fault" in A, "fault" in B
    if fa and fb:
        return None
    if fa:          # the original read memory the rebuilt code never touches: an optimiser may drop or sink
        return None  # a load whose only effect is that fault (a dead load before an early return); skipped
    if fb:
        return "fault-rebuilt"
    if A["noreturn"] != B["noreturn"]:
        return "noreturn"
    for (ka, aa), (kb, ab) in zip(A["calls"], B["calls"]):
        if ka != kb:
            return "call-target"
        for j, (x, y) in enumerate(zip(aa, ab)):
            if x is None or y is None or x == y or (instack(x) and instack(y)) or world.same_literal(x, y):
                continue   # two frame addresses (laid out differently) / the same literal in two places
            nm = ["rcx", "rdx", "r8", "r9", "xmm0", "xmm1", "xmm2", "xmm3"][j] if j < 8 else "stack%d" % (j - 3)
            return "call-arg-%s%s" % (nm, "-upper" if (x ^ y) & 0xFFFFFFFF == 0 else "")
    if len(A["calls"]) != len(B["calls"]):
        return "call-count"
    if A["noreturn"]:
        return ""
    ma, mb = A["mem"], B["mem"]
    byte = lambda m, a: m[a] if a in m else world.initial_byte(a)
    for a in sorted(set(ma) | set(mb)):
        x, y = byte(ma, a), byte(mb, a)
        if x != y:
            q = a & ~7   # a stored pointer to the same literal / to a frame
            qa = int.from_bytes(bytes(byte(ma, q + i) for i in range(8)), "little")
            qb = int.from_bytes(bytes(byte(mb, q + i) for i in range(8)), "little")
            if world.same_literal(qa, qb) or (instack(qa) and instack(qb)):
                continue
            world.detail = "first differing byte 0x%X: orig %02X rebuilt %02X (%d bytes written / %d)" % (a, x, y, len(ma), len(mb))
            return "mem"
    # The return size follows the EMITTED function: `emit --compile` drops a return no caller reads to `void`
    # (dc's VoidUnreadReturns), while the summary keeps the true retSize -- so without this the benign void-ed
    # returns show as hard `ret`/`xmm0`. A void emitted function has no defined result: rs 0 -> `~ret-unused`.
    void_ret = getattr(world, "void_ret", False)
    rs = 0 if void_ret else (s["retSize"] if s else 8)
    if not void_ret and s and s["retFloat"]:
        w = rs if rs in (4, 8) else 16
        m = (1 << (8 * w)) - 1
        x, y = A["xmm0"] & m, B["xmm0"] & m
        if x != y and not (w <= 8 and fnan(x, w) and fnan(y, w)):
            world.detail = "xmm0 orig %032X rebuilt %032X (entry %032X)" % (x, y, A["xmm00"] & m)
            return "~ret-undef" if A["xmm0"] == A["xmm00"] else "xmm0"
        return ""
    if A["rax"] != B["rax"] and not (instack(A["rax"]) and instack(B["rax"])) and not world.same_literal(A["rax"], B["rax"]):
        if rs == 0:
            return "~ret-unused"
        if A["rax"] == A["rax0"] or instack(A["rax"] ^ COOKIE):
            return "~ret-undef"     # the original returns its entry rax / the /GS cookie: nothing defined it
        for v, w in A["narrow"]:
            if v == A["rax"] and (A["rax"] ^ B["rax"]) & ((1 << (8 * w)) - 1) == 0:
                return "~ret-upper-undef"   # a callee's al/ax passed on: the bits above are leftovers
        f = world.facts.get("%X" % world.cur_rva) or {}
        if f.get("retw") in (1, 2) and (A["rax"] ^ B["rax"]) & ((1 << (8 * f["retw"])) - 1) == 0:
            return "~ret-upper-undef"   # the original writes only al/ax: the bits above are leftovers
        for w in (8, 16, 32):   # a path that writes only al / ax / eax (`xor al, al`, `mov ax, 1`): the bits above are the entry rax's
            if (A["rax"] ^ A["rax0"]) >> w == 0 and (A["rax"] ^ B["rax"]) & ((1 << w) - 1) == 0:
                return "~ret-upper-undef"
        m = (1 << (8 * min(rs, 8))) - 1
        # the emitted C returns 1 / 2 bytes (dc: some path writes only al / ax -- a bool getter's `mov al, 1` over a pointer
        # still in rax) and those agree: the bits above are undefined to every C caller (theirs `test al, al`)
        if rs in (1, 2) and (A["rax"] ^ B["rax"]) & m == 0:
            return "~ret-upper-narrow"
        # how much of rax the ORIGINAL's callers read (retreaders.py: every direct call site, through callers' own returns,
        # unknown callers = all): bits no caller reads cannot change behaviour -- a void function's leftover, a bool's junk
        rr = world.ret_reads.get("%X" % world.cur_rva)
        if rr is not None and rr < 8:
            if rr == 0:
                return "~ret-unread"
            if (A["rax"] ^ B["rax"]) & ((1 << (8 * rr)) - 1) == 0:
                return "~ret-upper-unread"
        return "ret-upper" if (A["rax"] ^ B["rax"]) & m == 0 or (A["rax"] ^ B["rax"]) & 0xFFFFFFFF == 0 else "ret"
    return ""


def compare_strict(A, B, world, s=None):
    """--strict-regs: the first call whose FULL 64-bit argument registers (rcx rdx r8 r9 the callee reads) differ, '' if none.
    The default view compares them at the width the callee reads; this is the view of a harness that compares whole registers
    (`mov r9b, 1` over a leftover vs `mov r9d, 1`)."""
    for fa, fb in zip(A["full"], B["full"]):
        for j, (x, y) in enumerate(zip(fa, fb)):
            if x is None or y is None or x == y or (instack(x) and instack(y)) or world.same_literal(x, y):
                continue
            return "strict-%s%s" % (("rcx", "rdx", "r8", "r9")[j], "-upper" if (x ^ y) & 0xFFFFFFFF == 0 else "-low")
    # a function dc does not give a float result: the xmm0 the machine code leaves (written, not the entry value) vs the rebuilt one
    if not (s and s["retFloat"]) and A["xmm0"] != A["xmm00"]:
        m = (1 << 64) - 1
        if (A["xmm0"] ^ B["xmm0"]) & m and not (fnan(A["xmm0"] & 0xFFFFFFFF, 4) and fnan(B["xmm0"] & 0xFFFFFFFF, 4)):
            return "strict-xmm0"
    return ""


def unit_name(path):
    for line in open(path, errors="replace"):
        if line.strip() and not line.startswith(("/", "#", " ")):
            m = re.search(r"\b([A-Za-z_]\w*)\s*\(", line.replace("__fastcall", " ").replace("__cdecl", " "))
            if m:
                return m.group(1)
    return None


def unit_rettype_is_void(path):
    """True when the emitted function returns void (emit dropped an unread return); its result is undefined."""
    for line in open(path, errors="replace"):
        if line.strip() and not line.startswith(("/", "#", " ")):
            return line.lstrip().startswith("void") and not line.lstrip().startswith("void *") and not line.lstrip().startswith("void*")
    return False


def compile_unit(clang, unit, pch, obj, salt=""):
    # (salt: the pch's identity -- a unit compiles against externs.h, so the same source under another header is not the same object)
    h = hashlib.sha256((salt + "\0").encode() + open(unit, "rb").read()).hexdigest()
    stamp = obj + ".src"
    try:
        if os.path.exists(obj) and open(stamp).read() == h:
            return True, ""
    except OSError:
        pass
    p = subprocess.run([clang, "-c"] + CFLAGS + ["-include-pch", pch, unit, "-o", obj], capture_output=True, text=True)
    if p.returncode == 0:
        with open(stamp, "w") as f: f.write(h)
    return p.returncode == 0, p.stderr


def _atomic_write(path, data, mode="wb"):
    tmp = "%s.%d.tmp" % (path, os.getpid())
    with open(tmp, mode) as f: f.write(data)
    os.replace(tmp, path)


_W = {}


def worker_init(pe, facts_path, dcsum, funcs_path, emit, keep, clang, nseeds, verbose, perturb=False, listed=False, strict=False,
                cache=None, pch_salt="", ret_reads=None):
    sys.path.insert(0, HERE)
    from machfacts import read_funcs
    facts = json.load(open(facts_path))
    sums = read_dcsum(dcsum)
    funcs = read_funcs(funcs_path)
    w = World(pe, facts, sums, funcs)
    if ret_reads:
        w.ret_reads = json.load(open(ret_reads))
    w.perturb = perturb
    w.imp_facts, w.imp_rva = {}, {}
    for r, k in w.thunk.items():
        w.imp_rva[k[1]] = r
        if "%X" % r in facts:
            w.imp_facts[k[1]] = facts["%X" % r]
    sym = externs_map(os.path.join(emit, "externs.h"))
    if listed:   # an external harness's view: only functions externs.h lists are stubbed, others run natively
        vas = set(sym.values())
        w.entries = {r for r in w.entries if w.base + r in vas}
    _W.update(world=w, sym=sym, emit=emit, keep=keep, clang=clang,
              nseeds=nseeds, sums=sums, verbose=verbose, strict=strict, cache=cache, pch_salt=pch_salt)


def check_one(rva):
    w, sym = _W["world"], _W["sym"]
    unit = os.path.join(_W["emit"], ".build", "fn", "%08X.c" % rva)
    if not os.path.exists(unit):
        return dict(rva=rva, cls="nounit")
    obj = os.path.join(_W["keep"], "%08X.o" % rva)
    ok, err = compile_unit(_W["clang"], unit, os.path.join(_W["keep"], "externs.pch"), obj, _W["pch_salt"])
    if not ok:
        return dict(rva=rva, cls="nocompile", detail=err.strip().splitlines()[0][:200] if err.strip() else "")
    name = unit_name(unit)
    w.void_ret = unit_rettype_is_void(unit)   # emit dropped an unread return -> result undefined, not a hard `ret`
    cache = _W["cache"]
    coff = Coff(obj)
    rowkey = None
    if cache:
        # the verdict depends on the rebuilt object and where its outside references land, nothing else of the tree
        refs = sorted({sy[0] for sy in coff.syms if sy and sy[2] == 0})
        hh = hashlib.sha256(open(obj, "rb").read())
        hh.update(("\0%s\0%d\0%X\0" % (name, w.void_ret, rva)).encode())
        for r in refs: hh.update(("%s=%X;" % (r, sym.get(r, -1) & M64)).encode())
        rowkey = hh.hexdigest()
        rp = os.path.join(cache, "row", "%08X.json" % rva)
        try:
            j = json.load(open(rp))
            if j.get("key") == rowkey:
                j["row"]["cached"] = True
                return j["row"]
        except (OSError, ValueError):
            pass
    origp = os.path.join(cache, "orig", "%08X.pkl" % rva) if cache else None
    orig_runs, orig_dirty = {}, False
    if origp:
        try:
            import pickle
            orig_runs = pickle.load(open(origp, "rb"))
        except Exception:
            orig_runs = {}
    try:
        defined, unres = w.load(coff, name, w.base + rva, sym)
    except (ValueError, MemoryError) as e:
        return dict(rva=rva, cls="noload", detail=str(e))
    if name not in defined:
        return dict(rva=rva, cls="noload", detail="no symbol " + str(name))
    w.own_entry = defined[name]   # fault rips are reported relative to the rebuilt entry
    s = _W["sums"].get(rva)
    classes, compared, tried, skips = collections.Counter(), 0, 0, collections.Counter()
    strict = collections.Counter()
    first = None
    seed = 0
    import time as _t
    t_start = _t.time()
    # a wall-clock budget per function: a loop bounded by a seeded global (`for i < dword_X`) runs every seed to the block
    # cap on both sides -- minutes per function under the Python block hook, and one such function held a whole sweep chunk
    while compared < _W["nseeds"] and tried < 4 * _W["nseeds"] and _t.time() - t_start < FN_BUDGET_S:
        A = orig_runs.get(seed)
        if A is None:
            A = w.run(rva, w.base + rva, "orig", seed)
            # a seed that wrote a lot (a fill / copy loop: one mem entry per byte) is not kept: 24 of them held for the
            # cache took one worker past 6 GB
            if origp and len(A["mem"]) + len(A["calls"]) + len(A["full"]) <= ORIG_CACHE_MAX:
                orig_runs[seed] = A; orig_dirty = True
        B = w.run(rva, defined[name], "rebuilt", seed)
        seed += 1
        tried += 1
        w.detail = ""
        c = compare(A, B, s, w)
        if c is None:
            skips["timeout" if A.get("timeout") or B.get("timeout") else "fault-both" if "fault" in B else "fault-orig"] += 1
            continue
        compared += 1
        classes[c] += 1
        if _W["strict"] and c in ("", "~ret-upper-undef", "~ret-upper-narrow", "~ret-undef", "~ret-unused"):
            sc = compare_strict(A, B, w, s)
            if sc:
                strict[sc] += 1
        if c and first is None:
            first = (seed - 1, c, A, B, w.detail)
    hard = [c for c in classes if c and not c.startswith("~")]
    soft = [c for c in classes if c.startswith("~")]
    if not compared and _t.time() - t_start >= FN_BUDGET_S: skips["slow"] += 1
    cls = "uncheckable" if not compared else (sorted(hard, key=lambda c: -classes[c])[0] if hard else (soft[0] if soft else "eq"))
    row = dict(rva=rva, cls=cls, seeds=compared, classes=dict(classes), skips=dict(skips), unresolved=sorted(unres))
    if _W["strict"]:
        row["strict"] = dict(strict)   # seeds that are equivalent by default but differ in a full argument register
    if first and _W["verbose"]:
        sd, c, A, B, det = first
        row["example"] = dict(seed=sd, cls=c, detail=det, rax=["%X" % A["rax"], "%X" % B["rax"]],
                              calls=[[(k, ["%X" % x if x is not None else "-" for x in a]) for k, a in X["calls"][:6]] for X in (A, B)],
                              fault=[A.get("fault"), B.get("fault")])
    if cache:
        try:
            if orig_dirty:
                import pickle
                os.makedirs(os.path.dirname(origp), exist_ok=True)
                _atomic_write(origp, pickle.dumps(orig_runs, protocol=pickle.HIGHEST_PROTOCOL))
            os.makedirs(os.path.join(cache, "row"), exist_ok=True)
            _atomic_write(os.path.join(cache, "row", "%08X.json" % rva), json.dumps(dict(key=rowkey, row=row)), "w")
        except OSError:
            pass
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("emit"); ap.add_argument("pe")
    ap.add_argument("--facts", required=True); ap.add_argument("--dcsum", required=True)
    ap.add_argument("--funcs", required=True, help="`reverseme funcs <module> --all` output")
    ap.add_argument("--sample", type=int, default=0); ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--list"); ap.add_argument("--rva")
    ap.add_argument("--seeds", type=int, default=16); ap.add_argument("--jobs", type=int, default=8)
    ap.add_argument("--clang", default="clang"); ap.add_argument("--out"); ap.add_argument("--keep")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--ret-reads", help="retreaders.py output: per function, the widest part of rax its callers read")
    ap.add_argument("--cache", help="cache directory (default .reverseme/cache/<sha16 of the pe>/equiv)")
    ap.add_argument("--no-cache", action="store_true")
    ap.add_argument("--listed-only", action="store_true",
                    help="stub only the callees externs.h lists by address; any other callee runs natively (how a harness"
                         " that maps calls through externs.h sees a function the tree leaves out)")
    ap.add_argument("--perturb-unread", action="store_true",
                    help="the rebuilt run gets other values in the argument registers the original never reads (machfacts"
                         " livein): a difference then means the rebuilt code uses an argument the original does not")
    ap.add_argument("--strict-regs", action="store_true",
                    help="also compare the FULL 64-bit argument registers at every call (the stricter view of a harness that"
                         " does not know which bytes the callee reads); reported separately: the functions that are equivalent"
                         " by default but differ only in unread register bits")
    a = ap.parse_args()
    keep = a.keep or os.path.join(a.emit, ".build", "equiv")
    os.makedirs(keep, exist_ok=True)
    subprocess.run([a.clang, "-x", "c-header"] + CFLAGS + [os.path.join(a.emit, "externs.h"), "-o", os.path.join(keep, "externs.pch")], check=True)
    # the sample is drawn from decompile-all's functions (fn/), so trees that emit different subsets of them
    # (emit leaves out non-C functions) are compared on the same RVAs
    units = sorted(int(f[:8], 16) for f in os.listdir(os.path.join(a.emit, "fn")) if f.endswith(".c"))
    if a.rva:
        rvas = [int(x, 16) for x in a.rva.split(",")]
    elif a.list:
        rvas = [int(l.split()[0], 16) for l in open(a.list) if l.split() and not l.startswith("#")]
    elif a.sample:
        rvas = sorted(random.Random(a.seed).sample(units, a.sample))
    else:
        rvas = units
    import multiprocessing as mp
    cache = None
    if not a.no_cache:
        def fh(path):
            h = hashlib.sha256()
            with open(path, "rb") as f:
                for b in iter(lambda: f.read(1 << 20), b""): h.update(b)
            return h.hexdigest()
        pe_sha = fh(a.pe)
        hk = hashlib.sha256(("%s|%s|%s|%d|%d%d%d|%s" % (fh(os.path.abspath(__file__)), fh(a.facts), fh(a.dcsum), a.seeds,
                                                       a.perturb_unread, a.listed_only, a.strict_regs, a.clang)).encode()).hexdigest()[:16]
        root = a.cache or os.path.join(os.path.dirname(os.path.dirname(HERE)), ".reverseme", "cache", pe_sha[:16], "equiv")
        cache = os.path.join(root, hk)
        os.makedirs(cache, exist_ok=True)
        print("cache: %s" % cache, file=sys.stderr)
    pch_salt = hashlib.sha256(open(os.path.join(a.emit, "externs.h"), "rb").read()).hexdigest()
    args = (a.pe, a.facts, a.dcsum, a.funcs, a.emit, keep, a.clang, a.seeds, a.verbose, a.perturb_unread, a.listed_only, a.strict_regs,
            cache, pch_salt, a.ret_reads)
    rows = []
    out = open(a.out + ".partial", "w") if a.out else None   # rows as they finish: an interrupted run keeps them
    def take(it):
        for r in it:
            rows.append(r)
            if out: out.write(json.dumps(r) + "\n"); out.flush()
    if a.jobs <= 1:
        worker_init(*args)
        take(check_one(r) for r in rvas)
    else:
        with mp.get_context("fork").Pool(a.jobs, worker_init, args) as pool:
            take(pool.imap_unordered(check_one, rvas, chunksize=4))
    rows.sort(key=lambda r: r["rva"])
    if out: out.close()
    cnt = collections.Counter(r["cls"] for r in rows)
    n = len(rows)
    eq = sum(k for c, k in cnt.items() if c == "eq" or c.startswith("~"))
    chk = n - sum(cnt[c] for c in ("uncheckable", "nounit", "nocompile", "noload"))
    print("functions: %d, checkable %d   equivalent: %d (%.1f%% of checkable)  [eq %d, except unused/undefined return bits %d]" % (
        n, chk, eq, 100.0 * eq / max(1, chk), cnt["eq"], eq - cnt["eq"]))
    for c, k in cnt.most_common():
        ex = [("0x%X" % r["rva"]) for r in rows if r["cls"] == c][:6]
        print("  %-24s %5d  %s" % (c, k, " ".join(ex)))
    if a.strict_regs:
        st = [r for r in rows if r.get("strict") and (r["cls"] == "eq" or r["cls"].startswith("~"))]
        sc = collections.Counter(c for r in st for c in r["strict"])
        print("strict-regs: %d of the %d equivalent functions differ in a full argument register only (by register: %s)" % (
            len(st), eq, ", ".join("%s %d" % kv for kv in sorted(sc.items()))))
        for r in st[:12]:
            print("  0x%X %s" % (r["rva"], r["strict"]))
    if a.out:
        with open(a.out, "w") as f:
            for r in rows:
                f.write(json.dumps(r) + "\n")
        os.remove(a.out + ".partial")
    hit = sum(1 for r in rows if r.get("cached"))
    if cache: print("cache: %d of %d verdicts reused" % (hit, len(rows)))


if __name__ == "__main__":
    main()
