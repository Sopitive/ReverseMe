#!/usr/bin/env python3
"""
emu.py -- run a function from an on-disk PE under Unicorn, as an ORACLE.

    python3 tools/emu.py bins/reach_tag_test.exe --fn 0xEE0E0 --args 41
    python3 tools/emu.py bins/reach_tag_test.exe --fn 0xEE0E0 --sweep 0 62      # rcx = 0..62
    python3 tools/emu.py bins/reach_tag_test.exe --fn 0xEDFF0 --struct 35:0:2   # rcx -> {u32 type=53, name=0, def=2}

WHAT IT IS FOR
  Not de-obfuscation -- nothing here is obfuscated. It exists to run the
  engine's OWN code on chosen inputs and read the answer, so that a value the
  tools inferred statically (a solved struct size, a hash, a checksum, a table
  lookup) can be checked against the binary instead of against a belief.

ENVIRONMENT
  The image is mapped at its preferred base with section permissions (the
  tool build is not relocated), a stack is mapped, and every import slot is
  pointed at a stub island whose calls return 0 -- a call into an unstubbed
  import is REPORTED, never silently executed. Direct calls into the image
  run for real, so a function that calls its own helpers works; a function
  that needs heap, TLS or a live game state does not, and the run says where
  it stopped.

WHAT IT PRINTS
  The return value (rax), the number of instructions, every call made with
  its target, and any assert/abort reached -- the assert handler's site
  string is printed so an "invalid index" is readable as such.
"""
import argparse, struct, sys
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED, UcError
from unicorn.x86_const import *

STACK_BASE, STACK_SIZE = 0x7FFF0000000, 0x100000
STUB_BASE = 0x7FFE0000000
SCRATCH_BASE, SCRATCH_SIZE = 0x7FFD0000000, 0x100000


class Emu:
    def __init__(self, path, trace=False):
        self.pe = pefile.PE(path, fast_load=True)
        self.pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
        size = (self.pe.OPTIONAL_HEADER.SizeOfImage + 0xFFF) & ~0xFFF
        self.uc.mem_map(self.base, size)                       # RWX: simplest correct thing for an oracle
        self.uc.mem_write(self.base, self.pe.get_memory_mapped_image())
        self.uc.mem_map(STACK_BASE, STACK_SIZE)
        self.uc.mem_map(STUB_BASE, 0x10000)
        self.uc.mem_map(SCRATCH_BASE, SCRATCH_SIZE)
        self.scratch = SCRATCH_BASE
        # imports -> stub island (one `xor eax,eax; ret` per slot, so the name is recoverable)
        self.stub_names = {}
        stub = STUB_BASE
        for entry in getattr(self.pe, "DIRECTORY_ENTRY_IMPORT", []):
            for imp in entry.imports:
                if imp.address is None: continue
                self.uc.mem_write(stub, b"\x31\xC0\xC3")        # xor eax,eax ; ret
                self.uc.mem_write(imp.address, struct.pack("<Q", stub))
                self.stub_names[stub] = f"{entry.dll.decode(errors='replace')}!{(imp.name or b'#%d' % imp.ordinal).decode(errors='replace') if imp.name else '#%d' % imp.ordinal}"
                stub += 16
        self.calls, self.insns, self.trace, self.stopped = [], 0, trace, None
        self.uc.hook_add(UC_HOOK_CODE, self._on_code)
        self.uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._on_unmapped)

    def rva(self, va): return va - self.base
    def alloc(self, data):
        p = self.scratch; self.uc.mem_write(p, data); self.scratch += (len(data) + 15) & ~15; return p
    def read_cstr(self, va, n=200):
        try: b = self.uc.mem_read(va, n)
        except UcError: return "?"
        return b.split(b"\0", 1)[0].decode(errors="replace")

    def _on_code(self, uc, addr, size, _):
        self.insns += 1
        if self.insns > self.max_insns: self.stopped = f"instruction budget ({self.max_insns}) exhausted at +0x{self.rva(addr):X}"; uc.emu_stop(); return
        code = uc.mem_read(addr, size)
        if code[0] == 0xE8:                                     # call rel32
            tgt = addr + size + struct.unpack("<i", code[1:5])[0]
            self.calls.append((self.rva(addr), tgt))
        elif code[:2] == b"\xFF\x15":                           # call [rip+disp] (import)
            slot = addr + size + struct.unpack("<i", code[2:6])[0]
            tgt = struct.unpack("<Q", uc.mem_read(slot, 8))[0]
            self.calls.append((self.rva(addr), tgt))
        if addr in self.stub_names and self.trace: print(f"    import {self.stub_names[addr]} -> 0")

    def _on_unmapped(self, uc, access, addr, size, value, _):
        self.stopped = f"unmapped memory access at 0x{addr:X} from +0x{self.rva(uc.reg_read(UC_X86_REG_RIP)):X}"
        return False

    def call(self, fn_rva, args=(), max_insns=2_000_000):
        uc = self.uc; self.max_insns = max_insns; self.calls.clear(); self.insns = 0; self.stopped = None
        rsp = STACK_BASE + STACK_SIZE - 0x1000
        uc.mem_write(rsp, struct.pack("<Q", STUB_BASE + 0xFFF0))   # return address: a sentinel we stop at
        uc.mem_write(STUB_BASE + 0xFFF0, b"\xC3")
        for reg, val in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9), args): uc.reg_write(reg, val & 0xFFFFFFFFFFFFFFFF)
        for i, val in enumerate(args[4:]): uc.mem_write(rsp + 0x28 + 8 * i, struct.pack("<Q", val))
        uc.reg_write(UC_X86_REG_RSP, rsp); uc.reg_write(UC_X86_REG_RBP, rsp)
        try:
            uc.emu_start(self.base + fn_rva, STUB_BASE + 0xFFF0, count=max_insns)
        except UcError as e:
            if not self.stopped: self.stopped = f"{e} at +0x{self.rva(uc.reg_read(UC_X86_REG_RIP)):X}"
        return uc.reg_read(UC_X86_REG_RAX)

    def describe_calls(self, known_assert=None):
        out = []
        for site, tgt in self.calls:
            if tgt in self.stub_names: out.append(f"+0x{site:X}: {self.stub_names[tgt]}")
            elif known_assert and self.rva(tgt) == known_assert: out.append(f"+0x{site:X}: ASSERT")
            else: out.append(f"+0x{site:X}: sub_{tgt:X}")
        return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pe"); ap.add_argument("--fn", required=True, help="hex rva")
    ap.add_argument("--args", nargs="*", default=[], help="integer args (rcx rdx r8 r9 then stack)")
    ap.add_argument("--sweep", nargs=2, type=int, metavar=("LO", "HI"), help="run once per rcx in [LO,HI]")
    ap.add_argument("--struct", help="TYPE:NAME:DEF -- build a 0x20-byte tag_field in scratch and pass its address in rcx")
    ap.add_argument("--assert-fn", default=None, help="hex rva of the assert handler, to label it")
    ap.add_argument("--trace", action="store_true"); ap.add_argument("--max", type=int, default=2_000_000)
    a = ap.parse_args()
    e = Emu(a.pe, trace=a.trace); fn = int(a.fn, 16); afn = int(a.assert_fn, 16) if a.assert_fn else None

    def one(args, label):
        rax = e.call(fn, args, a.max)
        calls = e.describe_calls(afn)
        flag = "  !! " + e.stopped if e.stopped else ""
        asserted = any(c.endswith("ASSERT") for c in calls)
        print(f"{label}: rax = {rax} (0x{rax:X})  [{e.insns} insns, {len(calls)} call(s)]{'  ASSERTED' if asserted else ''}{flag}")
        if a.trace or e.stopped: [print("    ", c) for c in calls[:12]]
        return rax

    if a.sweep:
        for v in range(a.sweep[0], a.sweep[1] + 1): one([v], f"rcx={v:2d}")
    elif a.struct:
        t, n, d = (int(x, 0) for x in a.struct.split(":"))
        p = e.alloc(struct.pack("<IIQQQ", t, 0, n, d, 0) + struct.pack("<IIQQQ", 62, 0, 0, 0, 0))
        one([p], f"field{{type={t},def={d}}}")
    else:
        one([int(x, 0) for x in a.args], "call")


if __name__ == "__main__":
    main()
