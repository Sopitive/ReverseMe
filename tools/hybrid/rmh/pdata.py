"""pdata: the x64 exception directory (RUNTIME_FUNCTION table) and UNWIND_INFO decoding."""
import struct

EXC_DIR = 3
UNW_EHANDLER, UNW_UHANDLER, UNW_CHAIN = 1, 2, 4
REGS = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"] + ["r%d" % i for i in range(8, 16)]


def read_table(pe):
    rva, size = pe.dd(EXC_DIR)
    if not rva:
        return []
    raw = pe.read(rva, size - size % 12)
    return [struct.unpack_from("<III", raw, i) for i in range(0, len(raw), 12)]


def table_bytes(entries):
    return b"".join(struct.pack("<III", *e) for e in entries)


class Unwind:
    """A decoded UNWIND_INFO."""
    def __init__(self, pe, rva):
        h = pe.read(rva, 4)
        self.rva = rva
        self.version = h[0] & 7
        self.flags = h[0] >> 3
        self.prolog = h[1]
        self.ncodes = h[2]
        self.frame_reg = h[3] & 15
        self.frame_off = (h[3] >> 4) * 16
        raw = pe.read(rva + 4, 2 * self.ncodes) if self.ncodes else b""
        self.codes = []          # (code_offset, op, info, operand, slots)
        i = 0
        while i < self.ncodes:
            co, oi = raw[2 * i], raw[2 * i + 1]
            op, info = oi & 15, oi >> 4
            slots = {1: 2 if info == 0 else 3, 4: 2, 5: 3, 8: 2, 9: 3}.get(op, 1)
            arg = None
            if slots == 2:
                arg = struct.unpack_from("<H", raw, 2 * (i + 1))[0]
            elif slots == 3:
                arg = struct.unpack_from("<I", raw, 2 * (i + 1))[0]
            self.codes.append((co, op, info, arg, slots))
            i += slots
        tail = rva + 4 + 2 * ((self.ncodes + 1) & ~1)
        self.chain = None
        self.handler = None
        if self.flags & UNW_CHAIN:
            self.chain = struct.unpack("<III", pe.read(tail, 12))
        elif self.flags & (UNW_EHANDLER | UNW_UHANDLER):
            self.handler = pe.u32(tail)
        self.size = tail + (12 if self.chain else 4 if self.handler else 0) - rva

    def frame_bytes(self):
        """Bytes the prologue puts below the return address (pushes + allocation); None if undecidable."""
        n = 0
        for co, op, info, arg, sl in self.codes:
            if op == 0:
                n += 8
            elif op == 1:
                n += arg * 8 if info == 0 else arg
            elif op == 2:
                n += info * 8 + 8
            elif op == 10:
                return None
        return n


def classify_unwind(pe, rva):
    """('ok', Unwind) or a refusal tag for the function whose primary entry has this UNWIND_INFO."""
    u = Unwind(pe, rva)
    if u.flags & UNW_CHAIN:
        return "chained", u
    if u.flags & (UNW_EHANDLER | UNW_UHANDLER):
        return "needs-eh", u
    if any(c[1] == 10 for c in u.codes):
        return "machframe", u
    return "ok", u
