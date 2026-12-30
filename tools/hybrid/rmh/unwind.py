"""unwind: build UNWIND_INFO bytes from clang's .seh_* directives (the prologue the compiler really wrote)."""
import re
import struct
from .pdata import REGS

XMM = re.compile(r"%xmm(\d+)")


def reg_no(tok):
    tok = tok.strip().lstrip("%")
    if tok not in REGS:
        raise ValueError("unwind: unknown register %r" % tok)
    return REGS.index(tok)


def encode_codes(ops):
    """ops: [(code_offset, kind, args)] in program order -> (bytes of UNWIND_CODEs in reverse order, frame_reg, frame_off)."""
    slots, frame_reg, frame_off = [], 0, 0
    for co, kind, a in ops:
        if kind == "pushreg":
            slots.append([(co, 0 | reg_no(a[0]) << 4)])
        elif kind == "stackalloc":
            n = int(a[0], 0)
            if n % 8 or n < 8:
                raise ValueError("unwind: stack allocation %d is not a multiple of 8" % n)
            if n <= 128:
                slots.append([(co, 2 | ((n - 8) // 8) << 4)])
            elif n <= 512 * 1024 - 8:
                slots.append([(co, 1 | 0 << 4), n // 8])
            else:
                slots.append([(co, 1 | 1 << 4), n & 0xFFFF, n >> 16])
        elif kind == "setframe":
            frame_reg, frame_off = reg_no(a[0]), int(a[1], 0)
            if frame_off % 16 or frame_off > 240:
                raise ValueError("unwind: frame offset %d" % frame_off)
            slots.append([(co, 3)])
        elif kind == "savereg":
            off = int(a[1], 0)
            if off % 8:
                raise ValueError("unwind: savereg offset")
            if off // 8 < 65536:
                slots.append([(co, 4 | reg_no(a[0]) << 4), off // 8])
            else:
                slots.append([(co, 5 | reg_no(a[0]) << 4), off & 0xFFFF, off >> 16])
        elif kind == "savexmm":
            x = int(XMM.match(a[0].strip()).group(1))
            off = int(a[1], 0)
            if off % 16:
                raise ValueError("unwind: savexmm offset")
            if off // 16 < 65536:
                slots.append([(co, 8 | x << 4), off // 16])
            else:
                slots.append([(co, 9 | x << 4), off & 0xFFFF, off >> 16])
        else:
            raise ValueError("unwind: unsupported directive " + kind)
    out = b""
    for sl in reversed(slots):
        head = sl[0]
        out += struct.pack("<BB", head[0], head[1])
        for extra in sl[1:]:
            out += struct.pack("<H", extra)
    return out, frame_reg, frame_off


def parse_directive(text):
    m = re.match(r"\.seh_(\w+)\s*(.*)$", text.strip())
    kind, rest = m.group(1), m.group(2)
    return kind, [x.strip() for x in rest.split(",")] if rest else []


def unwind_info(ops, prolog_size):
    codes, fr, fo = encode_codes(ops)
    n = len(codes) // 2
    if n > 255 or prolog_size > 255:
        raise ValueError("unwind: prologue too long for UNWIND_INFO")
    b = struct.pack("<BBBB", 1, prolog_size, n, fr | (fo // 16) << 4) + codes
    if n % 2:
        b += b"\0\0"
    return b


def chain_info(parent_begin, parent_end, parent_unwind):
    """UNWIND_INFO that only chains to the primary entry (the continuation chunks of a split function)."""
    return struct.pack("<BBBB", 1 | 4 << 3, 0, 0, 0) + struct.pack("<III", parent_begin, parent_end, parent_unwind)


def empty_info():
    return struct.pack("<BBBB", 1, 0, 0, 0)
