"""pewrite: change a PE image -- append sections, fix the headers, drop the signature, recompute the checksum."""
import struct
from .peimg import PE, Sec, align

CODE_RX = 0x60000020      # CNT_CODE | MEM_EXECUTE | MEM_READ
DATA_RW = 0xC0000040      # CNT_INITIALIZED_DATA | MEM_READ | MEM_WRITE
DATA_R = 0x40000040


def checksum(buf, csum_off):
    """The PE checksum (imagehlp algorithm): 16-bit word sum with end-around carry, plus the file length."""
    b = bytes(buf)
    if len(b) % 2:
        b += b"\0"
    tot = 0
    n = len(b) // 2
    words = struct.unpack("<%dH" % n, b)
    for i, w in enumerate(words):
        if i * 2 == csum_off or i * 2 == csum_off + 2:
            continue
        tot += w
        tot = (tot & 0xFFFF) + (tot >> 16)
    tot = (tot & 0xFFFF) + (tot >> 16)
    return (tot + len(buf)) & 0xFFFFFFFF


def header_room(pe):
    """Free section-header slots before the first raw data (bytes after the table must be zero)."""
    end = pe.sechdr + 40 * pe.nsec
    first = min(s.rawptr for s in pe.secs if s.rawsize)
    n = 0
    while end + 40 * (n + 1) <= first and not any(pe.d[end + 40 * n:end + 40 * (n + 1)]):
        n += 1
    return n


def strip_signature(pe):
    """Authenticode data lives after the last section: a patched image cannot keep it. Returns True if one was removed."""
    off, size = pe.dd(4)
    if not off:
        return False
    pe.set_dd(4, 0, 0)
    last = max(s.rawptr + s.rawsize for s in pe.secs)
    del pe.d[last:]
    return True


def next_rva(pe):
    """The RVA add_section() would give the NEXT section appended right now."""
    return align(max(s.rva + max(s.vsize, s.rawsize) for s in pe.secs), pe.salign)


def after_rva(pe, rva, size):
    """The RVA a section would get if appended right after a (not yet real) one of `size` bytes placed at
    `rva` -- lets a caller resolve several prospective sections (code, then data, then a table) in a row
    before any of them actually exist, so a linker pass can resolve every placement's final address first."""
    return align(rva + (size + pe.falign - 1) // pe.falign * pe.falign, pe.salign)


def add_section(pe, name, data, chars, vsize=None):
    """Append a section after the last one (file and image). `data` is the raw content."""
    if header_room(pe) < 1:
        raise ValueError("no room in the PE header for another section header")
    vsize = len(data) if vsize is None else vsize
    rva = align(max(s.rva + max(s.vsize, s.rawsize) for s in pe.secs), pe.salign)
    rawsize = align(len(data), pe.falign)
    last = max(s.rawptr + s.rawsize for s in pe.secs)
    rawptr = align(last, pe.falign)
    if len(pe.d) < rawptr:
        pe.d.extend(b"\0" * (rawptr - len(pe.d)))
    del pe.d[rawptr:]
    pe.d.extend(data + b"\0" * (rawsize - len(data)))
    o = pe.sechdr + 40 * pe.nsec
    struct.pack_into("<8sIIIIIIHHI", pe.d, o, name.encode()[:8], vsize, rva, rawsize, rawptr, 0, 0, 0, 0, chars)
    s = Sec(name, vsize, rva, rawsize, rawptr, chars, o)
    pe.secs.append(s)
    pe.nsec += 1
    struct.pack_into("<H", pe.d, pe.fh + 2, pe.nsec)
    struct.pack_into("<I", pe.d, pe.oh + 56, align(rva + vsize, pe.salign))
    k = 4 if chars & 0x20 else 8
    struct.pack_into("<I", pe.d, pe.oh + k, struct.unpack_from("<I", pe.d, pe.oh + k)[0] + rawsize)
    return s


def set_section_data(pe, sec, data):
    """Replace a section's raw content with data of the same length or shorter (zero-filled up to rawsize)."""
    if len(data) > sec.rawsize:
        raise ValueError("section %s: %d bytes > raw size %d" % (sec.name, len(data), sec.rawsize))
    pe.d[sec.rawptr:sec.rawptr + sec.rawsize] = data + b"\0" * (sec.rawsize - len(data))


def set_vsize(pe, sec, vsize):
    sec.vsize = vsize
    struct.pack_into("<I", pe.d, sec.hdr + 8, vsize)
    last = max(pe.secs, key=lambda s: s.rva)
    struct.pack_into("<I", pe.d, pe.oh + 56, align(last.rva + max(last.vsize, last.rawsize), pe.salign))


def finalize(pe):
    struct.pack_into("<I", pe.d, pe.oh + 64, 0)
    struct.pack_into("<I", pe.d, pe.oh + 64, checksum(pe.d, pe.oh + 64))
    return bytes(pe.d)
