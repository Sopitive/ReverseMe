"""peimg: a small, exact PE32+ model (read, write, patch) -- no dependency, byte-for-byte round trip."""
import struct


class Sec:
    def __init__(self, name, vsize, rva, rawsize, rawptr, chars, hdr):
        self.name, self.vsize, self.rva = name, vsize, rva
        self.rawsize, self.rawptr, self.chars, self.hdr = rawsize, rawptr, chars, hdr

    @property
    def exec(self):
        return bool(self.chars & 0x20000000)

    @property
    def end(self):
        return self.rva + max(self.vsize, self.rawsize)

    def __repr__(self):
        return "Sec(%s rva=%#x vs=%#x raw=%#x@%#x)" % (self.name, self.rva, self.vsize, self.rawsize, self.rawptr)


def align(v, a):
    return (v + a - 1) // a * a


class PE:
    def __init__(self, data):
        self.d = bytearray(data)
        d = self.d
        if d[:2] != b"MZ":
            raise ValueError("not a PE file")
        self.lf = struct.unpack_from("<I", d, 0x3C)[0]
        if d[self.lf:self.lf + 4] != b"PE\0\0":
            raise ValueError("no PE signature")
        self.fh = self.lf + 4
        self.nsec, = struct.unpack_from("<H", d, self.fh + 2)
        self.optsz, = struct.unpack_from("<H", d, self.fh + 16)
        self.oh = self.fh + 20
        if struct.unpack_from("<H", d, self.oh)[0] != 0x20B:
            raise ValueError("only PE32+ (x64) is supported")
        g = lambda o, f: struct.unpack_from(f, d, self.oh + o)[0]
        self.machine, = struct.unpack_from("<H", d, self.fh)
        self.entry = g(16, "<I")
        self.base = g(24, "<Q")
        self.salign, self.falign = g(32, "<I"), g(36, "<I")
        self.dllchars = g(70, "<H")
        self.ndd = g(108, "<I")
        self.ddoff = self.oh + 112
        self.sechdr = self.oh + self.optsz
        self.secs = []
        for i in range(self.nsec):
            o = self.sechdr + 40 * i
            n = bytes(d[o:o + 8]).rstrip(b"\0").decode("latin1")
            vs, va, rs, rp = struct.unpack_from("<IIII", d, o + 8)
            self.secs.append(Sec(n, vs, va, rs, rp, struct.unpack_from("<I", d, o + 36)[0], o))

    # --- header fields
    @property
    def size_of_image(self):
        return struct.unpack_from("<I", self.d, self.oh + 56)[0]

    @property
    def size_of_headers(self):
        return struct.unpack_from("<I", self.d, self.oh + 60)[0]

    @property
    def checksum(self):
        return struct.unpack_from("<I", self.d, self.oh + 64)[0]

    def dd(self, i):
        return struct.unpack_from("<II", self.d, self.ddoff + 8 * i)

    def set_dd(self, i, rva, size):
        struct.pack_into("<II", self.d, self.ddoff + 8 * i, rva, size)

    # --- address translation
    def sec_of_rva(self, rva):
        for s in self.secs:
            if s.rva <= rva < s.rva + max(s.vsize, s.rawsize):
                return s
        return None

    def rva2off(self, rva):
        s = self.sec_of_rva(rva)
        if s is None:
            if rva < self.size_of_headers:
                return rva
            return None
        o = rva - s.rva
        return s.rawptr + o if o < s.rawsize else None

    def off2rva(self, off):
        for s in self.secs:
            if s.rawptr <= off < s.rawptr + s.rawsize:
                return s.rva + off - s.rawptr
        return off if off < self.size_of_headers else None

    def read(self, rva, n):
        o = self.rva2off(rva)
        if o is None:
            raise ValueError("rva %#x not file-backed" % rva)
        return bytes(self.d[o:o + n])

    def write(self, rva, b):
        o = self.rva2off(rva)
        if o is None or self.rva2off(rva + len(b) - 1) is None:
            raise ValueError("rva %#x+%d not file-backed" % (rva, len(b)))
        self.d[o:o + len(b)] = b

    def u32(self, rva):
        return struct.unpack("<I", self.read(rva, 4))[0]

    def sec(self, name):
        for s in self.secs:
            if s.name == name:
                return s
        return None
