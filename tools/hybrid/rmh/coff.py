"""coff: read a COFF object (x64) -- sections, relocations, symbols. Enough to link by hand."""
import struct

REL = {1: "ADDR64", 2: "ADDR32", 3: "ADDR32NB", 4: "REL32", 5: "REL32_1", 6: "REL32_2", 7: "REL32_3",
       8: "REL32_4", 9: "REL32_5", 10: "SECTION", 11: "SECREL"}
BIAS = {"REL32": 0, "REL32_1": 1, "REL32_2": 2, "REL32_3": 3, "REL32_4": 4, "REL32_5": 5}


class CSec:
    def __init__(self, idx, name, flags, data, size):
        self.idx, self.name, self.flags, self.data, self.size = idx, name, flags, data, size
        self.relocs = []        # (offset, symidx, type name)

    @property
    def is_code(self):
        return bool(self.flags & 0x20)

    @property
    def is_bss(self):
        return bool(self.flags & 0x80)

    @property
    def align(self):
        a = (self.flags >> 20) & 15
        return 1 << (a - 1) if a else 16


class CSym:
    def __init__(self, idx, name, value, sec, typ, cls):
        self.idx, self.name, self.value, self.sec, self.type, self.cls = idx, name, value, sec, typ, cls

    @property
    def undefined(self):
        return self.sec == 0 and self.cls == 2


class Coff:
    def __init__(self, data):
        self.data = data
        mach, nsec, _, symptr, nsym, optsz, _ = struct.unpack_from("<HHIIIHH", data, 0)
        if mach != 0x8664:
            raise ValueError("not an x64 COFF object")
        stroff = symptr + 18 * nsym
        strtab = data[stroff:stroff + struct.unpack_from("<I", data, stroff)[0]] if nsym else b""

        def nm(b):
            if b[:4] == b"\0\0\0\0":
                o = struct.unpack_from("<I", b, 4)[0]
                return strtab[o:strtab.index(b"\0", o)].decode("latin1")
            return b.rstrip(b"\0").decode("latin1")
        self.secs = [None]
        for i in range(nsec):
            o = 20 + optsz + 40 * i
            name = nm(data[o:o + 8])
            size, rawp, relp, _, nrel = struct.unpack_from("<IIIIH", data, o + 16)
            flags = struct.unpack_from("<I", data, o + 36)[0]
            raw = b"" if (flags & 0x80 or not rawp) else bytes(data[rawp:rawp + size])
            s = CSec(i + 1, name, flags, raw, size)
            for r in range(nrel):
                va, si, ty = struct.unpack_from("<IIH", data, relp + 10 * r)
                s.relocs.append((va, si, REL.get(ty, "T%d" % ty)))
            self.secs.append(s)
        self.syms = {}
        i = 0
        while i < nsym:
            o = symptr + 18 * i
            name = nm(data[o:o + 8])
            val, sec, typ, cls, aux = struct.unpack_from("<IhHBB", data, o + 8)
            self.syms[i] = CSym(i, name, val, sec, typ, cls)
            i += 1 + aux
        self.by_name = {s.name: s for s in self.syms.values() if s.cls in (2, 3) and s.sec > 0}

    def section(self, name):
        return [s for s in self.secs[1:] if s.name == name]
