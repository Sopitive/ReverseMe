"""areas: the two sections hybrid appends. Offsets are fixed while planning; RVAs once every size is known."""


class Area:
    def __init__(self, name):
        self.name, self.size, self.items, self.base = name, 0, [], None

    def alloc(self, n, align=1, tag=""):
        o = (self.size + align - 1) // align * align
        self.items.append((o, n, tag))
        self.size = o + n
        return o

    def rva(self, off):
        if self.base is None:
            raise RuntimeError("area %s has no base yet" % self.name)
        return self.base + off


class Placement:
    """Where a section of an object ends up: ('abs', rva) | ('rmx', off) | ('rmd', off)."""
    def __init__(self, kind, val):
        self.kind, self.val = kind, val

    def resolve(self, areas):
        if self.kind == "abs":
            return self.val
        return areas[self.kind].rva(self.val)

    def __repr__(self):
        return "%s:%#x" % (self.kind, self.val)
