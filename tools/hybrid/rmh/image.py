"""image: the original module as the placer sees it -- function extents, .pdata, chained pieces, padding."""
import bisect
from .pdata import read_table, Unwind, UNW_CHAIN
from .caves import is_padding


class ImageView:
    def __init__(self, pe, funcs):
        self.pe = pe
        self.funcs = sorted(funcs)
        self.starts = [f[0] for f in self.funcs]
        self.pd = {b: (e, u) for b, e, u in read_table(pe)}
        self.pd_begins = sorted(self.pd)
        self._children = None
        self.text = pe.sec(".text")

    def func(self, rva):
        i = bisect.bisect_left(self.starts, rva)
        if i < len(self.starts) and self.starts[i] == rva:
            return self.funcs[i]
        return None

    def next_start(self, rva):
        i = bisect.bisect_right(self.starts, rva)
        return self.starts[i] if i < len(self.starts) else self.text.rva + self.text.rawsize

    def extent(self, rva):
        """(end of the function, end including trailing pure padding). The end is the larger of the analysis size
        and the .pdata entry; padding is only counted up to the next function start."""
        f = self.func(rva)
        end = rva + (f[1] if f else 0)
        if rva in self.pd:
            end = max(end, self.pd[rva][0])
        nxt = self.next_start(rva)
        end = min(max(end, rva), nxt) if nxt > rva else end
        pad = end
        if end < nxt and is_padding(self.pe.read(end, nxt - end)):
            pad = nxt
        return end, pad

    def pdata_inside(self, lo, hi):
        i = bisect.bisect_right(self.pd_begins, lo)
        out = []
        while i < len(self.pd_begins) and self.pd_begins[i] < hi:
            out.append(self.pd_begins[i])
            i += 1
        return out

    def chain_children(self):
        if self._children is None:
            self._children = {}
            for b, (e, u) in self.pd.items():
                try:
                    uw = Unwind(self.pe, u & ~1)
                except ValueError:
                    continue
                if uw.flags & UNW_CHAIN:
                    self._children.setdefault(uw.chain[0], []).append(b)
        return self._children
