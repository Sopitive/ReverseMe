"""caves: free executable byte ranges inside .text that a continuation chunk or a hook body may take."""
import bisect

PAD = {0xCC}
NOPS = [b"\x90", b"\x66\x90", b"\x0f\x1f\x00", b"\x0f\x1f\x40\x00", b"\x0f\x1f\x44\x00\x00", b"\x66\x0f\x1f\x44\x00\x00",
        b"\x0f\x1f\x80\x00\x00\x00\x00", b"\x0f\x1f\x84\x00\x00\x00\x00\x00", b"\x66\x0f\x1f\x84\x00\x00\x00\x00\x00"]


def is_padding(b):
    """True if the bytes are only int3 / nop padding (multi-byte nops included)."""
    if not b:
        return True
    if all(c == 0xCC for c in b):
        return True
    i, n = 0, len(b)
    while i < n:
        if b[i] == 0xCC:
            i += 1
            continue
        for nop in sorted(NOPS, key=len, reverse=True):
            if b.startswith(nop, i):
                i += len(nop)
                break
        else:
            return False
    return True


class Pool:
    """Free ranges, sorted by rva. take() carves from a range; give() adds one (merging neighbours)."""
    def __init__(self, min_cave):
        self.min = min_cave
        self.r = []                       # [[start, end), ...]

    def give(self, start, end):
        if end - start <= 0:
            return
        i = bisect.bisect_left(self.r, [start, end])
        self.r.insert(i, [start, end])
        j = max(0, i - 1)
        while j < len(self.r) - 1:       # merge touching ranges
            if self.r[j][1] >= self.r[j + 1][0]:
                self.r[j][1] = max(self.r[j][1], self.r[j + 1][1])
                del self.r[j + 1]
            else:
                j += 1

    def usable(self):
        return sorted(((e - s, s) for s, e in self.r if e - s >= self.min), reverse=True)

    def take(self, start, size):
        for k, (s, e) in enumerate(self.r):
            if s <= start and start + size <= e:
                left = [[s, start], [start + size, e]]
                self.r[k:k + 1] = [x for x in left if x[1] > x[0]]
                return True
        return False

    def total(self):
        return sum(e - s for s, e in self.r)


def gap_caves(pe, funcs, text_sec, min_cave):
    """Pure padding between functions of .text (end of one function to the start of the next)."""
    out = []
    fs = sorted(funcs)
    for k in range(len(fs) - 1):
        a, b = fs[k][0] + fs[k][1], fs[k + 1][0]
        if b - a >= min_cave and text_sec.rva <= a and b <= text_sec.rva + text_sec.rawsize:
            if is_padding(pe.read(a, b - a)):
                out.append((a, b))
    return out
