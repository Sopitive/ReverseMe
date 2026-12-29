"""Structure-aware arena for the equivalence harness: a plausible object graph behind typed pointer parameters.

    import arena
    world.planner = arena.make_planner(json.load(open("argtypes.json")))

argtypes.json (truth.py --argtypes): {"params": {"<RVA hex>": [descriptor per ABI parameter]},
"structs": {sid: {name, size, union, fields: [{off, name, d}]}}}; a descriptor is {k: int|float|ptr|arr|struct|
func|other, sz, sg, to, n, el, sid}.

The planner is called by equiv.World.run once per (seed, function), the same for the original code and for every
engine's compiled C, so both see the same addresses and bytes. For each parameter that points at a struct
(or at pointers to structs) it returns the memory writes and the register / stack-slot value of the argument:

  * the struct is allocated (zeroed, so the fields not described stay NULL / 0, not random pointers) and
    its scalar fields get seeded small values (counts, tags, flags: 0..8 mostly)
  * a pointer field gets a pointer to a further object of its pointee type, to a string for `char *`, to an
    array for other scalars and for `T **`, to a stub for a function pointer (STUB_FN: calls through it are
    recorded like any other call), NULL at the end of a chain
  * a field of the container's own type (`next`, `child`, ...) starts a chain of at most 2..4 nodes that ends in
    NULL, or (one seed in four) returns to the head (circular lists); fields named prev / previous / back /
    parent / up point at the nearest object of that type already on the path (the node that led here)
  * any other cycle in the type graph (lua_State <-> global_State, the CallInfo ring) is closed by pointing
    back at an object of that type already on the path, else a shared earlier instance; depth and object
    count are bounded
  * arrays get a few elements, char arrays and char buffers a NUL-terminated string of letters and digits
  * a union fills its first member; bitfields get a small value of their base type
Parameters that are not pointers to structs (ints, floats, char *, void *, function pointers) keep the
harness's own seeded argument, so a function without a struct-pointer parameter sees the unchanged world.
"""
import random
import struct

ARENA = 0x20000000000
BASE = ARENA + 0x300000      # planted objects live here (the harness's random pointers reach it too: harmless)
LIMIT = ARENA + 0x3F0000
STUB_FN = 0x17E000000 + 0xE0000
PREV_NAMES = {"prev", "previous", "back", "parent", "up", "owner", "last", "tail"}
ALNUM = "abcdefghijklmnopqrstuvwxyz0123456789_"
MAX_DEPTH = 6
BUDGET = (10 ** 9, 200, 150, 100, 60, 40, 30)   # objects allowed to exist before an allocation at depth d


class Builder:
    def __init__(self, structs, rng):
        self.structs, self.rng = structs, rng
        self.next = BASE
        self.mem = []                  # (addr, bytes)
        self.insts = {}                # sid -> [addr]
        self.nobj = 0
        self.circular = rng.randrange(4) == 3
        self.chain_max = rng.randrange(2, 5)

    # ---- memory
    def alloc(self, size):
        size = (max(size, 8) + 15) & ~15
        a = self.next
        if a + size + 64 > LIMIT:
            return None
        self.next = a + size + 64      # 64 bytes of zero slack: a read past the end stays inside the object
        self.mem.append((a, bytes(size + 64)))
        return a

    def put(self, addr, data):
        self.mem.append((addr, bytes(data)))

    # ---- values
    def small(self, sz, signed=False):
        r = self.rng.randrange(20)
        v = (self.rng.randrange(0, 9) if r < 9 else self.rng.randrange(0, 32) if r < 14 else
             self.rng.randrange(0, 256) if r < 17 else self.rng.choice((0x13, 0x23, 0x44, 0x7FFF, 0xFFFF)) if r < 19 else
             self.rng.getrandbits(8 * min(sz, 4)))
        return v & ((1 << (8 * sz)) - 1)

    def string(self, n):
        k = self.rng.randrange(1, 11) if n is None else max(0, min(n - 1, self.rng.randrange(1, 11)))
        return ("".join(self.rng.choice(ALNUM) for _ in range(k))).encode() + b"\0"

    # ---- fields
    def fill(self, d, addr, path, name=""):
        k = d.get("k")
        if k == "int":
            sz = d.get("sz") or 4
            if sz in (1, 2, 4, 8):
                self.put(addr, self.small(sz).to_bytes(sz, "little"))
        elif k == "float":
            sz = d.get("sz") or 4
            v = self.rng.choice((0.0, 1.0, 2.5, -3.0, self.rng.uniform(-100, 100)))
            self.put(addr, struct.pack("<f" if sz == 4 else "<d", v))
        elif k == "ptr":
            v = self.pointer(d.get("to") or {}, path, name)
            self.put(addr, struct.pack("<Q", v))
        elif k == "arr":
            el = d.get("el") or {}
            n, esz = d.get("n") or 0, el.get("sz") or 1
            if el.get("k") == "int" and esz == 1 and el.get("sg", True) is not None:
                self.put(addr, self.string(n if n > 1 else None)[:max(n, 24)])   # n <= 1: flexible tail
            elif el.get("k") == "ptr":      # a table of pointers (strcache[53][2]): one target, all slots
                v = struct.pack("<Q", self.pointer(el.get("to") or {}, path, name))
                for i in range(min(n, 256)):
                    self.put(addr + i * 8, v)
            else:
                for i in range(min(n, 64 if el.get("k") in ("int", "float", "arr") else 4)):
                    self.fill(el, addr + i * esz, path, name)
        elif k == "struct":
            self.fill_struct(d.get("sid"), addr, path)

    def fill_struct(self, sid, addr, path):
        st = self.structs.get(sid)
        if not st:
            return
        fs = st["fields"]
        if st["union"] and fs:
            fs = fs[:1]
        for f in fs:
            self.fill(f["d"], addr + f["off"], path, f["name"])

    def instance(self, sid, path):
        st = self.structs.get(sid)
        size = st["size"] if st else 64
        selfref = any((f["d"].get("to") or {}).get("sid") == sid for f in st["fields"]) if st else True
        n = 4 if 0 < size <= 32 and not selfref else 1   # small structs: T * is usually an array (TValue *, StkId)
        a = self.alloc(size * n)
        if a is None:
            return 0
        self.nobj += 1
        self.insts.setdefault(sid, []).append(a)
        for i in range(n):
            self.fill_struct(sid, a + i * size, path + [(sid, a)])
        return a

    def pointer(self, to, path, name):
        k = to.get("k")
        if k == "func":
            return STUB_FN
        if k == "struct":
            return self.struct_pointer(to["sid"], path, name)
        if k == "ptr":                     # T **: an array of a few pointers, NULL-terminated
            a = self.alloc(64)
            if a is None:
                return 0
            for i in range(3):
                self.fill(to, a + 8 * i, path, name)
            return a
        if k == "arr":
            a = self.alloc(to.get("sz") or 64)
            if a is not None:
                self.fill(to, a, path, name)
            return a or 0
        sz = to.get("sz") or 0
        a = self.alloc(64)
        if a is None:
            return 0
        if k == "int" and sz == 1:
            self.put(a, self.string(None))
        elif k in ("int", "float") and sz:
            for i in range(8):
                self.fill(to, a + i * sz, path, name)
        return a

    def struct_pointer(self, sid, path, name):
        here = path[-1][0] if path else None
        if name in PREV_NAMES:
            for s, a in reversed(path):
                if s == sid:
                    return a
            return 0
        if sid == here:                    # a list-like edge: a short chain, then NULL (or back to the head)
            run = 0
            for s, a in reversed(path):
                if s != sid:
                    break
                run += 1
            if run < self.chain_max:
                return self.instance(sid, path)
            return path[-run][1] if self.circular else 0
        for s, a in reversed(path):        # a cycle through other types: close it on the object that led here
            if s == sid:
                return a if self.rng.randrange(8) else 0
        if len(path) >= MAX_DEPTH or self.nobj >= BUDGET[len(path)]:
            return (self.insts.get(sid) or [0])[0]
        have = self.insts.get(sid)
        if have and len(have) >= 2 and self.rng.randrange(2):
            return self.rng.choice(have)
        return self.instance(sid, path)


def planted(d):
    """A parameter the planner builds: a pointer to a struct, or to pointers to structs."""
    if d.get("k") != "ptr":
        return False
    to = d.get("to") or {}
    return to.get("k") == "struct" or (to.get("k") == "ptr" and (to.get("to") or {}).get("k") == "struct")


def make_planner(data):
    params, structs = data["params"], data["structs"]

    def plan(seed, rva):
        """(mem writes [(addr, bytes)], {param index: value}) for the function at `rva`, None when nothing is planted."""
        ds = params.get("%X" % rva)
        if not ds or not any(planted(d) for d in ds):
            return None
        rng = random.Random("%d:%X:plan" % (seed, rva))
        b = Builder(structs, rng)
        args = {}
        for j, d in enumerate(ds):
            if planted(d):
                args[j] = 0 if rng.randrange(12) == 0 else b.pointer(d["to"], [], "")
        return b.mem, args
    return plan
