"""classify: can this function be taken over at all? Every refusal carries a reason (docs/HYBRID.md "Limits")."""
import json
from .pdata import classify_unwind

MIN_SPAN = 5


class Facts:
    """Whole-module facts from the project's lift/ tree: manifest.jsonl, the EH/primitive census, xrefs into interiors."""
    def __init__(self):
        self.callee_regs = {}      # callee rva -> regs relied on by some caller
        self.census = {}           # rva -> list of reasons (eh:*, primitive:*)
        self.interior = {}         # rva -> [(dst rva, kind, src rva)]
        self.manifest = {}         # rva -> manifest row

    def load_manifest(self, path, base):
        for ln in open(path):
            r = json.loads(ln)
            rva = int(r["rva"], 16)
            self.manifest[rva] = r
            for call, callee, regs in r.get("callee_sites", []):
                c = int(callee, 16) - base
                self.callee_regs.setdefault(c, set()).update(regs.split(","))

    def load_census(self, path):
        """bytes.json of an `emit --bytes none --bytes-eh all --link` run over the project's functions."""
        j = json.load(open(path))
        for b in j.get("blobs", []):
            why = [w for w in b.get("why", []) if w.startswith(("eh:", "primitive"))]
            eh = b.get("eh", "none")
            if why or eh not in ("none", "gs"):
                self.census[int(b["rva"], 16)] = why + (["eh=" + eh] if eh not in ("none", "gs") else [])


def classify(view, facts, rva):
    """-> list of (tag, detail). Empty = takeable."""
    out = []
    f = view.func(rva)
    if f is None:
        return [("not-a-function", "no function starts at %#x" % rva)]
    end, pad = view.extent(rva)
    if pad - rva < MIN_SPAN:
        out.append(("span-too-small", "%d bytes (a hook needs %d)" % (pad - rva, MIN_SPAN)))
    inside = [b for b in view.pdata_inside(rva, end) if b != rva]
    if inside:
        out.append(("multi-piece", "%d more .pdata entries inside (funclets / cold parts)" % len(inside)))
    if rva in view.chain_children():
        out.append(("chained-pieces", "%d chained .pdata entries elsewhere belong to it" % len(view.chain_children()[rva])))
    if rva in view.pd:
        e, u = view.pd[rva]
        if u & 1:
            out.append(("indirect-unwind", "UnwindData has the indirect bit"))
        else:
            tag, uw = classify_unwind(view.pe, u)
            if tag != "ok":
                out.append((tag, "unwind flags %#x" % uw.flags))
    for why in facts.census.get(rva, []):
        out.append(("needs-eh" if why.startswith(("eh", "eh=")) else "primitive", why))
    regs = facts.callee_regs.get(rva)
    if regs:
        out.append(("custom-convention", "callers rely on %s staying intact" % ",".join(sorted(regs))))
    ints = facts.interior.get(rva)
    if ints:
        d, k, s = ints[0]
        out.append(("interior-entry", "%d reference(s) into the middle, e.g. %s from %#x to +%#x" % (len(ints), k, s or 0, d - rva)))
    return out
