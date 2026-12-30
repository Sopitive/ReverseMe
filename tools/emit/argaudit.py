"""Audit dc's callee summaries against machine-level argument liveness (machfacts.py).

    python3 -I tools/emit/argaudit.py <facts.json> <cache>/<sha16>.dcsum [--list N]

For each function with a known dc summary and each register argument slot (rcx rdx r8 r9 / xmm0-3):
  under   dc marks the slot `unread` (callers pass 0) but the machine code reads that register
  short   dc has fewer parameters than the highest register the machine code reads
  extra   dc has a (read) parameter whose register the machine code never reads
The oracle under-reports reads (indirect and import calls read nothing), so `under`/`short` rows are
real disagreements to inspect, `extra` rows may be the oracle's misses.
"""
import collections, json, struct, sys

ARGS = ["rcx", "rdx", "r8", "r9", "xmm0", "xmm1", "xmm2", "xmm3"]


def read_dcsum(path):
    d = open(path, "rb").read()
    magic, fmt, count = d[:8], *struct.unpack_from("<II", d, 8)
    p, out = 64, {}
    for _ in range(count):
        # dcsum record layout (src/dc/SumCache.cpp Put(), kFormat=5/6): rva, flags, retSize, nparams, pad (6: retHva),
        # clobbers, ctorVt, retVt (20 bytes), then nparams * 4-byte params (6 from kFormat 20: + extent u16), then a length-prefixed thunk name.
        rva, fl, rsz, np_, _pad, clob, _ctor_vt, _ret_vt = struct.unpack_from("<IBBBBIII", d, p)
        p += 20
        params = []
        psz = 6 if fmt >= 20 else 4   # kFormat 20: + extent u16 per parameter
        for i in range(np_):
            isf, sz, ty, f = d[p:p + 4]
            params.append({"float": bool(isf & 15), "hva": (isf & 15) - 1 if isf > 1 else 0, "hva_reg": isf >> 4 if isf > 1 else 0, "size": sz, "unread": bool(f & 1), "ptr": bool(f & 2)})
            p += psz
        p += 1 + d[p]   # length-prefixed import-thunk target name (unused here)
        out[rva] = {"known": bool(fl & 1), "retFloat": bool(fl & 2), "noReturn": bool(fl & 4), "variadic": bool(fl & 8),
                    "retPtr": bool(fl & 16), "retSize": rsz, "clobbers": clob, "params": params}
    return out


def main():
    facts = json.load(open(sys.argv[1]))
    sums = read_dcsum(sys.argv[2])
    nlist = int(sys.argv[sys.argv.index("--list") + 1]) if "--list" in sys.argv else 10
    rows = collections.defaultdict(list)
    nunread = 0
    for rva, s in sorted(sums.items()):
        f = facts.get("%X" % rva)
        if not f or not s["known"] or s["variadic"]:
            continue
        live = set(f["livein"])
        ps = s["params"]
        for i, p in enumerate(ps[:4]):
            reg = ARGS[4 + i] if p["float"] else ARGS[i]
            other = ARGS[i] if p["float"] else ARGS[4 + i]
            if p["unread"]:
                nunread += 1
                if reg in live or other in live:
                    rows["under"].append((rva, i, reg if reg in live else other))
            elif reg not in live and other not in live:
                rows["extra"].append((rva, i, reg))
        hi = max([k % 4 + 1 for k, a in enumerate(ARGS) if a in live] or [0])
        if hi > len(ps):
            rows["short"].append((rva, len(ps), hi))
    print("dc summaries: %d known; register params flagged unread: %d" % (sum(1 for s in sums.values() if s["known"]), nunread))
    for k in ("under", "short", "extra"):
        v = rows[k]
        print("%-6s %6d  %s" % (k, len(v), " ".join("0x%X:%s:%s" % r for r in v[:nlist])))


if __name__ == "__main__":
    main()
