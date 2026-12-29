"""Ground-truth scorecard: every engine scored on the same absolute yardsticks (docs/DECOMP_SCORECARD.md).

    python3 -I tools/truthbench/bench.py --corpus NAME --truth truth.json[,truth2.json] --engine dc=<dir>[,<dir2>]
        --engine ida=... --engine ghidra=... [--eq dc=rows.jsonl[,..]] [--native dc=file] [--json out.json]
        [--worklists DIR] [--worst N]
    python3 -I tools/truthbench/bench.py --diff A.json B.json     (two --json outputs: deltas + flipped functions)

<dir> is a units.py engine directory (text/<RVA>.c = the engine's readable text, syms.json). Several
binaries (truthbench /O2 and /O1) are scored together: give one file per binary, comma-separated, in the
same order for every option. Without --truth (reach_tag_test) only the metrics that need no source run.
"""
import argparse, collections, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import metrics  # noqa: E402

LOWER = {"gotos", "labels", "casts", "raw_derefs", "vars", "max_depth", "while1", "lines"}
ORDER = ["rendered", "compiles", "equivalent", "eq_of_compiled", "eq_all_compile", "native_start",
         "sig_nparams", "sig_void", "sig_ret_class", "sig_ret_sign", "sig_param_class", "sig_param_width", "sig_param_sign",
         "callee_recall", "callee_precision", "call_args", "icall_args", "vcall_slot", "field_rate", "offset_ok",
         "const_recall", "string_recall", "loops_ok", "switch_ok", "line_ratio",
         "gotos", "labels", "casts", "raw_derefs", "vars", "max_depth", "while1", "lines"]
LABEL = {"rendered": "rendered text at truth entry", "compiles": "compiles", "equivalent": "equivalent (of all)", "eq_of_compiled": "equivalent (of compiled)",
         "eq_all_compile": "equivalent (all engines compile)", "native_start": "own function start at the truth entry",
         "sig_nparams": "param count exact", "sig_void": "void / non-void exact", "sig_ret_class": "return class+width",
         "sig_ret_sign": "return signedness (int)", "sig_param_class": "param class (int/ptr/float)",
         "sig_param_width": "param class+width", "sig_param_sign": "param signedness (int)", "callee_recall": "callee recall",
         "callee_precision": "callee precision", "call_args": "call arg count (direct)", "icall_args": "indirect call arg count", "vcall_slot": "indirect call slot (vtable / fn table)",
         "field_rate": "field accesses (p->f) share", "offset_ok": "accessed offsets are real fields",
         "const_recall": "source constants present", "string_recall": "source strings present",
         "loops_ok": "loop present iff source loop", "switch_ok": "switch present iff source switch",
         "line_ratio": "lines / source lines", "gotos": "gotos / fn", "labels": "labels / fn", "casts": "casts / fn",
         "raw_derefs": "raw *(T*)(p+n) / fn", "vars": "declared variables / fn", "max_depth": "max nesting / fn",
         "while1": "while(1)/for(;;) / fn", "lines": "lines / fn"}
EQ_SOFT = lambda c: c == "eq" or (c or "").startswith("~")  # noqa: E731


def resolver(syms, base):
    def r(name):
        v = syms.get(name)
        if v is not None:
            return v - base if v >= base else v
        m = re.match(r"(?:sub|FUN|j_sub|nullsub|thunk_FUN)_([0-9A-Fa-f]{6,16})$", name)
        if m:
            v = int(m.group(1), 16)
            return v - base if v >= base else v
        return None
    return r


def metrics_eq(m):
    return bool(m.get("equivalent"))


def load_rows(path):
    return {r["rva"]: r for r in (json.loads(l) for l in open(path))} if path and os.path.exists(path) else {}


def collect():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", required=True); ap.add_argument("--truth", default="")
    ap.add_argument("--engine", action="append", default=[]); ap.add_argument("--eq", action="append", default=[])
    ap.add_argument("--native", action="append", default=[]); ap.add_argument("--base", type=lambda x: int(x, 0), default=0x140000000)
    ap.add_argument("--json"); ap.add_argument("--worklists"); ap.add_argument("--worst", type=int, default=5)
    a = ap.parse_args()
    split = lambda s: s.split(",") if s else []  # noqa: E731
    eng = {e.split("=", 1)[0]: split(e.split("=", 1)[1]) for e in a.engine}
    eqs = {e.split("=", 1)[0]: split(e.split("=", 1)[1]) for e in a.eq}
    nat = {e.split("=", 1)[0]: split(e.split("=", 1)[1]) for e in a.native}
    names = list(eng)
    truths = [json.load(open(t)) for t in split(a.truth)]
    nbin = len(next(iter(eng.values())))
    per = collections.defaultdict(dict)        # (bin, rva) -> engine -> metrics
    texts = collections.defaultdict(dict)
    for b in range(nbin):
        truth = truths[b] if truths else None
        for e in names:
            d = eng[e][b]
            syms = json.load(open(os.path.join(d, "syms.json"))) if os.path.exists(os.path.join(d, "syms.json")) else {}
            res = resolver({k: int(v) for k, v in syms.items()}, a.base)
            rows = load_rows(eqs.get(e, [None] * nbin)[b] if e in eqs else None)
            natset = None
            if e in nat:
                natset = {int(l.split()[0], 16) for l in open(nat[e][b]) if l.split() and l.split()[0].startswith("0x")}
            rvas = [int(k, 16) for k in truth] if truth else sorted(int(f[:8], 16) for f in os.listdir(os.path.join(d, "text")))
            for rva in rvas:
                p = os.path.join(d, "text", "%08X.c" % rva)
                m = {}
                if os.path.exists(p):
                    txt = open(p, errors="replace").read()
                    texts[(b, rva)][e] = txt
                    if truth:
                        m = metrics.score_function(txt, truth["%X" % rva], res)
                    else:
                        m = metrics.readability(txt, None)
                if truth:
                    m["rendered"] = e in texts[(b, rva)]
                if rows:
                    r = rows.get(rva)
                    m["eq_cls"] = r["cls"] if r else "nounit"
                    m["eq_detail"] = (r.get("detail") or "") if r else ""
                    m["compiles"] = bool(r) and r["cls"] not in ("nocompile", "nounit")
                    m["equivalent"] = bool(r) and EQ_SOFT(r["cls"])
                    if m["compiles"] and r["cls"] not in ("uncheckable", "noload"):
                        m["eq_of_compiled"] = m["equivalent"]
                if natset is not None:
                    m["native_start"] = (a.base + rva) in natset or rva in natset
                per[(b, rva)][e] = m
    # equivalence on the functions every engine compiles (and that are checkable for all)
    for k, em in per.items():
        if all(e in em and em[e].get("compiles") and em[e].get("eq_cls") not in ("uncheckable", "noload") for e in eqs) and eqs:
            for e in eqs:
                em[e]["eq_all_compile"] = em[e]["equivalent"]
    return a, names, per, texts, truths


def aggregate(names, per):
    agg = {}
    for mk in ORDER:
        row = {}
        for e in names:
            vals = [em[e][mk] for em in per.values() if e in em and mk in em[e] and em[e][mk] is not None]
            if mk in LOWER:   # counts: over the functions every engine has text for
                vals = [em[e][mk] for em in per.values() if all(x in em and mk in em[x] for x in names)]
            if vals:
                row[e] = (sum(float(v) for v in vals) / len(vals), len(vals))
        if row:
            agg[mk] = row
    return agg


def fmt(mk, v):
    if v is None:
        return "-"
    x, n = v
    if mk in LOWER or mk == "line_ratio":
        return "%.2f" % x
    return "%.1f%% (%d)" % (100 * x, n)


def table(names, agg):
    w = max(len(LABEL[m]) for m in agg) + 2
    lines = ["%-*s" % (w, "metric") + "".join("| %-20s" % e for e in names)]
    for mk in ORDER:
        if mk in agg:
            better = None
            vals = {e: agg[mk][e][0] for e in names if e in agg[mk]}
            if len(vals) == len(names) and mk != "line_ratio":
                better = (min if mk in LOWER else max)(vals, key=vals.get)
            lines.append("%-*s" % (w, LABEL[mk]) + "".join(
                "| %-20s" % ((fmt(mk, agg[mk].get(e)) + (" *" if e == better and list(vals.values()).count(vals[e]) == 1 else "")))
                for e in names))
    return "\n".join(lines)


WL_METRICS = ["equivalent", "compiles", "sig_nparams", "sig_void", "sig_ret_class", "sig_param_width", "callee_recall",
              "callee_precision", "call_args", "icall_args", "vcall_slot", "const_recall", "string_recall", "loops_ok", "switch_ok",
              "field_rate", "offset_ok", "gotos", "while1", "casts"]


def better(mk, x, y):
    """+1 when x is clearly better than y, -1 when worse, 0 otherwise."""
    if x is None or y is None:
        return 0
    if mk in LOWER:
        d = y - x
        return 1 if d >= 2 else -1 if d <= -2 else 0
    x, y = float(x), float(y)
    return 1 if x - y >= 0.5 else -1 if y - x >= 0.5 else 0


def reason(mk, m):
    if mk in ("equivalent", "compiles"):
        return m.get("eq_cls", "?") + (" (%s)" % m["eq_detail"] if m.get("eq_detail") else "")
    v = m.get(mk)
    return "%s=%s" % (mk, ("%.2f" % v) if isinstance(v, float) else v)


def side(a, b, width=72, rows=60):
    la, lb = a.rstrip().splitlines()[:rows], b.rstrip().splitlines()[:rows]
    out = []
    for i in range(max(len(la), len(lb))):
        x = la[i] if i < len(la) else ""
        y = lb[i] if i < len(lb) else ""
        out.append("  %-*s | %s" % (width, x[:width], y[:width]))
    return "\n".join(out)


def worklists(d, names, per, texts, truths, us="dc", them="ida"):
    """<us>_wins.txt, <them>_wins.txt, all_fail.txt: one entry per function with every metric it wins or
    loses on and a one-line reason each, then both texts side by side."""
    os.makedirs(d, exist_ok=True)
    files = {"%s_wins.txt" % them: collections.OrderedDict(), "%s_wins.txt" % us: collections.OrderedDict(),
             "all_fail.txt": collections.OrderedDict()}
    counts = collections.Counter()
    for (b, rva), em in sorted(per.items()):
        if us not in em or them not in em:
            continue
        for mk in WL_METRICS:
            c = better(mk, em[us].get(mk), em[them].get(mk))
            if c:
                f = "%s_wins.txt" % (us if c > 0 else them)
                files[f].setdefault((b, rva), []).append("%s: %s %s | %s %s" % (mk, us, reason(mk, em[us]), them, reason(mk, em[them])))
                counts[(f, mk)] += 1
        if "equivalent" in em[us] and "equivalent" in em[them] and all(not em[e].get("equivalent") for e in names if e in em):
            files["all_fail.txt"][(b, rva)] = ["equivalent: " + "; ".join("%s %s" % (e, reason("equivalent", em[e])) for e in names if e in em and "equivalent" in em[e])]
    for f, rows in files.items():
        with open(os.path.join(d, f), "w") as o:
            o.write("# %s: %d functions. Per function: the metrics with a one-line reason each (for equivalence: the class\n"
                    "# and the first differing seed / byte / call), the truth signature, then the FULL text of %s\n"
                    % (f, len(rows), "every engine" if f == "all_fail.txt" else "%s and %s" % (us, them)))
            for (b, rva), why in rows.items():
                nm = truths[b]["%X" % rva]["name"] if truths else "sub_%X" % rva
                o.write("\n== bin%d 0x%X %s\n" % (b, rva, nm) + "".join("   %s\n" % w for w in why))
                if truths:
                    sg = truths[b]["%X" % rva]["sig"]
                    o.write("   truth: %s(%s) -> %s\n" % (nm, ", ".join(p["name"] for p in sg["params"]), sg["ret"]["name"]))
                for e in (names if f == "all_fail.txt" else (us, them)):
                    o.write("--- %s ---\n%s\n" % (e, texts[(b, rva)].get(e, "(no text)").rstrip()))
    return counts, {f: len(r) for f, r in files.items()}


def diff(pa, pb, out=sys.stdout):
    """Per-metric deltas between two --json runs, and the functions whose equivalence / compile verdict flipped."""
    A, B = json.load(open(pa)), json.load(open(pb))
    engines = [e for e in A["engines"] if e in B["engines"]]
    out.write("diff %s -> %s  (%s; %d -> %d functions)\n" % (pa, pb, B["corpus"], A["functions"], B["functions"]))
    out.write("%-40s" % "metric (B - A)" + "".join("| %-26s" % e for e in engines) + "\n")
    for mk in ORDER:
        cells, any_ = [], False
        for e in engines:
            x, y = A["metrics"].get(mk, {}).get(e), B["metrics"].get(mk, {}).get(e)
            if x is None or y is None:
                cells.append("-")
                continue
            d = y["value"] - x["value"]
            any_ |= abs(d) > 1e-9
            u = 1 if mk in LOWER or mk == "line_ratio" else 100
            cells.append("%.2f -> %.2f (%+.2f%s)" % (x["value"] * u, y["value"] * u, d * u, "" if u == 1 else "pp") if abs(d) > 1e-9
                         else "%.2f (=)" % (x["value"] * u))
        if any_:
            out.write("%-40s" % LABEL.get(mk, mk) + "".join("| %-26s" % c for c in cells) + "\n")
    names = dict(A.get("names", {}), **B.get("names", {}))
    for e in engines:
        flips = {"equivalent -> not": [], "not -> equivalent": [], "compiles -> not": [], "not -> compiles": []}
        for k, fb in B.get("per_function", {}).items():
            fa = A.get("per_function", {}).get(k)
            if not fa or e not in fa or e not in fb:
                continue
            for mk, up, down in (("equivalent", "not -> equivalent", "equivalent -> not"), ("compiles", "not -> compiles", "compiles -> not")):
                x, y = fa[e].get(mk), fb[e].get(mk)
                if x is not None and y is not None and bool(x) != bool(y):
                    flips[up if y else down].append("%s %s: %s -> %s" % (k, names.get(k, ""), fa[e].get("eq_cls"), fb[e].get("eq_cls")))
        out.write("\n%s: %s\n" % (e, ", ".join("%s %d" % (k, len(v)) for k, v in flips.items())))
        for k, v in flips.items():
            for line in sorted(v):
                out.write("  %-18s %s\n" % (k, line))


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--diff":
        diff(sys.argv[2], sys.argv[3])
        return
    a, names, per, texts, truths = collect()
    agg = aggregate(names, per)
    print("corpus %s: %d functions, engines %s" % (a.corpus, len(per), ", ".join(names)))
    print(table(names, agg))
    out = {"corpus": a.corpus, "functions": len(per), "engines": names,
           "metrics": {mk: {e: {"value": v[0], "n": v[1]} for e, v in row.items()} for mk, row in agg.items()}}
    print("\nwhy not equivalent (classes; nocompile by first error, C | C++):")
    for e in names:
        cls = collections.Counter(em[e].get("eq_cls") for em in per.values() if e in em and "eq_cls" in em[e]
                                  and not metrics_eq(em[e]))
        print("  %-7s %s" % (e, ", ".join("%s %d" % kv for kv in cls.most_common(10))))
        errs = collections.Counter(re.sub(r"'[^']*'", "X", em[e]["eq_detail"])[:110] for em in per.values()
                                   if e in em and em[e].get("eq_cls") == "nocompile")
        for k, n in errs.most_common(6):
            print("          %4d  %s" % (n, k))
    if a.worklists and "dc" in names and "ida" in names:
        counts, sizes = worklists(a.worklists, names, per, texts, truths)
        print("\nworklists in %s: %s" % (a.worklists, ", ".join("%s %d" % kv for kv in sizes.items())))
        for f in ("ida_wins.txt", "dc_wins.txt"):
            print("  %s by metric: %s" % (f, ", ".join("%s %d" % (mk, n) for (ff, mk), n in counts.most_common() if ff == f)))
        out["worklists"] = {"sizes": sizes, "by_metric": {"%s:%s" % k: n for k, n in counts.items()}}
    if a.worklists and "dc" in names and "binja" in names:
        _, sizes = worklists(os.path.join(a.worklists, "binja"), ["dc", "binja"], per, texts, truths, them="binja")
        out["binja_worklists"] = sizes
    if a.json:
        out["per_function"] = {"%d:%X" % k: v for k, v in per.items()}
        out["names"] = {"%d:%X" % (b, rva): truths[b]["%X" % rva]["name"] for (b, rva) in per} if truths else {}
        json.dump(out, open(a.json, "w"), indent=1)


if __name__ == "__main__":
    main()
