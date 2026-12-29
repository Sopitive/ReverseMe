"""Run every engine's compiled output beside the original in Unicorn (the tools/emit/equiv.py world).

    tools/.uvenv/bin/python -I tools/truthbench/correct.py <engine dir> <pe> --facts facts.json --funcs funcs.txt
        [--truth truth.json | --dcsum <sha16>.dcsum] [--argtypes argtypes.json] [--seeds 16] [--jobs 12] [--out rows.jsonl]

<engine dir> (tools/truthbench/units.py writes it): header.h, units/<RVA>.c, syms.json {name: VA}, lang
("c" or "c,c++": C first, then C++ when C fails). Every engine is run by the same rules:
  * compile: clang with equiv.py's flags (x86_64-pc-windows-msvc -O2 -fms-extensions, -w) and the header
    precompiled, C's pre-clang-16 leniency (int/pointer conversions, implicit declarations are warnings);
    `compiles` = some language accepts the unit
  * world, stubs, comparison: equiv.World and equiv.compare; with --argtypes (truthbench) a parameter that points
    at a struct gets a plausible object graph instead of random arena bytes (arena.py), identical for the
    original and for every engine's code
  * widths: --truth gives the PDB's ABI signatures (parameter and return widths, float, variadic,
    noreturn) for the function and its callees; a difference only above the true return width is soft
    (`~ret-upper-abi`: the ABI leaves those bits undefined). --dcsum uses dc's summaries instead
    (reach_tag_test has no PDB); then `ret-upper` and `call-arg-*-upper` also count as soft for every
    engine, so no engine is scored on a width only dc's summary asserts.
Row: {rva, cls, lang, seeds, classes, detail}; cls `eq` or `~...` = equivalent. A function that is `uncheckable` in
the typed world (every seed faults on both sides or loops) is run again in the old random arena: its row then
has world = "random".
"""
import argparse, collections, json, os, random, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "emit"))
import equiv  # noqa: E402
from equiv import World, Coff, compare, unit_name, CFLAGS  # noqa: E402


def truth_sums(truth):
    out = {}
    for k, v in truth.items():
        s = v["sig"]
        out[int(k, 16)] = {"known": True, "retFloat": s["ret"]["kind"] == "float", "noReturn": s["noreturn"],
                           "variadic": s["variadic"], "retSize": s["ret"]["size"] if s["ret"]["kind"] != "void" else 0,
                           "clobbers": 0,
                           "params": [{"float": p["kind"] == "float", "size": p["size"] or 8, "unread": False}
                                      for p in s["params"]]}
    return out


_W = {}


def worker_init(a):
    from machfacts import read_funcs
    facts = json.load(open(a.facts))
    if a.truth:
        sums, lenient = truth_sums(json.load(open(a.truth))), False
    elif a.dcsum:
        from argaudit import read_dcsum
        sums, lenient = read_dcsum(a.dcsum), True
    else:
        sums, lenient = {}, True
    w = World(a.pe, facts, sums, read_funcs(a.funcs))
    if a.argtypes and not a.no_arena:   # typed objects behind struct-pointer parameters (arena.py), same for both sides
        import arena
        w.planner = arena.make_planner(json.load(open(a.argtypes)))
        _W["planner"] = w.planner
    import pefile
    w.imp_names = {}
    for e in getattr(pefile.PE(a.pe, fast_load=False), "DIRECTORY_ENTRY_IMPORT", []):
        for imp in e.imports:
            if imp.name:
                nm = imp.name.decode()
                w.imp_names.setdefault(equiv.key(nm), set()).update({nm, nm.lstrip("_")})
    w.imp_facts, w.imp_rva = {}, {}
    for r, k in w.thunk.items():
        w.imp_rva[k[1]] = r
        if "%X" % r in facts:
            w.imp_facts[k[1]] = facts["%X" % r]
    langs = open(os.path.join(a.engine, "lang")).read().split(",") if os.path.exists(os.path.join(a.engine, "lang")) else ["c"]
    sym = {k: int(v) for k, v in json.load(open(os.path.join(a.engine, "syms.json"))).items()}
    # an import called by its plain name (`free(p)`, no declaration of the IAT cell): the import's stub,
    # as `call [__imp_free]` would reach it (same rule for every engine)
    for stub, k in w.stub_key.items():
        if k[0] == "imp":
            for nm in w.imp_names.get(k[1], ()):
                sym.setdefault(nm, stub)
    _W.update(world=w, sums=sums, lenient=lenient, a=a, langs=[l.strip() for l in langs],
              sym=sym,
              names=json.load(open(os.path.join(a.engine, "names.json"))) if os.path.exists(os.path.join(a.engine, "names.json")) else {})


# C as compilers accepted it before clang 16 made these errors, for every engine alike
LENIENT = ["-Wno-error=int-conversion", "-Wno-error=incompatible-pointer-types", "-Wno-error=implicit-function-declaration",
           "-Wno-error=implicit-int", "-Wno-error=return-type", "-Wno-error=incompatible-function-pointer-types"]
EXTRA = {"c": [], "c++": []}   # <engine>/cflags_<lang>: extra clang flags (the shim's include paths), one per line


def flags(lang):
    if lang == "c":
        return ["-x", "c"] + CFLAGS + LENIENT + EXTRA["c"]
    return ["-x", "c++"] + [f if f != "-std=gnu17" else "-std=gnu++17" for f in CFLAGS] + ["-fms-compatibility"] + EXTRA["c++"]


def build_pch(a, lang, keep):
    pch = os.path.join(keep, "header.%s.pch" % lang)
    hdr = os.path.join(a.engine, "header.h")
    p = subprocess.run([a.clang] + flags(lang)[:1] + [flags(lang)[1] + "-header"] + flags(lang)[2:] + [hdr, "-o", pch],
                       capture_output=True, text=True)
    return pch if p.returncode == 0 else None, p.stderr


def check_one(rva):
    w, a = _W["world"], _W["a"]
    unit = os.path.join(a.engine, "units", "%08X.c" % rva)
    if not os.path.exists(unit):
        return dict(rva=rva, cls="nounit")
    errs, obj, lang = [], None, None
    for lg in _W["langs"]:
        pch = _W["pch"].get(lg)
        if not pch:
            errs.append("%s: header does not compile" % lg)
            continue
        o = os.path.join(_W["keep"], "%08X.%s.o" % (rva, lg))
        p = subprocess.run([a.clang, "-c"] + flags(lg) + ["-include-pch", pch, unit, "-o", o], capture_output=True, text=True)
        if p.returncode == 0:
            obj, lang = o, lg
            break
        first = [l for l in p.stderr.splitlines() if "error:" in l]
        errs.append("%s: %s" % (lg, first[0].split("error:", 1)[1].strip()[:200] if first else "error"))
    if obj is None:
        return dict(rva=rva, cls="nocompile", detail=" | ".join(errs))
    if a.compile_only:
        return dict(rva=rva, cls="compiled", lang=lang)
    name = _W["names"].get("%X" % rva) or unit_name(unit)
    try:
        defined, unres = w.load(Coff(obj), name, w.base + rva, _W["sym"])
    except (ValueError, MemoryError) as e:
        return dict(rva=rva, cls="noload", lang=lang, detail=str(e))
    if name not in defined:
        return dict(rva=rva, cls="noload", lang=lang, detail="no symbol " + str(name))
    s = _W["sums"].get(rva)
    row = run_seeds(w, a, rva, defined[name], s, unres)
    if row["cls"] == "uncheckable" and w.planner:   # the typed world faults / loops on every seed: try the random arena
        w.planner = None
        try:
            row = run_seeds(w, a, rva, defined[name], s, unres)
        finally:
            w.planner = _W["planner"]
        row["world"] = "random"
    return dict(row, lang=lang)


def run_seeds(w, a, rva, entry, s, unres):
    classes, compared, tried, skips, first, seed = collections.Counter(), 0, 0, collections.Counter(), None, 0
    while compared < a.seeds and tried < 4 * a.seeds:
        A = w.run(rva, w.base + rva, "orig", seed)
        B = w.run(rva, entry, "rebuilt", seed)
        seed += 1
        tried += 1
        w.detail = ""
        c = compare(A, B, s, w)
        if c is None:
            skips["timeout" if A.get("timeout") or B.get("timeout") else "fault-both" if "fault" in B else "fault-orig"] += 1
            continue
        if c == "ret-upper" and (_W["lenient"] or (s and s["retSize"] < 8)):
            c = "~ret-upper-abi"
        if c.startswith("call-arg-") and c.endswith("-upper") and _W["lenient"]:
            c = "~" + c
        compared += 1
        classes[c] += 1
        if c and not c.startswith("~") and first is None:
            first = "seed %d: %s %s | rax %X/%X xmm0 %X/%X calls %d/%d args %s" % (seed - 1, c, w.detail, A["rax"], B["rax"],
                                                                         A["xmm0"] & (2**64 - 1), B["xmm0"] & (2**64 - 1),
                                                                         len(A["calls"]), len(B["calls"]), " ".join("%X" % x for x in A["args"]))
    hard = [c for c in classes if c and not c.startswith("~")]
    soft = [c for c in classes if c.startswith("~")]
    cls = "uncheckable" if not compared else (max(hard, key=lambda c: classes[c]) if hard else (soft[0] if soft else "eq"))
    return dict(rva=rva, cls=cls, seeds=compared, classes=dict(classes), skips=dict(skips),
                unresolved=sorted(unres), detail=first)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("engine"); ap.add_argument("pe")
    ap.add_argument("--facts", required=True); ap.add_argument("--funcs", required=True)
    ap.add_argument("--truth"); ap.add_argument("--dcsum")
    ap.add_argument("--argtypes", help="truth.py --argtypes output: build typed objects behind struct-pointer parameters (arena.py)")
    ap.add_argument("--reuse", help="rows.jsonl of an earlier run: functions whose class there is not `uncheckable` are copied, the rest rerun")
    ap.add_argument("--twice", action="store_true",
                    help="determinism check: run every function twice (fresh worker pools) and exit 3 if any row differs")
    ap.add_argument("--no-arena", action="store_true", help="ignore --argtypes (the old random-arena world)")
    ap.add_argument("--list"); ap.add_argument("--seeds", type=int, default=16); ap.add_argument("--jobs", type=int, default=12)
    ap.add_argument("--clang", default="clang"); ap.add_argument("--out")
    ap.add_argument("--compile-only", action="store_true", help="only compile (shim development)")
    a = ap.parse_args()
    keep = os.path.join(a.engine, ".build")
    os.makedirs(keep, exist_ok=True)
    for lg in EXTRA:
        cf = os.path.join(a.engine, "cflags_" + lg)
        if os.path.exists(cf):
            EXTRA[lg].extend(os.path.expanduser(l.strip()) for l in open(cf) if l.strip())
    langs = open(os.path.join(a.engine, "lang")).read().split(",") if os.path.exists(os.path.join(a.engine, "lang")) else ["c"]
    pch = {}
    for lg in (l.strip() for l in langs):
        p, err = build_pch(a, lg, keep)
        pch[lg] = p
        if not p:
            sys.stderr.write("correct: %s header does not compile as %s:\n%s\n" % (a.engine, lg, err[:2000]))
    _W["pch"], _W["keep"] = pch, keep
    if a.list:
        rvas = [int(l.split()[0], 16) for l in open(a.list) if l.split() and not l.startswith("#")]
    else:
        rvas = sorted(int(f[:8], 16) for f in os.listdir(os.path.join(a.engine, "units")) if f.endswith(".c"))
    import multiprocessing as mp

    def init():
        worker_init(a)
    kept = {}
    if a.reuse:
        kept = {r["rva"]: r for r in map(json.loads, open(a.reuse)) if r["cls"] != "uncheckable"}
        rvas = [r for r in rvas if r not in kept]

    def run_all():
        if a.jobs <= 1:
            init()
            return [check_one(r) for r in rvas]
        with mp.get_context("fork").Pool(a.jobs, init) as pool:
            return list(pool.imap(check_one, rvas, chunksize=4))
    rows = run_all()
    if kept:
        rows = sorted(rows + list(kept.values()), key=lambda r: r["rva"])
    if a.twice:
        again = run_all()
        bad = [r["rva"] for r, q in zip(rows, again) if json.dumps(r, sort_keys=True) != json.dumps(q, sort_keys=True)]
        print("determinism: %d functions run twice, %d differ%s" % (len(rows), len(bad), " " + " ".join("0x%X" % x for x in bad[:8]) if bad else ""))
        if bad:
            sys.exit(3)
    cnt = collections.Counter(r["cls"] for r in rows)
    eq = sum(k for c, k in cnt.items() if c == "eq" or c.startswith("~"))
    comp = len(rows) - cnt["nocompile"] - cnt["nounit"]
    print("%s: %d functions, compile %d (%.1f%%), equivalent %d (%.1f%% of all, %.1f%% of compiled)" % (
        a.engine, len(rows), comp, 100.0 * comp / max(1, len(rows)), eq, 100.0 * eq / max(1, len(rows)), 100.0 * eq / max(1, comp)))
    for c, k in cnt.most_common():
        print("  %-24s %5d  %s" % (c, k, " ".join(["0x%X" % r["rva"] for r in rows if r["cls"] == c][:5])))
    if a.out:
        with open(a.out, "w") as f:
            for r in rows:
                f.write(json.dumps(r) + "\n")


if __name__ == "__main__":
    main()
