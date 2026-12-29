#!/usr/bin/env python3
"""sdk refbuild: build a REFERENCE image of a public-source library, with function names and boundaries.

  python3 tools/sdk/refbuild.py zlib --version 1.2.11 --toolset 14.29 --opt O2 --out DIR
  python3 tools/sdk/refbuild.py curl --recipe my_curl.json --version 7.80.0 --src ~/src/curl --toolset clang
Result in DIR: ref.dll (linked reference image), ref.json (meta + every function: rva,size,name,obj,order,origin),
ref.names.tsv (the same as a table). `reverseme sdk names M SDK --ref DIR` consumes it. docs/release/SDK.md has the format.
"""
import argparse, json, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rb_fetch, rb_build, rb_map

def main(argv=None):
    ap = argparse.ArgumentParser(prog="sdk refbuild", description=__doc__.split("\n")[1])
    ap.add_argument("lib"); ap.add_argument("--version", "-v", default=None)
    ap.add_argument("--toolset", default="14.29", choices=["14.16", "14.29", "clang"])
    ap.add_argument("--opt", default="O2"); ap.add_argument("--ltcg", action="store_true")
    ap.add_argument("--out", "-o", default=None); ap.add_argument("--src", default=None)
    ap.add_argument("--recipe", default=None); ap.add_argument("--flags", default="", help="extra compiler flags (quoted)")
    ap.add_argument("--order", default="recipe", help="object link order: recipe (default) | sorted | reverse | shuffle:SEED  (experiments: a target whose objects are linked in another order)")
    ap.add_argument("--subset", default=None, help="P[:SEED] keep only a fraction P of the translation units (experiments: a target that links a library partially)")
    ap.add_argument("--jobs", "-j", type=int, default=3); ap.add_argument("--list", action="store_true")
    a = ap.parse_args(argv)
    rec = rb_fetch.load_recipe(a.lib, a.recipe)
    if a.list:
        for v in sorted(rec["versions"]): print(v)
        return 0
    ver = a.version or list(rec["versions"])[0]
    log = lambda m: print("[refbuild] " + m, file=sys.stderr)
    root = rb_fetch.fetch_source(rec, ver, a.src)
    out = os.path.abspath(a.out or os.path.join(rb_fetch.cache_root(), "refs", "%s-%s-%s-%s%s" % (rec["name"], ver, a.toolset, a.opt, "-ltcg" if a.ltcg else "")))
    os.makedirs(out, exist_ok=True)
    deps = []
    for d in rec.get("deps", []):                  # other libraries whose headers are needed: fetched (cached) but not linked
        drec = rb_fetch.load_recipe(d["lib"]); droot = rb_fetch.fetch_source(drec, d["version"], None); rb_fetch.run_prep(drec, d["version"], droot, log)
        deps.append((droot, drec.get("includes", ["."])))
    rb_fetch.run_prep(rec, ver, root, log, marker=not a.src)
    srcs = rb_build.resolve_sources(rec, root)
    if a.subset:
        import random
        frac, _, seed = a.subset.partition(":"); rnd = random.Random(int(seed or 0)); srcs = [x for x in srcs if rnd.random() < float(frac)]
    if not srcs: raise SystemExit("refbuild: the recipe selects no source files under " + root)
    log("%s %s: %d translation units, toolset %s /%s%s" % (rec["name"], ver, len(srcs), a.toolset, a.opt, " /GL" if a.ltcg else ""))
    extra = a.flags.split() + (["/GL"] if a.ltcg else [])
    t0 = time.time()
    objs, failed = rb_build.compile_all(rec, root, srcs, out, a.toolset, a.opt, extra, a.jobs, log, deps)
    log("compiled %d, failed %d (%.0fs)" % (len(objs), len(failed), time.time() - t0))
    seq = [s for s in srcs if s in objs]
    if a.order == "sorted": seq.sort()
    elif a.order == "reverse": seq.reverse()
    elif a.order.startswith("shuffle:"):
        import random; random.Random(int(a.order[8:] or 0)).shuffle(seq)
    ordered = [os.path.abspath(objs[s]) for s in seq]
    img, mp = rb_map.link(ordered, out, a.toolset, rec.get("link_libs", []), ["/ltcg"] if a.ltcg else [], log)
    tab = rb_map.build_table(img, mp, ordered, log)
    mine = {os.path.basename(o) for o in ordered}
    for r in tab: r["origin"] = "src" if r["obj"] in mine else "lib"
    meta = {"lib": rec["name"], "profile": rec.get("profile", rec["name"]), "version": ver, "toolset": a.toolset, "opt": a.opt, "ltcg": a.ltcg,
            "flags": extra, "order": a.order, "image": "ref.dll", "sources": len(srcs), "failed": failed, "functions": tab}
    json.dump(meta, open(os.path.join(out, "ref.json"), "w"), indent=0)
    with open(os.path.join(out, "ref.names.tsv"), "w") as f:
        f.write("rva\tsize\tname\tobj\torder\torigin\n")
        for r in tab: f.write("0x%X\t%d\t%s\t%s\t%d\t%s\n" % (r["rva"], r["size"], r["name"], r["obj"], r["order"], r["origin"]))
    with open(os.path.join(out, "ref.meta"), "w") as f:
        for k in ("lib", "profile", "version", "toolset", "opt", "ltcg", "order"): f.write("%s=%s\n" % (k, meta[k]))
    log("%d functions (%d from the library's own sources) -> %s" % (len(tab), sum(1 for r in tab if r["origin"] == "src"), out))
    print(out)
    return 0

if __name__ == "__main__":
    sys.exit(main())
