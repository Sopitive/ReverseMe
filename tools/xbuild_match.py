#!/usr/bin/env python3
"""
xbuild_match.py -- "I know this function in build A; where is it in build B?"

    python3 tools/xbuild_match.py \
        --src reach_tag_test.exe --src-dll bins/reach_tag_test.exe --rva 0x23B8F0 \
        --dst haloreach.dll --dst-dll "/path/to/haloreach.dll"

WHY
  Annotations are keyed by build hash and RVAs drift, so every finding made on
  the tool build (reach_tag_test.exe, full of assert strings) has to be re-found
  by hand in the shipping build (haloreach.dll, asserts compiled out) before it
  can be hooked. That re-finding is the same tedious string-hunt every time.

HOW
  The source function's digest -- with callee NAMES dropped, since sub_* differs
  per build and carries nothing -- is embedded in ONE Noul question: "is the
  function in the state the same function as this, compiled in another build?"
  `rm classify` then scores every target function in a size band around the
  source, and the pool comes back ranked.

MEASURED AT FULL SCALE  (whole size band of haloreach.dll, 8000 candidates)
    cache-file header validator (distinctive) .. rank 1, gap to #2 0.17, $0.93, 90s
    "megalo-team update" (clone family) ........ rank 1, gap to #2 0.05, $0.52, 87s
  A run costs roughly $0.06 per 1000 candidates; the default band is deliberately
  narrow for that reason.

MEASURED  (25 labeled pairs, tag_test -> haloreach.dll, pool of 325, the
  labeling string removed from both sides)
    other target strings kept ....... rank 1: 11/25   top 10: 22/25
    ALL target strings removed ...... rank 1: 10/25   top 10: 23/25
  Split by kind: the 9 functions that are not part of a template family were
  rank 1 in BOTH regimes -- 9/9 with structure alone. Every miss was one of the
  16 "<event> request: relevance=%5.3f" replication siblings, which are
  near-clones of each other (truth 0.61 vs best 0.63) and still shortlist to
  the top 10. So: expect the exact hit for a distinctive function, and a
  10-function shortlist for a member of a clone family. The score is a
  within-run comparison; read the gap to #2.
"""
import argparse, json, os, re, subprocess, sys, tempfile


def digest(rm, module, dll, rva):
    p = subprocess.run([rm, "digest", module, hex(rva), "--dll", dll, "--json", "--full-lists"],
                       capture_output=True, text=True)
    i = p.stdout.find('{ "module"')
    if i < 0: sys.exit(f"could not digest {module}+{hex(rva)}:\n{p.stderr[-400:]}")
    return json.loads(p.stdout[i:])["functions"][0]


def compact(f):
    """What survives recompilation: strings, sizes, field-access shape, call
    argument patterns. Callee names do not, so they are replaced with `fn`."""
    objs = []
    for o in f.get("objects", [])[:10]:
        kind = f"param{o['param']}" if o.get("param") else ("global" if o.get("global") else "derived")
        fl = []
        for fd in o.get("fields", [])[:16]:
            e = {"off": fd["off"], "size": fd["size"], "r": fd["r"], "w": fd["w"]}
            if fd.get("cmp"): e["cmp"] = fd["cmp"][:4]
            if fd.get("stored"): e["stored"] = fd["stored"][:4]
            if fd.get("passedTo"): e["passed_to_calls"] = len(fd["passedTo"])
            fl.append(e)
        objs.append({"kind": kind, "fields": fl})
    args = [[re.sub(r"sub_[0-9A-Fa-f]+", "fn", a) for a in d.get("args", [])]
            for d in f.get("directCallArgs", [])[:40]]
    return {"size_bytes": f.get("size", 0), "strings": [s[:100] for s in f.get("strings", [])[:40]],
            "n_direct_calls": len(f.get("calls", [])), "n_indirect_calls": len(f.get("indirectCalls", [])),
            "n_blocks": f.get("decode", {}).get("blocks", 0),
            "tracked_objects": objs, "call_argument_patterns": args}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rm", default="build/reverseme")
    ap.add_argument("--src", required=True); ap.add_argument("--src-dll", required=True)
    ap.add_argument("--rva", required=True, help="hex rva of the known function in the source build")
    ap.add_argument("--dst", required=True); ap.add_argument("--dst-dll", required=True)
    ap.add_argument("--band", type=float, nargs=2, default=(0.35, 1.25),
                    help="size band in the target, as multiples of the source size (tool->shipping shrinks)")
    ap.add_argument("--max", type=int, default=8000)
    ap.add_argument("--jobs", type=int, default=16)
    ap.add_argument("--top", type=int, default=10)
    ap.add_argument("--truth", help="hex rva in the target, to score the run")
    a = ap.parse_args()

    src = digest(a.rm, a.src, a.src_dll, int(a.rva, 16))
    lo, hi = int(src["size"] * a.band[0]), int(src["size"] * a.band[1])
    q = {"same_function": {"type": "noul", "instructions": {
        "source_function": compact(src),
        "question": ("`source_function` is a static digest of a function from one build of a game engine "
                     "(possibly a debug/tool build with asserts). The state is a digest of a function from a "
                     "DIFFERENT build of the same engine, where asserts and diagnostic strings may have been "
                     "compiled out, so it may have fewer strings and fewer calls. Names of the form "
                     "sub_<address> carry no information. Is the function in the state the SAME function "
                     "(same source code) as `source_function`? Judge by shared strings, matching struct-field "
                     "access patterns and offsets, and matching call-argument patterns.")},
        "criteria": {"true": "Same function, compiled in a different build.",
                     "false": "A different function, even one in the same subsystem that looks similar."}}}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(q, f); qp = f.name
    argv = [a.rm, "classify", a.dst, "--dll", a.dst_dll, "--where", f"size:>{lo}", "--where", f"size:<{hi}",
            "--max", str(a.max), "--jobs", str(a.jobs), "--questions", qp, "--json"]
    p = subprocess.run(argv, capture_output=True, text=True); os.unlink(qp)
    if not p.stdout.strip(): sys.exit(f"classify produced nothing (exit {p.returncode})\n{p.stderr[-600:]}")
    d = json.loads(p.stdout)
    rows = sorted(((f["answers"]["same_function"]["noul"], f["rva"]) for f in d["functions"]
                   if "same_function" in f.get("answers", {})), reverse=True)
    print(f"{a.src}+{a.rva} ({src['size']} b, {len(src['strings'])} strings) -> {a.dst}: "
          f"{len(rows)} candidates in size band {lo}-{hi}, {d['seconds']}s, "
          f"{d['inputTokens']:,} tokens ~${d['inputTokens']*0.042/1e6:.2f}, {d['failed']} failed")
    for i, (s, rva) in enumerate(rows[:a.top], 1):
        mark = "   <== ground truth" if a.truth and rva.lower() == a.truth.lower() else ""
        print(f"  {i:>2}. {s:.2f}  {a.dst}+{rva}{mark}")
    if len(rows) >= a.max:
        print(f"  WARNING: the size band held more than --max {a.max} functions and was TRUNCATED; the "
              f"counterpart may not have been scored. Narrow --band or raise --max (cost scales linearly).")
    if len(rows) > 1:
        gap = rows[0][0] - rows[1][0]
        print(f"  gap #1->#2: {gap:.2f}" + ("  (clear winner)" if gap >= 0.08 else "  (shortlist, not a verdict — read the top few)"))
    if a.truth:
        r = [i for i, (s, rva) in enumerate(rows, 1) if rva.lower() == a.truth.lower()]
        print(f"  ground truth rank: {r[0] if r else 'NOT IN BAND'} of {len(rows)}")


if __name__ == "__main__":
    main()
