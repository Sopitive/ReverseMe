#!/usr/bin/env python3
"""
classify_calibration.py -- does the Jev question set actually get it right?

WHY THIS EXISTS
  `classify` writes model output into the annotation store. A store that fills
  with confident-but-wrong tags is worse than an empty one, so the question set
  in src/JevClassify.h needs a check that is INDEPENDENT of the model -- not a
  handful of functions someone eyeballed and agreed with.

  reach_tag_test.exe is a TOOL build, so its assert strings carry the real
  source path: ...\\engine\\source\\omaha\\rasterizer\\rasterizer_globals.cpp.
  The source DIRECTORY is a ground-truth label the model is never shown AS a
  label -- it only ever sees the same strings a human reverser would. Agreement
  is therefore a real measurement of the question set, not a tautology.

  It is also not a perfect oracle, and the script says so: a memcpy helper that
  lives under ai\\ is honestly "memory", not "gameplay". That is why the headline
  number is PRECISION ON WHAT WAS ACTUALLY TAGGED -- the claims that would have
  reached the store -- with raw top-1 reported beside it for contrast.

USAGE
  python3 tests/classify_calibration.py [--bin bins/reach_tag_test.exe] [--n 12]
  Needs $TYPESAFE_API_KEY (or api_key= in ./.env or ~/.env). Costs a few cents.

LAST MEASURED  (2026-09-22, jev-1.13.0, question set rm-fnclass-1, n=83)
  raw top-1 agreement ............ 84%
  precision on tags written ..... 100%  (54 domain tags, 0 wrong)
  declined by the gate ........... 35%  (incl. all 12 ai\\ functions, which are
                                         bulk-copy helpers the label calls AI)
"""
import argparse, json, subprocess, sys, collections

# Source directory -> the taxonomy option it should map to. Only directories
# whose mapping is unambiguous are listed; `cache\\`, `scenario\\` and
# `cseries\\` are deliberately absent because a human would argue about them too.
GROUND_TRUTH = {
    "tag_files":  "tag-system",
    "rasterizer": "rendering",
    "sound":      "audio",
    "physics":    "gameplay",
    "ai":         "gameplay",
    "cui":        "ui-hud",
    "networking": "networking",
}

DOMAINS = {"tag-system", "rendering", "networking", "gameplay", "memory", "io-file",
           "string-text", "math", "console-debug", "input", "audio", "scripting",
           "ui-hud", "runtime-crt", "other"}


def classify(rm, module, dll, directory, n, jobs):
    cmd = [rm, "classify", module, "--where", f"string:~\\{directory}\\",
           "--dll", dll, "--max", str(n), "--jobs", str(jobs), "--json"]
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode not in (0, 4) or not p.stdout.strip():
        print(f"  !! {directory}: rm exited {p.returncode}\n{p.stderr[-500:]}", file=sys.stderr)
        return None
    return json.loads(p.stdout)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rm", default="build/reverseme")
    ap.add_argument("--module", default="reach_tag_test.exe")
    ap.add_argument("--bin", default="bins/reach_tag_test.exe")
    ap.add_argument("--n", type=int, default=12, help="functions per directory")
    ap.add_argument("--jobs", type=int, default=8)
    args = ap.parse_args()

    print(f"{'source dir':<12}{'expected':<12}{'n':>4}{'top-1':>8}{'tagged':>8}{'correct':>9}")
    print("-" * 53)
    tot = top1 = ntag = ok = 0
    misses = []
    for d, expect in GROUND_TRUTH.items():
        js = classify(args.rm, args.module, args.bin, d, args.n, args.jobs)
        if js is None:
            continue
        fns = js["functions"]
        if not fns:
            continue
        a = sum(1 for f in fns if f["answers"].get("domain", {}).get("choice") == expect)
        # Only functions where a DOMAIN tag was actually written. A `worker` or
        # `allocates` tag is not a claim about the subsystem and must not be
        # scored against a subsystem label.
        tagged = [f for f in fns if set(f["tags"]) & DOMAINS]
        good = sum(1 for f in tagged if expect in f["tags"])
        print(f"{d:<12}{expect:<12}{len(fns):>4}{100*a/len(fns):>7.0f}%"
              f"{len(tagged):>8}{(100*good/len(tagged) if tagged else 0):>8.0f}%")
        tot += len(fns); top1 += a; ntag += len(tagged); ok += good
        for f in tagged:
            if expect not in f["tags"]:
                misses.append((d, f["rva"], f["tags"], f["answers"]["domain"]["confidence"]))

    if not tot:
        print("no results", file=sys.stderr); return 1
    print("-" * 53)
    print(f"{'TOTAL':<24}{tot:>4}{100*top1/tot:>7.0f}%{ntag:>8}{(100*ok/ntag if ntag else 0):>8.0f}%")
    print(f"\ngate declined {tot-ntag}/{tot} ({100*(tot-ntag)/tot:.0f}%) — no subsystem claim written")
    if misses:
        print("\nWRONG TAGS WRITTEN (these are the ones that matter):")
        for d, rva, tags, conf in misses:
            print(f"  {d:<11} {rva:>10}  tagged {tags}  conf={conf:.2f}")
    else:
        print("\nno wrong subsystem tag was written")
    # A wrong tag in the store is the failure this guards against.
    return 1 if misses else 0


if __name__ == "__main__":
    sys.exit(main())
