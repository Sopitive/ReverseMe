"""Add up the per-pass CPU profiles dc writes under REVERSEME_DC_PROF=<dir> (src/dc/Prof.h).

    REVERSEME_DC_PROF=/scratch/prof reverseme decompile-all haloreach.dll --out /scratch/out ...
    python3 -I tools/emit/dcprof.py /scratch/prof [other_dir ...]

Each process leaves prof.<pid>.tsv (pass, cpu seconds exclusive of nested passes, calls). Prints one row per pass,
largest first, with the share of the total; with two directories, the second column set is the other run and the
last column the difference (seconds), for comparing a build before and after a change.
"""
import glob, os, sys


def load(d):
    rows = {}
    for f in glob.glob(os.path.join(d, "prof.*.tsv")):
        for line in open(f):
            k, s, n = line.rstrip("\n").split("\t")
            r = rows.setdefault(k, [0.0, 0])
            r[0] += float(s)
            r[1] += int(n)
    return rows


def main():
    dirs = sys.argv[1:]
    if not dirs:
        print(__doc__)
        return 2
    runs = [load(d) for d in dirs]
    names = sorted({k for r in runs for k in r}, key=lambda k: -runs[0].get(k, [0])[0])
    tot = [sum(v[0] for v in r.values()) for r in runs]
    hdr = "%-26s" % "pass" + "".join("  %9s %5s %10s" % ("cpu s", "%", "calls") for _ in runs)
    print(hdr + ("  %9s" % "diff s" if len(runs) == 2 else ""))
    for k in names:
        line = "%-26s" % k
        for r, t in zip(runs, tot):
            s, n = r.get(k, [0.0, 0])
            line += "  %9.2f %4.1f%% %10d" % (s, 100.0 * s / t if t else 0, n)
        if len(runs) == 2:
            line += "  %+9.2f" % (runs[1].get(k, [0])[0] - runs[0].get(k, [0])[0])
        print(line)
    print("%-26s" % "total" + "".join("  %9.2f %5s %10s" % (t, "", "") for t in tot) + ("  %+9.2f" % (tot[1] - tot[0]) if len(runs) == 2 else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
