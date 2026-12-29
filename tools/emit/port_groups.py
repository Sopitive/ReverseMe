#!/usr/bin/env python3
"""Port source-file groups from one emitted build to another through a builddiff match list.

  port_groups.py <from-dir>/groups.json <builddiff.json> > seeds.tsv
  reverseme emit <module> --out <dir> --seed-groups seeds.tsv

Only groups decided by real evidence on the source side (file / callgraph / address /
port) are carried; buckets and name-prefix guesses are not. Suspect matches are skipped.
Output lines: <rva in the target>\t<group>\t<evidence>.
"""
import json, sys

def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    src = json.load(open(sys.argv[1]))
    diff = json.load(open(sys.argv[2]))
    grp = {}
    for f in src["functions"]:
        how = f["how"].split(" ")[0]
        if how in ("file", "callgraph", "address", "port"):
            grp[int(f["rva"], 16)] = (f["group"], how)
    n = 0
    for m in diff.get("matches", []):
        if m.get("suspect"):
            continue
        a = int(m["a"], 16)
        if a in grp:
            g, how = grp[a]
            print("0x%X\t%s\tport %s %s tier %s" % (int(m["b"], 16), g, how, m["a"], m.get("tier", "?")))
            n += 1
    print("ported %d of %d matches" % (n, len(diff.get("matches", []))), file=sys.stderr)

if __name__ == "__main__":
    main()
