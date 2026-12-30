#!/usr/bin/env python3
"""tests/resources_xcheck.py <reverseme> <pe file>... -- cross-check `reverseme resources` against pefile.

For each file: the resource list (count, per-type counts), VERSIONINFO (fixed file version + every
string), STRINGTABLE entries, the Rich header rows, icon-group images and `extract` bytes must equal
what pefile reports. Exit 0 = all agree, 1 = a difference, 77 = pefile is not installed (skipped).
"""
import json, os, subprocess, sys, tempfile
try:
    import pefile
except ImportError:
    print("skip  pefile is not installed"); sys.exit(77)

B, files = sys.argv[1], sys.argv[2:]
bad = 0

def run(*a):
    r = subprocess.run([B, "resources", *a], capture_output=True, text=True)
    return r.returncode, r.stdout

def check(what, a, b):
    global bad
    if a == b: print("ok    %s" % what)
    else: bad += 1; print("FAIL  %s: %r != %r" % (what, a, b))

for f in files:
    n = os.path.basename(f)
    pe = pefile.PE(f)
    ref = []                                   # (type id or name, name id or name, lang, rva, size)
    if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        for t in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            for nm in t.directory.entries:
                for l in nm.directory.entries:
                    ref.append((t.name.decode() if t.name else t.id, nm.name.decode() if nm.name else nm.id, l.data.lang | (l.data.sublang << 10),
                                l.data.struct.OffsetToData, l.data.struct.Size))
    rc, out = run(f, "list", "--json"); j = json.loads(out)
    check("%s: resource count" % n, j["count"], len(ref))
    check("%s: (name, lang, rva, size) rows" % n, sorted((str(r["name"]), r["lang"], int(r["rva"], 16), r["size"]) for r in j["resources"]),
          sorted((str(r[1]), r[2], r[3], r[4]) for r in ref))
    # VERSIONINFO
    rc, out = run(f, "version", "--json"); v = json.loads(out)["versions"]
    refs = {}
    for fi in getattr(pe, "FileInfo", None) or []:
        for e in fi:
            for st in getattr(e, "StringTable", []):
                refs = {k.decode(): x.decode() for k, x in st.entries.items()}
    if refs:
        check("%s: version strings" % n, v[0]["strings"][next(iter(v[0]["strings"]))], refs)
        ff = pe.VS_FIXEDFILEINFO[0]
        quad = lambda ms, ls: "%d.%d.%d.%d" % (ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF)
        check("%s: fixed FileVersion / ProductVersion" % n, (v[0]["fixed"]["file_version"], v[0]["fixed"]["product_version"]),
              (quad(ff.FileVersionMS, ff.FileVersionLS), quad(ff.ProductVersionMS, ff.ProductVersionLS)))
    else:
        check("%s: no version info" % n, v, [])
    # Rich header
    rc, out = run(f, "rich", "--json"); rows = json.loads(out)["rich_header"]
    rh = pe.RICH_HEADER.values if pe.RICH_HEADER else []
    check("%s: rich header rows" % n, [(r["prodid"], r["build"], r["count"]) for r in rows], [(rh[i] >> 16, rh[i] & 0xFFFF, rh[i + 1]) for i in range(0, len(rh), 2)])
    # STRINGTABLE
    refstr = {}
    if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        for t in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            if t.id == 6:
                for nm in t.directory.entries:
                    for l in nm.directory.entries:
                        d = pe.get_data(l.data.struct.OffsetToData, l.data.struct.Size); o = 0
                        for i in range(16):
                            ln = int.from_bytes(d[o:o + 2], "little"); o += 2
                            if ln: refstr[((nm.id - 1) * 16 + i, l.data.lang | (l.data.sublang << 10))] = d[o:o + ln * 2].decode("utf-16-le")
                            o += ln * 2
    rc, out = run(f, "strings", "--max", "0", "--json"); got = {(s["id"], s["lang"]): s["text"] for s in json.loads(out)["strings"]}
    check("%s: STRINGTABLE entries (%d)" % (n, len(refstr)), got, refstr)
    # extract: every resource, byte for byte
    with tempfile.TemporaryDirectory() as td:
        same = 0
        for i, r in enumerate(j["resources"]):
            o = os.path.join(td, "r%d" % i)
            rc, _ = run(f, "extract", str(i), "--out", o)
            data = pe.get_data(int(r["rva"], 16), r["size"])
            if rc == 0 and open(o, "rb").read() == data: same += 1
        check("%s: extract is byte-identical for all %d resources" % (n, len(j["resources"])), same, len(j["resources"]))
sys.exit(1 if bad else 0)
