#!/usr/bin/env python3
"""Third-party notices for the Rust crates linked into reverseme-gui.

    python3 tools/release/rust_licenses.py <gui dir> <target triple>  > notices.txt

Reads `cargo metadata` for the GUI crate filtered to the target platform, walks the resolved dependency
graph from the GUI package (normal + build dependencies; dev-only crates are not shipped), and prints, per
crate: name, version, its SPDX license expression, and the text of every LICENSE / COPYING / NOTICE file
the crate ships. A crate with no license file gets its expression only (the SPDX text applies).
tools/package.sh appends this to THIRD_PARTY_LICENSES.txt whenever the GUI is packaged.
"""
import json
import os
import subprocess
import sys

gui_dir, triple = sys.argv[1], sys.argv[2]
meta = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", triple],
    cwd=gui_dir))
pkgs = {p["id"]: p for p in meta["packages"]}
nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
root = meta["resolve"]["root"]

shipped, stack = set(), [root]
while stack:
    pid = stack.pop()
    if pid in shipped:
        continue
    shipped.add(pid)
    for d in nodes[pid].get("deps", []):
        kinds = {k.get("kind") for k in d.get("dep_kinds", [])}
        if kinds - {"dev"}:                        # None (normal) or "build"
            stack.append(d["pkg"])
shipped.discard(root)

NAMES = ("license", "licence", "copying", "notice", "unlicense")
out = []
for pid in sorted(shipped, key=lambda i: (pkgs[i]["name"], pkgs[i]["version"])):
    p = pkgs[pid]
    d = os.path.dirname(p["manifest_path"])
    files = sorted(f for f in os.listdir(d) if f.lower().startswith(NAMES) and os.path.isfile(os.path.join(d, f)))
    if p.get("license_file") and os.path.basename(p["license_file"]) not in files:
        files.append(p["license_file"])
    out.append("\n\n" + "-" * 75 + "\n")
    out.append("Rust crate %s %s  (license: %s)\n" % (p["name"], p["version"], p.get("license") or "see files below"))
    out.append("-" * 75 + "\n")
    for f in files:
        path = f if os.path.isabs(f) else os.path.join(d, f)
        try:
            text = open(path, encoding="utf-8", errors="replace").read().strip()
        except OSError:
            continue
        out.append("\n[%s]\n\n%s\n" % (os.path.basename(path), text))
    if not files:
        out.append("\n(no license file in the crate; the SPDX license above applies)\n")

sys.stdout.write("\n\n" + "=" * 75 + "\nRust crates linked into reverseme-gui (%d)\n" % len(shipped) + "=" * 75 + "\n")
sys.stdout.write("".join(out))
