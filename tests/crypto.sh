#!/usr/bin/env bash
# tests/crypto.sh [reverseme] -- `crypto` on reach_tag_test.exe: known tables found AND traced to their users
# (RIP-relative and image-base-relative), certificate matches hidden, scatter (in-code) constants found.
R="${1:-build/reverseme}"; [ -f bins/reach_tag_test.exe ] || { echo "SKIP"; exit 0; }
"$R" crypto reach_tag_test.exe --json 2>/dev/null | python3 -c '
import json, sys
j = json.load(sys.stdin)["findings"]
def users(a, w): return [len(x["functions"]) for x in j if x["algorithm"] == a and x["what"] == w]
checks = {
  "AES Td0 used by code (image-base relative)": any(n > 0 for n in users("AES", "T-table Td0")),
  "AES Te0 used by code": any(n > 0 for n in users("AES", "T-table Te0")),
  "SHA-256 K used by code (rip-relative)": any(n > 0 for n in users("SHA-256", "round constants K")),
  "MD5 constants in code": bool(users("MD5", "round constants in code")),
  "nothing from the Authenticode certificates": not any(x["section"] in ("overlay", "") and not x["in_code"] for x in j),
}
bad = 0
for k, v in checks.items(): print(("ok   " if v else "FAIL ") + k); bad += not v
sys.exit(bad)'
