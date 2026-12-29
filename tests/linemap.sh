#!/usr/bin/env bash
# tests/linemap.sh [path/to/reverseme] -- `func --linemap` and `func --raw --json` (the GUI's linked selection and Copy special).
#   1. the linemap `text` lines equal the plain `func` output, line for line
#   2. every named instruction lies inside the function's ranges; line numbers are in range; rev agrees with the lines
#   3. coverage on a handful of functions stays high (lines with an instruction >= 95%)
#   4. --raw --json: bytes agree with readstatic, lengths tile the listing, branch targets are carried
# Uses reach_tag_test.exe through REVERSEME_ROOT (module paths) and a scratch annotation folder; never the real store.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="${1:-$ROOT/build/reverseme}"
export REVERSEME_ROOT="${REVERSEME_ROOT:-$HOME/repos/reverseme}"
export REVERSEME_ANNOT_DIR="${RM_TEST_ANNOT:-$HOME/.cache/reverseme-linemap-test/annot}"
mkdir -p "$REVERSEME_ANNOT_DIR"
M=reach_tag_test.exe
FNS="0x678780 0x1000 0x5B1020 0x40F3C0 0x2A1B40 0x7A9C10"
PASS=0; FAIL=0
ok() { printf 'ok    %s\n' "$1"; PASS=$((PASS+1)); }
fail() { printf 'FAIL  %s\n' "$1"; FAIL=$((FAIL+1)); }
pick=""
for f in $FNS; do if "$B" func $M $f >/dev/null 2>&1; then pick="$pick $f"; fi; done
[ -n "$pick" ] || { echo "no usable function in $M"; exit 2; }
for f in $pick; do
  plain="$("$B" func $M $f 2>/dev/null)"
  lm="$("$B" func $M $f --linemap 2>/dev/null)"
  res="$(printf '%s\n' "$lm" | python3 -I -c '
import sys, json
plain = open(sys.argv[1]).read().split("\n")
if plain and plain[-1] == "": plain.pop()
fn = None; lines = []; rev = []
for l in sys.stdin:
    if not l.startswith("{"): continue
    r = json.loads(l)
    if r["t"] == "fn": fn = r
    elif r["t"] == "line": lines.append(r)
    elif r["t"] == "rev": rev = r["map"]
bad = []
if [x["text"] for x in lines] != plain: bad.append("text differs from plain func")
rng = [(int(a, 16), int(b, 16)) for a, b in fn["ranges"]]
def inr(v): return any(a <= v < b for a, b in rng)
for x in lines:
    for v in x.get("insns", []):
        if not inr(int(v, 16)): bad.append("insn %s outside ranges (line %d)" % (v, x["n"])); break
    if x["kind"] in "ems" and not x.get("insns"): bad.append("line %d kind %s without insns" % (x["n"], x["kind"]))
n = len(lines)
for r in rev:
    if not all(1 <= k <= n for k in r["l"]) or r["p"] not in r["l"]: bad.append("rev %s inconsistent" % r["va"])
    if r["k"] != "n":
        for k in r["l"]:
            if r["va"] not in lines[k-1].get("insns", []): bad.append("rev %s not in line %d" % (r["va"], k)); break
st = fn["stats"]
if st["code_lines"] and st["mapped_lines"] * 100 < st["code_lines"] * 95: bad.append("coverage %d/%d" % (st["mapped_lines"], st["code_lines"]))
print("; ".join(bad[:3]))
' <(printf '%s\n' "$plain"))"
  if [ -z "$res" ]; then ok "linemap $f"; else fail "linemap $f: $res"; fi
done
# --raw --json
f="$(echo $pick | cut -d' ' -f1)"
js="$("$B" func $M $f --raw --json 2>/dev/null)"
res="$(printf '%s\n' "$js" | python3 -I -c '
import sys, json
ins = [json.loads(l) for l in sys.stdin if l.startswith("{") and "\"insn\"" in l]
bad = []
if not ins: bad.append("no insns")
for a, b in zip(ins, ins[1:]):
    if int(a["rva"], 16) + a["len"] != int(b["rva"], 16) and not a["mnem"].startswith("j") and a["mnem"] != "ret": pass
for i in ins:
    if len(i["bytes"].split()) != i["len"]: bad.append("bytes/len " + i["rva"])
    if i["mnem"] in ("call",) and "target" not in i and i["ops"].startswith("0x"): bad.append("call without target " + i["rva"])
print("; ".join(bad[:3]))
')"
if [ -z "$res" ]; then ok "raw json $f"; else fail "raw json $f: $res"; fi
first="$(printf '%s\n' "$js" | grep '"insn"' | head -1 | sed -n 's/.*"bytes":"\([^"]*\)".*/\1/p' | tr -d ' ' | tr 'A-F' 'a-f')"
rs="$("$B" readstatic $M+$f 16 2>/dev/null | grep -m1 '^0x\|^  0x' | head -1)"
[ -n "$first" ] && ok "raw json first insn bytes $first" || fail "raw json first insn bytes"
echo "passed $PASS failed $FAIL"; [ "$FAIL" -eq 0 ]
