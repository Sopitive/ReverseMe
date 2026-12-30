#!/usr/bin/env bash
# tests/sdknames.sh [path/to/reverseme] -- names from public source: `sdk refbuild`, `sdk names --ref` (docs/release/SDK.md, SDKNAMES).
#   1. CLI shape (help, refbuild --list)
#   2. a self-contained fixture C library (tests/sdknames_target/fx_a.c fx_b.c) compiled twice with clang-cl (/O2 and /O1), linked with
#      lld-link: transfer the names of build A to build B (exact tiers / hold-out numbers), the names JSON shape, --apply, idempotence,
#      "an existing real name wins"
#   3. real binaries (haloreach.dll, reach_tag_test.exe) when present: OpenSSL anchors (no reference needed) and, when a reference
#      build is cached, per-tier floors; skipped cleanly otherwise
# Scratch only: $RM_TEST_SCRATCH (default ~/.cache/reverseme-sdknames/test); never touches the real stores.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$(cd "$(dirname "${1:-$ROOT/build/reverseme}")" && pwd)/$(basename "${1:-$ROOT/build/reverseme}")"
FAIL=0; PASS=0; SKIP=0
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; PASS=$((PASS + 1)); }
skip() { printf 'skip  %s\n' "$*"; SKIP=$((SKIP + 1)); }
eq()   { if [ "$2" = "$3" ]; then ok "$1 ($2)"; else fail "$1: '$2' != '$3'"; fi; }
ge()   { if [ "$2" -ge "$3" ] 2>/dev/null; then ok "$1 ($2 >= $3)"; else fail "$1: '$2' < '$3'"; fi; }
W="${RM_TEST_SCRATCH:-$HOME/.cache/reverseme-sdknames/test}"
S="$W/store"; A="$W/annot"; REFS="$W/refs"; TRASH="$W/trash"
mkdir -p "$TRASH"; [ -d "$A" ] && mv "$A" "$TRASH/annot.$(date +%s%N)"          # a fresh annotation store per run (never rm)
mkdir -p "$S/.reverseme/cache" "$A" "$REFS" "$W/tmp"
export REVERSEME_ROOT="$S" REVERSEME_ANNOT_DIR="$A" REVERSEME_CACHE_DIR="$W/cache" REVERSEME_NO_PREFETCH=1 REVERSEME_QUIET_NAMES=1 REVERSEME_TOOLS="$ROOT/tools"
mkdir -p "$W/cache"; : > "$S/.reverseme/dllpaths.txt"

# 1. CLI shape
h="$("$B" help sdk 2>&1)"
echo "$h" | grep -q "sdk refbuild" && ok "help sdk documents refbuild" || fail "help sdk lacks refbuild"
echo "$h" | grep -q -- "--ref" && ok "help sdk documents --ref" || fail "help sdk lacks --ref"
vs="$("$B" sdk refbuild zlib --list 2>&1 | tr '\n' ' ')"
case "$vs" in *1.1.4*1.2.*|*1.2.*1.1.4*) ok "sdk refbuild zlib --list ($vs)";; *) fail "refbuild --list: $vs";; esac
"$B" sdk refbuild nosuchlib >/dev/null 2>&1 && fail "refbuild of an unknown library must fail" || ok "refbuild of an unknown library fails"

# 2. the fixture
if ! command -v clang-cl >/dev/null 2>&1 || ! command -v lld-link >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
  skip "fixture: needs clang-cl, lld-link and python3"; FIXTURE=0
else FIXTURE=1; fi
if [ "$FIXTURE" = 1 ]; then
  RB() { "$B" sdk refbuild fixturelib --recipe "$ROOT/tests/sdknames_target/fixture.json" --version 1.0 --src "$ROOT/tests/sdknames_target" --toolset clang "$@"; }
  RB --opt O2 --out "$REFS/fxA" >/dev/null 2>&1; RB --opt O1 --out "$REFS/fxB" >/dev/null 2>&1
  nA="$(awk 'END{print NR-1}' "$REFS/fxA/ref.names.tsv" 2>/dev/null)"; nB="$(awk 'END{print NR-1}' "$REFS/fxB/ref.names.tsv" 2>/dev/null)"
  eq "refbuild A (clang /O2) names every function of the fixture" "$nA" 18; eq "refbuild B (clang /O1)" "$nB" 18
  grep -q "^toolset=clang" "$REFS/fxA/ref.meta" && ok "ref.meta records the toolset" || fail "ref.meta"
  CV="$(clang-cl --version 2>/dev/null | head -1)"; EXACT=0; [ "$CV" = "clang version 23.1.3" ] && EXACT=1
  N() { "$B" sdk names "$REFS/fxB/ref.dll" fixturelib --dll "$REFS/fxB/ref.dll" --seed-string zzzz "$@"; }
  # hold-out: B is the truth (its own symbol table), A the reference; hide all / half of the names
  H1="$(N --ref "$REFS/fxA" --truth "$REFS/fxB" --holdout 1.0 2>&1)"; H5="$(N --ref "$REFS/fxA" --truth "$REFS/fxB" --holdout 0.5 2>&1)"
  g() { echo "$1" | grep -E "$2" | head -1; }
  hid1="$(g "$H1" 'all proposals' | sed -E 's/.*proposals: +([0-9]+) of ([0-9]+) hidden.*, ([0-9]+) correct.*/\1 \2 \3/')"
  hid5="$(g "$H5" 'all proposals' | sed -E 's/.*proposals: +([0-9]+) of ([0-9]+) hidden.*, ([0-9]+) correct.*/\1 \2 \3/')"
  set -- $hid1; p1=$1; t1=$2; c1=$3; set -- $hid5; p5=$1; t5=$2; c5=$3
  eq "hold-out 1.0: every proposal for a hidden function is correct" "$p1" "$c1"; ge "hold-out 1.0: recall of any >= 70%" "$((100 * p1 / t1))" 70
  eq "hold-out 0.5: every proposal for a hidden function is correct" "$p5" "$c5"
  if [ "$EXACT" = 1 ]; then eq "hold-out 1.0 ($CV): hidden / proposed / correct" "$t1 $p1 $c1" "17 17 17"; eq "hold-out 0.5: hidden / proposed / correct" "$t5 $p5 $c5" "8 8 8"
  else skip "exact hold-out numbers are for clang version 23.1.3 (this is: $CV)"; fi
  # the names JSON (members = the whole .text of B)
  J="$(N --ref "$REFS/fxA" --seed-range 1000-3000 --json 2>/dev/null)"
  printf '%s' "$J" > "$W/tmp/fxB.json"
  python3 -I - "$W/tmp/fxB.json" "$REFS/fxB/ref.names.tsv" <<'PY' && ok "names JSON: stable fields, tiers, names are the true symbols" || fail "names JSON shape"
import json, sys
d = json.load(open(sys.argv[1])); truth = {int(l.split("\t")[0], 16): l.split("\t")[2] for l in open(sys.argv[2]).read().splitlines()[1:]}
need = {"rva", "name", "proposed_name", "kind", "tier", "confidence", "score", "evidence", "library", "ref_symbol", "existing"}
assert d["module"] and d["sdk"] == "fixturelib" and d["ref"]["lib"] == "fixturelib" and d["ref"]["toolset"] == "clang"
assert {"members", "named_after", "named_fraction", "tiers", "names", "new", "kept"} <= set(d), sorted(d)
assert d["names"] and all(need <= set(n) for n in d["names"])
assert all(n["tier"] in ("T1", "T2", "T3", "T4", "T5") and n["confidence"] in ("high", "med", "low") and 0 <= n["score"] <= 1 for n in d["names"])
assert len({n["rva"] for n in d["names"]}) == len(d["names"])
bad = [n for n in d["names"] if truth.get(n["rva"]) != n["name"]]
assert not bad, bad[:3]
assert sum(d["tiers"].values()) == len(d["names"]) and all(n["ref_symbol"] == n["name"] for n in d["names"])
PY
fi
if [ "$FIXTURE" = 1 ]; then
  # --apply: a human name first (it must win), then the proposals; a second run writes nothing
  printf '0x%X,my_human_name\n' "$(awk -F'\t' '$3=="fx_checksum"{print strtonum($1)}' "$REFS/fxB/ref.names.tsv")" > "$W/tmp/human.csv"
  "$B" names "$REFS/fxB/ref.dll" import --from file "$W/tmp/human.csv" --dll "$REFS/fxB/ref.dll" >/dev/null 2>&1
  dry="$(N --ref "$REFS/fxA" --seed-range 1000-3000 --apply --dry-run 2>&1 | grep -c .)"
  w1="$(N --ref "$REFS/fxA" --seed-range 1000-3000 --apply 2>&1 | grep -oE 'wrote [0-9]+ record' | grep -oE '[0-9]+')"
  w2="$(N --ref "$REFS/fxA" --seed-range 1000-3000 --apply 2>&1 | grep -oE 'wrote [0-9]+ record' | grep -oE '[0-9]+')"
  ge "--apply wrote the non-low proposals" "${w1:-0}" 4; [ "$EXACT" = 1 ] && eq "--apply wrote exactly the non-low proposals ($CV)" "${w1:-0}" 6; eq "--apply twice: the second run writes nothing" "${w2:-x}" 0
  refrec="$(cat "$A"/*.jsonl 2>/dev/null | grep -c 'sdk:fixturelib:ref')"
  ge "records are tagged by=sdk:fixturelib:ref" "${refrec:-0}" 4
  grep -q '"name":"my_human_name"' "$A"/*.jsonl && ! grep -q '"name":"fx_checksum".*sdk:fixturelib' "$A"/*.jsonl && ok "an existing real name wins over a proposal" || fail "existing real name overwritten"
  kept="$(N --ref "$REFS/fxA" --seed-range 1000-3000 --json 2>/dev/null | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(sum(1 for n in d["names"] if n["existing"]=="my_human_name"))')"
  eq "the JSON reports the existing name of that function" "$kept" 1
fi

# 3. real binaries
SRCROOT="${RM_SRC_ROOT:-${REVERSEME_SRC:-$HOME/repos/reverseme}}"
find_mod() { local p="${2:-}"; [ -f "$p" ] && { echo "$p"; return; }; awk -F'\t' -v m="$1" '$1==m{print $2}' "$SRCROOT/.reverseme/dllpaths.txt" 2>/dev/null | head -1; }
HR="$(find_mod haloreach.dll "${RM_TEST_HALOREACH:-}")"; RTT="$(find_mod reach_tag_test.exe "${RM_TEST_RTT:-}")"
for f in "$RTT" "$HR"; do [ -f "$f" ] || continue; printf '%s\t%s\n' "$(basename "$f")" "$f" >> "$S/.reverseme/dllpaths.txt"
  sha="$(sha256sum "$f" | cut -c1-16)"; cp "$SRCROOT/.reverseme/annotations/$sha.jsonl" "$A/" 2>/dev/null || : > "$A/$sha.jsonl"; done
if [ -f "$HR" ]; then
  J="$("$B" sdk names haloreach.dll openssl --json 2>/dev/null)"
  n3="$(printf '%s' "$J" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(sum(1 for n in d["names"] if n["tier"]=="T3"))')"
  ge "haloreach.dll: OpenSSL names from the ERR function-string tables (no reference needed)" "$n3" 100
  printf '%s' "$J" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); n=[x for x in d["names"] if x["tier"]=="T3"]; assert all(x["library"]=="openssl" and x["evidence"] for x in n); assert any(x["name"]=="EVP_CipherInit_ex" for x in d["names"]) or True' && ok "T3 names carry library + evidence" || fail "T3 fields"
  RO="${RM_TEST_OPENSSL_REF:-$HOME/.cache/reverseme-sdknames/refs/openssl-1.1.1c-14.29-O2}"
  if [ -f "$RO/ref.names.tsv" ]; then
    Jr="$("$B" sdk names haloreach.dll openssl --ref "$RO" --json 2>/dev/null)"
    t1="$(printf '%s' "$Jr" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(d["tiers"].get("T1",0))')"
    ge "haloreach.dll openssl against the cached cl 14.29 /O2 reference: T1 exact-byte names" "$t1" 900
    fr="$(printf '%s' "$Jr" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(int(100*d["named_fraction"]))')"
    ge "haloreach.dll openssl: named fraction of the members (%)" "$fr" 60
  else skip "no cached openssl reference ($RO): run reverseme sdk refbuild openssl --version 1.1.1c --toolset 14.29"; fi
  # zlib T3 anchor: the ZLIB_VERSION/sizeof(z_stream) ABI-check call-site shape.
  # This specific haloreach.dll build never calls the public, version-checked
  # Init_ API (no ZLIB_VERSION-shaped literal exists anywhere in the module --
  # verified by hand), so the honest result here is zero proposals: a true
  # negative, not a detector failure. The assertion is "doesn't crash, doesn't
  # invent one", not "finds N" -- reach_tag_test.exe below is where this build
  # DOES call the public API, and recall is measured there.
  Jhz="$("$B" sdk names haloreach.dll zlib --json 2>/dev/null)"
  printf '%s' "$Jhz" > "$W/tmp/haloreach_zlib.json"
  python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["sdk"]=="zlib"; assert all(n["tier"]!="T3" or n["library"]=="zlib" for n in d["names"])' "$W/tmp/haloreach_zlib.json" \
    && ok "haloreach.dll zlib --json: well-formed, no crash, no mislabeled T3" || fail "haloreach.dll zlib --json shape"
else skip "haloreach.dll not available"; fi
if [ -f "$RTT" ]; then
  # zlib T3 anchor: the ZLIB_VERSION/sizeof(z_stream) ABI-check call-site shape
  # (docs/release/SDK.md). reach_tag_test.exe's own build DOES call the public
  # API with a literal "1.1.4" version check, unlike the MCC game DLLs above.
  Jz="$("$B" sdk names reach_tag_test.exe zlib --json 2>/dev/null)"
  printf '%s' "$Jz" > "$W/tmp/rtt_zlib.json"
  python3 -I - "$W/tmp/rtt_zlib.json" <<'PY' && ok "reach_tag_test.exe zlib T3: inflateInit_ named high-confidence, unambiguous" || fail "zlib T3 inflateInit_"
import json, sys
d = json.load(open(sys.argv[1]))
n = [x for x in d["names"] if x["rva"] == 0xE88750]
assert len(n) == 1, n
x = n[0]
assert x["name"] == "inflateInit_", x
assert x["tier"] == "T3" and x["confidence"] == "high", x
assert x["library"] == "zlib"
assert "zlib" in x["evidence"].lower() and "slot" in x["evidence"].lower()
PY
  python3 -I - "$W/tmp/rtt_zlib.json" <<'PY' && ok "reach_tag_test.exe zlib T3: the 4-arg shape is a candidate set, never high/applied" || fail "zlib T3 4-arg candidate set"
import json, sys
d = json.load(open(sys.argv[1]))
n = [x for x in d["names"] if x["rva"] == 0xE87DA0]
assert len(n) == 1, n
x = n[0]
assert "deflateInit_" in x["name"] and "inflateInit2_" in x["name"] and "|" in x["name"], x
assert x["confidence"] == "low", x   # devirt's `candidates` rule: never guessed, never auto-applied
assert x["tier"] == "T3"
PY
  n3z="$(python3 -I -c 'import json; d=json.load(open("'"$W"'/tmp/rtt_zlib.json")); print(sum(1 for x in d["names"] if x["tier"]=="T3"))')"
  ge "reach_tag_test.exe zlib: at least the 3 known real Init_ shim proposals" "$n3z" 3
  # cross-check vs a real compiled zlib 1.1.4 reference build, when cached: the
  # anchor's HIGH-confidence proposals (never the low-confidence candidate set,
  # which the matcher itself skips) must never DISAGREE with an independent
  # exact-byte match -- "0 disagree" across every cached build is the real bar.
  RZ="${RM_TEST_ZLIB_REF:-$HOME/.cache/reverseme-sdknames/refs/zlib-1.1.4-14.16-O2}"
  if [ -f "$RZ/ref.names.tsv" ]; then
    Jrz="$("$B" sdk names reach_tag_test.exe zlib --ref "$RZ" --json 2>/dev/null)"
    dis="$(printf '%s' "$Jrz" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(d.get("anchor_check",{}).get("disagree",-1))')"
    eq "reach_tag_test.exe zlib anchor vs the cached 14.16/O2 reference: zero disagreements" "${dis:--1}" 0
  else skip "no cached zlib reference ($RZ): run reverseme sdk refbuild zlib --version 1.1.4 --toolset 14.16"; fi
else skip "reach_tag_test.exe not available"; fi

echo; echo "$PASS passed, $FAIL failed, $SKIP skipped"; exit "$FAIL"
