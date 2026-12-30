#!/usr/bin/env bash
# tests/yara.sh [reverseme] -- the built-in libyara: pe.imphash / hash / math / strings rules match like the yara CLI
# (when installed), check reports errors, and generated rules (function and strings) compile and match their sample.
R="${1:-build/reverseme}"; S=bins/reach_tag_test.exe; [ -f "$S" ] || { echo "SKIP: $S missing"; exit 0; }
T=build/test-yara; mkdir -p "$T"; fail=0
ok() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
IMP=$("$R" triage "$S" --json 2>/dev/null | python3 -c 'import json,sys;print(json.load(sys.stdin)["imphash"])')
MD5=$(md5sum "$S" | cut -c1-32)
cat > "$T/t.yar" <<Y
import "pe"
import "hash"
import "math"
rule imphash_rule { condition: pe.imphash() == "$IMP" }
rule md5_rule { condition: hash.md5(0, filesize) == "$MD5" }
rule sha1_text { condition: hash.sha1("abc") == "a9993e364706816aba3e25717850c26c9cd0d89d" }
rule sha256_text { condition: hash.sha256("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" }
rule strings_rule : tagged { strings: \$a = "tag_group" ascii \$b = { 48 8B ?? 24 } \$c = /halo[a-z]{3}/ nocase condition: \$a and \$b and #c > 2 }
rule entropy_rule { condition: math.entropy(0, filesize) > 6.0 }
rule never { condition: filesize < 10 }
Y
ours=$("$R" yara scan "$S" "$T/t.yar" --json 2>/dev/null | python3 -c 'import json,sys;print(" ".join(sorted(m["rule"] for m in json.load(sys.stdin)["files"][0]["matches"])))')
ok "built-in libyara matches the expected rules" '[ "$ours" = "entropy_rule imphash_rule md5_rule sha1_text sha256_text strings_rule" ]'
if command -v yara >/dev/null; then
  sys=$(yara "$T/t.yar" "$S" 2>/dev/null | cut -d" " -f1 | sort | tr "\n" " " | sed "s/ $//")
  ok "same rules as the yara CLI" '[ "$ours" = "$sys" ]'
fi
printf 'rule bad { strings: $a = "x" condition: true }\n' > "$T/bad.yar"
ok "check reports an unreferenced string" '"$R" yara check "$T/bad.yar" 2>/dev/null | grep -q "unreferenced"'
ok "function rule is generated and matches" '"$R" yara gen reach_tag_test.exe 0x1414452D0 --out "$T/f.yar" >/dev/null 2>&1'
ok "strings rule is generated and matches" '"$R" yara gen reach_tag_test.exe --strings --out "$T/s.yar" >/dev/null 2>&1'
if command -v yara >/dev/null; then
  ok "yara CLI agrees the generated rules match" '[ "$(yara "$T/f.yar" "$S" | wc -l)" = 1 ] && [ "$(yara "$T/s.yar" "$S" | wc -l)" = 1 ]'
fi
exit $fail
