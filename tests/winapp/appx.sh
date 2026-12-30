#!/usr/bin/env bash
# tests/winapp/appx.sh <reverseme-binary> -- the `appx` verb on synthetic fixtures (+ the real install when present).
B="${1:?usage: appx.sh <reverseme>}"; FAIL=0
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCR="${REVERSEME_WINAPP_SCRATCH:-$HOME/.cache/reverseme-winapp}"; mkdir -p "$SCR"; D="$(mktemp -d "$SCR/appx-test.XXXXXX")"
python3 -I "$ROOT/tests/winapp/appx_fixtures.py" "$D" || { echo "FAIL  fixtures"; exit 1; }
ok() { echo "ok    appx: $1"; }; bad() { echo "FAIL  appx: $1"; FAIL=$((FAIL+1)); }
has() { if printf '%s' "$2" | grep -qF -- "$3"; then ok "$1"; else bad "$1 (missing: $3)"; fi; }
hasnot() { if printf '%s' "$2" | grep -qF -- "$3"; then bad "$1 (unexpected: $3)"; else ok "$1"; fi; }
code() { local n="$1" want="$2"; shift 2; "$B" "$@" >/dev/null 2>&1; local rc=$?; [ "$rc" = "$want" ] && ok "$n exit $want" || bad "$n exit $rc, wanted $want"; }
j() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

for f in Contoso.Example.msix stored.appx; do
  out="$("$B" appx "$D/$f")"; has "$f identity" "$out" "Contoso.Example"; has "$f version" "$out" "1.2.3.4"
  has "$f activatable class" "$out" "Contoso.Example.Widget119"; has "$f blockmap" "$out" "2 files, 3 blocks"; has "$f signature magic" "$out" "magic 'PKCX'"
  has "$f oop server" "$out" "Contoso.Example.RemoteThing"; has "$f com class" "$out" "11111111-2222-3333-4444-555555555555"
done
out="$("$B" appx "$D/Contoso.Example.msix" --json)"
[ "$(printf '%s' "$out" | j "len(d['activations'])")" = 122 ] && ok "json: 122 activations (120 in-proc + oop + com)" || bad "json activation count"
[ "$(printf '%s' "$out" | j "d['kind']")" = msix ] && ok "json kind msix" || bad "json kind"
[ "$(printf '%s' "$out" | j "d['display_name']")" = "Contoso Example & Co" ] && ok "entity decoding" || bad "entity decoding"
has "services" "$(printf '%s' "$out" | j "d['services']")" "ContosoSvc (auto, localSystem, exsvc.exe)"
has "protocol" "$(printf '%s' "$out" | j "d['protocols']")" "contoso-example"; has "file type" "$(printf '%s' "$out" | j "d['file_types']")" ".exf"
has "capabilities" "$(printf '%s' "$out" | j "d['capabilities']")" "restricted:runFullTrust"; has "device capability" "$(printf '%s' "$out" | j "d['capabilities']")" "device:microphone"
has "oop kind" "$("$B" appx "$D/Contoso.Example.msix" --activation)" "outOfProcessServer"
out="$("$B" appx "$D/Contoso.Example.msix" --activation --match RemoteThing)"; has "match keeps" "$out" RemoteThing; hasnot "match drops" "$out" Widget1
has "caps only" "$("$B" appx "$D/Contoso.Example.msix" --caps)" "general:internetClient"; hasnot "caps only hides apps" "$("$B" appx "$D/Contoso.Example.msix" --caps)" "applications:"
# package family name (documented publisher-id hash)
out="$("$B" appx "$D/wa/Contoso.Example_1.2.3.4_x64__8wekyb3d8bbwe")"; has "folder + family name" "$out" "Contoso.Example_8wekyb3d8bbwe"
has "folder kind" "$("$B" appx "$D/wa/Contoso.Example_1.2.3.4_x64__8wekyb3d8bbwe" --json | j "d['kind']")" folder
has "utf-16 manifest" "$("$B" appx "$D/wa/Contoso.Utf16_1.2.3.4_x64__8wekyb3d8bbwe")" "Contoso.Utf16"
# directory of packages
out="$("$B" appx "$D/wa")"; has "dir table" "$out" "Contoso.Utf16"; has "dir skipped count" "$out" "1 folder(s) without a readable manifest"
[ "$("$B" appx "$D/wa" --json | j "len(d['packages'])")" = 2 ] && ok "dir json: 2 packages" || bad "dir json"
hasnot "dir --match" "$("$B" appx "$D/wa" --match Utf16)" "Contoso.Example "
# bundle / config / bare xml / xvc
has "bundle" "$("$B" appx "$D/Contoso.Example.msixbundle")" "Contoso.Example_x64.msix type=application arch=x64"
out="$("$B" appx "$D/MicrosoftGame.config")"; has "game config TitleId" "$out" "12345678"; has "game config StoreId" "$out" "9ABCDEFGHIJK"; has "game config executable" "$out" "game.exe"
has "game config kind" "$("$B" appx "$D/MicrosoftGame.config" --json | j "d['kind']")" game-config
has "bare manifest" "$("$B" appx "$D/wa/Contoso.Example_1.2.3.4_x64__8wekyb3d8bbwe/AppxManifest.xml")" "Contoso.Example"
out="$("$B" appx "$D/fake.xvc")"; has "xvc magic" "$out" "msft-xvd"; has "xvc block size" "$out" "65536"; has "xvc content length" "$out" "22"; has "xvc vduid" "$out" "03020100-0504-0706-0809-0A0B0C0D0E0F"
# negative cases
code "truncated zip" 3 appx "$D/truncated.msix"; code "zip without manifest" 3 appx "$D/nomanifest.msix"; code "bad xml" 3 appx "$D/badxml"
code "missing path" 3 appx "$D/does-not-exist"; code "empty folder" 3 appx "$D/empty"; code "garbage file" 3 appx "$D/garbage.bin"
code "no args" 2 appx; code "unknown option" 2 appx "$D/Contoso.Example.msix" --nope
has "error text" "$("$B" appx "$D/badxml" 2>&1)" "malformed XML"

# real install (read-only), skipped when the volume is absent
WA=$(ls -d /run/media/*/*/"Program Files"/WindowsApps 2>/dev/null | head -1)
if [ -n "$WA" ]; then
  for pat in 'Microsoft.GamingServices_*_x64__*' 'Microsoft.XboxIdentityProvider_*_x64__*'; do
    p=$(ls -d "$WA"/$pat 2>/dev/null | head -1); [ -z "$p" ] && { echo "skip  appx: real $pat (not installed)"; continue; }
    out="$("$B" appx "$p" --json)"; n=$(printf '%s' "$out" | j "len(d['activations'])")
    [ "${n:-0}" -gt 0 ] && ok "real $pat: $n activation rows" || bad "real $pat: no activations"
    has "real $pat family" "$(printf '%s' "$out" | j "d['family_name']")" "_8wekyb3d8bbwe"
  done
  n=$("$B" appx "$WA" --json | j "len(d['packages'])"); [ "${n:-0}" -gt 10 ] && ok "real WindowsApps: $n packages" || bad "real WindowsApps listing"
else echo "skip  appx: real install not mounted"; fi
mv "$D" "$SCR/trash-$(basename "$D")" 2>/dev/null
[ "$FAIL" = 0 ] && echo "ok    appx: all checks passed" || echo "FAIL  appx: $FAIL check(s) failed"
exit "$FAIL"
