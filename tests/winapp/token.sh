#!/usr/bin/env bash
# tests/winapp/token.sh <reverseme>: `token inspect` on synthetic tokens (invented values, throwaway key).
B="${1:-build/reverseme}"; HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
D="${TMPDIR_TOKEN:-$HOME/.cache/reverseme-winapp/token-test}"; mkdir -p "$D"
python3 -I "$HERE/token_fixtures.py" "$D" || { echo "FAIL fixtures"; exit 1; }
FAIL=0; NOW=1800000000
ok() { echo "ok    $1"; }; bad() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
has() { printf '%s' "$2" | grep -qF -- "$3" && ok "$1" || bad "$1 (missing: $3)"; }
lacks() { printf '%s' "$2" | grep -qF -- "$3" && bad "$1 (leaked: $3)" || ok "$1"; }
run() { "$B" token inspect "$@" --now $NOW 2>&1; }
o="$(run "$D/good.jwt")"; has "jwt kind" "$o" "kind: jwt"; has "jwt issuer" "$o" "issuer: https://sts.contoso.example/tenant-0001/"
has "jwt audience" "$o" "audience: https://api.contoso.example"; has "jwt valid" "$o" "valid for 50m"; has "jwt lifetime" "$o" "lifetime: 1h"
has "jwt scopes" "$o" "Files.Read, Mail.Send"; has "jwt kid" "$o" "kid: kid-contoso-1"; has "jwt claim names" "$o" "upn"; has "jwt sub present" "$o" "sub_present: true"
has "jwt signature redacted" "$o" "<redacted, 32 bytes>"; lacks "jwt no sub value" "$o" "subject-contoso-42"; lacks "jwt no upn value" "$o" "alice@"
o="$(run "$D/old.jwt")"; has "expired relative" "$o" "expired 3h0m ago"
sig=""; while read -r s; do
  for f in good.jwt old.jwt jwe.txt xsts.json oauth.json bearer.txt xbl.txt ticket.txt; do
    for fl in "" "--show-claims" "--show-claims --show-ids" "--json --show-claims --show-ids"; do
      out="$(run "$D/$f" $fl)"; printf '%s' "$out" | grep -qF -- "$s" && { bad "LEAK $s in $f [$fl]"; }
    done; done; done < "$D/secrets.txt"
ok "secret sweep done (10 secrets x 8 inputs x 4 modes)"
o="$(run "$D/good.jwt" --show-claims)"; has "show-claims issuer" "$o" "sts.contoso.example"; has "ids masked" "$o" "subj..."; lacks "ids masked 2" "$o" "subject-contoso-42"
lacks "email masked" "$o" "alice@contoso"; has "nonce redacted" "$o" "nonce: <redacted"
o="$(run "$D/good.jwt" --show-ids)"; has "show-ids full" "$o" "subject-contoso-42"; lacks "show-ids still hides nonce" "$o" "nonce-secret-value"
o="$(run "$D/jwe.txt")"; has "jwe kind" "$o" "kind: jwe"; has "jwe enc" "$o" "enc: A256GCM"; has "jwe encrypted" "$o" "encrypted"
o="$(run "$D/xsts.json")"; has "xsts kind" "$o" "xsts-envelope"; has "xsts lifetime" "$o" "lifetime: 1d0h"; has "xsts names" "$o" "gtg"; has "xsts token redacted" "$o" "<redacted token, 73 chars>"
lacks "xsts gtg hidden" "$o" "ContosoGamer"; o="$(run "$D/xsts.json" --show-claims)"; has "xsts claims masked" "$o" "Cont..."; lacks "xsts uhs masked" "$o" "9876543210fakeuhs"; has "xsts sbx" "$o" "RETAIL"
o="$(run "$D/oauth.json")"; has "oauth kind" "$o" "oauth-token-response"; has "oauth access decoded" "$o" "audience: graph"; has "oauth refresh redacted" "$o" "<redacted token, 86 chars>"; has "oauth scopes" "$o" "openid"
o="$(run "$D/bearer.txt")"; has "bearer decoded" "$o" "kind: jwt"; o="$(run "$D/xbl.txt")"; has "xbl3 header" "$o" "xbl3-authorization-header"; has "xbl3 uhs present" "$o" "user_hash: <present>"
o="$(run "$D/ticket.txt")"; has "msa ticket opaque" "$o" "msa-compact-ticket"
o="$(run "$D/saml.xml")"; has "saml root" "$o" "root: Assertion"; has "saml issuer" "$o" "idp.contoso.example"; has "saml attr name" "$o" "emailaddress"; has "saml audience" "$o" "urn:contoso:rp"; lacks "saml value hidden" "$o" "bob@contoso"
o="$(run "$D/multi.txt")"; has "multi token 2 (line 3)" "$o" "(line 3)"
o="$("$B" token inspect - --now $NOW < "$D/good.jwt" 2>&1)"; has "stdin" "$o" "kind: jwt"
o="$(run "$D/good.jwt" --json)"; has "json redacted flag" "$o" '"redacted":true'; printf '%s' "$o" | python3 -I -c 'import json,sys; json.load(sys.stdin)' && ok "json parses" || bad "json parses"
"$B" token inspect "$D/bogus.txt" >/dev/null 2>&1; [ $? -eq 3 ] && ok "bogus exit 3" || bad "bogus exit 3"
"$B" token inspect "$D/empty.txt" >/dev/null 2>&1; [ $? -eq 3 ] && ok "empty exit 3" || bad "empty exit 3"
"$B" token inspect "$D/missing-file" >/dev/null 2>&1; [ $? -eq 3 ] && ok "missing file exit 3" || bad "missing file exit 3"
"$B" token inspect >/dev/null 2>&1; [ $? -eq 2 ] && ok "no file -> usage 2" || bad "no file -> usage 2"
"$B" token foo x >/dev/null 2>&1; [ $? -eq 2 ] && ok "bad subcommand 2" || bad "bad subcommand 2"
# a decoy credential file in the working directory must never be read when the named file is something else
mkdir -p "$D/cwd"; cp "$D/good.jwt" "$D/cwd/token.json"; o="$(cd "$D/cwd" && "$B" token inspect "$D/bogus.txt" 2>&1)"; lacks "no implicit file reads" "$o" "kind: jwt"
[ "$FAIL" -eq 0 ] && echo "ok    token: all checks passed" || echo "FAIL  token: $FAIL failing check(s)"; exit "$FAIL"
