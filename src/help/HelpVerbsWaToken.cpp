// HelpVerbsWaToken.cpp -- help entry (category: winapp): token.
#include "help/HelpData.h"

namespace rmhelp {

void AddVerbsWaToken(std::vector<VerbDoc>& v) {
    v.push_back({"token", "", "winapp",
        "decode the structure of a token YOU pass in (JWT, XSTS envelope, OAuth response, header); redacted",
        "reverseme token inspect <file|-> [--show-claims [--show-ids]] [--json] [--now EPOCH]\n",
        "inspect   the only subcommand: decode and describe the tokens in the input\n"
        "<file|->  the file you name, or - for standard input. Nothing else is ever opened\n",
        "--show-claims   also print claim VALUES, except secret-looking ones (names such as token,\n"
        "                secret, key, signature, assertion, code, refresh, cnf, nonce, hash, proof,\n"
        "                cookie, session, and any 40+ character base64/hex-looking string), which\n"
        "                print as `<redacted N chars>`. Identifier claims (sub, oid, upn, email,\n"
        "                gtg, uhs, xid, tid, appid, ...) show their first 4 characters then `...`\n"
        "--show-ids      with --show-claims: show identifier claims in full (never secrets)\n"
        "--json          machine output (every token carries redacted:true), stable key order\n"
        "--now EPOCH     treat EPOCH (unix seconds) as the current time, for reproducible output\n",
        "A decoder for the tokens of your OWN account that you pipe in or name, for understanding the\n"
        "auth chain (who issued it, for which relying party, how long it lives, which scopes). It runs\n"
        "entirely offline: no network, no key fetch, no signature validation (the structure only), and\n"
        "it never reads token files from standard locations on its own: only the one path you give.\n"
        "Recognised: a JWT/JWS (3 parts), a JWE (5 parts: header only, the payload is encrypted), an\n"
        "XSTS/XASU/XASD-style JSON envelope (IssueInstant, NotAfter, Token, DisplayClaims.xui), an\n"
        "OAuth / MSA token response (embedded JWTs are decoded), `Authorization:` values (`Bearer ...`,\n"
        "`XBL3.0 x=<uhs>;<token>`), an opaque MSA compact ticket (kind and length only), a SAML/XML\n"
        "assertion (issuer, validity window, audience, attribute NAMES), or several of these, one per\n"
        "line. Signatures, refresh tokens, access-token bodies and secret-looking values are never\n"
        "printed by any option. See docs/WINAPP.md.\n",
        "One block per token: kind; header (alg, typ, kid, x5t); issuer; audience / relying party;\n"
        "issued_at, not_before, expires (UTC) with state (`valid for 59m` / `expired 3h ago`) and\n"
        "lifetime; scopes; claim_names (all of them); `<present>`/*_present flags for sub and tid;\n"
        "signature `<redacted, N bytes>`; opaque strings `<redacted token, N chars>`.\n"
        "Exit 0 when something was decoded, 2 on bad usage, 3 when nothing decodable or unreadable.\n",
        "reverseme token inspect access.txt\n"
        "    kind, issuer, audience, expiry and claim names of the JWT in access.txt\n"
        "reverseme token inspect response.json --show-claims\n"
        "    an OAuth response: non-secret field values; refresh_token and access token bodies stay redacted\n"
        "reverseme token inspect - --json\n"
        "    read one token from standard input and print JSON\n",
        "appx reg",
        "all"});
}

} // namespace rmhelp
