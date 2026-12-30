# Builds SYNTHETIC token fixtures for tests/winapp/token.sh (invented values, throwaway key). usage: token_fixtures.py DIR
import base64, hashlib, hmac, json, sys, os
d = sys.argv[1]
def b64(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def jwt(claims, hdr=None):
    h = hdr or {"alg": "HS256", "typ": "JWT", "kid": "kid-contoso-1", "x5t": "x5t-contoso-1"}
    si = b64(json.dumps(h).encode()) + "." + b64(json.dumps(claims).encode())
    sig = b64(hmac.new(b"throwaway-test-key", si.encode(), hashlib.sha256).digest())
    return si + "." + sig, sig
NOW = 1800000000
good, gsig = jwt({"iss": "https://sts.contoso.example/tenant-0001/", "aud": "https://api.contoso.example", "sub": "subject-contoso-42", "tid": "tenant-contoso-7",
    "iat": NOW - 600, "nbf": NOW - 600, "exp": NOW + 3000, "scp": "Files.Read Mail.Send", "upn": "alice@contoso.example",
    "nonce": "nonce-secret-value", "xsecret": "S3CR3T-fake-value"})
old, osig = jwt({"iss": "https://sts.contoso.example/", "aud": "relying-party", "iat": NOW - 20000, "exp": NOW - 10800})
p = lambda n, s: open(os.path.join(d, n), "w").write(s)
p("good.jwt", good + "\n"); p("old.jwt", old + "\n")
h = b64(json.dumps({"alg": "dir", "enc": "A256GCM", "kid": "kid-contoso-2"}).encode())
ct = "CIPHERTEXT" + "q" * 40
p("jwe.txt", ".".join([h, "", "ivfakeivfake", ct, "tagfaketag"]) + "\n")
xtok = "XSTSTOKENBODY" + "Z" * 60
p("xsts.json", json.dumps({"IssueInstant": "2027-01-15T07:00:00.0000000Z", "NotAfter": "2027-01-16T07:00:00.0000000Z", "Token": xtok,
    "DisplayClaims": {"xui": [{"uhs": "9876543210fakeuhs", "gtg": "ContosoGamer", "xid": "2535000000000000", "agg": "Adult", "sbx": "RETAIL"}]}}))
acc, asig = jwt({"iss": "https://login.contoso.example/", "aud": "graph", "exp": NOW + 100, "iat": NOW - 100, "oid": "oid-contoso-9"})
p("oauth.json", json.dumps({"token_type": "Bearer", "scope": "service::contoso.example::MBI_SSL openid", "expires_in": 3599,
    "access_token": acc, "refresh_token": "REFRESHTOKENFAKE" + "R" * 70, "user_id": "user-contoso-123456"}))
p("bearer.txt", "Authorization: Bearer " + good + "\n")
p("xbl.txt", "XBL3.0 x=9876543210fakeuhs;" + xtok + "\n")
p("ticket.txt", "t=EwBfaketicketbodyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n")
p("saml.xml", '<?xml version="1.0"?><saml:Assertion xmlns:saml="urn:x"><saml:Issuer>https://idp.contoso.example</saml:Issuer>'
  '<saml:Conditions NotBefore="2027-01-15T07:00:00Z" NotOnOrAfter="2027-01-15T08:00:00Z"><saml:AudienceRestriction><saml:Audience>urn:contoso:rp</saml:Audience></saml:AudienceRestriction></saml:Conditions>'
  '<saml:AttributeStatement><saml:Attribute Name="emailaddress"><saml:AttributeValue>bob@contoso.example</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>')
p("multi.txt", good + "\nnot a token at all\n" + old + "\n")
p("bogus.txt", "hello world\n"); p("empty.txt", "")
open(os.path.join(d, "secrets.txt"), "w").write("\n".join([gsig, osig, asig, "REFRESHTOKENFAKE", "XSTSTOKENBODY", "S3CR3T-fake-value", "nonce-secret-value", "CIPHERTEXTqqqq", "ivfakeivfake", "EwBfaketicketbody"]) + "\n")
