// winapp/TokJwt.cpp -- JWT / JWS (3 parts) and JWE (5 parts): header and claim structure, never the signature.
#include "winapp/TokDec.h"
using rmjson::Value; using rmjson::Object; using rmjson::Array;

namespace wa {

static bool JsonPart(const std::string& p, Value& v) {
    std::string raw, err; if (p.empty() || !B64Decode(p, raw)) return false;
    return rmjson::Parse(raw, v, err) && v.isObj();
}

bool LooksJwt(const std::string& s) {
    auto parts = Split(s, '.'); if (parts.size() != 3 && parts.size() != 5) return false;
    Value h; return JsonPart(parts[0], h) && (h.has("alg") || h.has("enc") || h.has("typ"));
}

static Value Header(const Value& h) {
    Object o; for (const char* k : { "alg", "enc", "typ", "cty", "kid", "x5t", "zip", "jku" }) if (h.has(k)) o[k] = h[k];
    o["names"] = Names(h); return Value(o);
}

static Array Words(const Value& v) {
    Array r; if (v.isStr()) { for (auto& w : Split(v.s, ' ')) if (!w.empty()) r.push_back(Value(w)); }
    else if (v.isArr()) for (auto& e : v.a) r.push_back(e);
    return r;
}

static void Summary(const Value& c, const TokOpts& o, Value& out) {
    for (const char* k : { "iss", "aud" }) if (c.has(k)) out.o[k == std::string("iss") ? "issuer" : "audience"] = c[k];
    for (const char* k : { "sub", "oid", "tid", "upn", "email" }) if (c.has(k)) out.o[std::string(k) + "_present"] = Value(true);
    for (auto pr : { std::make_pair("iat", "issued_at"), std::make_pair("nbf", "not_before"), std::make_pair("exp", "expires") })
        if (c[pr.first].isNum()) AddTimes(out, pr.second, (long long)c[pr.first].num(), o);
    long long a = c["iat"].isNum() ? (long long)c["iat"].num() : c["nbf"].isNum() ? (long long)c["nbf"].num() : 0;
    if (a && c["exp"].isNum()) out.o["lifetime"] = Value(Duration((long long)c["exp"].num() - a));
    Array sc; for (const char* k : { "scp", "scope" }) for (auto& w : Words(c[k])) sc.push_back(w);
    if (!sc.empty()) out.o["scopes"] = Value(sc);
    for (const char* k : { "roles", "wids" }) if (c.has(k)) out.o[k] = Value(Words(c[k]));
    out.o["claim_names"] = Names(c);
    if (o.showClaims) out.o["claims"] = ClaimValue("", c, o);
}

bool DecodeJwt(const std::string& s, const TokOpts& o, Value& out) {
    if (!LooksJwt(s)) return false;
    auto parts = Split(s, '.'); Value h, c; JsonPart(parts[0], h);
    out = Value(Object()); out.o["header"] = Header(h); out.o["redacted"] = Value(true);
    if (parts.size() == 5) {
        out.o["kind"] = Value("jwe"); out.o["payload"] = Value("encrypted (JWE): claims are not readable without the key");
        out.o["ciphertext"] = Value(Redacted(parts[3].size())); return true;
    }
    std::string sig; B64Decode(parts[2], sig);
    out.o["signature"] = Value("<redacted, " + std::to_string(sig.size()) + " bytes>");
    if (!JsonPart(parts[1], c)) { out.o["kind"] = Value("jws"); out.o["payload"] = Value(Redacted(parts[1].size())); return true; }
    out.o["kind"] = Value("jwt"); Summary(c, o, out); return true;
}

} // namespace wa
