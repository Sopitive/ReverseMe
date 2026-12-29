// winapp/TokJson.cpp -- JSON documents: XSTS-style envelopes, OAuth/MSA token responses, anything nested.
#include "winapp/TokDec.h"
using rmjson::Value; using rmjson::Object; using rmjson::Array;

namespace wa {

static bool PublicField(const std::string& k) {
    for (const char* p : { "expires_in", "ext_expires_in", "token_type", "scope", "IssueInstant", "NotAfter", "RelyingParty", "Issuer", "iss", "aud", "typ", "alg", "kid", "x5t" })
        if (k == p) return true;
    return false;
}

static Value Walk(const Value& v, const TokOpts& o, int depth);

static Value Field(const std::string& k, const Value& v, const TokOpts& o, int depth) {
    if (v.isStr()) {
        Value j; if (DecodeJwt(v.s, o, j)) return j;                       // an embedded JWT/JWE: decode its structure
        if (IsSecretName(k) || (!PublicField(k) && LooksSecret(v.s))) return Value("<redacted token, " + std::to_string(v.s.size()) + " chars>");
        if (PublicField(k)) return v;
        return o.showClaims ? ClaimValue(k, v, o) : Value("<hidden: --show-claims>");
    }
    if (v.isObj() || v.isArr()) return Walk(v, o, depth + 1);
    return PublicField(k) || o.showClaims ? v : Value("<hidden: --show-claims>");
}

static Value Walk(const Value& v, const TokOpts& o, int depth) {
    if (depth > 8) return Value("<too deep>");
    if (v.isArr()) { Array r; for (auto& e : v.a) r.push_back(e.isObj() || e.isArr() ? Walk(e, o, depth + 1) : Field("", e, o, depth)); return Value(r); }
    if (!v.isObj()) return v;
    Object r; for (auto& kv : v.o) r[kv.first] = Field(kv.first, kv.second, o, depth);
    return Value(r);
}

static void Envelope(const Value& d, const TokOpts& o, Value& out) {
    out.o["kind"] = Value("xsts-envelope");
    long long a = 0, b = 0; bool ha = IsoToEpoch(d["IssueInstant"].str(), a), hb = IsoToEpoch(d["NotAfter"].str(), b);
    if (ha) AddTimes(out, "issued_at", a, o);
    if (hb) AddTimes(out, "not_after", b, o);
    if (ha && hb) out.o["lifetime"] = Value(Duration(b - a));
    if (d.has("RelyingParty")) out.o["relying_party"] = d["RelyingParty"];
    const Value& t = d["Token"];
    Value j; if (t.isStr() && DecodeJwt(t.s, o, j)) out.o["token"] = j; else out.o["token"] = Value("<redacted token, " + std::to_string(t.str().size()) + " chars>");
    const Value& xui = d["DisplayClaims"]["xui"];
    Object dc; dc["xui_count"] = Value((double)xui.size());
    Object names; for (size_t i = 0; i < xui.size(); ++i) for (auto& kv : xui[i].o) names[kv.first] = Value(true);
    Array nm; for (auto& kv : names) nm.push_back(Value(kv.first)); dc["names"] = Value(nm);
    if (o.showClaims) { Array vals; for (size_t i = 0; i < xui.size(); ++i) vals.push_back(ClaimValue("", xui[i], o)); dc["values"] = Value(vals); }
    out.o["display_claims"] = Value(dc);
}

bool DecodeJson(const Value& d, const TokOpts& o, Value& out) {
    if (!d.isObj() && !d.isArr()) return false;
    out = Value(Object()); out.o["redacted"] = Value(true);
    if (d.isObj() && d.has("Token") && (d.has("DisplayClaims") || d.has("NotAfter"))) { Envelope(d, o, out); return true; }
    out.o["kind"] = Value(d.has("access_token") || d.has("refresh_token") || d.has("id_token") ? "oauth-token-response" : "json-document");
    if (d.isObj()) { out.o["field_names"] = Names(d); out.o["fields"] = Walk(d, o, 0); if (d.has("scope") && d["scope"].isStr()) { Array s; for (auto& w : Split(d["scope"].s, ' ')) if (!w.empty()) s.push_back(Value(w)); out.o["scopes"] = Value(s); } }
    else out.o["fields"] = Walk(d, o, 0);
    return true;
}

} // namespace wa
