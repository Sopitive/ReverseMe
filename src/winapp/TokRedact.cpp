// winapp/TokRedact.cpp -- base64 and the redaction policy of `token inspect` (see TokDec.h).
#include "winapp/TokDec.h"
using rmjson::Value;

namespace wa {

bool B64Decode(const std::string& in, std::string& out) {
    out.clear(); unsigned acc = 0; int bits = 0;
    for (char c : in) {
        int v;
        if (c >= 'A' && c <= 'Z') v = c - 'A'; else if (c >= 'a' && c <= 'z') v = c - 'a' + 26; else if (c >= '0' && c <= '9') v = c - '0' + 52;
        else if (c == '+' || c == '-') v = 62; else if (c == '/' || c == '_') v = 63; else if (c == '=') break; else return false;
        acc = (acc << 6) | (unsigned)v; bits += 6;
        if (bits >= 8) { bits -= 8; out += (char)((acc >> bits) & 0xFF); }
    }
    return true;
}

static bool Has(const std::string& l, const char* w) { return l.find(w) != std::string::npos; }

bool IsSecretName(const std::string& n) {
    std::string l = Lower(n);
    if (l == "kid" || l == "x5t" || l == "x5t#s256" || l == "jku" || l == "x5u" || l == "token_type" || l == "token_use") return false;
    for (const char* w : { "token", "secret", "password", "passwd", "key", "signature", "assertion", "code", "refresh", "cnf", "nonce", "hash", "proof", "cookie", "session" })
        if (Has(l, w)) return true;
    return false;
}

bool IsIdName(const std::string& n) {
    std::string l = Lower(n);
    for (const char* w : { "sub", "oid", "upn", "email", "mail", "preferred_username", "unique_name", "name", "puid", "xuid", "gtg", "uhs", "xid", "tid", "appid", "azp", "ipaddr", "ip", "user_id", "sid", "altsecid", "gamertag" })
        if (l == w) return true;
    return false;
}

bool LooksSecret(const std::string& s) {
    if (s.size() < 40) return false;
    for (char c : s) if (!(isalnum((unsigned char)c) || c == '+' || c == '/' || c == '=' || c == '_' || c == '-' || c == '.')) return false;
    return true;
}

std::string Redacted(size_t n) { return "<redacted " + std::to_string(n) + " chars>"; }
std::string MaskId(const std::string& s) { return s.size() <= 4 ? "..." : s.substr(0, 4) + "..."; }

Value ClaimValue(const std::string& name, const Value& v, const TokOpts& o) {
    if (v.isObj()) { rmjson::Object r; for (auto& kv : v.o) r[kv.first] = ClaimValue(kv.first, kv.second, o); return Value(r); }
    if (v.isArr()) { rmjson::Array r; for (auto& e : v.a) r.push_back(ClaimValue(name, e, o)); return Value(r); }
    if (IsSecretName(name)) return Value(Redacted(v.isStr() ? v.s.size() : rmjson::Dump(v).size()));
    if (!v.isStr()) return v;
    if (LooksSecret(v.s)) return Value(Redacted(v.s.size()));
    if (IsIdName(name) && !o.showIds) return Value(MaskId(v.s));
    return v;
}

Value Names(const Value& obj) { rmjson::Array a; for (auto& kv : obj.o) a.push_back(Value(kv.first)); return Value(a); }

} // namespace wa
