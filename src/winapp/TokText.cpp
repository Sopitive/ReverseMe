// winapp/TokText.cpp -- one token as text: Authorization header forms, bare JWT, opaque tickets.
#include "winapp/TokDec.h"
using rmjson::Value; using rmjson::Object;

namespace wa {

static Value Opaque(const std::string& kind, const std::string& s) {
    Object o; o["kind"] = Value(kind); o["token"] = Value("<redacted token, " + std::to_string(s.size()) + " chars>"); o["redacted"] = Value(true);
    return Value(o);
}

static bool Nested(const std::string& s, const TokOpts& o, Value& out) {
    if (DecodeJwt(s, o, out)) return true;
    out = Opaque("opaque-token", s); return true;
}

bool DecodeText(const std::string& in, const TokOpts& o, Value& out) {
    std::string s = Trim(in);
    if (s.empty()) return false;
    if (IStarts(s, "authorization:")) s = Trim(s.substr(14));
    if (IStarts(s, "xbl3.0 x=")) {                                   // XBL3.0 x=<userhash>;<token>
        std::string rest = s.substr(9); size_t semi = rest.find(';'); if (semi == std::string::npos) return false;
        Value inner; Nested(rest.substr(semi + 1), o, inner);
        out = Value(Object()); out.o["kind"] = Value("xbl3-authorization-header"); out.o["redacted"] = Value(true);
        out.o["user_hash"] = o.showClaims ? ClaimValue("uhs", Value(rest.substr(0, semi)), o) : Value("<present>");
        out.o["token"] = inner; return true;
    }
    if (IStarts(s, "bearer ") || IStarts(s, "jwt ")) { s = Trim(s.substr(s.find(' '))); return Nested(s, o, out); }
    if (s.find_first_of(" \t") != std::string::npos) return false;     // a token has no whitespace
    if (DecodeJwt(s, o, out)) return true;
    if (s.size() >= 24 && (IStarts(s, "t=") || s.compare(0, 2, "Ew") == 0 || IStarts(s, "p="))) {
        out = Opaque("msa-compact-ticket", s); out.o["note"] = Value("opaque RPS ticket: no readable structure"); return true;
    }
    return false;
}

} // namespace wa
