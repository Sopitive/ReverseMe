#pragma once
// winapp/TokDec.h -- structure-only token decoding for `token inspect`: offline, redacted by default.
// Every decoder returns an rmjson::Value tree; the text and --json outputs both render that tree, so the
// redaction rules live in ONE place (TokRedact.cpp) and cannot differ between the two.
#include "winapp/Wa.h"
#include "rm_json.h"

namespace wa {

struct TokOpts { bool showClaims = false, showIds = false; long long now = 0; };

// ---- TokRedact.cpp -------------------------------------------------------------------------------------
bool B64Decode(const std::string& in, std::string& out);            // base64 or base64url, padding optional
bool IsSecretName(const std::string& n);       // token|secret|password|signature|... (kid/x5t/jku are public)
bool IsIdName(const std::string& n);           // sub|oid|upn|email|gtg|uhs|xid|tid|... shown masked
bool LooksSecret(const std::string& s);        // >= 40 chars of base64/hex alphabet
std::string Redacted(size_t n);                // "<redacted N chars>"
std::string MaskId(const std::string& s);      // first 4 chars + "..."
rmjson::Value ClaimValue(const std::string& name, const rmjson::Value& v, const TokOpts& o);
rmjson::Value Names(const rmjson::Value& obj);  // sorted key names as an array

// ---- TokTime.cpp ---------------------------------------------------------------------------------------
bool IsoToEpoch(const std::string& s, long long& out);
std::string UtcStr(long long epoch);
std::string Duration(long long secs);
std::string Relative(long long target, long long now);               // "valid for 59m" / "expired 3h ago"
void AddTimes(rmjson::Value& out, const char* field, long long epoch, const TokOpts& o);

// ---- decoders: true when `s` is that kind of token; `out` is filled ------------------------------------
bool DecodeJwt(const std::string& s, const TokOpts& o, rmjson::Value& out);          // TokJwt.cpp (3 parts) and JWE (5)
bool DecodeJson(const rmjson::Value& v, const TokOpts& o, rmjson::Value& out);       // TokJson.cpp
bool DecodeXml(const std::string& s, const TokOpts& o, rmjson::Value& out);          // TokXml.cpp
bool DecodeText(const std::string& s, const TokOpts& o, rmjson::Value& out);         // TokText.cpp: header forms, JWT, opaque
bool LooksJwt(const std::string& s);

} // namespace wa
