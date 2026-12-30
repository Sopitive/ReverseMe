#pragma once
// Authenticode for `triage`: the PE security directory (WIN_CERTIFICATE), the PKCS#7 SignedData inside it, the
// signer and chain certificates (subject, issuer, validity), the signing time (countersignature or RFC 3161 token),
// nested signatures, and the file digest recomputed and compared with the signed one. It does NOT verify the RSA/ECDSA
// signature or the chain to a trusted root: "digest matches" means the file was not changed after it was signed by
// whoever holds that certificate, not that the certificate is trustworthy.
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include "Hash.h"
#include "../sha256.h"

namespace triage {

struct Der { uint8_t tag = 0; const uint8_t* p = nullptr; size_t len = 0; const uint8_t* all = nullptr; size_t allLen = 0; };

// read one TLV at [p, end); definite lengths only
inline bool DerRead(const uint8_t*& p, const uint8_t* end, Der& t) {
    if (p >= end) return false;
    const uint8_t* s = p; t.tag = *p++;
    if (p >= end) return false;
    size_t len = *p++;
    if (len & 0x80) {
        int n = (int)(len & 0x7F); if (n == 0 || n > 4 || end - p < n) return false;
        len = 0; for (int i = 0; i < n; ++i) len = len << 8 | *p++;
    }
    if ((size_t)(end - p) < len) return false;
    t.p = p; t.len = len; t.all = s; t.allLen = (size_t)(p - s) + len; p += len;
    return true;
}
inline std::vector<Der> DerKids(const Der& t) {
    std::vector<Der> v; const uint8_t* p = t.p; const uint8_t* e = t.p + t.len; Der k;
    while (p < e && DerRead(p, e, k)) v.push_back(k);
    return v;
}
inline std::string Oid(const Der& t) {
    if (t.tag != 0x06 || !t.len) return "";
    std::string s = std::to_string(t.p[0] / 40) + "." + std::to_string(t.p[0] % 40); uint64_t v = 0;
    for (size_t i = 1; i < t.len; ++i) { v = v << 7 | (t.p[i] & 0x7F); if (!(t.p[i] & 0x80)) { s += "." + std::to_string(v); v = 0; } }
    return s;
}
inline std::string DerTime(const Der& t) {
    std::string s((const char*)t.p, t.len);
    if (t.tag == 0x17 && s.size() >= 12) s = (s[0] < '5' ? "20" : "19") + s;      // UTCTime: YY
    else if (t.tag != 0x18 || s.size() < 14) return "";
    return s.substr(0, 4) + "-" + s.substr(4, 2) + "-" + s.substr(6, 2) + " " + s.substr(8, 2) + ":" + s.substr(10, 2) + ":" + s.substr(12, 2) + " UTC";
}
// "CN=..., O=..." from an X.501 Name, CN and O first
inline std::string DerName(const Der& name) {
    std::string cn, o, rest;
    for (auto& set : DerKids(name)) for (auto& atv : DerKids(set)) {
        auto kv = DerKids(atv); if (kv.size() < 2) continue;
        std::string id = Oid(kv[0]), val((const char*)kv[1].p, kv[1].len);
        if (kv[1].tag == 0x1E) { std::string a; for (size_t i = 1; i < val.size(); i += 2) a += val[i]; val = a; }   // BMPString (ASCII part)
        if (id == "2.5.4.3") cn = val; else if (id == "2.5.4.10") o = val;
        else if (id == "2.5.4.6") rest += (rest.empty() ? "" : ", ") + std::string("C=") + val;
    }
    std::string s = cn.empty() ? "" : "CN=" + cn;
    if (!o.empty()) s += (s.empty() ? "" : ", ") + std::string("O=") + o;
    if (!rest.empty()) s += (s.empty() ? "" : ", ") + rest;
    return s;
}

struct Cert { std::string subject, issuer, notBefore, notAfter, serialHex, sha1; };
struct Signature {
    bool present = false, parsed = false;
    uint32_t certOff = 0, certSize = 0; uint16_t revision = 0, type = 0;
    std::string digestAlg, signedDigest, fileDigest; bool digestMatch = false;
    std::string signer, signerIssuer, signerValid, signingTime, programName;
    std::vector<Cert> certs; int nested = 0; std::string note;
};

inline Cert ParseCert(const Der& c) {
    Cert out; out.sha1 = Sha1Hex(c.all, c.allLen);
    auto k = DerKids(c); if (k.empty()) return out;
    auto tbs = DerKids(k[0]); size_t i = 0;
    if (i < tbs.size() && tbs[i].tag == 0xA0) ++i;                                   // [0] version
    if (i < tbs.size()) { out.serialHex = Hex(tbs[i].p, tbs[i].len); ++i; }
    ++i;                                                                              // signature alg
    if (i < tbs.size()) out.issuer = DerName(tbs[i++]);
    if (i < tbs.size()) { auto v = DerKids(tbs[i++]); if (v.size() >= 2) { out.notBefore = DerTime(v[0]); out.notAfter = DerTime(v[1]); } }
    if (i < tbs.size()) out.subject = DerName(tbs[i++]);
    return out;
}
inline const char* DigestName(const std::string& oid) {
    if (oid == "1.3.14.3.2.26") return "SHA-1";
    if (oid == "2.16.840.1.101.3.4.2.1") return "SHA-256";
    if (oid == "1.2.840.113549.2.5") return "MD5";
    if (oid == "2.16.840.1.101.3.4.2.2") return "SHA-384";
    if (oid == "2.16.840.1.101.3.4.2.3") return "SHA-512";
    return "";
}
// first GeneralizedTime / UTCTime anywhere below t (TSTInfo genTime, signingTime value)
inline std::string FirstTime(const Der& t, int depth = 0) {
    if (t.tag == 0x17 || t.tag == 0x18) return DerTime(t);
    if (depth > 12 || !(t.tag & 0x20) && t.tag != 0x04) return "";
    for (auto& k : DerKids(t)) { std::string s = FirstTime(k, depth + 1); if (!s.empty()) return s; }
    return "";
}
// the value of attribute `oid` in a SET OF Attribute
inline const Der* FindAttr(const std::vector<Der>& attrs, const char* oid, std::vector<Der>& keep) {
    for (auto& a : attrs) { keep = DerKids(a); if (keep.size() >= 2 && Oid(keep[0]) == oid) return &keep[1]; }
    return nullptr;
}

// Parse one PKCS#7 SignedData blob into sig (signer, certs, signed digest, time, nested count).
inline void ParsePkcs7(const uint8_t* p, size_t n, Signature& sig) {
    Der ci; const uint8_t* q = p;
    if (!DerRead(q, p + n, ci) || ci.tag != 0x30) { sig.note = "PKCS#7 blob does not parse"; return; }
    auto top = DerKids(ci); if (top.size() < 2 || Oid(top[0]) != "1.2.840.113549.1.7.2") { sig.note = "not PKCS#7 SignedData"; return; }
    auto sdw = DerKids(top[1]); if (sdw.empty()) return;
    auto sd = DerKids(sdw[0]);                                         // version, digestAlgs, contentInfo, [0] certs, [1] crls, signerInfos
    if (sd.size() < 4) { sig.note = "SignedData too short"; return; }
    auto content = DerKids(sd[2]);
    if (content.size() >= 2 && Oid(content[0]) == "1.3.6.1.4.1.311.2.1.4") {   // SpcIndirectDataContent
        auto inner = DerKids(content[1]);
        if (!inner.empty()) {
            auto idc = DerKids(inner[0]);
            if (idc.size() >= 2) {
                auto md = DerKids(idc[1]);
                if (md.size() >= 2) { auto alg = DerKids(md[0]); if (!alg.empty()) sig.digestAlg = DigestName(Oid(alg[0])); sig.signedDigest = Hex(md[1].p, md[1].len); }
            }
        }
    }
    std::vector<Der> certDers; const Der* signerInfos = nullptr;
    for (size_t i = 3; i < sd.size(); ++i) {
        if (sd[i].tag == 0xA0) certDers = DerKids(sd[i]);
        else if (sd[i].tag == 0x31) signerInfos = &sd[i];
    }
    for (auto& c : certDers) if (c.tag == 0x30) sig.certs.push_back(ParseCert(c));
    if (!signerInfos) return;
    auto sis = DerKids(*signerInfos); if (sis.empty()) return;
    auto si = DerKids(sis[0]);                                         // version, issuerAndSerial, digestAlg, [0] auth, encAlg, encDigest, [1] unauth
    if (si.size() < 2) return;
    auto ias = DerKids(si[1]);
    if (ias.size() >= 2) {
        std::string iss = DerName(ias[0]), ser = Hex(ias[1].p, ias[1].len);
        for (auto& c : sig.certs) if (c.serialHex == ser && c.issuer == iss) {
            sig.signer = c.subject; sig.signerIssuer = c.issuer; sig.signerValid = c.notBefore.substr(0, 10) + " to " + c.notAfter.substr(0, 10);
        }
        if (sig.signer.empty()) sig.signerIssuer = iss;
    }
    for (auto& f : si) {
        if (f.tag == 0xA0) {                                           // authenticated attributes
            auto attrs = DerKids(f); std::vector<Der> keep;
            if (auto v = FindAttr(attrs, "1.2.840.113549.1.9.5", keep)) sig.signingTime = FirstTime(*v);
            if (auto v = FindAttr(attrs, "1.3.6.1.4.1.311.2.1.12", keep)) {     // SpcSpOpusInfo: programName [0]
                auto vals = DerKids(*v);
                if (!vals.empty()) for (auto& e : DerKids(vals[0])) if (e.tag == 0xA0) {
                    auto pn = DerKids(e);
                    if (!pn.empty()) { std::string s((const char*)pn[0].p, pn[0].len);
                        if (pn[0].tag == 0x80) { std::string a; for (size_t i = 1; i < s.size(); i += 2) a += s[i]; s = a; }   // BMP
                        sig.programName = s; }
                }
            }
        } else if (f.tag == 0xA1) {                                    // unauthenticated: countersignature, RFC 3161, nested
            auto attrs = DerKids(f);
            for (auto& a : attrs) {
                auto kv = DerKids(a); if (kv.size() < 2) continue;
                std::string id = Oid(kv[0]);
                if ((id == "1.2.840.113549.1.9.6" || id == "1.3.6.1.4.1.311.3.3.1") && sig.signingTime.empty()) sig.signingTime = FirstTime(kv[1]);
                if (id == "1.3.6.1.4.1.311.2.4.1") sig.nested += (int)DerKids(kv[1]).size();
            }
        }
    }
}

// The Authenticode digest of a PE file: everything but the checksum field, the security directory entry and the
// certificate table itself.
inline std::string AuthenticodeDigest(const std::vector<uint8_t>& d, uint32_t csumOff, uint32_t secDirOff, uint32_t certOff, uint32_t certSize, const std::string& alg) {
    auto feed = [&](auto& h, auto upd) {
        auto put = [&](size_t a, size_t b) { if (b > d.size()) b = d.size(); if (a < b) upd(h, d.data() + a, b - a); };
        put(0, csumOff); put((size_t)csumOff + 4, secDirOff); put((size_t)secDirOff + 8, certOff);
        put((size_t)certOff + certSize, d.size());
    };
    if (alg == "SHA-256") {
        rm_sha256_ctx c; rm_sha256_init(&c);
        feed(c, [](rm_sha256_ctx& h, const uint8_t* p, size_t n) { rm_sha256_update(&h, p, n); });
        uint8_t out[32]; rm_sha256_final(&c, out); return Hex(out, 32);
    }
    if (alg == "SHA-1") { Sha1 s; feed(s, [](Sha1& h, const uint8_t* p, size_t n) { h.update(p, n); }); return s.hex(); }
    if (alg == "MD5") { Md5 m; feed(m, [](Md5& h, const uint8_t* p, size_t n) { h.update(p, n); }); return m.hex(); }
    return "";
}

} // namespace triage
