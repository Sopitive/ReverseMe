// winapp/TokXml.cpp -- SAML-style XML assertions: root, issuer, validity window, audience, attribute NAMES only.
#include "winapp/TokDec.h"
using rmjson::Value; using rmjson::Object; using rmjson::Array;

namespace wa {

struct Tag { std::string local, attrs, text; };

static std::vector<Tag> Tags(const std::string& x) {
    std::vector<Tag> r;
    for (size_t p = x.find('<'); p != std::string::npos; p = x.find('<', p + 1)) {
        if (p + 1 >= x.size() || x[p + 1] == '/' || x[p + 1] == '?' || x[p + 1] == '!') continue;
        size_t e = x.find('>', p); if (e == std::string::npos) break;
        std::string in = x.substr(p + 1, e - p - 1); size_t sp = in.find_first_of(" \t\r\n/");
        Tag t; std::string nm = in.substr(0, sp); size_t c = nm.find(':'); t.local = c == std::string::npos ? nm : nm.substr(c + 1);
        t.attrs = sp == std::string::npos ? "" : in.substr(sp);
        size_t n = x.find('<', e + 1); if (n != std::string::npos) t.text = Trim(x.substr(e + 1, n - e - 1));
        r.push_back(t);
    }
    return r;
}

static std::string Attr(const std::string& attrs, const std::string& name) {
    for (size_t p = attrs.find(name + "="); p != std::string::npos; p = attrs.find(name + "=", p + 1)) {
        if (p && !isspace((unsigned char)attrs[p - 1])) continue;
        size_t q = p + name.size() + 1; if (q >= attrs.size()) return "";
        char qc = attrs[q]; size_t e = attrs.find(qc, q + 1); return e == std::string::npos ? "" : attrs.substr(q + 1, e - q - 1);
    }
    return "";
}

bool DecodeXml(const std::string& s, const TokOpts& o, Value& out) {
    std::string t = Trim(s); if (t.empty() || t[0] != '<') return false;
    auto tags = Tags(t); if (tags.empty()) return false;
    out = Value(Object()); out.o["kind"] = Value("xml-assertion"); out.o["redacted"] = Value(true);
    out.o["root"] = Value(tags[0].local); Array attrs, aud;
    long long nb = 0, na = 0;
    for (auto& g : tags) {
        if (g.local == "Issuer" && !g.text.empty()) out.o["issuer"] = Value(g.text);
        else if (g.local == "Audience" && !g.text.empty()) aud.push_back(Value(g.text));
        else if (g.local == "Conditions") {
            if (IsoToEpoch(Attr(g.attrs, "NotBefore"), nb)) AddTimes(out, "not_before", nb, o);
            if (IsoToEpoch(Attr(g.attrs, "NotOnOrAfter"), na)) AddTimes(out, "not_after", na, o);
        } else if (g.local == "Attribute" && !Attr(g.attrs, "Name").empty()) attrs.push_back(Value(Attr(g.attrs, "Name")));
        else if (g.local == "Signature" || g.local == "SignatureValue") out.o["signature"] = Value("<present, redacted>");
    }
    if (nb && na) out.o["lifetime"] = Value(Duration(na - nb));
    if (!aud.empty()) out.o["audience"] = Value(aud);
    out.o["attribute_names"] = Value(attrs);
    return true;
}

} // namespace wa
