// winapp/AppxXml.cpp -- see AppxXml.h.
#include "winapp/AppxXml.h"

namespace wa {

std::string XmlToUtf8(const std::string& b) {
    const uint8_t* p = (const uint8_t*)b.data();
    if (b.size() >= 2 && p[0] == 0xFF && p[1] == 0xFE) return Utf16To8(p + 2, (b.size() - 2) / 2);
    if (b.size() >= 2 && p[0] == 0xFE && p[1] == 0xFF) {
        std::string sw(b.size() - 2, 0); for (size_t i = 0; i + 1 < b.size() - 1; i += 2) { sw[i] = b[2 + i + 1]; sw[i + 1] = b[2 + i]; }
        return Utf16To8((const uint8_t*)sw.data(), sw.size() / 2);
    }
    if (b.size() >= 3 && p[0] == 0xEF && p[1] == 0xBB && p[2] == 0xBF) return b.substr(3);
    return b;
}

namespace {
struct P {
    const std::string& s; size_t i = 0; std::string err;
    explicit P(const std::string& x) : s(x) {}
    bool fail(const std::string& m) { if (err.empty()) err = m + " at offset " + std::to_string(i); return false; }
    void ws() { while (i < s.size() && (unsigned char)s[i] <= ' ') ++i; }
    static std::string Ent(const std::string& t) {
        std::string o;
        for (size_t k = 0; k < t.size(); ++k) {
            if (t[k] != '&') { o += t[k]; continue; }
            size_t e = t.find(';', k); if (e == std::string::npos || e - k > 10) { o += t[k]; continue; }
            std::string n = t.substr(k + 1, e - k - 1); k = e;
            if (n == "lt") o += '<'; else if (n == "gt") o += '>'; else if (n == "amp") o += '&'; else if (n == "quot") o += '"'; else if (n == "apos") o += '\'';
            else if (!n.empty() && n[0] == '#') {
                uint32_t c = n.size() > 1 && (n[1] == 'x' || n[1] == 'X') ? (uint32_t)strtoul(n.c_str() + 2, 0, 16) : (uint32_t)strtoul(n.c_str() + 1, 0, 10);
                uint8_t u[4] = { (uint8_t)(c & 255), (uint8_t)(c >> 8), 0, 0 };
                if (c < 0x10000) o += Utf16To8(u, 1); else { c -= 0x10000; uint16_t hi = 0xD800 + (c >> 10), lo = 0xDC00 + (c & 0x3FF); uint8_t v[4] = { (uint8_t)hi, (uint8_t)(hi >> 8), (uint8_t)lo, (uint8_t)(lo >> 8) }; o += Utf16To8(v, 2); }
            } else o += "&" + n + ";";
        }
        return o;
    }
    bool skipTo(const char* end, const char* what) { size_t e = s.find(end, i); if (e == std::string::npos) return fail(std::string("unterminated ") + what); i = e + strlen(end); return true; }
    static void Split(const std::string& q, std::string& pre, std::string& loc) { size_t c = q.find(':'); if (c == std::string::npos) { pre.clear(); loc = q; } else { pre = q.substr(0, c); loc = q.substr(c + 1); } }
    std::string qname() { size_t b = i; while (i < s.size() && (unsigned char)s[i] > ' ' && !strchr("=/>", s[i])) ++i; return s.substr(b, i - b); }
    bool element(XNode& n, int depth) {            // at '<' of a start tag
        if (depth > 200) return fail("nesting too deep");
        ++i; std::string q = qname(); if (q.empty()) return fail("empty tag name");
        Split(q, n.prefix, n.name);
        for (;;) {
            ws(); if (i >= s.size()) return fail("unterminated tag <" + q + ">");
            if (s[i] == '/') { if (s.compare(i, 2, "/>") != 0) return fail("bad '/' in tag"); i += 2; return true; }
            if (s[i] == '>') { ++i; break; }
            std::string an = qname(); if (an.empty()) return fail("bad attribute in <" + q + ">");
            ws(); if (i >= s.size() || s[i] != '=') return fail("attribute without value");
            ++i; ws(); if (i >= s.size() || (s[i] != '"' && s[i] != '\'')) return fail("unquoted attribute value");
            char qc = s[i++]; size_t e = s.find(qc, i); if (e == std::string::npos) return fail("unterminated attribute value");
            std::string pre, loc; Split(an, pre, loc); n.attrs.push_back({ pre == "xmlns" || an == "xmlns" ? an : loc, Ent(s.substr(i, e - i)) }); i = e + 1;
        }
        return content(n, q, depth);
    }
    bool content(XNode& n, const std::string& q, int depth) {
        for (;;) {
            size_t lt = s.find('<', i); if (lt == std::string::npos) return fail("missing </" + q + ">");
            n.text += Ent(s.substr(i, lt - i)); i = lt;
            if (s.compare(i, 4, "<!--") == 0) { if (!skipTo("-->", "comment")) return false; }
            else if (s.compare(i, 9, "<![CDATA[") == 0) { size_t e = s.find("]]>", i); if (e == std::string::npos) return fail("unterminated CDATA"); n.text += s.substr(i + 9, e - i - 9); i = e + 3; }
            else if (s.compare(i, 2, "<?") == 0) { if (!skipTo("?>", "processing instruction")) return false; }
            else if (s.compare(i, 2, "</") == 0) {
                i += 2; std::string c = qname(); ws(); if (i >= s.size() || s[i] != '>') return fail("bad end tag");
                ++i; if (c != q) return fail("mismatched </" + c + "> for <" + q + ">"); return true;
            } else { XNode k; if (!element(k, depth + 1)) return false; n.kids.push_back(std::move(k)); }
        }
    }
};
}

bool ParseXml(const std::string& bytes, XNode& root, std::string& err) {
    std::string u = XmlToUtf8(bytes); P p(u);
    for (;;) {
        p.ws();
        if (p.i >= u.size()) { err = "no root element"; return false; }
        if (u.compare(p.i, 2, "<?") == 0) { if (!p.skipTo("?>", "declaration")) { err = p.err; return false; } }
        else if (u.compare(p.i, 4, "<!--") == 0) { if (!p.skipTo("-->", "comment")) { err = p.err; return false; } }
        else if (u.compare(p.i, 2, "<!") == 0) { if (!p.skipTo(">", "DOCTYPE")) { err = p.err; return false; } }
        else if (u[p.i] == '<') break;
        else { err = "text before the root element"; return false; }
    }
    root = XNode(); if (!p.element(root, 0)) { err = p.err; return false; }
    return true;
}

} // namespace wa
