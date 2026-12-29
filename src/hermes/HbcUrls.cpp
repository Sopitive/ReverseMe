// hermes/HbcUrls.cpp -- endpoint inventory from the string table (strings are cut at their exact boundaries).
#include "hermes/HbcUrls.h"
#include <algorithm>
#include <set>
namespace hbc {

static std::string Lc(std::string s) { for (auto& c : s) if (c >= 'A' && c <= 'Z') c = (char)(c + 32); return s; }

std::string HostOfUrl(const std::string& u, size_t* pathStart) {
    size_t p = u.find("://"); if (p == std::string::npos) return "";
    size_t s = p + 3, e = s; while (e < u.size() && u[e] != '/' && u[e] != '?' && u[e] != '#') ++e;
    if (pathStart) *pathStart = e;
    std::string h = u.substr(s, e - s); size_t at = h.rfind('@'); if (at != std::string::npos) h = h.substr(at + 1);
    return Lc(h);
}

bool IsHostName(const std::string& s) {
    static const std::set<std::string> tld = { "com", "net", "org", "io", "tv", "ms", "live", "microsoft", "xyz", "co", "app", "dev", "cloud", "gg", "me", "info", "edu", "gov", "us", "uk", "de", "fr", "azure", "windows", "xbox", "office" };
    if (s.size() < 4 || s.size() > 100) return false;
    size_t dots = 0, last = 0; for (size_t i = 0; i < s.size(); ++i) {
        unsigned char c = s[i];
        if (c == '.') { if (i == 0 || i + 1 == s.size() || s[i - 1] == '.') return false; ++dots; last = i + 1; }
        else if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '*')) return false;
    }
    return dots >= 1 && tld.count(Lc(s.substr(last)));
}

bool IsPathTemplate(const std::string& s) {
    if (s.size() < 4 || s.size() > 200 || s[0] != '/' || s[1] == '/' ) return false;
    size_t slashes = 0; bool tmpl = false;
    for (unsigned char c : s) {
        if (c == '/') ++slashes;
        if (c == '{' || c == '$' || c == '%' || c == '?') tmpl = true;
        if (!(isalnum(c) || strchr("/_-.{}:$%?=&,;@+~()*!'<>[]", c))) return false;
    }
    static const char* const ext[] = { ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".ttf", ".woff", ".bundle", ".map" };
    for (const char* e : ext) { size_t k = strlen(e); if (s.size() > k && Lc(s.substr(s.size() - k)) == e) return false; }
    return slashes >= 2 || tmpl;
}

static void Pieces(const std::string& s, std::vector<std::string>& out) {
    std::string l = Lc(s);
    for (size_t p = 0; (p = l.find("://", p)) != std::string::npos; p += 3) {
        size_t a = p; while (a > 0 && isalpha((unsigned char)l[a - 1])) --a;
        std::string scheme = l.substr(a, p - a); if (scheme != "http" && scheme != "https" && scheme != "wss" && scheme != "ws") continue;
        size_t e = p + 3; while (e < s.size() && !strchr(" \t\r\n\"'<>`^|\\", s[e]) && (unsigned char)s[e] > 0x20) ++e;
        if (e > p + 3) out.push_back(s.substr(a, e - a));
    }
}

std::vector<UrlEnt> ExtractUrls(const Bundle& b, const Index& ix) {
    std::vector<UrlEnt> r;
    for (uint32_t id = 0; id < b.strs.size(); ++id) {
        const std::string& s = b.Str(id); if (s.size() < 4) continue;
        std::vector<std::string> pcs; Pieces(s, pcs);
        for (const std::string& u : pcs) { UrlEnt e; e.kind = "url"; e.text = u; e.host = HostOfUrl(u); e.strId = id; if (!e.host.empty()) r.push_back(e); }
        if (!pcs.empty()) continue;
        UrlEnt e; e.strId = id; e.text = s;
        if (IsHostName(s)) { e.kind = "host"; e.host = Lc(s); r.push_back(e); }
        else if (IsPathTemplate(s)) { e.kind = "path"; r.push_back(e); }
    }
    std::map<uint32_t, std::set<std::string>> hostsInFn;
    for (auto& e : r) { e.funcs = ix.FuncsOf(e.strId); if (e.kind != "path") for (uint32_t f : e.funcs) hostsInFn[f].insert(e.host); }
    for (auto& e : r) {
        if (e.kind != "path") continue;
        std::set<std::string> hs; for (uint32_t f : e.funcs) { auto it = hostsInFn.find(f); if (it != hostsInFn.end()) hs.insert(it->second.begin(), it->second.end()); }
        e.nearHosts.assign(hs.begin(), hs.end());
    }
    return r;
}

} // namespace hbc
