// hermes/HbcCmdUrls.cpp -- `hermes <bundle> urls [--hosts] [--match RE]`: endpoint inventory grouped by host.
#include "hermes/HbcRunInt.h"
#include <algorithm>
namespace hbc {

static std::string Mods(Session& s, const std::vector<uint32_t>& fs) {
    std::set<uint32_t> m; for (uint32_t f : fs) { int mi = s.ix.modOf[f]; if (mi >= 0) m.insert(s.ix.mods[mi].id); }
    std::string o; size_t k = 0; for (uint32_t x : m) { if (k++ >= 6) { o += " ..."; break; } o += (o.empty() ? "#" : " #") + std::to_string(x); } return o;
}

int CmdUrls(Session& s) {
    const Bundle& b = s.b; s.Ix(); std::regex re; std::string err, pat = s.a.Opt("--match");
    if (!pat.empty() && !CompileRe(pat, re, err)) { std::cerr << "[ERROR] hermes: " << err << "\n"; return 2; }
    std::vector<UrlEnt> all = ExtractUrls(b, s.ix), ents;
    for (auto& e : all) if (pat.empty() || std::regex_search(e.text, re) || std::regex_search(e.host, re)) ents.push_back(e);
    std::map<std::string, std::vector<const UrlEnt*>> by; for (auto& e : ents) by[e.kind == "path" ? "(path templates, no host)" : e.host].push_back(&e);
    bool hostsOnly = s.a.Flag("--hosts"); wa::W w; if (s.json) w.arr(); long shown = 0;
    for (auto& g : by) {
        std::vector<uint32_t> fs; for (auto* e : g.second) fs.insert(fs.end(), e->funcs.begin(), e->funcs.end());
        std::sort(fs.begin(), fs.end()); fs.erase(std::unique(fs.begin(), fs.end()), fs.end());
        if (s.limit && shown >= s.limit) break;
        ++shown;
        if (s.json) {
            w.obj().kv("host", g.first).kv("entries", (long long)g.second.size()).kv("functions", (long long)fs.size()).kv("modules", Mods(s, fs));
            if (!hostsOnly) {
                w.key("urls").arr();
                for (auto* e : g.second) {
                    w.obj().kv("string", e->strId).kv("kind", e->kind).kv("text", e->text); w.key("used_by").arr(); for (uint32_t f : e->funcs) FuncObj(s, w, f); w.end();
                    if (e->kind == "path") { w.key("hosts_in_same_functions").arr(); for (auto& h : e->nearHosts) w.val(h); w.end(); } w.end();
                }
                w.end();
            }
            w.end(); continue;
        }
        printf("== %s   (%zu string%s, %zu function%s, modules %s)\n", g.first.c_str(), g.second.size(), g.second.size() == 1 ? "" : "s", fs.size(), fs.size() == 1 ? "" : "s", Mods(s, fs).c_str());
        if (hostsOnly) continue;
        for (auto* e : g.second) {
            printf("   [%s] %s\n", e->kind.c_str(), EscShort(e->text, 200).c_str());
            std::string u; size_t k = 0; for (uint32_t f : e->funcs) { if (k++ >= 4) { u += " ..."; break; } u += (u.empty() ? "" : "; ") + FuncDesc(b, &s.ix, f); }
            if (!u.empty()) printf("        used by: %s\n", u.c_str());
            if (e->kind == "path" && !e->nearHosts.empty()) { std::string h; for (auto& x : e->nearHosts) h += (h.empty() ? "" : ", ") + x; printf("        hosts in the same functions: %s\n", h.c_str()); }
        }
    }
    if (s.json) { w.end(); printf("%s\n", w.s.c_str()); }
    return 0;
}

} // namespace hbc
