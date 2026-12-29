#pragma once
// sdk/RefAnchors.h -- tier T3: names the library carries in its own data. OpenSSL: the ERR function-string tables (RefErr.h).
// zlib: the ZLIB_VERSION/sizeof(z_stream) ABI-check call-site shape (RefZlibInit.h).
#include "RefErr.h"
#include "RefZlibInit.h"

namespace sdkverb {

struct AnchorStats { size_t tableRecords = 0, sitesFound = 0, funcsWithSites = 0, ambiguous = 0, unresolved = 0, dupNames = 0; };
inline AnchorStats& LastAnchorStats() { static AnchorStats s; return s; }

inline std::vector<Prop> AnchorProps(const Ctx& C, const std::string& sdkName) {
    if (sdkName == "zlib") return ZlibInitAnchor(C);
    std::vector<Prop> out; AnchorStats& st = LastAnchorStats(); st = AnchorStats();
    if (sdkName != "openssl") return out;
    const sdk::Input& I = C.L.in; libsig::Image im; std::string err; if (!im.Load(C.L.path, err)) return out;
    std::map<uint32_t, std::string> tab = ErrFuncTable(I, &st.tableRecords); if (tab.size() < 20) return out;
    csh h; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return out; cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    std::map<std::string, std::vector<size_t>> byName; std::vector<Prop> cand; std::vector<size_t> candFn;
    for (size_t f = 0; f < I.n(); ++f) { if (!C.isMem[f]) continue; std::vector<ErrSite> s = ErrSites(I, im, h, I.fb[f], I.fe[f]); if (s.empty()) continue; st.sitesFound += s.size(); ++st.funcsWithSites;
        std::map<uint32_t, std::vector<const ErrSite*>> codes; for (auto& x : s) codes[((uint32_t)x.lib << 24) | ((uint32_t)x.func << 12)].push_back(&x);
        std::vector<std::pair<uint32_t, size_t>> known; for (auto& kv : codes) if (tab.count(kv.first)) known.push_back({ kv.first, kv.second.size() });
        if (known.empty()) { ++st.unresolved; continue; } if (known.size() > 1 || codes.size() > 1) { ++st.ambiguous; continue; }       // an inlined callee raises its own code: the function is not the one the table names
        const ErrSite* x = codes[known[0].first][0]; Prop p; p.rva = I.fb[f]; p.name = tab[known[0].first]; p.tier = "T3"; p.library = sdkName; p.conf = "med"; p.score = 0.8;
        char ev[360]; snprintf(ev, sizeof ev, "T3: %zu ERR_put_error site(s) with lib %d function code 0x%X in \"%s\"; this binary's ERR function-string table maps that code to \"%s\"", known[0].second, x->lib, x->func, x->file.c_str(), p.name.c_str());
        p.evidence = ev; byName[p.name].push_back(cand.size()); cand.push_back(p); }
    for (auto& kv : byName) if (kv.second.size() > 1) { ++st.dupNames; for (size_t i : kv.second) { cand[i].conf = "low"; cand[i].score = 0.4; cand[i].evidence += " (the same name is claimed by " + std::to_string(kv.second.size()) + " functions)"; } }
    cs_close(&h); return cand;
}

} // namespace sdkverb
