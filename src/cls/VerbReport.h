#pragma once
// cls/VerbReport.h -- `class infer` output (text and JSON).
#include "cls/VerbSet2.h"

namespace clsv {

struct Prop;
template <class P> inline int InferReportT(Tgt& t, const std::vector<P>& props, const std::map<std::string, size_t>& st, bool apply, size_t wrote, bool json, bool all, long maxN, const std::string& only) {
    std::map<std::string, size_t> bySrc, byConf; size_t nc = 0, nm = 0;
    for (auto& p : props) { if (p.isClass) { ++nc; continue; } ++nm; ++bySrc[p.m.src]; ++byConf[p.m.conf.empty() ? "-" : p.m.conf]; }
    size_t cap = all ? props.size() : (size_t)(maxN > 0 ? maxN : (json ? 500 : 40));
    auto status = [&](const char* k) { auto i = st.find(k); return i == st.end() ? (size_t)0 : i->second; };
    if (json) {
        std::ostringstream o; o << "{\"module\":\"" << annot::Esc(t.module) << "\",\"class\":\"" << annot::Esc(only) << "\",\"applied\":" << (apply ? "true" : "false") << ",\"wrote\":" << wrote
            << ",\"summary\":{\"classes\":" << nc << ",\"members\":" << nm << ",\"status\":{";
        size_t k = 0; for (auto& kv : st) o << (k++ ? "," : "") << "\"" << kv.first << "\":" << kv.second;
        o << "},\"by_source\":{"; k = 0; for (auto& kv : bySrc) o << (k++ ? "," : "") << "\"" << annot::Esc(kv.first) << "\":" << kv.second;
        o << "},\"by_confidence\":{"; k = 0; for (auto& kv : byConf) o << (k++ ? "," : "") << "\"" << kv.first << "\":" << kv.second;
        o << "}},\"proposals\":[";
        size_t shown = 0; for (auto& p : props) { if (shown >= cap) break; if (!all && p.status != "new" && p.status != "changed") continue; o << (shown++ ? "," : "");
            if (p.isClass) o << "{\"kind\":\"class\",\"class\":\"" << annot::Esc(p.c.name) << "\",\"source\":\"" << annot::Esc(p.c.src) << "\",\"confidence\":\"" << p.c.conf << "\",\"status\":\"" << p.status << "\"}";
            else o << "{\"kind\":\"member\",\"fn\":\"" << Hex(p.m.fn) << "\",\"class\":\"" << annot::Esc(p.m.cls) << "\",\"role\":\"" << RoleName(p.m.role) << "\",\"slot\":" << p.m.slot << ",\"source\":\"" << annot::Esc(p.m.src)
                   << "\",\"confidence\":\"" << p.m.conf << "\",\"status\":\"" << p.status << "\",\"evidence\":\"" << annot::Esc(p.m.evidence) << "\"}"; }
        o << "]}\n"; std::cout << o.str(); return 0;
    }
    printf("// class infer %s%s: %zu class(es), %zu member proposal(s)\n", t.module.c_str(), only.empty() ? "" : (" " + only).c_str(), nc, nm);
    printf("//   status: new %zu, changed %zu, already stored %zu, user-owned %zu (never overwritten), rejected %zu\n", status("new"), status("changed"), status("same"), status("user") + status("user-elsewhere"), status("rejected"));
    printf("//   by source:"); for (auto& kv : bySrc) printf(" %s %zu", kv.first.c_str(), kv.second); printf("\n//   by confidence:"); for (auto& kv : byConf) printf(" %s %zu", kv.first.c_str(), kv.second); printf("\n");
    size_t shown = 0; printf("//   proposals%s:\n", apply ? " (written)" : "");
    for (auto& p : props) { if (shown >= cap) break; if (!all && p.status != "new" && p.status != "changed") continue; ++shown;
        if (p.isClass) printf("  class   %-46s %s/%s%s\n", p.c.name.c_str(), p.c.src.c_str(), p.c.conf.c_str(), p.c.bases.empty() ? "" : (" : " + p.c.bases[0]).c_str());
        else printf("  %-13s %-12s %-5s %-34s %s/%s  %s\n", RoleName(p.m.role), Hex(t.base + p.m.fn).c_str(), p.m.slot >= 0 ? std::to_string(p.m.slot).c_str() : "", p.m.cls.c_str(), p.m.src.c_str(), p.m.conf.c_str(), p.status == "changed" ? "(changed)" : ""); }
    size_t remain = 0; for (auto& p : props) if (p.status == "new" || p.status == "changed") ++remain; if (remain > shown) printf("  ... %zu more (--all, or --max N)\n", remain - shown);
    if (apply) printf("// wrote %zu record(s) (by=infer) to %s\n", wrote, annot::PathForBuild(t.sha).c_str());
    else printf("// nothing written. `class infer %s --apply` stores the proposals (user records are never touched); `class unassign` rejects one for good\n", t.module.c_str());
    return 0;
}

}  // namespace clsv
