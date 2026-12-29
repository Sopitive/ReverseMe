#pragma once
// ask/AskVerb3.h -- reporting and the annotation write of `ask`.
#include "ask/AskVerb2.h"

namespace jask {

struct Ranked { AnswerRow row; FnInfo fn; };

inline std::vector<Ranked> Rank(rmsql::Db& db, const Plan& P, const Question& q, const std::map<uint32_t, FnInfo>& info) {
    std::set<uint32_t> sel; for (auto& f : P.fns) sel.insert(f.rva);
    std::vector<Ranked> out;
    for (auto& r : LoadRows(db, q, P.qhash.at(q.id), sel)) { Ranked x; x.row = r; x.fn = info.at(r.rva); out.push_back(std::move(x)); }
    std::sort(out.begin(), out.end(), [](const Ranked& a, const Ranked& b) {
        if (a.row.pyes != b.row.pyes) return a.row.pyes > b.row.pyes;
        if (a.row.evidence != b.row.evidence) return a.row.evidence > b.row.evidence;
        return a.fn.rva < b.fn.rva; });
    return out;
}

inline std::string Thousands(unsigned long long v) { std::string s = std::to_string(v), o; int c = 0; for (size_t i = s.size(); i-- > 0;) { o.insert(o.begin(), s[i]); if (++c % 3 == 0 && i > 0) o.insert(o.begin(), ','); } return o; }

inline void PrintRanked(const AskArgs& A, const Question& q, const std::vector<Ranked>& r, const std::string& module) {
    size_t yes = 0, other = 0;
    std::map<std::string, size_t> by; for (auto& x : r) ++by[x.row.choice];
    std::string tally; for (auto& kv : by) tally += (tally.empty() ? "" : ", ") + std::to_string(kv.second) + " " + kv.first;
    (void)yes; (void)other;
    printf("\n== %s -- %s\n   %zu answered: %s   (ranked by p(%s); evidence 1.00 = the digest fully covers the question)\n",
           q.id.c_str(), q.title.c_str(), r.size(), tally.c_str(), q.options[0].c_str());
    printf("%4s  %7s  %-8s %-6s %7s  %s\n", "#", ("p(" + q.options[0] + ")").c_str(), "choice", "evid.", "size", "function");
    long shown = 0;
    for (auto& x : r) {
        if (shown >= A.limit) break;
        printf("%4ld  %7.3f  %-8s %-6.2f %7s  %s+0x%X  %s%s\n", ++shown, x.row.pyes, x.row.choice.c_str(), x.row.evidence, Thousands(x.fn.size).c_str(),
               module.c_str(), x.fn.rva, x.fn.name.c_str(), x.row.trimmed.empty() ? "" : "   [digest shortened]");
    }
    if ((long)r.size() > shown) printf("   ... %zu more (--limit N, or query the answers table: reverseme sql %s \"SELECT ... FROM answers_v WHERE question_id = '%s'\")\n",
                                       r.size() - (size_t)shown, module.c_str(), q.id.c_str());
}

inline std::string RankedJson(const Question& q, const std::vector<Ranked>& r, long limit) {
    std::string o = "{\"id\":\"" + rmjson::Esc(q.id) + "\",\"title\":\"" + rmjson::Esc(q.title) + "\",\"options\":[";
    for (size_t i = 0; i < q.options.size(); ++i) o += (i ? ",\"" : "\"") + rmjson::Esc(q.options[i]) + "\"";
    o += "],\"answered\":" + std::to_string(r.size()) + ",\"results\":[";
    long n = 0;
    for (auto& x : r) {
        if (limit > 0 && n >= limit) break;
        char h[16]; snprintf(h, sizeof h, "0x%X", x.fn.rva);
        char nums[160]; snprintf(nums, sizeof nums, "\"size\":%u,\"prob\":%.4f,\"p_first\":%.4f,\"evidence\":%.3f", x.fn.size, x.row.prob, x.row.pyes, x.row.evidence);
        std::string b = std::string(n ? "," : "") + "{\"rva\":\"" + h + "\",\"name\":\"" + rmjson::Esc(x.fn.name) + "\"," + nums + ",\"choice\":\"" + rmjson::Esc(x.row.choice) +
                        "\",\"trimmed\":" + (x.row.trimmed.empty() ? std::string("false") : "\"" + rmjson::Esc(x.row.trimmed) + "\"") + "}";
        o += b; ++n;
    }
    return o + "]}";
}

// --apply: the hunted option, with enough probability and evidence, becomes a tag (by=<jev|ai|llm>:<model>),
// merged onto what the store already knows; a human's record keeps its confidence.
inline int ApplyTags(const AskArgs& A, const Plan& P, const Question& q, const std::vector<Ranked>& r, const std::string& modName) {
    std::string tag = !A.tagName.empty() ? A.tagName : (!q.tag.empty() ? q.tag : q.id);
    auto cur = annot::Load(P.T.sha); int written = 0;
    for (auto& x : r) {
        if (x.row.choice != q.options[0] || x.row.pyes < A.minConf || x.row.evidence < A.evidenceMin) continue;
        annot::Record rec; auto it = cur.find(x.fn.rva); if (it != cur.end()) rec = it->second;
        rec.rva = x.fn.rva; rec.module = modName;
        if (!rec.hasTag(tag)) rec.tags.push_back(tag);
        std::sort(rec.tags.begin(), rec.tags.end());
        char ev[256]; snprintf(ev, sizeof ev, "%s %s / %s: %s=%s(p%.2f) evidence=%.2f", P.be.byPrefix().c_str(), x.row.model.empty() ? "?" : x.row.model.c_str(), q.version.c_str(), q.id.c_str(), x.row.choice.c_str(), x.row.pyes, x.row.evidence);
        const bool priorIsHuman = !rec.by.empty() && !clf::IsModelBy(rec.by);
        if (!priorIsHuman) { rec.confidence = x.row.pyes >= A.highConf ? "high" : "med"; rec.evidence = ev; rec.by = P.be.byPrefix() + ":" + (x.row.model.empty() ? P.be.model : x.row.model); }
        else rec.evidence = rec.evidence.empty() ? ev : rec.evidence + "  ||  " + ev;
        rec.ts = annot::NowStamp();
        std::string werr; if (!annot::Append(P.T.sha, rec, werr)) { std::cerr << "[ERROR] " << werr << "\n"; return -1; }
        ++written;
    }
    return written;
}

} // namespace jask
