#pragma once
// Locate3.h -- `locate`'s CLI entry point: --dry-run, the real crawl, and the report.
// Included by Cli.cpp at the same point as ask/AskVerb.h (after the code and sql verbs), since it
// depends on the same sqldb/sqlq machinery ask already requires there.
#include "Locate2.h"

namespace jloc {

inline int DryRun(const LocateArgs& A, const std::vector<FnRef>& seeds, rmsql::Db& db) {
    if (A.json) {
        std::string o = "{\"dryRun\":true,\"question\":\"" + rmjson::Esc(A.question) + "\",\"seeds\":" +
                        std::to_string(seeds.size()) + ",\"maxRequests\":" + std::to_string(A.maxRequests) +
                        ",\"blind\":" + (A.blind ? "true" : "false") + ",\"seedList\":[";
        for (size_t i = 0; i < seeds.size(); ++i) {
            char h[16]; snprintf(h, sizeof h, "0x%X", seeds[i].rva);
            o += (i ? "," : "") + std::string("{\"rva\":\"") + h + "\",\"name\":\"" + rmjson::Esc(seeds[i].name) + "\"}";
        }
        o += "]}\n"; std::cout << o; return seeds.empty() ? 1 : 0;
    }
    printf("// locate --dry-run: \"%s\" -- nothing is sent\n", A.question.c_str());
    { clf::Backend be; std::string e; if (clf::Resolve(A.classifier, A.model, false, be, e)) printf("classifier         %s  (from %s)\n", be.label().c_str(), be.from.c_str()); else printf("classifier         not usable: %s\n", e.c_str()); }
    printf("seed function(s)   %zu\n", seeds.size());
    for (auto& s : seeds) printf("  %s+0x%X  %s\n", A.module.c_str(), s.rva, s.name.c_str());
    printf("max requests       %d (one classifier call per frontier visited or backtrack re-ask)\n", A.maxRequests);
    printf("max depth          %d hop(s)\n", A.maxDepth);
    printf("max options/hop    %d callee(s) plus SELF\n", A.maxOptions);
    printf("min confidence     %.2f\n", A.minConf);
    printf("min evidence       %.2f (a confident SELF with less evidence than this behind it is rejected, not reported --\n"
           "                   a tiny, content-free function can get a spuriously high confidence otherwise)\n", A.evidenceMin);
    { char vb[16]; snprintf(vb, sizeof vb, "%.2f", A.verifyMin);
      printf("verification       %s\n", A.noVerify ? "off (--no-verify: a passing SELF is reported unverified)" :
             ("on, min " + std::string(vb) + " (one extra request per SELF candidate: shown the actual decompiled C, "
              "asked whether it really implements the answer or just references a matching string/table entry)").c_str()); }
    printf("blind mode         %s\n", A.blind ? "on (names hidden from the classifier -- structural evidence only)" : "off");
    if (seeds.empty()) { printf("// no seed function found for this question's keywords; try --seed-strings a,b\n"); return 1; }
    // Preview the FIRST frontier Jev would be asked: SELF + the capped callee options, each with the
    // no-network gist (strings/calls) now attached. Nothing is sent -- this just shows what the crawl
    // will reason over, so the per-callee behaviour descriptions can be checked without spending budget.
    uint32_t rva = seeds[0].rva;
    std::vector<FnRef> opts = Callees(db, rva);
    auto kw = A.seedStrings.empty() ? Keywords(A.question) : A.seedStrings;
    CapOptions(db, opts, A.maxOptions, kw);
    std::vector<uint32_t> batch = { rva }; for (auto& o : opts) batch.push_back(o.rva);
    std::map<uint32_t, rmjson::Value> dig; std::string derr;
    printf("\n// first-frontier preview (seed %s) -- what the classifier would weigh, nothing sent:\n", DisplayName(seeds[0].name, rva, A.blind).c_str());
    printf("  SELF  = is %s itself the answer?\n", DisplayName(seeds[0].name, rva, A.blind).c_str());
    if (DigestBatch(A.module, batch, dig, derr)) {
        for (auto& o : opts) {
            std::string label = DisplayName(o.name, o.rva, A.blind);
            std::string gist = dig.count(o.rva) ? GistOf(dig[o.rva], A.blind) : "(no digest)";
            printf("  %-30s %s\n", label.c_str(), gist.c_str());
        }
    } else printf("  (digest unavailable: %s)\n", derr.c_str());
    return 0;
}

inline void PrintReport(const LocateArgs& A, std::vector<Hotspot> hotspots, int requests,
                        const std::map<uint32_t, std::pair<double, std::string>>& leads = {}) {
    std::sort(hotspots.begin(), hotspots.end(), [](const Hotspot& a, const Hotspot& b) { return a.prob > b.prob; });
    // Best leads: functions the crawl pointed at most strongly without any clearing the SELF bar.
    std::vector<std::pair<double, uint32_t>> lead;
    for (auto& kv : leads) if (kv.second.first > 0) lead.push_back({ kv.second.first, kv.first });
    std::sort(lead.begin(), lead.end(), [](auto& a, auto& b) { return a.first > b.first; });
    if (A.json) {
        std::string o = "{\"question\":\"" + rmjson::Esc(A.question) + "\",\"requests\":" + std::to_string(requests) + ",\"hotspots\":[";
        for (size_t i = 0; i < hotspots.size(); ++i) {
            const Hotspot& h = hotspots[i];
            char rv[16]; snprintf(rv, sizeof rv, "0x%X", h.rva);
            o += (i ? "," : "") + std::string("{\"rva\":\"") + rv + "\",\"name\":\"" + rmjson::Esc(DisplayName(h.name, h.rva, A.blind)) +
                 "\",\"prob\":" + std::to_string(h.prob) + ",\"verifyProb\":" + std::to_string(h.verifyProb) + ",\"path\":[";
            for (size_t j = 0; j < h.path.size(); ++j) {
                const PathStep& s = h.path[j];
                o += (j ? "," : "") + std::string("\"") + rmjson::Esc(DisplayName(s.name, s.rva, A.blind)) + "\"";
            }
            o += "]}";
        }
        o += "]}\n"; std::cout << o; return;
    }
    printf("\n// locate: \"%s\" -- %d request(s) sent\n", A.question.c_str(), requests);
    if (hotspots.empty()) {
        printf("// no candidate cleared the SELF bar (--min-conf %.2f / --evidence-min %.2f).\n", A.minConf, A.evidenceMin);
        if (!lead.empty()) {
            printf("// best lead(s) the crawl converged on -- inspect with `reverseme func %s <addr>`:\n", A.module.c_str());
            for (size_t i = 0; i < lead.size() && i < 3; ++i) {
                auto& nm = leads.at(lead[i].second);
                printf("//   %s+0x%X  %s   (confidence %.2f)\n", A.module.c_str(), lead[i].second, DisplayName(nm.second, lead[i].second, A.blind).c_str(), lead[i].first);
            }
        } else printf("// no leads either; try --max-requests/--max-depth, a different question, --seed-strings, or --from <fn>\n");
        return;
    }
    int n = 0;
    for (const Hotspot& h : hotspots) {
        printf("\n#%d  %s+0x%X  %s   p=%.2f%s\n", ++n, A.module.c_str(), h.rva, DisplayName(h.name, h.rva, A.blind).c_str(), h.prob,
               A.noVerify ? "  (unverified: --no-verify)" : (("  verify=" + std::to_string(h.verifyProb)).c_str()));
        std::string trail; for (auto& s : h.path) trail += (trail.empty() ? "" : " -> ") + DisplayName(s.name, s.rva, A.blind);
        printf("    path: %s%s%s\n", trail.c_str(), trail.empty() ? "" : " -> ", DisplayName(h.name, h.rva, A.blind).c_str());
    }
    printf("\n// a probability is not a proof: read each candidate before believing it (reverseme func %s <addr>).\n", A.module.c_str());
}

} // namespace jloc

static int RunLocate(int argc, char** argv) {
    jloc::LocateArgs A; std::string err;
    if (!jloc::ParseLocateArgs(argc, argv, A, err)) {
        std::cerr << "[ERROR] locate: " << err << "\n"
                     "usage: reverseme locate <module> \"<question>\" [--seed-strings a,b] [--blind] "
                     "[--max-requests N] [--max-depth N] [--max-options N] [--min-conf F] [--dry-run] [--json]\n";
        return rmhelp::UsageHint("locate");
    }
    sqldb::Target T;
    if (!sqldb::Resolve(A.module, "", T)) return 2;
    sqldb::Options O; O.quiet = A.quiet; bool built = false;
    if (!sqldb::Ensure(T, O, built, err)) { std::cerr << "[ERROR] locate: " << err << "\n"; return 3; }
    uint64_t base = T.base; rmsql::Db db;
    if (!sqlq::OpenReadOnly(db, T.dbPath, &base, err)) { std::cerr << "[ERROR] locate: " << err << "\n"; return 3; }

    std::vector<jloc::FnRef> seeds;
    std::vector<std::string> kw;
    if (!A.seedFns.empty() || !A.seedClasses.empty()) {   // --from / --from-class: crawl from exact functions / class clusters, no keyword seeding
        const rmnames::Provider& P = rmnames::For(T.modName, T.path, base);
        auto nmOf = [&](uint32_t r) { auto e = P.find(r); return e ? rmnames::Shown(*e) : std::string(); };
        std::set<uint32_t> given;
        for (auto& tok : A.seedFns) { uint32_t r = 0; std::string e2;
            if (rmnames::Resolve(P, tok, r, e2)) { std::string nm = nmOf(r); seeds.push_back({ r, nm.empty() ? tok : nm, 1.0 }); given.insert(r); }
            else std::cerr << "[WARN] locate --from: '" << tok << "' did not resolve to a function\n"; }
        for (auto& pat : A.seedClasses) {   // every method of each matching class becomes a seed
            std::map<uint32_t, std::string> cnames; std::set<uint32_t> methods = jloc::SeedByClass(db, pat, cnames, false);   // explicit: allow cls_<VA> too
            if (methods.empty()) std::cerr << "[WARN] locate --from-class: no class matched '" << pat << "'\n";
            for (uint32_t m : methods) { if (given.count(m)) continue; std::string nm = nmOf(m); if (nm.empty()) nm = cnames.count(m) ? cnames[m] : std::string();
                seeds.push_back({ m, nm, 1.0 }); given.insert(m); } }
        // Neighborhood: a downward-only crawl from the anchor misses the anchor's SIBLINGS (the real
        // target is often a sibling reached through a shared caller, not a descendant). Go UP to each
        // anchor's callers and add them + their callees (the anchor's siblings) as lower-scored seeds,
        // so "anchor near the target" works, not only "anchor directly above it". --no-near disables.
        if (!A.noNear) {
            std::set<uint32_t> add;
            for (uint32_t r : given) {
                for (uint32_t c : jloc::Callers(db, r)) { if (!given.count(c)) add.insert(c);
                    for (auto& sib : jloc::Callees(db, c)) if (!given.count(sib.rva)) add.insert(sib.rva); }
            }
            size_t cap = 40;
            for (uint32_t e : add) { if (seeds.size() >= cap) break; if (given.count(e)) continue;
                seeds.push_back({ e, nmOf(e), 0.7 }); }   // callers/siblings: explored after the given anchors
        }
    } else if (!A.seedRegistrations.empty()) {
        seeds = jloc::SeedFromRegistrations(A.module, A.seedRegistrations);
    } else {
        kw = A.seedStrings.empty() ? jloc::Keywords(A.question) : A.seedStrings;
        if (kw.empty()) { std::cerr << "[ERROR] locate: couldn't derive any keyword from the question; pass --seed-strings a,b\n"; return 2; }
        seeds = jloc::SeedFunctions(db, kw, 40, !A.blind);
    }

    if (A.dry) return jloc::DryRun(A, seeds, db);
    if (seeds.empty()) {
        std::cerr << "[ERROR] locate: no seed function found";
        if (!A.seedRegistrations.empty()) std::cerr << " (registrar names matching \"" << A.seedRegistrations << "\")\n";
        else { std::cerr << " (keywords: "; for (auto& k : kw) std::cerr << k << " "; std::cerr << ")\n"; }
        return 2;
    }

    clf::Backend be; std::string cerr_;
    if (!clf::Resolve(A.classifier, A.model, true, be, cerr_)) { std::cerr << "[ERROR] locate: " << cerr_ << "\n        (`locate --dry-run` sends nothing and needs no key.)\n"; return 2; }
    if (!A.quiet) fprintf(stderr, "[locate] classifier: %s (from %s)\n", be.describe().c_str(), be.from.c_str());

    jloc::Ctx ctx; ctx.db = &db; ctx.T = &T; ctx.blind = A.blind; ctx.quiet = A.quiet;
    ctx.cfg.be = be; ctx.cfg.jobs = 1; ctx.cfg.attempts = A.retries;
    ctx.cfg.qhash["locate"] = "locate";
    ctx.cfg.qhash["locate_verify"] = "locate_verify";
    if (!A.quiet) ctx.log = [](const std::string& s) { fprintf(stderr, "[locate] %s\n", s.c_str()); };

    jloc::RunQueueCrawl(ctx, A, seeds);
    jloc::PrintReport(A, ctx.hotspots, ctx.requests, ctx.leads);
    return ctx.hotspots.empty() ? 1 : 0;
}
