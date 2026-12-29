#pragma once
// ask/AskMain.h -- the run loop of `ask` (the batches), and the verb entry point RunAskQuestions.
#include "ask/AskVerb.h"

namespace jask {

inline int RunLoop(const AskArgs& A, Plan& P, rmsql::Db& ro, RunStats& S, double& seconds, size_t& askedFns) {
    clf::Backend be; std::string cerr_;
    if (!clf::Resolve(A.classifier, A.model, true, be, cerr_)) { std::cerr << "[ERROR] ask: " << cerr_ << "\n        (`ask --dry-run` sends nothing and needs no key.)\n"; return 2; }
    if (!A.quiet) fprintf(stderr, "[ask] classifier: %s (from %s)\n", be.describe().c_str(), be.from.c_str());
    std::string err; rmsql::Db wdb;
    if (!wdb.open(P.T.dbPath, SQLITE_OPEN_READWRITE, err)) { std::cerr << "[ERROR] ask: " << err << "\n"; return 3; }
    rmsql::Db cdb; bool haveText = false;
    if (A.withText) {   // the decompiled C comes from the code index; index it first when this module is not in it
        std::string cpath = rmcode::DefaultCodeDb(), e2; rmsql::Db rw;
        if (!rmcode::OpenCodeDb(rw, cpath, true, e2)) { std::cerr << "[ERROR] ask --with-text: " << e2 << "\n"; return 3; }
        std::set<uint32_t> hadText; { std::string e3; rmsql::Stmt q; q.prepare(rw.get(), "SELECT rva FROM fn_text WHERE sha=?1", e3); q.t(1, P.T.sha);
                                       while (q.step() == SQLITE_ROW) hadText.insert((uint32_t)q.int64(0)); }
        std::vector<uint32_t> missing; for (uint32_t r : P.toAsk) if (!hadText.count(r)) missing.push_back(r);
        if (!missing.empty()) {   // decompile just those (decompile-all --list --resume into the module's cache tree), then ingest without pruning
            std::string dir = bincache::BinCacheDir(P.T.sha) + "/" + P.T.sha.substr(0, 16) + ".dcall", list = dir + ".list";
            { std::ofstream lf(list, std::ios::binary); for (uint32_t r : missing) lf << "0x" << std::hex << r << "\n"; }
            fprintf(stderr, "[ask] --with-text: %zu selected function(s) have no decompiled text yet -- decompiling them (decompile-all --list --resume, cached in %s)\n", missing.size(), dir.c_str());
            rmcode::CodeArgs ca; ca.decompiled = A.module; ca.quiet = A.quiet; ca.refresh = true; ca.keepOthers = true; ca.dcArgs = { "--list", list };
            rmcode::IndexStats ist; int rc; { StdoutAside aside(true); rc = rmcode::IngestDecompiled(rw, ca, ist); } if (rc) return rc;   // stdout stays the ranking / one JSON document
        }
        rw.close();
        if (!rmcode::OpenCodeDb(cdb, cpath, false, e2)) { std::cerr << "[ERROR] ask --with-text: " << e2 << "\n"; return 3; }
        haveText = true;
    }
    RunConfig C; C.be = be; C.jobs = A.jobs; C.attempts = A.retries; C.qhash = P.qhash;
    auto t0 = std::chrono::steady_clock::now();
    for (size_t off = 0; off < P.toAsk.size() && !S.abort; off += (size_t)A.batch) {
        std::vector<uint32_t> ids(P.toAsk.begin() + off, P.toAsk.begin() + std::min(P.toAsk.size(), off + (size_t)A.batch));
        std::map<uint32_t, rmjson::Value> dig; ImportInfo imps; LoadImports(ro, ids, imps);
        if (!DigestBatch(P.T.modName, ids, dig, err)) { std::cerr << "[ERROR] ask: " << err << "\n"; return 3; }
        std::map<uint32_t, std::string> texts; if (haveText) texts = LoadTexts(cdb, P.T.sha, ids);
        std::vector<Job> jobs;
        for (uint32_t r : ids) {
            auto d = dig.find(r); if (d == dig.end()) { S.fail("no digest for 0x" + std::to_string(r)); ++S.failed; continue; }
            Job j; j.rva = r; j.qs = P.need[r]; j.withText = haveText;
            auto tx = texts.find(r);
            j.state = MakeState(d->second, r, imps, tx != texts.end() ? &tx->second : nullptr, A.textCap, j.trimmed);
            jobs.push_back(std::move(j));
        }
        std::vector<AnswerRow> rows; AskBatch(C, jobs, rows, S); askedFns += jobs.size();
        if (!rows.empty() && !WriteRows(wdb, rows, err)) { std::cerr << "[ERROR] ask: " << err << "\n"; return 3; }
        double el = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        if (!A.quiet) fprintf(stderr, "[ask] %zu/%zu function(s) asked, %zu ok, %zu failed, %.1f/s, %zu input tokens\n", std::min(P.toAsk.size(), off + (size_t)A.batch), P.toAsk.size(),
                              S.ok.load(), S.failed.load(), el > 0 ? (double)askedFns / el : 0.0, S.tokens.load());
    }
    seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return 0;
}

} // namespace jask

static int RunAskQuestions(int argc, char** argv) {
    jask::AskArgs A; std::string err;
    if (!jask::ParseAskArgs(argc, argv, A, err)) {
        std::cerr << "[ERROR] ask: " << err << "\n"
                     "usage: reverseme ask <module> \"<question>\" (--where \"<SQL>\" | --names PATTERN | --fns FILE | --all | <addr>...) [--dry-run] [--json]\n"
                     "       reverseme ask <module> --question <id>[,<id>...] ...        reverseme ask --list-questions\n";
        return rmhelp::UsageHint("ask");
    }
    if (A.listQuestions) return jask::ListQuestions(A.json);
    jask::Plan P; int rc = jask::MakePlan(A, P); if (rc) return rc;
    uint64_t base = P.T.base; rmsql::Db ro;
    if (!sqlq::OpenReadOnly(ro, P.T.dbPath, &base, err)) { std::cerr << "[ERROR] ask: " << err << "\n"; return 3; }
    if (A.dry) return jask::DryRun(A, P, ro);
    if (P.fns.empty()) { std::cerr << "[ERROR] ask: the selection is empty (" << P.selectionText << ")\n"; return 2; }
    if (P.toAsk.size() > 2000 && !A.yes) {
        std::cerr << "[ERROR] ask: " << P.toAsk.size() << " functions would be sent to the classifier (more than 2,000): add --yes to go ahead, --budget-fns N to cap the run, or narrow --where.\n";
        jask::DryRun(A, P, ro); return 2;
    }
    jask::RunStats S; double secs = 0; size_t askedFns = 0;
    if (!P.toAsk.empty()) { rc = jask::RunLoop(A, P, ro, S, secs, askedFns); if (rc) return rc; }
    // the ranking comes from the answers table: this run's answers and the cached ones alike
    std::map<uint32_t, jask::FnInfo> info; for (auto& f : P.fns) info[f.rva] = f;
    rmsql::Db rdb; if (!rdb.open(P.T.dbPath, SQLITE_OPEN_READONLY, err)) { std::cerr << "[ERROR] ask: " << err << "\n"; return 3; }
    std::vector<std::vector<jask::Ranked>> ranked; int tagged = 0;
    for (auto& q : P.qs) { ranked.push_back(jask::Rank(rdb, P, q, info)); }
    if (A.apply || !A.tagName.empty()) for (size_t i = 0; i < P.qs.size(); ++i) { int w = jask::ApplyTags(A, P, P.qs[i], ranked[i], P.T.modName); if (w < 0) return 2; tagged += w; }
    double usd = clf::EstimateUsd(P.be, (double)S.tokens.load(), (double)askedFns, (double)P.qs.size() * 2.0);
    if (A.json) {
        std::string o = "{\"module\":\"" + rmjson::Esc(P.T.modName) + "\",\"build\":\"" + P.T.sha.substr(0, 16) + "\",\"model\":\"" + rmjson::Esc(P.be.model) + "\",\"classifier\":\"" + rmjson::Esc(P.be.label()) + "\",\"questionSet\":\"" +
                        jask::kAskQuestionSetVersion + "\",\"selected\":" + std::to_string(P.fns.size()) + ",\"cachedPairs\":" + std::to_string(P.pairsCached) +
                        ",\"asked\":" + std::to_string(askedFns) + ",\"ok\":" + std::to_string(S.ok.load()) + ",\"failed\":" + std::to_string(S.failed.load()) +
                        ",\"retries\":" + std::to_string(S.retried.load()) + ",\"inputTokens\":" + std::to_string(S.tokens.load()) + ",\"tagged\":" + std::to_string(tagged) +
                        ",\"aborted\":" + (S.abort ? "\"" + rmjson::Esc(S.abortWhy) + "\"" : std::string("false")) + ",\"questions\":[";
        for (size_t i = 0; i < P.qs.size(); ++i) o += (i ? "," : "") + jask::RankedJson(P.qs[i], ranked[i], A.limit);
        std::cout << o << "]}\n";
    } else {
        for (size_t i = 0; i < P.qs.size(); ++i) jask::PrintRanked(A, P.qs[i], ranked[i], P.T.modName);
        std::string cost = usd < 0 ? std::string("cost unknown") : [&] { char b[32]; snprintf(b, sizeof b, "~$%.4f", usd); return std::string(b); }();
        printf("\n// %zu function(s) selected, %zu pair(s) from the cache, %zu function(s) asked in %.1f s (%s): %zu ok, %zu failed, %zu input tokens (%s)\n", P.fns.size(), P.pairsCached,
               askedFns, secs, P.be.label().c_str(), S.ok.load(), S.failed.load(), S.tokens.load(), cost.c_str());
        if (P.droppedByBudget) printf("// --budget-fns stopped the run; %zu function(s) are still unanswered: run the same command again to continue\n", P.droppedByBudget);
        if (A.apply || !A.tagName.empty()) printf("// %d tag(s) written to the annotation store (by=%s)\n", tagged, P.be.label().c_str());
        printf("// a probability is not a proof: this is a triage list. Read each candidate before believing it (reverseme func %s <addr>).\n", P.T.modName.c_str());
    }
    if (S.abort) std::cerr << "[ask] stopped early: " << S.abortWhy << ". Answers received so far are saved; run the same command again to continue.\n";
    if (S.failed.load()) { for (auto& kv : S.errors) std::cerr << "[ask] " << kv.second << " x " << kv.first << "\n"; }
    if (S.abort && S.abortWhy.find("rejected") != std::string::npos) return 2;
    return S.failed.load() || S.abort ? 4 : 0;
}
