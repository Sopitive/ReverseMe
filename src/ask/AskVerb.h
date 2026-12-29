#pragma once
// ask/AskVerb.h -- `reverseme ask <module> "<question>" ...`: put a question about many functions to
// Jev and get a ranked candidate list (docs/release/ASK.md). Included by Cli.cpp after the code and sql
// verbs; the older `ask <module> --tag <topic>` bundle keeps its own entry point (RunAsk).
#include "ask/AskVerb3.h"
#include <chrono>

namespace jask {

inline std::map<uint32_t, std::string> LoadTexts(rmsql::Db& cdb, const std::string& sha, const std::vector<uint32_t>& rvas) {
    std::map<uint32_t, std::string> out; std::string e; rmsql::Stmt s;
    if (s.prepare(cdb.get(), "SELECT rva, text FROM fn_text WHERE sha=?1 AND rva IN (" + IntList(rvas) + ")", e)) { s.t(1, sha);
        while (s.step() == SQLITE_ROW) out[(uint32_t)s.int64(0)] = s.text(1); }
    return out;
}

inline int DryRun(const AskArgs& A, const Plan& P, rmsql::Db& ro) {
    Estimate E = EstimateRun(A, P, ro);
    if (A.json) {
        printf("{\"dryRun\":true,\"module\":\"%s\",\"build\":\"%s\",\"questions\":%zu,\"selected\":%zu,\"skipped\":%zu,\"cachedPairs\":%zu,\"functionsToAsk\":%zu,\"requests\":%zu,"
               "\"meanStateChars\":%.0f,\"tokensPerRequest\":%.0f,\"inputTokens\":%.0f,\"usd\":%.4f,\"secondsAtMeasuredRate\":%.1f,\"secondsAtPublishedLimit\":%.1f,\"needsYes\":%s}\n",
               rmjson::Esc(P.T.modName).c_str(), P.T.sha.substr(0, 16).c_str(), P.qs.size(), P.fns.size(), P.skipped, P.pairsCached, P.toAsk.size(), P.toAsk.size(),
               E.meanChars, E.tokensPerReq, E.totalTokens, E.usd < 0 ? 0.0 : E.usd, E.secOpt, E.secLimit, P.toAsk.size() > 2000 ? "true" : "false");
        return 0;
    }
    printf("// ask --dry-run: %s (build %s), model %s, question set %s -- nothing is sent\n", P.T.modName.c_str(), P.T.sha.substr(0, 16).c_str(), P.be.describe().c_str(), kAskQuestionSetVersion);
    printf("classifier       %s  (from %s; change with --classifier or `reverseme classifier use`)\n", P.be.label().c_str(), P.be.from.c_str());
    printf("questions        %s\n", [&] { std::string s; for (auto& q : P.qs) s += (s.empty() ? "" : ", ") + q.id; return s; }().c_str());
    printf("selected         %s function(s)   [%s]%s\n", Thousands(P.fns.size()).c_str(), P.selectionText.c_str(),
           P.skipped ? ("   (" + std::to_string(P.skipped) + " more not in the index or outside --min-size/--max-size)").c_str() : "");
    printf("already answered %s (question, function) pair(s) found in the answers table%s\n", Thousands(P.pairsCached).c_str(), A.force ? "  (ignored: --force)" : "");
    printf("to ask           %s function(s), %s request(s) (one request per function carries all its missing questions)%s\n", Thousands(P.toAsk.size()).c_str(),
           Thousands(P.toAsk.size()).c_str(), P.droppedByBudget ? ("   [--budget-fns left " + std::to_string(P.droppedByBudget) + " for a later run]").c_str() : "");
    if (P.toAsk.empty()) { printf("// nothing to send: every selected function already has its answer (re-run without --dry-run to print the ranking from the cache)\n"); return 0; }
    printf("input tokens     ~%s per request (mean state %s chars from %zu sampled digest(s), at %.2f chars/token, plus the question text)  ->  ~%s tokens\n",
           Thousands((unsigned long long)E.tokensPerReq).c_str(), Thousands((unsigned long long)E.meanChars).c_str(), E.sampled, kCharsPerToken, Thousands((unsigned long long)E.totalTokens).c_str());
    if (E.usd < 0) printf("cost             unknown for this endpoint (set price_in / price_out in %s to see an estimate)\n", clf::ConfigPath().c_str());
    else if (P.be.kind == "jev") printf("cost             ~$%.2f at $%.3f per million input tokens (input-only billing -- check your TypeSafe console)\n", E.usd, P.be.usdInPerM);
    else if (P.be.kind == "google") printf("cost             ~$%.2f at $%.2f per million input tokens on the paid tier (the free tier costs nothing, but Google may use free-tier requests to improve its products)\n", E.usd, P.be.usdInPerM);
    else if (P.be.kind == "ai") printf("cost             ~$%.2f, input plus a short answer per question%s\n", E.usd, P.be.api.local() ? " (a model on this computer)" : ", billed to your own key");
    else printf("cost             ~$%.2f%s\n", E.usd, jev::IsLoopback(P.be.ep) ? " (a model on this computer)" : "");
    if (P.be.kind == "jev") printf("time             ~%s at the measured %.0f requests/s (--jobs 16); ~%s if held to the published 1,200 requests/minute (--jobs %d here)\n",
           Dur(E.secOpt).c_str(), kMeasuredFnPerSec, Dur(E.secLimit).c_str(), A.jobs);
    else if (P.be.kind == "google") printf("time             depends on your Gemini tier: the free tier allows 200 requests/minute and 50,000 tokens/minute (--jobs %d in parallel)\n", A.jobs);
    else printf("time             depends on the model: an LLM answers in seconds per request, not milliseconds (--jobs %d in parallel)\n", A.jobs);
    if (P.toAsk.size() > 2000) printf("// more than 2,000 functions: the real run needs --yes. Narrow first with --where (howto find-risky-functions), or cap it with --budget-fns N.\n");
    return 0;
}

} // namespace jask
