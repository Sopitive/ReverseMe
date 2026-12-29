#pragma once
// ask/AskVerb2.h -- planning an `ask` run: the questions, the module database, the selection, what the
// cache already answers, and the dry-run estimate.
#include "ask/AskVerb1.h"

namespace jask {

struct Plan {
    std::vector<Question> qs; std::map<std::string, std::string> qhash;
    sqldb::Target T; std::vector<FnInfo> fns; size_t skipped = 0;
    std::map<std::string, std::set<uint32_t>> have;                // question id -> rvas already answered
    std::vector<uint32_t> toAsk;                                   // functions with at least one question missing
    std::map<uint32_t, std::vector<const Question*>> need;
    size_t pairsCached = 0, pairsToAsk = 0, droppedByBudget = 0;
    std::string selectionText;
    clf::Backend be;                                               // the classifier (credentials checked only for a real run)
};

inline bool BuildQuestions(const AskArgs& A, std::vector<Question>& qs, std::string& err) {
    auto lib = BuiltinQuestions();
    for (auto& id : A.libIds) {
        if (id == "all") { for (auto& q : lib) qs.push_back(q); continue; }
        bool f = false; for (auto& q : lib) if (q.id == id) { qs.push_back(q); f = true; }
        if (!f) { err = "no library question '" + id + "' (reverseme ask --list-questions)"; return false; }
    }
    if (!A.questionsFile.empty() && !LoadQuestionsFile(A.questionsFile, qs, err)) return false;
    if (!A.freeText.empty()) qs.push_back(CustomQuestion(A.freeText, A.qid, A.options, A.criteria));
    if (qs.empty()) { err = "no question: give a question in quotes, --question <id> (--list-questions), --question-text or --questions-file"; return false; }
    std::set<std::string> ids;
    for (auto& q : qs) {
        if (!ids.insert(q.id).second) { err = "two questions share the id '" + q.id + "'"; return false; }
        if (q.options.size() < 2) { err = "question " + q.id + " needs at least two options"; return false; }
    }
    if (!A.tagName.empty() && qs.size() != 1) { err = "--tag NAME names the tag of ONE question; " + std::to_string(qs.size()) + " are selected (each tags with its own id otherwise)"; return false; }
    return true;
}

inline std::string SelText(const Selection& S) {
    std::string s;
    for (auto& w : S.where) s += (s.empty() ? "" : " AND ") + std::string("--where \"") + w + "\"";
    if (!S.names.empty()) s += (s.empty() ? "" : " AND ") + std::string("--names ") + S.names;
    if (!S.fnsFile.empty()) s += (s.empty() ? "" : " AND ") + std::string("--fns ") + S.fnsFile;
    if (!S.fnTokens.empty()) s += (s.empty() ? "" : " AND ") + std::to_string(S.fnTokens.size()) + " listed function(s)";
    if (S.all) s += (s.empty() ? "" : " AND ") + std::string("--all");
    return s;
}

inline int MakePlan(const AskArgs& A, Plan& P) {
    std::string err;
    if (!BuildQuestions(A, P.qs, err)) { std::cerr << "[ERROR] ask: " << err << "\n"; return 2; }
    if (!A.sel.any()) { std::cerr << "[ERROR] ask: nothing selected: give --where \"<SQL>\", --names PATTERN, --fns FILE, --all or function addresses\n"; return 2; }
    if (!clf::Resolve(A.classifier, A.model, false, P.be, err)) { std::cerr << "[ERROR] ask: " << err << "\n"; return 2; }
    if (!sqldb::Resolve(A.module, "", P.T)) return 2;
    sqldb::Options O; O.quiet = A.quiet; bool built = false;
    if (!sqldb::Ensure(P.T, O, built, err)) { std::cerr << "[ERROR] ask: " << err << "\n"; return 3; }
    uint64_t base = P.T.base;
    {   // the selection runs on the read-only database; the answers go to a second, writable connection
        rmsql::Db ro; if (!sqlq::OpenReadOnly(ro, P.T.dbPath, &base, err)) { std::cerr << "[ERROR] ask: " << err << "\n"; return 3; }
        if (!SelectFns(ro, A.sel, P.fns, P.skipped, err)) { std::cerr << "[ERROR] ask: " << err << "\n"; return 2; }
    }
    P.selectionText = SelText(A.sel);
    rmsql::Db db; if (!db.open(P.T.dbPath, SQLITE_OPEN_READWRITE, err) || !EnsureAnswersTable(db, err)) { std::cerr << "[ERROR] ask: " << err << "\n"; return 3; }
    for (auto& q : P.qs) {
        std::string h = QHash(q, A.withText, P.be.label()); P.qhash[q.id] = h;
        P.have[q.id] = A.force ? std::set<uint32_t>() : CachedRvas(db, q, h);
    }
    for (auto& f : P.fns) {
        std::vector<const Question*> miss;
        for (auto& q : P.qs) { if (P.have[q.id].count(f.rva)) ++P.pairsCached; else miss.push_back(&q); }
        if (!miss.empty()) { P.toAsk.push_back(f.rva); P.need[f.rva] = std::move(miss); }
    }
    if (A.budgetFns > 0 && (long)P.toAsk.size() > A.budgetFns) {
        P.droppedByBudget = P.toAsk.size() - (size_t)A.budgetFns;
        for (size_t i = (size_t)A.budgetFns; i < P.toAsk.size(); ++i) P.need.erase(P.toAsk[i]);
        P.toAsk.resize((size_t)A.budgetFns);
    }
    for (auto& kv : P.need) P.pairsToAsk += kv.second.size();
    return 0;
}

struct Estimate { double meanChars = 0, tokensPerReq = 0, totalTokens = 0, usd = 0, secOpt = 0, secLimit = 0; size_t sampled = 0; };

// mean state size from up to 120 evenly spaced functions of the to-ask set (digest + imports, no model call)
inline Estimate EstimateRun(const AskArgs& A, const Plan& P, rmsql::Db& ro) {
    Estimate E; size_t n = P.toAsk.size(); if (!n) return E;
    std::vector<uint32_t> sample; size_t step = std::max<size_t>(1, n / 120);
    for (size_t i = 0; i < n && sample.size() < 120; i += step) sample.push_back(P.toAsk[i]);
    std::map<uint32_t, rmjson::Value> d; std::string err; ImportInfo imps; LoadImports(ro, sample, imps);
    double chars = 0; size_t k = 0;
    if (DigestBatch(P.T.modName, sample, d, err))
        for (auto& kv : d) { std::string tr; rmjson::Value st = MakeState(kv.second, kv.first, imps, nullptr, 0, tr);
            double extra = A.withText ? (double)std::min<size_t>(A.textCap, 2400) : 0.0; chars += (double)rmjson::Dump(st).size() + extra; ++k; }
    E.sampled = k; E.meanChars = k ? chars / (double)k : 12000.0;
    std::vector<const Question*> all; for (auto& q : P.qs) all.push_back(&q);
    double qchars = (double)rmjson::Dump(RequestQuestions(all)).size();
    E.tokensPerReq = E.meanChars / kCharsPerToken + qchars / 3.6;
    E.totalTokens = E.tokensPerReq * (double)n; E.usd = clf::EstimateUsd(P.be, E.totalTokens, (double)n, (double)P.qs.size() * 2.0);
    double rate = kMeasuredFnPerSec * std::min(1.0, A.jobs / 16.0);
    E.secOpt = (double)n / rate; E.secLimit = (double)n / kLimitReqPerSec;
    return E;
}

inline std::string Dur(double s) {
    char b[48]; if (s < 90) snprintf(b, sizeof b, "%.0f s", s); else if (s < 5400) snprintf(b, sizeof b, "%.1f min", s / 60); else snprintf(b, sizeof b, "%.1f h", s / 3600);
    return b;
}

} // namespace jask
