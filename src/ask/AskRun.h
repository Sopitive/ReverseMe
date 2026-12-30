#pragma once
// ask/AskRun.h -- one batch of requests: a worker pool (the same shape as classify's: `jobs` threads,
// one keep-alive connection each, JevClient.h's 429/5xx back-off), the response -> AnswerRow rules, and
// the abort conditions (a rejected key, a run of failures) that stop a long run early and resumably.
#include "ask/AskDb.h"
#include "ask/AskState.h"
#include <atomic>
#include <mutex>
#include <thread>

namespace jask {

struct Job { uint32_t rva = 0; std::string name; rmjson::Value state; std::vector<const Question*> qs; std::string trimmed; bool withText = false; };

struct RunConfig {
    clf::Backend be;
    std::map<std::string, std::string> qhash;       // question id -> hash
    int jobs = 8, attempts = 4, maxConsecutiveFailures = 25;
};

struct RunStats {
    std::atomic<size_t> ok{ 0 }, failed{ 0 }, tokens{ 0 }, requests{ 0 }, retried{ 0 };
    std::atomic<bool> abort{ false };
    std::mutex mu; std::string abortWhy; std::map<std::string, size_t> errors;     // message -> count
    std::atomic<int> consecutive{ 0 };
    void fail(const std::string& msg) { std::lock_guard<std::mutex> g(mu); ++errors[msg.size() > 160 ? msg.substr(0, 160) : msg]; }
};

// The probability of the question's first option, from whatever the response carries.
inline double ProbOf(const jevc::Answer& a, const std::string& opt) {
    if (a.choice == opt) return a.confidence;
    for (auto& p : a.topProbs) if (p.first == opt) return p.second;
    return 0.0;
}

inline bool ToRow(const jevc::Classification& c, const Question& q, const std::string& qhash, const std::string& trimmed, bool withText,
                  uint32_t rva, AnswerRow& r, std::string& why) {
    const jevc::Answer* a = c.find(q.id);
    if (!a || a->type != "choice" || a->choice.empty()) { why = "no usable answer for " + q.id; return false; }
    r.qid = q.id; r.version = q.version; r.qhash = qhash; r.rva = rva; r.choice = a->choice; r.prob = a->confidence;
    r.pyes = q.options.empty() ? 0.0 : ProbOf(*a, q.options[0]);
    r.model = c.model; r.tokens = c.inputTokens; r.trimmed = trimmed; r.withText = withText; r.ts = rmcode::NowUtc();
    const jevc::Answer* e = c.find(EvidenceId(q));
    if (e && e->type == "score") { r.score = e->score; r.evidence = e->scoreMax > 0 ? std::min(1.0, e->score / e->scoreMax) : 1.0; }
    else { r.score = -1; r.evidence = 1.0; }
    return true;
}

inline void AskBatch(const RunConfig& C, const std::vector<Job>& jobs, std::vector<AnswerRow>& rows, RunStats& S) {
    std::mutex rm; std::atomic<size_t> next{ 0 };
    auto worker = [&]() {
        for (;;) {
            if (S.abort.load()) return;
            size_t i = next.fetch_add(1); if (i >= jobs.size()) return;
            const Job& j = jobs[i];
            ++S.requests;
            jev::Result r = clf::Ask(C.be, j.state, RequestQuestions(j.qs), C.attempts);
            if (r.attempts > 1) S.retried += (size_t)(r.attempts - 1);
            std::string msg;
            if (!r.err.empty()) msg = "transport: " + r.err;
            else if (r.status == 401 || r.status == 403 || r.status == 402) {
                std::lock_guard<std::mutex> g(S.mu);
                S.abortWhy = r.status == 402 ? r.body : "HTTP " + std::to_string(r.status) + ": the API key was rejected" + (r.body.empty() || r.body[0] == '{' ? std::string() : " (" + r.body.substr(0, 200) + ")");
                S.abort = true; ++S.failed; ++S.errors[S.abortWhy]; return; }
            else if (r.status != 200) msg = "HTTP " + std::to_string(r.status) + ": " + (r.body.size() > 120 ? r.body.substr(0, 120) : r.body);
            jevc::Classification c;
            if (msg.empty()) { std::string perr; if (!jevc::ParseAnswers(r.body, c, perr)) msg = "unreadable response: " + perr; }
            if (!msg.empty()) {
                ++S.failed; S.fail(msg);
                if (S.consecutive.fetch_add(1) + 1 >= C.maxConsecutiveFailures) {
                    std::lock_guard<std::mutex> g(S.mu); if (!S.abort) { S.abortWhy = std::to_string(C.maxConsecutiveFailures) + " failures in a row (last: " + msg + ")"; S.abort = true; } }
                continue;
            }
            S.consecutive = 0; S.tokens += (size_t)c.inputTokens;
            std::vector<AnswerRow> mine; bool partial = false;
            for (const Question* q : j.qs) {
                AnswerRow row; std::string why;
                if (ToRow(c, *q, C.qhash.at(q->id), j.trimmed, j.withText, j.rva, row, why)) mine.push_back(std::move(row)); else { partial = true; S.fail(why); }
            }
            if (partial) ++S.failed; else ++S.ok;
            std::lock_guard<std::mutex> g(rm); for (auto& x : mine) rows.push_back(std::move(x));
        }
    };
    std::vector<std::thread> pool; int n = std::max(1, std::min<int>(C.jobs, (int)jobs.size()));
    for (int k = 0; k < n; ++k) pool.emplace_back(worker);
    for (auto& t : pool) t.join();
}

} // namespace jask
