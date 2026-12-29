#pragma once
// ask/AskVerb1.h -- helpers of `ask` that touch the CLI's statics: digests for a batch of
// functions (the same `digest --json` classify feeds Jev), --list-questions, and the cost estimate.
#include <fcntl.h>
#include "ask/AskArgs.h"
#include "ask/AskRun.h"
#include <cmath>

namespace jask {

// Digest narrates on stdout (`// NOTE: scanned ...`); `ask` keeps stdout for its own table, so the
// narration goes to the null device for the duration (fd-level: the notes are printf()).
struct StdoutAside {
    int saved = -1;
    explicit StdoutAside(bool toStderr = false) {   // toStderr: keep the chatter visible (the decompile step), still off stdout
        fflush(stdout); std::cout.flush(); saved = dup(1);
        if (toStderr) { dup2(2, 1); return; }
#ifdef _WIN32
        int nul = open("NUL", O_WRONLY);
#else
        int nul = open("/dev/null", O_WRONLY);
#endif
        if (nul >= 0) { dup2(nul, 1); close(nul); }
    }
    ~StdoutAside() { if (saved < 0) return; fflush(stdout); std::cout.flush(); dup2(saved, 1); close(saved); }
};

inline bool DigestBatch(const std::string& module, const std::vector<uint32_t>& rvas, std::map<uint32_t, rmjson::Value>& out, std::string& err) {
    std::vector<std::string> a = { "rm", "digest", module };
    for (uint32_t r : rvas) { char b[16]; snprintf(b, sizeof b, "0x%X", r); a.push_back(b); }
    a.push_back("--max"); a.push_back(std::to_string(rvas.size() + 1)); a.push_back("--json");
    std::vector<char*> av; for (auto& s : a) av.push_back(const_cast<char*>(s.c_str()));
    std::string js; int rc;
    { StdoutAside quiet; rc = RunDigest((int)av.size(), av.data(), &js); }
    if (rc != 0 || js.empty()) { err = "the digest step produced nothing (exit " + std::to_string(rc) + ")"; return false; }
    rmjson::Value doc; std::string pe; if (!rmjson::Parse(js, doc, pe)) { err = "could not read the digest JSON: " + pe; return false; }
    const rmjson::Value& fns = doc["functions"];
    for (size_t i = 0; i < fns.size(); ++i) {
        std::string r = fns[i]["rva"].str("0"); uint32_t v = (uint32_t)strtoul(r.c_str() + (r.compare(0, 2, "0x") == 0 ? 2 : 0), nullptr, 16);
        out[v] = fns[i];
    }
    return true;
}

inline int ListQuestions(bool json) {
    auto qs = BuiltinQuestions();
    if (json) {
        std::string o = "{\"questionSet\":\"" + std::string(kAskQuestionSetVersion) + "\",\"questions\":[";
        for (size_t i = 0; i < qs.size(); ++i) {
            o += (i ? "," : "") + std::string("{\"id\":\"") + qs[i].id + "\",\"group\":\"" + qs[i].group + "\",\"title\":\"" + rmjson::Esc(qs[i].title) +
                 "\",\"options\":[\"yes\",\"no\",\"unclear\"],\"wantsText\":" + (qs[i].wantsText ? "true" : "false") + ",\"preselect\":\"" + rmjson::Esc(qs[i].hint) + "\"}";
        }
        printf("%s]}\n", o.c_str()); return 0;
    }
    printf("// question set %s -- every question is yes / no / unclear plus an evidence score (src/ask/AskQuestions.h)\n", kAskQuestionSetVersion);
    std::string group;
    for (auto& q : qs) {
        if (q.group != group) { group = q.group; printf("\n%s\n", group.c_str()); }
        printf("  %-28s %s%s\n", q.id.c_str(), q.title.c_str(), q.wantsText ? "   [better with --with-text]" : "");
        printf("  %-28s narrow with: %s\n", "", q.hint.c_str());
    }
    printf("\nask <module> --question <id>[,<id>...] (--where \"<SQL>\" | --names P | --fns FILE | --all) [--dry-run]\n"
           "your own: ask <module> \"<question>\" ...  or  --question-text \"...\" --options a,b,c  or  --questions-file questions.json\n");
    return 0;
}

// $ per million input tokens: the figure `classify` prints next to its token count (JevClassify's
// footer). An estimate to size a run, not an invoice.
static const double kUsdPerMTok = 0.042;
static const double kCharsPerToken = 0.92;      // measured on dense digest JSON (JevClassify.h, TrimState)
static const double kMeasuredFnPerSec = 57.0;   // `classify`, --jobs 16 (Cli.cpp RunClassify)
static const double kLimitReqPerSec = 20.0;     // the published 1,200 requests/minute

} // namespace jask
