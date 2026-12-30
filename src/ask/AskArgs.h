#pragma once
// ask/AskArgs.h -- the command line of `reverseme ask <module> "<question>" ...` and the rule that
// tells it from the older bundle form (`ask <module> --tag <topic>` / `ask <module> <addr>...`).
#include "ask/AskForm.h"
#include "ask/AskSelect.h"
#include "ask/AskModel.h"

namespace jask {

struct AskArgs {
    std::string module, dll, freeText, qid, questionsFile, model, classifier, tagName, outFile;
    std::vector<std::string> libIds, options, criteria, pos;
    Selection sel;
    bool listQuestions = false, json = false, dry = false, yes = false, force = false, apply = false, withText = false, quiet = false;
    long limit = 30, budgetFns = 0, batch = 400; int jobs = 8, retries = 4; size_t textCap = 14000;
    double minConf = 0.70, highConf = 0.85, evidenceMin = 0.5;
};

inline void SplitCsv(const std::string& v, std::vector<std::string>& out) {
    size_t p = 0; while (p <= v.size()) { size_t c = v.find(',', p); std::string t = v.substr(p, c == std::string::npos ? std::string::npos : c - p);
        while (!t.empty() && t.front() == ' ') t.erase(0, 1); while (!t.empty() && t.back() == ' ') t.pop_back();
        if (!t.empty()) out.push_back(t); if (c == std::string::npos) break; p = c + 1; }
}

inline bool ParseAskArgs(int argc, char** argv, AskArgs& A, std::string& err) {
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i]; auto nx = [&]() -> std::string { if (i + 1 >= argc) { err = a + " needs a value"; return std::string(); } return argv[++i]; };
        if (!err.empty()) return false;
        if (a == "--question") SplitCsv(nx(), A.libIds);
        else if (a == "--question-text") A.freeText = nx();
        else if (a == "--questions-file" || a == "--questions") A.questionsFile = nx();
        else if (a == "--id") A.qid = nx();
        else if (a == "--options") SplitCsv(nx(), A.options);
        else if (a == "--criteria") A.criteria.push_back(nx());
        else if (a == "--where") A.sel.where.push_back(nx());
        else if (a == "--fns") A.sel.fnsFile = nx();
        else if (a == "--names") A.sel.names = nx();
        else if (a == "--all") A.sel.all = true;
        else if (a == "--min-size") A.sel.minSize = atol(nx().c_str());
        else if (a == "--max-size") A.sel.maxSize = atol(nx().c_str());
        else if (a == "--limit") A.limit = atol(nx().c_str());
        else if (a == "--jobs") A.jobs = atoi(nx().c_str());
        else if (a == "--retries") A.retries = atoi(nx().c_str());
        else if (a == "--batch") A.batch = atol(nx().c_str());
        else if (a == "--budget-fns") A.budgetFns = atol(nx().c_str());
        else if (a == "--min-conf") A.minConf = atof(nx().c_str());
        else if (a == "--high-conf") A.highConf = atof(nx().c_str());
        else if (a == "--evidence-min") A.evidenceMin = atof(nx().c_str());
        else if (a == "--model") A.model = nx();
        else if (a == "--classifier") A.classifier = nx();
        else if (a == "--tag") A.tagName = nx();
        else if (a == "--dll") A.dll = nx();
        else if (a == "--text-cap") A.textCap = (size_t)atol(nx().c_str());
        else if (a == "--dry-run" || a == "-n") A.dry = true;
        else if (a == "--yes" || a == "-y") A.yes = true;
        else if (a == "--force") A.force = true;
        else if (a == "--apply") A.apply = true;
        else if (a == "--with-text") A.withText = true;
        else if (a == "--json") A.json = true;
        else if (a == "--list-questions") A.listQuestions = true;
        else if (a == "--quiet" || a == "-q") A.quiet = true;
        else if (a.size() > 1 && a[0] == '-') { err = "unknown option " + a; return false; }
        else A.pos.push_back(a);
    }
    if (!err.empty()) return false;
    if (A.jobs < 1) A.jobs = 1; if (A.jobs > 32) A.jobs = 32; if (A.batch < 1) A.batch = 1;
    if (A.listQuestions) return true;
    if (A.pos.empty()) { err = "missing <module>"; return false; }
    A.module = A.pos[0];
    size_t first = 1;
    if (A.pos.size() > 1) {   // positional 2: a library id or a free-text question; the rest are functions
        bool isId = false; for (auto& q : BuiltinQuestions()) if (A.pos[1] == q.id) isId = true;
        if (isId) { A.libIds.push_back(A.pos[1]); first = 2; }
        else if (A.pos[1].find_first_of(" \t") != std::string::npos && A.freeText.empty()) { A.freeText = A.pos[1]; first = 2; }
    }
    for (size_t i = first; i < A.pos.size(); ++i) A.sel.fnTokens.push_back(A.pos[i]);
    return true;
}

} // namespace jask
