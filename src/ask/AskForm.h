#pragma once
// ask/AskForm.h -- is this `ask` command line the question form (`ask <module> "<question>" ...`) or the
// older bundle form (`ask <module> --tag <topic>`)? Shared by the dispatcher and the MCP access
// classifier, so it has no dependencies beyond the question library.
#include "ask/AskQuestions.h"
#include <string>
#include <vector>

namespace jask {

// flags only this form has; `--tag` and `--dll` exist in both, so they do not decide
inline bool IsQuestionForm(int argc, char** argv) {
    static const char* const kOnly[] = { "--question", "--question-text", "--questions-file", "--list-questions", "--where", "--fns", "--names",
        "--all", "--options", "--criteria", "--dry-run", "--force", "--yes", "--with-text", "--budget-fns", "--min-conf", "--limit", "--jobs",
        "--apply", "--json", "--min-size", "--max-size", "--id", "--model", "--retries", "--batch", "--high-conf", "--evidence-min", nullptr };
    std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        for (int k = 0; kOnly[k]; ++k) if (a == kOnly[k]) return true;
        if (a.size() > 1 && a[0] == '-') { if ((a == "--tag" || a == "--dll" || a == "--budget" || a == "--max") && i + 1 < argc) ++i; continue; }
        pos.push_back(a);
    }
    for (auto& p : pos) if (p.find_first_of(" \t") != std::string::npos) return true;
    if (pos.size() >= 2) for (auto& q : BuiltinQuestions()) if (pos[1] == q.id) return true;
    return false;
}

} // namespace jask
