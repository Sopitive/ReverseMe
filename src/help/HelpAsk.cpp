// HelpAsk.cpp -- the `ask` topic (question library, cost model, reading results) and the recipes that
// use `ask` and `code` (category: query). Wording of the questions: ask/AskQuestions.h.
#include "help/HelpData.h"
#include "ask/AskQuestions.h"

namespace rmhelp {

void AddTopicsAsk(std::vector<Topic>& v) {
    static std::string body;
    body =
        "`reverseme ask <module> \"<question>\" ...` puts ONE question to the classifier model about MANY\n"
        "functions and prints a ranked candidate list. Every question is a closed set: yes / no / unclear (or your\n"
        "own options), a probability over them, and an evidence score (0..2) saying how much of the digest\n"
        "bears on the question. The function is shown to the model as its `digest --json`, plus `importCalls` (an unnamed\n"
        "import thunk is named: sub_18078933C = VCRUNTIME140.dll!_CxxThrowException), plus with --with-text the\n"
        "decompiled C. Results are rows of table `answers` (view answers_v) and, with --apply, tags in the store.\n"
        "A probability is not a proof: the list is for triage; read each candidate.\n\n"
        "Question set " + std::string(jask::kAskQuestionSetVersion) + " (reverseme ask --list-questions; the wording is src/ask/AskQuestions.h):\n";
    for (auto& q : jask::BuiltinQuestions()) {
        body += "\n  " + q.id + "  [" + q.group + (q.wantsText ? ", better with --with-text" : "") + "]\n      " + q.title + "\n";
        body += "      narrow with: " + q.hint + "\n";
    }
    body += "\nYour own: ask <module> \"<question>\" ...; --question-text \"...\" --options a,b,c [--criteria a=...]; or\n"
            "--questions-file questions.json (docs/ASK.md has the schema). The FIRST option is the one that is\n"
            "hunted: candidates are ranked by its probability and --apply tags them with it.\n";
    v.push_back({"ask-questions", "ask: the question library, cost model and how to read the ranking", body.c_str()});
}

void AddRecipesAsk(std::vector<Recipe>& v) {
    v.push_back({"find-risky-functions", "Find functions that may be unsafe: narrow with SQL, then ask the classifier",
        "ask jev question unhandled exception risky unsafe null deref bounds overflow use after free triage candidates mass question cost dry-run where",
R"RM(Goal: "which of haloreach.dll's 33,000 functions could raise an unhandled exception?" without sending all
33,000 to a model and without reading them by hand.

1. See the questions and their pre-selection hints:
     reverseme ask --list-questions
2. NARROW with SQL first (free, instant). A question about throwing only makes sense for functions that can
   throw: those that call a throwing import (directly or through a thunk; view import_calls_v):
     reverseme sql haloreach.dll "SELECT count(DISTINCT func) FROM import_calls_v
         WHERE import LIKE '%Throw%' OR import LIKE '%RaiseException%' OR import LIKE '%fastfail%'"
   Add what else you know: size, no callers, a name pattern, string use, the emit manifest's eha column.
3. PRICE it before spending anything (no API key needed):
     reverseme ask haloreach.dll --question unhandled-exception --dry-run \
        --where "rva IN (SELECT func FROM import_calls_v WHERE import LIKE '%Throw%' OR import LIKE '%RaiseException%')"
   prints the number of functions, the tokens per request (sampled from real digests), the estimated cost
   (input tokens only) and time. More than 2,000 functions needs --yes; --budget-fns N caps a run.
4. Ask (with the classifier from `reverseme classifier`: Jev, Claude, or your own model):
     reverseme ask haloreach.dll --question unhandled-exception --with-text --limit 25 \
        --where "rva IN (SELECT func FROM import_calls_v WHERE import LIKE '%Throw%')"
   --with-text sends the decompiled C as well (indexed on first use): the question is about guards, and the
   digest alone does not show them. The answers are saved; run the same command again and only functions
   without an answer are sent (--force asks again).
5. Read the ranking: p(yes) high AND evidence 1.00 first. Then LOOK at the top ones:
     reverseme func haloreach.dll 0x78A210
6. Use the answers like any table:
     reverseme sql haloreach.dll "SELECT func_name, p_yes, size FROM answers_v
         WHERE question_id = 'unhandled-exception' AND choice = 'yes' ORDER BY p_yes DESC LIMIT 20"
     ... "SELECT a.func_name, a.p_yes FROM answers_v a JOIN fn_text t ON t.rva = a.rva
          WHERE a.question_id = 'unhandled-exception' AND a.choice = 'yes'
          AND t.id IN (SELECT rowid FROM code.fn_fts WHERE fn_fts MATCH 'sub_180001250')"
   --apply (or --tag NAME) writes the yes-candidates above --min-conf as store tags (by=jev:<model>):
   `find haloreach.dll --tag unhandled-exception`.
Caveats: a probability is not a proof; a candidate can be guarded by its CALLER; the model sees one function.
See also: help ask, topic:ask-questions, help classify, howto:sql-no-callers, docs ask)RM"});

    v.push_back({"code-search-together", "Search the decompiled code and your own source together",
        "code search fts full text source decompiled sql join symbols index grep fn_text",
R"RM(Goal: one place to grep the binary's decompiled functions AND the source you are rebuilding it from.

1. Index the source tree once (incremental afterwards; honours .gitignore):
     reverseme code index ~/src/mylib --exclude 'third_party/*'
2. Index the decompiled text of the module (decompiles all functions once, cached):
     reverseme code index --decompiled mylib.dll          # or --decompiled out/emit from decompile-all
3. Search both, ranked (bm25):
     reverseme code search "ParseHeader AND bad"                      # source and decompiled
     reverseme code search "__readgsqword" --in decompiled --limit 5
     reverseme code search "GetTickCount" --in source --context 2      # matching lines with context
4. Names and uses: reverseme code symbols HandlePacket     reverseme code refs kMaxPlayers
5. Join them in SQL: functions whose text mentions X, that nothing calls:
     reverseme sql mylib.dll "SELECT f.display, f.size FROM functions f JOIN fn_text t ON t.rva = f.rva
        WHERE t.id IN (SELECT rowid FROM code.fn_fts WHERE fn_fts MATCH '_CxxThrowException')
        AND NOT EXISTS (SELECT 1 FROM callers_v c WHERE c.func = f.rva)"
   and the source side: SELECT path, line, text FROM code_lines WHERE text LIKE '%kMaxPlayers%'.
Words are letters, digits and _ ; 0x40, sub_180001250 and __readgsqword are single words.
See also: help code, topic:code-index, howto:code-find-by-calls)RM"});

    v.push_back({"code-find-by-calls", "Find functions by what they call and compare",
        "code search near calls compare constant 0x40 decompiled sub_ text query",
R"RM(Goal: "the functions that call sub_180001250 and compare something with 0x40".

1. Make sure the module's decompiled text is indexed:   reverseme code index --decompiled mylib.dll
2. Both words in one function:
     reverseme code search "sub_180001250 AND 0x40" --in decompiled
3. Close together (within 30 words) - the call and the compare in the same expression or branch:
     reverseme code search "NEAR(sub_180001250 0x40, 30)" --in decompiled --context 3
4. The comparison operator matters: search the punctuation-free words, then look: `== 0x40`, `< 0x40`
   all contain the word 0x40. To insist on a shape use SQL on fn_text itself:
     reverseme sql mylib.dll "SELECT tohex(rva), name FROM fn_text WHERE text LIKE '%sub_180001250(%'
        AND text GLOB '*if (*== 0x40*'"
5. Call structure from the binary instead of the text: callers_v / callees_v, or
     reverseme callers mylib.dll sub_180001250
   and join both: callers of X whose text mentions 0x40:
     reverseme sql mylib.dll "SELECT c.caller_name FROM callers_v c JOIN fn_text t ON t.rva = c.caller
        WHERE c.func = rva('sub_180001250') AND t.id IN (SELECT rowid FROM code.fn_fts WHERE fn_fts MATCH '0x40')"
See also: howto:code-search-together, help code)RM"});
}

} // namespace rmhelp
