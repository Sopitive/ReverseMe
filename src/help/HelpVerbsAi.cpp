// Help for `ai` (src/ai/AiVerb.h, ModelApi.h) and `classifier` (src/Classifier.h).
#include "HelpData.h"

namespace rmhelp {

void AddVerbsAi(std::vector<VerbDoc>& v) {
    v.push_back({"ai", "", "names",
        "explain or name functions with Claude or your own model, or chat with an agent that uses the analysis tools",
        "reverseme ai enable | disable | status [--json]\n"
        "reverseme ai use anthropic|openai [--model M] [--url URL] [--key-env NAME] [--price-in $ --price-out $]\n"
        "reverseme ai key [--clear]\n"
        "reverseme ai models [--json]\n"
        "reverseme ai explain <module> <fn> [--model M] [--effort E] [--apply [--force]] [--dry-run] [--json]\n"
        "reverseme ai name <module> [--limit N] [--min-size BYTES] [--model M] [--jobs N] [--apply] [--yes] [--dry-run]\n"
        "reverseme ai chat <module> [--model M] [--effort E] [--prompt TEXT] [--session FILE] [--jsonl]\n",
        "enable     turn AI features on (they are OFF until you do); --model M also sets the default model\n"
        "disable    turn them off again\n"
        "status     on/off, the model and where it runs, whether a key is set, and whether a policy blocks AI\n"
        "use        choose the model provider:\n"
        "             anthropic  Claude, with your own API key (the default)\n"
        "             openai     any OpenAI-compatible endpoint: Ollama, llama.cpp, vLLM, LM Studio, or a hosted\n"
        "                        service; needs --url and --model. On this computer nothing leaves it\n"
        "key        save the API key you paste (read from stdin, stored readable only by you); --clear removes it.\n"
        "           $ANTHROPIC_API_KEY, or the variable --key-env names, is used first\n"
        "models     the models you can choose and their price in US$ per million tokens\n"
        "explain    one function: a summary, a suggested name with a confidence, variable names and tags.\n"
        "           It sends the function's decompiled C and its facts (callers, callees, strings, fields)\n"
        "name       bulk: the largest unnamed functions (--limit, default 50; --min-size, default 48 bytes).\n"
        "           It prints a cost estimate first and asks for --yes above $1\n"
        "chat       an agent that answers questions about the module by calling ReverseMe's read-only\n"
        "           analysis tools (decompile, disasm, xrefs, callers, strings, SQL, explain, ...). Their\n"
        "           output is sent to the model. Interactive, or one question with --prompt\n",
        "--model M        a model id from `ai models` (default: the one set with `ai enable --model`, else\n"
        "                 claude-opus-5-5). claude-haiku-5-5 costs about 1/40 as much for bulk naming\n"
        "--effort E       low | medium | high | xhigh | max: how hard the model thinks (default: medium for\n"
        "                 explain, low for name, high for chat)\n"
        "--apply          store the suggested name(s) as guesses (confidence low, by ai:<model>, shown with\n"
        "                 `?`). Never replaces a name a person gave, unless you add --force (explain only)\n"
        "--dry-run        print exactly what would be sent and the cost estimate; send nothing\n"
        "--yes            name: go ahead when the estimate is over $1\n"
        "--jobs N         name: requests in parallel (default 4)\n"
        "--prompt TEXT    chat: one question, then exit\n"
        "--session FILE   chat: keep the conversation in FILE between runs\n"
        "--jsonl          chat: one JSON event per line (text, thinking, tool_call, tool_result, usage,\n"
        "                 error, turn_done) for programs; the GUI's AI tab uses it\n"
        "--url URL        use: the endpoint's base, e.g. http://127.0.0.1:11434/v1 (Ollama)\n"
        "--key-env NAME   use: the environment variable that holds the key\n"
        "--price-in/--price-out $   use: US$ per million tokens, for the cost estimates\n"
        "--json           explain / models / status: machine-readable\n",
        "AI features are OFF until `ai enable`. An administrator can turn them off for everyone on a computer\n"
        "with a policy file containing {\"ai\": false}: /etc/reverseme/policy.json, or\n"
        "%ProgramData%\\ReverseMe\\policy.json on Windows, or the file named by $REVERSEME_POLICY_FILE.\n"
        "A model on this computer (127.0.0.1, localhost) stays allowed.\n"
        "Requests go straight from this computer to the provider you chose, on your own account: there is no\n"
        "ReverseMe server in between. The provider's terms and data retention apply.\n"
        "AI output can be wrong: names land as guesses, and the agent cites addresses so you can check.\n",
        "explain: the suggested name and confidence, the summary, variable names, tags, and the tokens\n"
        "used. name: one line per function, then the total. chat: the model's text, its tool calls in\n"
        "brackets, the cost so far.\n",
        "reverseme ai enable\n"
        "reverseme ai key\n"
        "reverseme ai use openai --url http://127.0.0.1:11434/v1 --model qwen3-coder:30b\n"
        "reverseme ai explain game.exe 0x140123450 --dry-run\n"
        "reverseme ai explain game.exe 0x140123450 --apply\n"
        "reverseme ai name game.exe --limit 200 --model claude-haiku-5-5 --apply --yes\n"
        "reverseme ai chat game.exe --prompt \"Which functions parse the network packets?\"\n",
        "explain pool ask names classifier",
        "all"});

    v.push_back({"classifier", "", "names",
        "choose the classifier model behind ask, locate and classify: Jev, Google, Claude, or your own model",
        "reverseme classifier [status] [--json]\n"
        "reverseme classifier use jev|ai|google|openai [--model M] [--url URL] [--key-env NAME] [--price-in $ --price-out $] [--json-object]\n"
        "reverseme classifier test [--classifier P[:M]] [--model M]\n"
        "reverseme classifier reset\n",
        "status     which classifier answers, what chose it, the `by` its tags are written with, and whether it is ready\n"
        "use        save the choice (<config>/reverseme/classifier.json):\n"
        "             jev        TypeSafe's Jev: calibrated probabilities; a key in $TYPESAFE_API_KEY, $JEV_API_KEY or .env\n"
        "             ai         the model `reverseme ai use` set up; on Claude the default here is claude-haiku-5-5\n"
        "                        (your own API key). Needs `reverseme ai enable`\n"
        "             google     Google's Gemini Decisions API (gemini-decision-1): calibrated probabilities, input\n"
        "                        tokens only ($0.10 per million on the paid tier); a key in $GEMINI_API_KEY. Free-tier\n"
        "                        requests may be used by Google to improve its products: use a paid key for client work\n"
        "             openai     any OpenAI-compatible /chat/completions endpoint: llama.cpp, Ollama, vLLM, LM Studio,\n"
        "                        or a hosted service with your key (--key-env names the variable that holds it)\n"
        "test       send one small made-up function (nothing from any binary) and print the answers\n"
        "reset      forget the saved choice: automatic again\n",
        "--model M          the model id (`use`: saved with the choice; elsewhere: this run only)\n"
        "--url URL          google: only to point at another server (default https://generativelanguage.googleapis.com/v1beta)\n"
        "                   openai: the endpoint's base, e.g. http://127.0.0.1:8080/v1 (llama.cpp) or\n"
        "                   http://127.0.0.1:11434/v1 (Ollama); requests go to URL/chat/completions\n"
        "--key-env NAME     openai, google: the environment variable holding the key (the key itself is never saved)\n"
        "--price-in/--price-out $   openai, google: US$ per million tokens, for the cost estimates of `ask --dry-run`\n"
        "--json-object      openai: the server does not support json_schema output; ask for a plain JSON object\n"
        "--classifier P[:M] test: try a classifier without saving it (also accepted by ask, locate and classify)\n",
        "Order of choice: --classifier on the command line, then $REVERSEME_CLASSIFIER (provider or provider:model),\n"
        "then the saved choice, then automatic: Jev when a TypeSafe key is set up, otherwise `ai`.\n"
        "Every backend answers the same closed questions (a choice of options, a level, a yes/no probability); for\n"
        "the LLM backends the questions become one prompt with a JSON schema built from them, and the reply is\n"
        "checked against the options. Jev and Google's decision model answer the questions natively with real\n"
        "probabilities; an LLM's stated confidence is NOT a calibrated probability:\n"
        "the default thresholds (--min-conf, --evidence-min) were tuned on Jev, so read the ranking, not the number.\n"
        "Answers are cached per classifier: switching runs the questions again rather than mixing answers. Tags\n"
        "are written by jev:<model>, google:<model>, ai:<model> or llm:<model>.\n"
        "An administrator's policy file with {\"ai\": false} turns off every classifier that sends code off the\n"
        "computer; an openai endpoint on this computer (127.0.0.1, localhost) stays allowed.\n",
        "status: the lines classifier / chosen by / tags by / key from / status. test: one line per answer, then\n"
        "`ok in N s, T input tokens`.\n",
        "reverseme classifier\n"
        "reverseme classifier use ai --model claude-haiku-5-5\n"
        "reverseme classifier use google\n"
        "reverseme classifier use openai --url http://127.0.0.1:11434/v1 --model qwen3-coder:30b\n"
        "reverseme classifier use openai --url https://openrouter.ai/api/v1 --model some/model --key-env OPENROUTER_API_KEY\n"
        "reverseme classifier test\n"
        "reverseme ask game.exe \"parses network packets\" --where \"size > 200\" --classifier ai:claude-sonnet-5-6\n",
        "ask locate classify ai",
        "all"});
}

} // namespace rmhelp
