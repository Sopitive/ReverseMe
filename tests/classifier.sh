#!/usr/bin/env bash
# tests/classifier.sh [reverseme] -- the pluggable classifier (jev, ai, google, openai) behind ask / locate / classify (src/Classifier.h):
# backend selection (flag > $REVERSEME_CLASSIFIER > classifier.json > automatic), an OpenAI-compatible endpoint
# (tests/classifier_openai_mock.py on loopback) through `classifier test`, `ask`, `classify` and `locate --dry-run`, tags
# written as llm:<model>, answers cached per classifier, the policy kill switch (a loopback model stays allowed), and
# and Claude as the classifier, against a mock of its API (tests/ai_claude_mock.py). `reverseme` still works as a name for `ai`.
set -u
R="$(cd "$(dirname "${1:-build/reverseme}")" && pwd)/$(basename "${1:-build/reverseme}")"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; T="$ROOT/build/test-classifier"; mkdir -p "$T"
[ -f "$ROOT/bins/reach_tag_test.exe" ] || { echo "SKIP (no bins/reach_tag_test.exe)"; exit 0; }
fail=0; ok() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
export XDG_CONFIG_HOME="$T/cfg-$$" REVERSEME_ANNOT_DIR="$T/annot-$$"
unset REVERSEME_CLASSIFIER REVERSEME_CLASSIFIER_URL REVERSEME_CLASSIFIER_KEY ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN
PORT=$((20000 + $$ % 20000)); LOG="$T/mock-$$.log"; : > "$LOG"
python3 "$ROOT/tests/classifier_openai_mock.py" "$PORT" "$LOG" & MOCK=$!
ALOG="$T/claude-$$.log"; : > "$ALOG"
python3 "$ROOT/tests/ai_claude_mock.py" "$((PORT + 1))" "$ALOG" & AMOCK=$!
trap 'kill $MOCK $AMOCK 2>/dev/null' EXIT
sleep 0.5
M=reach_tag_test.exe; F1=0x1414452D0; F2=0x140001000

ok "use openai needs --url and --model" '! "$R" classifier use openai --model x >/dev/null 2>&1 && ! "$R" classifier use openai --url http://127.0.0.1:1/v1 >/dev/null 2>&1'
"$R" classifier use openai --url "http://127.0.0.1:$PORT/v1" --model mock-llm >/dev/null
ok "status reads the saved choice" '"$R" classifier status --json | python3 -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if d[\"provider\"]==\"openai\" and d[\"label\"]==\"llm:mock-llm\" and d[\"ready\"] else 1)"'
ok "the flag beats the saved choice" '"$R" classifier status --json --classifier jev >/dev/null; REVERSEME_CLASSIFIER=reverseme:claude-sonnet-5-5 "$R" classifier status --json | grep -q "\"label\":\"ai:claude-sonnet-5-5\""'
ok "classifier test answers the made-up question" '"$R" classifier test 2>&1 | grep -q "io-file"'
ok "requests carry a JSON schema and no key" 'grep -q "\"format\": \"json_schema\"" "$LOG" && grep -q "\"auth\": \"\"" "$LOG"'
ok "a key from --key-env is sent" '"$R" classifier use openai --url "http://127.0.0.1:$PORT/v1" --model mock-llm --key-env RM_TEST_KEY >/dev/null && RM_TEST_KEY=sk-test-123 "$R" classifier test >/dev/null 2>&1 && grep -q "Bearer sk-test-123" "$LOG"'
ok "a missing --key-env variable is an error" '! "$R" classifier test >/dev/null 2>&1'
"$R" classifier use openai --url "http://127.0.0.1:$PORT/v1" --model mock-llm >/dev/null
n0=$(wc -l < "$LOG")
ok "ask through the endpoint" '"$R" ask $M "does it read a config file" $F1 $F2 --force --json 2>/dev/null | python3 -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if d[\"classifier\"]==\"llm:mock-llm\" and d[\"ok\"]==2 else 1)"'
n1=$(wc -l < "$LOG")
ok "a second ask is answered from the cache ($n0 -> $n1 requests)" '"$R" ask $M "does it read a config file" $F1 $F2 --json 2>/dev/null | grep -q "\"asked\":0" && [ "$(wc -l < "$LOG")" = "$n1" ]'
ok "another classifier does not reuse those answers" '"$R" ask $M "does it read a config file" $F1 $F2 --classifier reverseme --dry-run 2>/dev/null | grep -q "to ask           2 function"'
ok "classify --apply writes tags by llm:<model>" '"$R" classify $M $F1 --apply 2>/dev/null | grep -q "1 tagged" && "$R" show $M $F1 2>/dev/null | grep -q "llm:mock-llm"'
ok "locate --dry-run names the classifier" '"$R" locate $M "where is the config file read" --dry-run 2>/dev/null | grep -q "classifier         llm:mock-llm"'
# Google's Decisions API, against the mock's /v1beta/decisions (the URL override; the default is Google's server)
G="http://127.0.0.1:$PORT/v1beta"
ok "google needs a Gemini key" '! GEMINI_API_KEY= GOOGLE_API_KEY= REVERSEME_CLASSIFIER_URL=$G "$R" classifier test --classifier google >/dev/null 2>&1'
ok "google: classifier test, key in x-goog-api-key" 'GEMINI_API_KEY=goog-test-key REVERSEME_CLASSIFIER_URL=$G "$R" classifier test --classifier gemini 2>&1 | grep -q "io-file" && grep -q "\"goog\": \"goog-test-key\"" "$LOG" && ! grep "/v1beta/decisions" "$LOG" | grep -q "Bearer"'
ok "google: a wrong key is reported as rejected" 'GEMINI_API_KEY=wrong REVERSEME_CLASSIFIER_URL=$G "$R" classifier test --classifier google 2>&1 | grep -q "rejected the key"'
ok "google: ask with calibrated answers, tags by google:" 'GEMINI_API_KEY=goog-test-key REVERSEME_CLASSIFIER_URL=$G "$R" ask $M "does it read a config file" $F1 $F2 --classifier google --force --json 2>/dev/null | python3 -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if d[\"classifier\"]==\"google:gemini-decision-1\" and d[\"ok\"]==2 else 1)"'
ok "google: classify (score + noul questions) --apply" 'GEMINI_API_KEY=goog-test-key REVERSEME_CLASSIFIER_URL=$G "$R" classify $M $F2 --classifier google --apply 2>/dev/null | grep -q "1 tagged" && "$R" show $M $F2 2>/dev/null | grep -q "google:gemini-decision-1"'
ok "google: dry run prices input tokens only" '"$R" ask $M "does it read a config file" $F1 --classifier google --force --dry-run 2>/dev/null | grep -q "per million input tokens on the paid tier"'
ok "google: status is ready and has no LLM caveat" 'out=$(GEMINI_API_KEY=k "$R" classifier status --classifier google 2>/dev/null); echo "$out" | grep -q "status       ready" && ! echo "$out" | grep -q "not a calibrated"'
echo '{"ai": false}' > "$T/policy.json"
ok "policy: a loopback model stays allowed" 'REVERSEME_POLICY_FILE="$T/policy.json" "$R" classifier test >/dev/null 2>&1'
ok "policy: remote classifiers are off" 'REVERSEME_POLICY_FILE="$T/policy.json" "$R" ask $M "x y" $F1 --classifier jev 2>&1 | grep -q "administrator" && REVERSEME_POLICY_FILE="$T/policy.json" GEMINI_API_KEY=k "$R" ask $M "x y" $F1 --classifier google 2>&1 | grep -q "administrator"'
ok "the ai classifier needs AI turned on" '"$R" ask $M "x y" $F1 --classifier reverseme 2>&1 | grep -q "ai enable"'

"$R" ai enable >/dev/null 2>&1
export ANTHROPIC_BASE_URL="http://127.0.0.1:$((PORT + 1))"
ok "claude: needs a key" '"$R" classifier test --classifier ai 2>&1 | grep -q "no Claude API key"'
export ANTHROPIC_API_KEY=sk-ant-test
ok "claude: classifier test answers, Haiku by default" '"$R" classifier test --classifier claude 2>&1 | grep -q "^ok in" && tail -1 "$ALOG" | grep -q "\"model\": \"claude-haiku-5-5\""'
ok "claude: ask, tags by ai:<model>" '"$R" ask $M "does it read a config file" $F1 --classifier ai:claude-sonnet-5-6 --force --json 2>/dev/null | python3 -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if d[\"ok\"]==1 and d[\"classifier\"]==\"ai:claude-sonnet-5-6\" else 1)"'
ok "claude: a rejected key stops the run" 'ANTHROPIC_API_KEY=wrong "$R" ask $M "does it read a config file" $F1 $F2 --classifier ai --force 2>&1 | grep -qi "key"'
exit $fail
