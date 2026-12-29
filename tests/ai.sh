#!/usr/bin/env bash
# tests/ai.sh [reverseme] -- `ai` end to end against a mock of the Claude API (tests/ai_claude_mock.py on loopback; no
# key, no cost, nothing leaves the computer): off by default, key storage, policy kill switch, dry run sends nothing,
# explain + apply (a guess by ai:<model>), bulk name, an agent turn that calls a real analysis tool, a reply cut off in
# the middle of a tool call, a refusal, a retry after 529, a rejected key, and the same through an OpenAI-compatible
# endpoint. The module is the small DLL of tests/templ, in a store of its own.
set -u
R="$(cd "$(dirname "${1:-build/reverseme}")" && pwd)/$(basename "${1:-build/reverseme}")"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; T="$ROOT/build/test-ai/$$"; mkdir -p "$T"
cd "$ROOT" || exit 1
fail=0; ok() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
export XDG_CONFIG_HOME="$T/cfg" REVERSEME_ROOT="$T/root"; mkdir -p "$T/root"
unset ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN
PORT=$((20000 + $$ % 20000)); LOG="$T/mock.log"; : > "$LOG"
python3 "$ROOT/tests/ai_claude_mock.py" "$PORT" "$LOG" & MOCK=$!
trap 'kill $MOCK 2>/dev/null' EXIT
sleep 0.5
export ANTHROPIC_BASE_URL="http://127.0.0.1:$PORT"
M=tpl_fixture.dll; "$R" funcs $M --dll "$ROOT/tests/templ/fixture/$M" > "$T/funcs" 2>/dev/null
F=$("$R" funcs $M --json 2>/dev/null | python3 -c "import json,sys; d=json.load(sys.stdin); d=d if isinstance(d,list) else d['functions']; print(max(d, key=lambda f: int(str(f.get('size',0)),0))['rva'])")
n() { wc -l < "$LOG"; }

ok "off by default" '"$R" ai explain $M $F 2>&1 | grep -q "AI features are off"'
"$R" ai enable >/dev/null 2>&1
echo '{"ai": false}' > "$T/policy.json"
ok "status --json: on, Claude by default" '"$R" ai status --json | python3 -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if d[\"enabled\"] and d[\"provider\"]==\"anthropic\" else 1)"'
echo "sk-ant-test-key" | "$R" ai key >/dev/null 2>&1
ok "the key file is readable only by the user" '[ "$(stat -c %a "$T/cfg/reverseme/ai-keys.json")" = 600 ]'
ok "status never prints the key" '! "$R" ai status 2>&1 | grep -q "sk-ant-test-key" && ! "$R" ai status --json 2>&1 | grep -q "sk-ant-test-key"'
ok "policy turns a remote model off" 'ANTHROPIC_API_KEY=k ANTHROPIC_BASE_URL=https://192.0.2.1 REVERSEME_POLICY_FILE="$T/policy.json" "$R" ai explain $M $F 2>&1 | grep -q "administrator"'
ok "dry run shows the C and sends nothing" '"$R" ai explain $M $F --dry-run 2>/dev/null | grep -q "Decompiled C" && [ "$(n)" = 0 ]'
ok "explain --apply stores a guess" '"$R" ai explain $M $F --apply 2>/dev/null | grep -q "applied" && "$R" show $M $F 2>/dev/null | grep -q "ai:claude-opus-5-5"'
ok "a key saved for one server is not sent to another" 'ANTHROPIC_BASE_URL=https://192.0.2.1 "$R" ai explain $M $F 2>&1 | grep -q "no Claude API key"'
ok "the request carries the saved key and a version" 'grep -q "\"key\": \"sk-ant-test-key\"" "$LOG" && grep -q "\"version\": \"20" "$LOG"'
ok "explain --json reports tokens and dollars" '"$R" ai explain $M $F --json 2>/dev/null | python3 -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if abs(d[\"usd\"]-0.008)<1e-9 and d[\"usage\"][\"input\"]==1000 else 1)"'
ok "--model is used" '"$R" ai explain $M $F --model claude-haiku-5-5 >/dev/null 2>&1 && tail -1 "$LOG" | grep -q "\"model\": \"claude-haiku-5-5\""'
ok "bulk name" '"$R" ai name $M --limit 2 --min-size 60 2>/dev/null | grep -q "2 named"'
ok "agent turn calls a tool and finishes" '"$R" ai chat $M --prompt "please use a tool" --jsonl 2>/dev/null > "$T/chat"; grep -q "\"type\":\"tool_result\"" "$T/chat" && grep -q "All done" "$T/chat" && ! grep -q "\"type\":\"error\"" "$T/chat"'
"$R" ai chat $M --prompt "be cut off" --jsonl --session "$T/s.json" >/dev/null 2>&1
ok "a chat goes on after a reply cut off in a tool call" '"$R" ai chat $M --prompt "and now?" --jsonl --session "$T/s.json" 2>/dev/null | grep -q "All done"'
ok "a refusal is reported" '"$R" ai chat $M --prompt "refuse this" --jsonl 2>&1 | grep -qi "declin\|refus"'
ok "529 is retried" '"$R" ai chat $M --prompt "overloaded" --jsonl 2>/dev/null | grep -q "All done"'
ok "a rejected key is reported" 'ANTHROPIC_API_KEY=wrong "$R" ai explain $M $F 2>&1 | grep -qi "key"; [ $? = 0 ]'
"$R" ai key --clear >/dev/null 2>&1
ok "key --clear forgets it" '! grep -q "sk-ant-test-key" "$T/cfg/reverseme/ai-keys.json"'
# an OpenAI-compatible endpoint on this computer: no key needed, and the policy does not apply
"$R" ai use openai --url "http://127.0.0.1:$PORT/v1" --model local-llm >/dev/null 2>&1
ok "openai: use keeps AI on, model is local" '"$R" ai status --json | python3 -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if d[\"enabled\"] and d[\"local\"] and d[\"ready\"] and d[\"model\"]==\"local-llm\" else 1)"'
ok "openai: explain, allowed by a policy" 'REVERSEME_POLICY_FILE="$T/policy.json" "$R" ai explain $M $F 2>/dev/null | grep -q "mock_name"'
ok "openai: agent turn calls a tool and finishes" '"$R" ai chat $M --prompt "please use a tool" --jsonl 2>/dev/null > "$T/chat2"; grep -q "\"type\":\"tool_result\"" "$T/chat2" && grep -q "All done" "$T/chat2" && ! grep -q "\"type\":\"error\"" "$T/chat2"'
exit $fail
