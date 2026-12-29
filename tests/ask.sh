#!/usr/bin/env bash
# tests/ask.sh [path/to/reverseme] -- `reverseme ask` (docs/release/ASK.md) end to end against a LOCAL MOCK of
# the Jev API (tests/ask_mock.py; REVERSEME_JEV_URL points the client at it). No key, no network, nothing leaves
# the machine: the mock accepts the key "mock-key-not-real" and answers deterministically from the digest.
#   1. no key -> exit 2 with the message; --dry-run and --list-questions need none
#   2. selection: --where (expression and SELECT), --names, --fns, addresses, --all, intersection, size filters
#   3. the ranking: functions calling _CxxThrowException / RaiseException come out `yes` first (mock rule)
#   4. the answers table, answers_v, JOINs with functions / callers_v / fn_text (FTS); tags with --apply
#   5. caching and resume: a re-run asks nothing, --force asks again, --budget-fns + a second run finish the job
#   6. dry-run estimate, the 2,000-function --yes gate, questions.json / free text / --options
#   7. errors: 401, 429 + Retry-After, timeout, malformed JSON, 422 (abort after a run of failures), 500
#   8. concurrency: never more requests in flight than --jobs
#   9. the old bundle form of `ask` still works; MCP: ask is write-class, code_search / code_symbols read-only
# NEVER touches the real store or cache: everything is under $RM_TEST_SCRATCH (default ~/.cache/reverseme-askcode/test-ask).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$(cd "$(dirname "${1:-$ROOT/build/reverseme}")" && pwd)/$(basename "${1:-$ROOT/build/reverseme}")"
FAIL=0; PASS=0
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; PASS=$((PASS + 1)); }
eq()   { local what="$1" a="$2" b="$3"; if [ "$a" = "$b" ]; then ok "$what ($a)"; else fail "$what: '$a' != '$b'"; fi; }
has()  { local what="$1" hay="$2" needle="$3"; if printf '%s' "$hay" | grep -qF -- "$needle"; then ok "$what"; else fail "$what: no '$needle' in: $(printf '%s' "$hay" | head -c 400)"; fi; }
hasnt(){ local what="$1" hay="$2" needle="$3"; if printf '%s' "$hay" | grep -qF -- "$needle"; then fail "$what: unexpected '$needle'"; else ok "$what"; fi; }
num()  { python3 -c "import sys; print(int(float(sys.argv[1]) $2 float(sys.argv[3])))" "$1" "$2" "$3"; }
jq()   { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

SRC="${RM_SRC_ROOT:-${REVERSEME_ROOT:-}}"
for c in "$SRC" "$ROOT" "$HOME/repos/reverseme"; do [ -n "$c" ] && [ -d "$c/.reverseme/annotations" ] && { SRC="$c"; break; }; done
RTT="${RM_TEST_RTT:-}"
[ -f "$RTT" ] || RTT="$(awk -F'\t' '$1=="reach_tag_test.exe"{print $2}' "$SRC/.reverseme/dllpaths.txt" 2>/dev/null | head -1)"
[ -f "$RTT" ] || { echo "reach_tag_test.exe not found (set RM_TEST_RTT)"; exit 2; }

W="${RM_TEST_SCRATCH:-$HOME/.cache/reverseme-askcode/test-ask}"
S="$W/store"; A="$W/annot"; TRASH="$W/trash"; M=reach_tag_test.exe
mkdir -p "$S/.reverseme" "$A" "$W/cache" "$W/tmp" "$TRASH" "$W/home" "$W/cwd"
SHA="$(sha256sum "$RTT" | cut -c1-16)"
[ -f "$W/cache/$SHA.sqlite" ] && mv "$W/cache/$SHA.sqlite" "$TRASH/db.$(date +%s%N)"
[ -f "$W/cache/$SHA/$SHA.sqlite" ] && mv "$W/cache/$SHA/$SHA.sqlite" "$TRASH/db2.$(date +%s%N)"   # the per-module cache directory
[ -f "$A/$SHA.jsonl" ] && mv "$A/$SHA.jsonl" "$TRASH/ann.$(date +%s%N)"
cp "$SRC/.reverseme/annotations/$SHA.jsonl" "$A/" 2>/dev/null || : > "$A/$SHA.jsonl"
[ -f "$W/code.sqlite" ] && mv "$W/code.sqlite" "$TRASH/code.$(date +%s%N)"
printf 'reach_tag_test.exe\t%s\n' "$RTT" > "$S/.reverseme/dllpaths.txt"
export REVERSEME_ROOT="$S" REVERSEME_ANNOT_DIR="$A" REVERSEME_CACHE_DIR="$W/cache" REVERSEME_CODE_DB="$W/code.sqlite" REVERSEME_NO_PREFETCH=1 REVERSEME_QUIET_NAMES=1
unset REVERSEME_PROFILE REVERSEME_DLL_ROOTS TYPESAFE_API_KEY JEV_API_KEY REVERSEME_JEV_URL

# ---- the mock ---------------------------------------------------------------------------------------------------------------
[ -f "$W/mock.port" ] && mv "$W/mock.port" "$TRASH/port.$(date +%s%N)"
python3 -I "$ROOT/tests/ask_mock.py" --port-file "$W/mock.port" > "$W/mock.log" 2>&1 &
MOCK_PID=$!
trap 'kill $MOCK_PID 2> /dev/null' EXIT
for _ in $(seq 1 50); do [ -s "$W/mock.port" ] && break; sleep 0.1; done
PORT="$(cat "$W/mock.port" 2> /dev/null)"; [ -n "$PORT" ] || { echo "mock server did not start"; cat "$W/mock.log"; exit 2; }
URL="http://127.0.0.1:$PORT"
ctl()   { python3 -I -c "import sys,urllib.request as u; u.urlopen(u.Request(sys.argv[1]+'/__ctl', sys.argv[2].encode(), {'Content-Type':'application/json'})).read()" "$URL" "$1"; }
stats() { python3 -I -c "import sys,urllib.request as u; print(u.urlopen(sys.argv[1]+'/__stats').read().decode())" "$URL"; }
st()    { stats | jq "$1"; }
ask()   { (cd "$W/cwd" && env REVERSEME_JEV_URL="$URL" TYPESAFE_API_KEY=mock-key-not-real "$B" ask "$M" "$@" 2> "$W/tmp/ask.err"); }
sqlq()  { (cd "$W/cwd" && "$B" sql "$M" -q --csv --raw "$@" 2> "$W/tmp/sql.err" | tail -n +2); }
rc()    { "$@" > /dev/null 2>&1; echo $?; }
ctl '{"reset":true}'

"$B" db "$M" > /dev/null 2>&1 || fail "db $M"
THROW="rva IN (SELECT func FROM import_calls_v WHERE import LIKE '%!_CxxThrowException' OR import LIKE '%!RaiseException')"
EXPECT_YES="$(sqlq "SELECT count(*) FROM functions WHERE in_index = 1 AND size BETWEEN 40 AND 400 AND $THROW")"
[ "$EXPECT_YES" -gt 10 ] && ok "the module has $EXPECT_YES throwing functions of 40-400 bytes to find" || fail "too few throwing functions ($EXPECT_YES)"

# ---- 1. no key, dry run, list ---------------------------------------------------------------------------------------------
OUT="$(cd "$W/cwd" && env HOME="$W/home" "$B" ask "$M" --question unhandled-exception --where "size BETWEEN 40 AND 400 AND $THROW" --limit 2 2>&1)"; RC=$?
eq "no key: exit 2" "$RC" "2"
has "no key: the message" "$OUT" "no classifier is set up"
has "no key: names the TypeSafe key" "$OUT" "\$TYPESAFE_API_KEY"
has "no key: points at classifier help" "$OUT" "see \`reverseme help classifier\`"
OUT="$(cd "$W/cwd" && env HOME="$W/home" "$B" ask "$M" --question unhandled-exception --where "size BETWEEN 40 AND 400 AND $THROW" --dry-run --classifier jev 2> /dev/null)"; RC=$?
eq "--dry-run needs no key: exit 0" "$RC" "0"
has "dry run: selected" "$OUT" "selected         $EXPECT_YES function(s)"
has "dry run: cost line" "$OUT" "cost             ~\$"
has "dry run: time line" "$OUT" "time             ~"
has "dry run: tokens line" "$OUT" "input tokens     ~"
eq "the mock saw no request" "$(st 'd["requests"]')" "0"
J="$(cd "$W/cwd" && env HOME="$W/home" "$B" ask "$M" --question unhandled-exception --where "$THROW" --dry-run --json --classifier jev 2> /dev/null)"
eq "dry run --json: functionsToAsk" "$(printf '%s' "$J" | jq 'd["functionsToAsk"]')" "$(sqlq "SELECT count(*) FROM functions WHERE in_index = 1 AND $THROW")"
eq "dry run --json: usd > 0" "$(printf '%s' "$J" | jq 'd["usd"] > 0')" "True"
LQ="$("$B" ask --list-questions 2> /dev/null)"
for q in unhandled-exception null-deref-unchecked unchecked-bounds integer-overflow-in-size uninitialized-use use-after-free-risk parses-untrusted-input allocates-memory takes-lock thread-safety-risk infinite-loop-risk returns-error-code-ignored; do has "library has $q" "$LQ" "$q"; done
eq "--list-questions --json: 12 questions" "$("$B" ask --list-questions --json | jq 'len(d["questions"])')" "12"

# ---- 2. selection --------------------------------------------------------------------------------------------------------------
dsel() { ask --question unhandled-exception --dry-run --json "$@" | jq 'str(d["selected"]) + "/" + str(d["skipped"])'; }
dn()   { dsel "$@" | cut -d/ -f1; }
eq "--where expression" "$(dn --where 'size BETWEEN 100 AND 130')" "$(sqlq "SELECT count(*) FROM functions WHERE in_index = 1 AND size BETWEEN 100 AND 130")"
eq "--where SELECT (first column = rva)" "$(dn --where 'SELECT rva, size FROM functions WHERE size BETWEEN 100 AND 130')" "$(dn --where 'size BETWEEN 100 AND 130')"
eq "--where WITH ... SELECT" "$(dn --where 'WITH t AS (SELECT rva FROM functions WHERE size BETWEEN 100 AND 130) SELECT rva FROM t')" "$(dn --where 'size BETWEEN 100 AND 130')"
eq "two --where intersect" "$(dn --where 'size >= 100' --where 'size <= 130')" "$(dn --where 'size BETWEEN 100 AND 130')"
eq "--where on the call graph (view import_calls_v)" "$(dn --where "$THROW")" "$(sqlq "SELECT count(*) FROM functions WHERE in_index = 1 AND $THROW")"
eq "--names (substring)" "$(dn --names tag_files_)" "$(sqlq "SELECT count(*) FROM functions WHERE in_index = 1 AND (display LIKE '%tag\\_files\\_%' ESCAPE '\\' OR name LIKE '%tag\\_files\\_%' ESCAPE '\\')")"
eq "--names with a wildcard" "$(dn --names 'tag_files_pin*')" "$(sqlq "SELECT count(*) FROM functions WHERE in_index = 1 AND (display LIKE 'tag\\_files\\_pin%' ESCAPE '\\' OR name LIKE 'tag\\_files\\_pin%' ESCAPE '\\')")"
FIVE="$(sqlq "SELECT rva FROM functions WHERE in_index = 1 AND size BETWEEN 100 AND 130 ORDER BY rva LIMIT 5" | tr '\n' ' ')"
set -- $FIVE; : > "$W/tmp/fns.txt"
printf '# a comment line\n0x%X\n0x%X  # trailing comment\nsub_%X\n0x%X 0x%X\n' $1 $2 $(( $3 + 0x140000000 )) $4 $5 > "$W/tmp/fns.txt"
eq "--fns file (rva, comment, sub_<VA>, two per line)" "$(dn --fns "$W/tmp/fns.txt")" "5"
eq "addresses on the command line" "$(dn $(printf '0x%X 0x%X' $1 $2))" "2"
eq "--fns - reads stdin" "$(printf '0x%X\n' $1 | ask --question unhandled-exception --dry-run --json --fns - | jq 'd["selected"]')" "1"
eq "--all = every indexed function that is not a stub or thunk" "$(dn --all)" "$(sqlq "SELECT count(*) FROM functions WHERE in_index = 1 AND is_thunk = 0 AND is_stub = 0 AND is_import_thunk = 0")"
eq "--min-size/--max-size narrow any selector" "$(dn --where "$THROW" --min-size 100 --max-size 130)" "$(sqlq "SELECT count(*) FROM functions WHERE in_index = 1 AND size BETWEEN 100 AND 130 AND $THROW")"
eq "an unknown function is reported and skipped" "$(dsel 0x$(printf '%X' $1) not_a_function_xyz)" "1/1"
has "...with a note on stderr" "$(cat "$W/tmp/ask.err")" "not_a_function_xyz is not a function"
ask --question unhandled-exception --dry-run --where 'size >>> 3' > /dev/null; RC=$?; eq "bad SQL: exit 2" "$RC" "2"; has "bad SQL: names --where and the error" "$(cat "$W/tmp/ask.err")" "--where:"
ask --question unhandled-exception --dry-run > /dev/null; RC=$?; eq "no selector: exit 2" "$RC" "2"; has "no selector: says what to give" "$(cat "$W/tmp/ask.err")" "nothing selected"
ask --question no-such-question --dry-run --all > /dev/null; RC=$?; eq "unknown library question: exit 2" "$RC" "2"; has "...pointing at --list-questions" "$(cat "$W/tmp/ask.err")" "--list-questions"

# ---- 3. the ranking ---------------------------------------------------------------------------------------------------------------
SEL="size BETWEEN 40 AND 400 AND ($THROW OR rva IN (SELECT rva FROM functions WHERE in_index = 1 AND is_thunk = 0 AND is_stub = 0 AND size BETWEEN 40 AND 400 ORDER BY rva LIMIT 60))"
sqlq "SELECT rva FROM functions WHERE in_index = 1 AND size BETWEEN 40 AND 400 AND $THROW" | sort -n > "$W/tmp/expect_yes.txt"
NSEL="$(sqlq "SELECT count(*) FROM functions WHERE in_index = 1 AND $SEL")"
OUT="$(ask --question unhandled-exception --where "$SEL" --limit 1000 --json --jobs 8)"; RC=$?
eq "ask exits 0" "$RC" "0"
printf '%s' "$OUT" > "$W/tmp/run1.json"
eq "all $NSEL selected functions answered" "$(jq 'd["questions"][0]["answered"]' < "$W/tmp/run1.json")" "$NSEL"
eq "requests sent = one per function" "$(st 'd["served"]')" "$NSEL"
PY="import json,sys
d=json.load(open('$W/tmp/run1.json'))['questions'][0]['results']
exp=set(int(l) for l in open('$W/tmp/expect_yes.txt'))
yes=[r for r in d if r['choice']=='yes']
ps=[r['p_first'] for r in d]
print(all(ps[i]>=ps[i+1] for i in range(len(ps)-1)), len(yes)>=len(exp), exp<=set(int(r['rva'],16) for r in yes), all(r['p_first']==0.9 for r in yes), len(d)-len(yes)>=40)"
eq "ranking: sorted by p, every throwing function is a yes at 0.9, the others are no" "$(python3 -c "$PY")" "True True True True True"
has "the table form: header, tally and the triage caveat" "$(ask --question unhandled-exception --where "$SEL" --limit 5)" "== unhandled-exception"
has "...tally" "$(ask --question unhandled-exception --where "$SEL" --limit 5)" "answered: "
has "...caveat" "$(ask --question unhandled-exception --where "$SEL" --limit 5)" "a probability is not a proof"
eq "the state sent carried importCalls/importsCalled" "$(stats | python3 -c "import json,sys; b=json.load(sys.stdin)['bodies']; print(any('importsCalled' in x['state'] for x in b))")" "True"
eq "...and the question plus its evidence question" "$(st 'sorted(k for k in d["qids"])')" "['unhandled-exception', 'unhandled-exception_evidence']"

# ---- 4. the answers table, joins, tags ------------------------------------------------------------------------------------------
YES="$(jq 'len([r for r in d["questions"][0]["results"] if r["choice"]=="yes"])' < "$W/tmp/run1.json")"
eq "answers: one row per answered function" "$(sqlq "SELECT count(*) FROM answers WHERE question_id = 'unhandled-exception'")" "$NSEL"
eq "answers_v: the yes rows" "$(sqlq "SELECT count(*) FROM answers_v WHERE question_id = 'unhandled-exception' AND choice = 'yes'")" "$YES"
eq "JOIN functions x answers (the documented query)" "$(sqlq "SELECT count(*) FROM (SELECT f.name, a.prob FROM answers a JOIN functions f ON f.rva = a.rva WHERE a.question_id = 'unhandled-exception' AND a.choice = 'yes' ORDER BY a.prob DESC)")" "$YES"
eq "JOIN with callers_v: yes-candidates nothing calls" "$(sqlq "SELECT count(*) FROM answers a WHERE a.question_id = 'unhandled-exception' AND a.choice = 'yes' AND NOT EXISTS (SELECT 1 FROM callers_v c WHERE c.func = a.rva)")" \
   "$(sqlq "SELECT count(*) FROM answers a JOIN functions f ON f.rva = a.rva LEFT JOIN (SELECT DISTINCT func FROM callers_v) c ON c.func = a.rva WHERE a.question_id = 'unhandled-exception' AND a.choice = 'yes' AND c.func IS NULL")"
eq "answers carry p_yes, evidence, model, ts" "$(sqlq "SELECT count(*) FROM answers WHERE p_yes > 0 AND evidence = 1.0 AND model = 'jev-1.13.0' AND ts LIKE '20%' AND question_set_version = 'rm-ask-1' AND length(qhash) = 12")" "$NSEL"
# JOIN with the decompiled text: three of the yes-candidates get a synthetic decompile-all tree, one mentions zorblat
set -- $(sqlq "SELECT rva FROM answers WHERE question_id = 'unhandled-exception' AND choice = 'yes' ORDER BY rva LIMIT 3")
T="$W/emit"; mkdir -p "$T/fn"; [ -d "$T/fn" ] && for f in "$T"/fn/*.c; do [ -e "$f" ] && mv "$f" "$TRASH/$(basename "$f").$(date +%s%N)"; done
printf 'void f1(void) { _CxxThrowException(); zorblat(); }\n' > "$T/fn/$(printf '%08x' $1).c"
printf 'void f2(void) { _CxxThrowException(); }\n' > "$T/fn/$(printf '%08x' $2).c"
printf 'void f3(void) { other(); }\n' > "$T/fn/$(printf '%08x' $3).c"
printf '{"module":"%s","pe":"%s","base":"0x140000000","functions":3,"sample":0}\n' "$M" "$RTT" > "$T/meta.json"
"$B" code index --decompiled "$T" > /dev/null 2>&1 && ok "synthetic decompile tree ingested" || fail "code index --decompiled"
eq "JOIN answers x fn_text x FTS: candidates whose text also mentions zorblat" "$(sqlq "SELECT a.rva FROM answers a JOIN fn_text t ON t.rva = a.rva WHERE a.question_id = 'unhandled-exception' AND a.choice = 'yes' AND t.id IN (SELECT rowid FROM code.fn_fts WHERE fn_fts MATCH 'zorblat')")" "$1"
# tags: a human's record keeps its writer; evidence is appended
"$B" tag "$M" "0x$(printf '%X' $2)" human-tag --by tester --confidence high --evidence "read it" > /dev/null 2>&1
ask --question unhandled-exception --where "$SEL" --apply > "$W/tmp/apply.out"
has "--apply reports the tags" "$(cat "$W/tmp/apply.out")" "$YES tag(s) written to the annotation store (by=jev:jev-1.13.0)"
eq "find --tag lists the yes-candidates" "$("$B" find "$M" --tag unhandled-exception 2> /dev/null | grep -c 'tags:')" "$YES"
SHOW="$("$B" show "$M" "0x$(printf '%X' $1)" 2> /dev/null)"
has "tag record: by jev:<model>" "$SHOW" "jev:jev-1.13.0"
has "tag record: evidence names the question set" "$SHOW" "rm-ask-1: unhandled-exception=yes"
has "tag record: confidence high at p 0.90" "$SHOW" "high"
SHOW2="$("$B" show "$M" "0x$(printf '%X' $2)" 2> /dev/null)"
has "human record keeps its tags and writer" "$SHOW2" "human-tag"; has "...and by=tester" "$SHOW2" "tester"; has "...evidence appended with ||" "$SHOW2" "||"
eq "answers survive the database rebuild the new tags caused" "$(sqlq "SELECT count(*) FROM answers WHERE question_id = 'unhandled-exception'")" "$NSEL"
eq "the rebuilt database sees the tags (annotations table)" "$(sqlq "SELECT count(*) FROM annotations WHERE tags LIKE '%unhandled-exception%'")" "$YES"
ask --question unhandled-exception --where "$SEL" --apply --tag other-name --min-conf 0.95 > "$W/tmp/apply2.out"
has "--min-conf above the answers' probability writes no tag" "$(cat "$W/tmp/apply2.out")" "0 tag(s) written"
eq "no request carried the key" "$(stats | python3 -c "import json,sys; print('mock-key' in json.dumps(json.load(sys.stdin)['bodies']))")" "False"

# ---- 5. caching and resume ------------------------------------------------------------------------------------------------------
S0="$(st 'd["served"]')"
OUT="$(ask --question unhandled-exception --where "$SEL" --limit 3)"
has "re-run: nothing asked" "$OUT" "0 function(s) asked"; has "...all pairs from the cache" "$OUT" "$NSEL pair(s) from the cache"
eq "re-run: the mock saw nothing new" "$(st 'd["served"]')" "$S0"
OUT="$(ask --question unhandled-exception --where "$SEL" --dry-run)"; has "dry run after a run: already answered" "$OUT" "already answered $NSEL"; has "...nothing to send" "$OUT" "nothing to send"
ask --question unhandled-exception --where "$SEL" --force --json > /dev/null
eq "--force asks everything again" "$(( $(st 'd["served"]') - S0 ))" "$NSEL"
eq "...and replaces rows (still one per function)" "$(sqlq "SELECT count(*) FROM answers WHERE question_id = 'unhandled-exception'")" "$NSEL"
SEL2="size BETWEEN 40 AND 400 AND rva IN (SELECT rva FROM functions WHERE in_index = 1 AND is_thunk = 0 AND is_stub = 0 AND size BETWEEN 40 AND 400 ORDER BY rva DESC LIMIT 40)"
S0="$(st 'd["served"]')"
J="$(ask --question allocates-memory --where "$SEL2" --budget-fns 10 --json)"
eq "--budget-fns 10: asked 10" "$(printf '%s' "$J" | jq 'd["asked"]')" "10"
eq "...10 rows" "$(sqlq "SELECT count(*) FROM answers WHERE question_id = 'allocates-memory'")" "10"
J="$(ask --question allocates-memory --where "$SEL2" --budget-fns 100 --json)"
eq "resume: the next run asks the other 30" "$(printf '%s' "$J" | jq 'd["asked"]')" "30"
eq "...40 rows" "$(sqlq "SELECT count(*) FROM answers WHERE question_id = 'allocates-memory'")" "40"
J="$(ask --question allocates-memory --where "$SEL2" --json)"; eq "...and then nothing is left" "$(printf '%s' "$J" | jq 'd["asked"]')" "0"
eq "the mock served exactly 40 requests for it" "$(( $(st 'd["served"]') - S0 ))" "40"
S0="$(st 'd["served"]')"
MISSING="$(sqlq "SELECT count(*) FROM functions WHERE in_index = 1 AND $SEL2 AND rva NOT IN (SELECT rva FROM answers WHERE question_id = 'unhandled-exception')")"
J="$(ask --question unhandled-exception,allocates-memory --where "$SEL2" --json)"
eq "two questions: only the pairs with no answer are asked (allocates-memory is cached)" "$(printf '%s' "$J" | jq 'd["asked"]')" "$MISSING"
eq "...and the request carried one question (plus its evidence), not two" "$(st 'd["qids"].get("allocates-memory", 0)')" "40"
J="$(ask --question unhandled-exception,takes-lock --where "$SEL2" --json)"
eq "a new second question: one request per function carries it" "$(printf '%s' "$J" | jq 'd["asked"]')" "$(sqlq "SELECT count(*) FROM functions WHERE in_index = 1 AND $SEL2")"
eq "...both questions in the answers table" "$(sqlq "SELECT count(*) FROM (SELECT DISTINCT question_id FROM answers WHERE question_id IN ('unhandled-exception','takes-lock','allocates-memory'))")" "3"

# ---- 6. gates, custom questions --------------------------------------------------------------------------------------------------
S0="$(st 'd["requests"]')"
ask --question unhandled-exception --all --force > /dev/null; RC=$?
eq "more than 2,000 functions without --yes: exit 2" "$RC" "2"
has "...and says why" "$(cat "$W/tmp/ask.err")" "add --yes"
eq "...and sent nothing" "$(st 'd["requests"]')" "$S0"
FEW="rva IN (SELECT rva FROM functions WHERE in_index = 1 AND is_thunk = 0 AND is_stub = 0 AND size BETWEEN 60 AND 200 ORDER BY rva LIMIT 6)"
cat > "$W/tmp/q.json" <<'EOF'
{ "version": "test-set-1",
  "questions": [
    { "id": "t-first", "text": "Does this function look like a getter?", "tag": "t-getter",
      "options": ["yes", "no", "unclear"],
      "criteria": { "yes": "A trivial accessor.", "no": "Anything else.", "unclear": "Cannot tell." } },
    { "id": "t-three", "text": "Which kind of function is this?", "options": ["leaf", "wrapper", "worker"],
      "criteria": { "leaf": "Calls nothing.", "wrapper": "Forwards to one callee.", "worker": "Does real work." } } ] }
EOF
J="$(ask --questions-file "$W/tmp/q.json" --where "$FEW" --json)"
eq "questions.json: both questions in one request per function" "$(printf '%s' "$J" | jq '[q["id"] for q in d["questions"]]')" "['t-first', 't-three']"
eq "...asked = 6" "$(printf '%s' "$J" | jq 'd["asked"]')" "6"
eq "...the custom set version is stored" "$(sqlq "SELECT DISTINCT question_set_version FROM answers WHERE question_id = 't-first'")" "test-set-1"
eq "...custom options come back (leaf/wrapper/worker)" "$(sqlq "SELECT count(*) FROM answers WHERE question_id = 't-three' AND choice IN ('leaf','wrapper','worker')")" "6"
S0="$(st 'd["served"]')"; ask --questions-file "$W/tmp/q.json" --where "$FEW" > /dev/null
eq "...re-run is fully cached" "$(st 'd["served"]')" "$S0"
sed -i 's/look like a getter/look like a pure getter/' "$W/tmp/q.json"; ask --questions-file "$W/tmp/q.json" --where "$FEW" --json > "$W/tmp/q2.json"
eq "editing a question's text makes it a new question (only that one is asked again)" "$(jq 'd["asked"]' < "$W/tmp/q2.json")" "6"
eq "...old and new rows coexist (different qhash)" "$(sqlq "SELECT count(DISTINCT qhash) FROM answers WHERE question_id = 't-first'")" "2"
eq "...t-three stayed cached" "$(sqlq "SELECT count(*) FROM answers WHERE question_id = 't-three'")" "6"
# --with-text: decompiles just the selected functions that have no text yet, keeps the rows already indexed, sends the text
NT0="$(sqlq "SELECT count(*) FROM fn_text")"
J="$(ask --question null-deref-unchecked --with-text --where "$FEW" --json)"
eq "--with-text: asked 6" "$(printf '%s' "$J" | jq 'd["asked"]')" "6"
has "--with-text announced the decompile of the missing functions" "$(cat "$W/tmp/ask.err")" "have no decompiled text yet"
eq "--with-text: the decompiled C went with the digest" "$(stats | python3 -c "import json,sys; b=json.load(sys.stdin)['bodies']; print(any('int __fastcall' in x['state'].get('decompiled','') or 'decompiled' in x['state'] for x in b))")" "True"
eq "--with-text: answers say so (with_text = 1)" "$(sqlq "SELECT count(*) FROM answers WHERE question_id = 'null-deref-unchecked' AND with_text = 1")" "6"
eq "--with-text: the rows indexed before were kept (not pruned)" "$(sqlq "SELECT count(*) FROM fn_text WHERE text LIKE '%zorblat%'")" "1"
eq "--with-text: the new functions are in fn_text" "$(( $(sqlq "SELECT count(*) FROM fn_text") - NT0 >= 1 ))" "1"
S0="$(st 'd["served"]')"; ask --question null-deref-unchecked --where "$FEW" > /dev/null
eq "the same question without --with-text is a different question (asked again)" "$(( $(st 'd["served"]') - S0 ))" "6"
# a function whose digest is far over the state budget: shortened, flagged, still answered
BIG="rva IN (SELECT rva FROM functions WHERE in_index = 1 ORDER BY size DESC LIMIT 3)"
J="$(ask --question unhandled-exception --where "$BIG" --json)"
eq "the 3 largest functions are answered" "$(printf '%s' "$J" | jq 'd["questions"][0]["answered"]')" "3"
eq "...each flagged as shortened in the result" "$(printf '%s' "$J" | jq 'sum(1 for r in d["questions"][0]["results"] if r["trimmed"])')" "3"
eq "...and in the answers table (trimmed names what was cut)" "$(sqlq "SELECT count(*) FROM answers WHERE question_id = 'unhandled-exception' AND trimmed IS NOT NULL AND length(trimmed) > 10")" "3"
eq "...the state sent stayed within the budget (< 30,000 characters)" "$(stats | python3 -c "import json,sys; b=json.load(sys.stdin)['bodies']; print(max(len(json.dumps(x['state'])) for x in b[-3:]) < 30000)")" "True"
eq "...and told the model (_trimmed in the state): the mock answers unclear" "$(sqlq "SELECT count(*) FROM answers WHERE trimmed IS NOT NULL AND choice = 'unclear'")" "3"
has "...the table marks it" "$(ask --question unhandled-exception --where "$BIG")" "[digest shortened]"
J="$(ask --question takes-lock --with-text --text-cap 30 --where "$FEW" --json)"
eq "--text-cap cuts the decompiled text at a line and says so" "$(sqlq "SELECT count(*) FROM answers WHERE question_id = 'takes-lock' AND with_text = 1 AND trimmed LIKE '%decompiled text cut%'")" "$(sqlq "SELECT count(*) FROM answers WHERE question_id = 'takes-lock' AND with_text = 1")"
printf '{"questions":[{"id":"bad"}]}' > "$W/tmp/bad.json"
ask --questions-file "$W/tmp/bad.json" --where "$FEW" > /dev/null; RC=$?; eq "a question without text: exit 2" "$RC" "2"; has "...names the file and the problem" "$(cat "$W/tmp/ask.err")" "has no \"text\""
OUT="$(ask "does this function return a constant?" --where "$FEW" --limit 2)"
has "free-text question: id is a slug of the text" "$OUT" "== does-this-function-return-a-constant"
OUT="$(ask --question-text "pick a lock style" --id lock-style --options spinlock,mutex,none --criteria 'spinlock=Loops on an interlocked flag.' --where "$FEW" --json)"
eq "--question-text/--options/--id" "$(printf '%s' "$OUT" | jq 'd["questions"][0]["options"]')" "['spinlock', 'mutex', 'none']"
eq "...answered with one of the options" "$(sqlq "SELECT count(*) FROM answers WHERE question_id = 'lock-style' AND choice IN ('spinlock','mutex','none')")" "6"
REVERSEME_JEV_URL=http://example.com:8080 TYPESAFE_API_KEY=x "$B" ask "$M" --question takes-lock --where "$FEW" --force > "$W/tmp/o" 2> "$W/tmp/e"; RC=$?
eq "REVERSEME_JEV_URL: plain http to a non-loopback host is refused (exit 2)" "$RC" "2"; has "...saying why" "$(cat "$W/tmp/e")" "loopback"

# ---- 7. errors ---------------------------------------------------------------------------------------------------------------------
ctl '{"reset":true}'
newq() { printf 'errorcase %s: is this function small?' "$1"; }
ctl '{"mode":"auth_fail"}'
ask "$(newq auth)" --where "$FEW" > /dev/null; RC=$?
eq "401: exit 2" "$RC" "2"; has "401: says the key was rejected" "$(cat "$W/tmp/ask.err")" "the API key was rejected"
eq "401: nothing stored" "$(sqlq "SELECT count(*) FROM answers WHERE question_id LIKE 'errorcase-auth%'")" "0"
eq "401: stopped after the first rejection, not 6 x 4 attempts" "$(st 'd["requests"] <= 8')" "True"
ctl '{"reset":true}'
env REVERSEME_JEV_URL="$URL" TYPESAFE_API_KEY=a-different-key "$B" ask "$M" "$(newq wrongkey)" --where "$FEW" > /dev/null 2> "$W/tmp/ask.err"; eq "a wrong key: exit 2" "$?" "2"
ctl '{"reset":true}'; ctl '{"mode":"rate_limit","n":2}'
t0=$(date +%s%N); J="$(ask "$(newq rl)" --where "$FEW" --jobs 1 --json)"; RC=$?; t1=$(date +%s%N)
eq "429 + Retry-After: the run still succeeds" "$RC" "0"
eq "...all 6 answered" "$(printf '%s' "$J" | jq 'd["ok"]')" "6"
eq "...the mock rejected 2 requests with 429" "$(st 'd["status"].get("429", 0)')" "2"
eq "...and the client waited (Retry-After: 1 honoured, >= 0.9 s)" "$(python3 -c "print(($t1 - $t0) / 1e9 >= 0.9)")" "True"
eq "...retries are reported" "$(printf '%s' "$J" | jq 'd["retries"]')" "2"
ctl '{"reset":true}'; ctl '{"mode":"slow","seconds":3}'
t0=$(date +%s%N); env REVERSEME_JEV_TIMEOUT=1 REVERSEME_JEV_URL="$URL" TYPESAFE_API_KEY=mock-key-not-real "$B" ask "$M" "$(newq slow)" --where "$FEW" --jobs 6 --retries 1 > /dev/null 2> "$W/tmp/ask.err"; RC=$?; t1=$(date +%s%N)
eq "timeout: exit 4" "$RC" "4"; has "...transport error reported" "$(cat "$W/tmp/ask.err")" "transport:"
eq "...nothing stored" "$(sqlq "SELECT count(*) FROM answers WHERE question_id LIKE 'errorcase-slow%'")" "0"
eq "...and it did not hang (< 15 s)" "$(python3 -c "print(($t1 - $t0) / 1e9 < 15)")" "True"
sleep 3.2
ctl '{"reset":true}'; ctl '{"mode":"malformed","n":2}'
FEW10="rva IN (SELECT rva FROM functions WHERE in_index = 1 AND is_thunk = 0 AND is_stub = 0 AND size BETWEEN 60 AND 200 ORDER BY rva LIMIT 10)"
ask "$(newq mal)" --where "$FEW10" --jobs 1 > /dev/null; RC=$?
eq "malformed JSON in every 2nd response: exit 4" "$RC" "4"; has "...reported as unreadable" "$(cat "$W/tmp/ask.err")" "unreadable response"
eq "...the good half is stored (5 of 10)" "$(sqlq "SELECT count(*) FROM answers WHERE question_id LIKE 'errorcase-mal%'")" "5"
ctl '{"mode":"normal"}'; J="$(ask "$(newq mal)" --where "$FEW10" --jobs 1 --json)"
eq "...a re-run asks only the 5 that failed" "$(printf '%s' "$J" | jq 'd["asked"]')" "5"
eq "...and completes the set" "$(sqlq "SELECT count(*) FROM answers WHERE question_id LIKE 'errorcase-mal%'")" "10"
ctl '{"reset":true}'; ctl '{"mode":"bad422"}'
FEW40="rva IN (SELECT rva FROM functions WHERE in_index = 1 AND is_thunk = 0 AND is_stub = 0 AND size BETWEEN 60 AND 200 ORDER BY rva LIMIT 40)"
ask "$(newq r422)" --where "$FEW40" --jobs 1 --json > "$W/tmp/r422.json"; RC=$?
eq "422: exit 4" "$RC" "4"; has "...aborted after a run of failures" "$(cat "$W/tmp/ask.err")" "25 failures in a row"
eq "...after exactly 25 requests (a 422 is not retried)" "$(st 'd["requests"]')" "25"
ctl '{"reset":true}'; ctl '{"mode":"error500"}'
ask "$(newq r500)" --where "$(echo "$FEW" | sed 's/LIMIT 6/LIMIT 3/')" --jobs 1 --retries 2 > /dev/null; RC=$?
eq "500: exit 4" "$RC" "4"; eq "...each function tried twice (--retries 2): 6 requests" "$(st 'd["requests"]')" "6"
ctl '{"reset":true}'

# ---- 8. concurrency -----------------------------------------------------------------------------------------------------------------
ctl '{"mode":"slow","seconds":0.3}'
ask "$(newq conc4)" --where "$FEW40" --jobs 4 > /dev/null
M4="$(st 'd["max_inflight"]')"; eq "--jobs 4: never more than 4 requests in flight (saw $M4)" "$(python3 -c "print(2 <= $M4 <= 4)")" "True"
ctl '{"reset":true}'; ctl '{"mode":"slow","seconds":0.05}'
ask "$(newq conc1)" --where "$FEW" --jobs 1 > /dev/null
eq "--jobs 1: strictly one at a time" "$(st 'd["max_inflight"]')" "1"
ctl '{"reset":true}'

# ---- 9. the old bundle form, MCP ----------------------------------------------------------------------------------------------------
OUT="$(cd "$W/cwd" && "$B" ask "$M" --tag human-tag --budget 3000 2> /dev/null)"
has "ask <m> --tag <topic> is still the bundle" "$OUT" "=== ASK "
OUT="$(cd "$W/cwd" && "$B" ask "$M" "0x$(printf '%X' $2)" --budget 3000 2> /dev/null)"
has "ask <m> <addr> is still the bundle" "$OUT" "=== ASK "
"$B" code index "$ROOT/tests/code" > /dev/null 2>&1 || fail "code index tests/code"
ctl '{"reset":true}'
(cd "$W/cwd" && env REVERSEME_JEV_URL="$URL" TYPESAFE_API_KEY=mock-key-not-real python3 "$ROOT/tests/ask_mcp.py" "$B" "$M"); MRC=$?
[ "$MRC" -eq 0 ] && ok "MCP: ask is write-class and unlisted by default; code_search / code_symbols are read-only" || fail "ask_mcp.py: $MRC failure(s)"

# ---- 10. the binary ----------------------------------------------------------------------------------------------------------------------
if command -v objdump > /dev/null 2>&1 && file "$B" 2> /dev/null | grep -q ELF; then
  [ -z "$(objdump -T "$B" 2> /dev/null | grep GLIBC_2.28)" ] && ok "no GLIBC_2.28 symbol in the binary" || fail "GLIBC_2.28 in the binary"
fi
echo; echo "ask: $PASS passed, $FAIL failed"; [ "$FAIL" -eq 0 ]
