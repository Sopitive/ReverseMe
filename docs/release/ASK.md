# ask: one question about many functions, through the classifier model

`reverseme ask <module> "<question>" ...` puts a question to every function you select and prints a ranked
candidate list: the functions where the model thinks the answer is "yes", most likely first. It is the mass
version of what you would otherwise do by hand ("does this one throw? and this one? and this one?") and it
turns a 33,000-function binary into a list of a few dozen to read.

```
reverseme ask --list-questions
reverseme ask haloreach.dll --question unhandled-exception --dry-run \
    --where "rva IN (SELECT func FROM import_calls_v WHERE import LIKE '%Throw%' OR import LIKE '%RaiseException%')"
reverseme ask haloreach.dll --question unhandled-exception --with-text --limit 25 --where "..."
reverseme ask haloreach.dll "does this function parse a network packet?" --names Packet
```

It uses the same classifier as `classify` and `locate`, chosen with `reverseme classifier` (src/Classifier.h):

| classifier | what answers | key / payment |
|---|---|---|
| `jev` | TypeSafe's System One model, "Jev": calibrated probabilities | `$TYPESAFE_API_KEY`, `$JEV_API_KEY` or `~/.env` |
| `ai` | the model set up with `reverseme ai use` (on Claude, `claude-haiku-5-5` by default) | your own Anthropic key (`reverseme ai key` or `$ANTHROPIC_API_KEY`); `reverseme ai enable` |
| `google` | Google's Gemini Decisions API (`gemini-decision-1`): the same question shapes, calibrated probabilities | `$GEMINI_API_KEY`; $0.10 per million input tokens on the paid tier (free tier: Google may use the requests to improve its products) |
| `openai` | any OpenAI-compatible endpoint: llama.cpp, Ollama, vLLM, LM Studio, or a hosted service | your key (`--key-env`), or none for a local model |

`--classifier P[:model]` picks one for a single run; with nothing chosen it is Jev when a TypeSafe key is set up,
otherwise `ai`. For the LLM backends the System One questions become one prompt with a JSON
schema built from them (each choice an enum of its options), and the reply is converted back, so the ranking,
the cache and the tags are the same code for every backend. Google's decision model takes the questions as they are (only
the record field and the yes/no criteria names differ) and returns probabilities like Jev's. An LLM's stated
confidence is not a calibrated probability, and the thresholds below were tuned on Jev. Answers are cached per classifier (Jev keeps
its earlier cache keys), so switching asks again instead of mixing answers.

The input is the same `digest --json`. It sends **function digests** (strings, call names, field offsets, call
arguments, optionally the decompiled C) and nothing else, to the classifier you chose. Do not use a remote
classifier on a binary you may not share with that provider; a model on this computer (`classifier use openai
--url http://127.0.0.1:...`) keeps everything local and stays allowed when an administrator's policy file says
`{"ai": false}`.

## What a question is

Jev does not write prose. A question is a **closed set**: `yes`, `no`, `unclear` (or options you choose), each
option defined in a sentence, and the answer is one option with a **calibrated probability** over the set.
Next to every question goes an **evidence score** (0, 1 or 2): how much of the function's digest bears on that
question, independent of the answer. So a result row says: p(yes) 0.91, evidence 1.00 ("the operations and the
checks around them are visible") or p(yes) 0.91, evidence 0.50 ("a guess from fragments").

- The **first option** is the one the question hunts. Candidates are ranked by its probability.
- `unclear` is the model declining. It is never forced into yes or no, and it is common when the interesting
  operation hides behind an unnamed callee.
- Nothing in the library asks for a name, a summary or an explanation: open-ended generation is exactly what a
  triage list should not be made of.

The questions live in one reviewable file, `src/ask/AskQuestions.h` (TypeSafe's guidance: questions and
thresholds in ONE place). `kAskQuestionSetVersion` ("rm-ask-1") is bumped with any wording change; it is stored
with every answer and is part of the cache key.

### The library (`reverseme ask --list-questions`)

| id | asks | better with `--with-text` |
|---|---|---|
| `unhandled-exception` | can the function raise (throw, RaiseException, `__fastfail`, division by a possibly-zero value, dereference of a possibly-null pointer, unchecked index) at a point no handler of the function covers? | yes |
| `null-deref-unchecked` | does it use a pointer from an argument, a global or a failing call without a null check first? | yes |
| `unchecked-bounds` | does an index or length from input address a buffer or size a copy without a bounds check? | yes |
| `integer-overflow-in-size` | can size arithmetic wrap before it sizes an allocation, a copy or a memory loop? | yes |
| `uninitialized-use` | is a local, stack buffer or fresh-allocation field read before every path has assigned it? | yes |
| `use-after-free-risk` | is a pointer used after free/release, or after an operation that can move its buffer? | yes |
| `parses-untrusted-input` | does it decode lengths/offsets/type fields out of data from a packet, file, stream or user text? | |
| `allocates-memory` | does it call an allocator itself? | |
| `takes-lock` | does it acquire or release a lock / wait on a synchronisation object itself? | |
| `thread-safety-risk` | does it update shared state with no lock and no atomic operation? | yes |
| `infinite-loop-risk` | does it have a loop with no bound on its iterations? | yes |
| `returns-error-code-ignored` | does it call something that can fail and ignore the result? | |

Each question also carries the standing instruction that the model judges **only this function's own code**,
not what its callers or callees do internally, unless a callee's identity (an import, a named helper) makes
the behaviour explicit. That matters for `unhandled-exception`: a function with no handler of its own may be
perfectly safe because every caller wraps it. The ranking says "no handler here and something throws"; whether
it matters is for you to read.

### Your own question

```
reverseme ask mylib.dll "does this function use SIMD instructions to hash its input?" --names hash
reverseme ask mylib.dll --question-text "which style of locking does it use?" --options spinlock,mutex,none,unclear \
     --criteria spinlock="Loops on an interlocked flag." --criteria mutex="Calls an OS mutex or critical section." --id lock-style
reverseme ask mylib.dll --questions-file questions.json --where "size > 300"
```

A free-text question is wrapped with the same state description and the default options yes / no / unclear;
its id is a slug of the text (`--id` to choose). `questions.json`:

```
{ "version": "my-set-3",
  "questions": [
    { "id": "writes-config", "title": "writes a configuration file",
      "text": "Does this function write a configuration or settings file?",
      "options": ["yes", "no", "unclear"],
      "criteria": { "yes": "It opens a file for writing and writes settings to it.",
                    "no": "It does not write such a file.",
                    "unclear": "The digest does not show." },
      "tag": "writes-config", "wants_text": false, "hint": "SELECT DISTINCT func FROM import_calls_v WHERE import LIKE '%CreateFile%'" } ] }
```

`id` and `text` are required; `options` default to yes/no/unclear; an option without a `criteria` entry gets a
generic definition (write a real one: the definition is what the model decides by). A bare array of such
objects, or an object keyed by id, is accepted too. Options must be single words. Changing a question's text,
options or criteria makes it a new question for the cache (below).

## How a function is presented

For each function `ask` runs `digest --json` (exactly the input of `classify`) and adds:

- `importCalls`: an import is usually reached through a one-instruction thunk (`jmp [iat]`) that the digest
  shows as `sub_18078933C`. This maps such callees to what they are: `VCRUNTIME140.dll!_CxxThrowException`.
  Without it "does this throw?" cannot be answered from call names.
- `importsCalled`: every import the function calls, directly or through a thunk (view `import_calls_v`).
- with `--with-text`: `decompiled`, the function's C from the code index (`reverseme code index --decompiled
  <module>`, run for you the first time). The text is capped at 14,000 characters (`--text-cap`) at a line
  boundary and says so.

The whole state must fit the model's budget (about 26,000 characters, JevClassify.h). A larger one is shortened,
worst offender first, and the shortening is written **in the state** (`_trimmed`, so the model knows its evidence
is partial), in the printed row (`[digest shortened]`) and in `answers.trimmed`. Several questions about one
function go in **one request**, so the digest is paid for once.

## Cost, time, and `--dry-run`

`--dry-run` selects, counts what the cache already answers, samples up to 120 real digests of the rest and prints:

```
selected         812 function(s)   [--where "..."]
already answered 300 (question, function) pair(s) found in the answers table
to ask           512 function(s), 512 request(s)
input tokens     ~2,585 per request (mean state 1,742 chars from 120 sampled digest(s), at 0.92 chars/token, plus the question text)  ->  ~1,323,520 tokens
cost             ~$0.06 at $0.042 per million input tokens (input-only billing; the rate `classify` prints)
time             ~9 s at the measured 57 requests/s (--jobs 16); ~26 s if held to the published 1,200 requests/minute
```

Model: tokens per request = state characters / 0.92 (measured on dense digest JSON) + the question text / 3.6;
cost = tokens x the per-million rate `classify` prints for its own runs (billing is on input tokens only; treat
the dollar figure as a sizing aid, your TypeSafe console has the bill); time = requests / 57 per second at
`--jobs 16` (measured by `classify`), or / 20 per second if you run into the published 1,200 requests/minute
limit (a 429 backs off and retries, it does not fail the run). A run of more than 2,000 functions refuses to
start without `--yes`; `--budget-fns N` sends at most N functions now and leaves the rest for the next run.
`--dry-run` needs no key.

## Choosing the functions

`--where "<SQL>"` runs on the module's read-only database (`reverseme help sql`): a WHERE expression over
`functions`, or a `SELECT` whose first column is the rva (`WITH` works). Selectors combine with AND;
`--names P`, `--fns FILE|-`, `--all` (every indexed function that is not a stub or thunk) and addresses on the
command line are the others; `--min-size` / `--max-size` filter any of them. Narrowing is free, so do it:

```
-- functions that call a throwing import (directly or through a thunk), and have no caller
--where "rva IN (SELECT func FROM import_calls_v WHERE import LIKE '%Throw%') AND rva IN (SELECT rva FROM no_callers_v)"
-- allocate without ever freeing, mid-sized
--where "size BETWEEN 80 AND 600 AND rva IN (SELECT func FROM import_calls_v WHERE import LIKE '%alloc%') AND rva NOT IN (SELECT func FROM import_calls_v WHERE import LIKE '%free%')"
-- functions whose decompiled text mentions an assert string, after `code index --decompiled`
--where "rva IN (SELECT t.rva FROM fn_text t WHERE t.id IN (SELECT rowid FROM code.fn_fts WHERE fn_fts MATCH 'assert AND memcpy'))"
```

`howto find-risky-functions` walks through it, and `ask --list-questions` prints a preselection query for each
library question: each is a `SELECT ... func ...` that is a valid `--where` argument as it stands.

## Results

The table, per question: a tally (`760 answered: 751 no, 9 yes`), then rows `# p(yes) choice evid. size function`
sorted by p(first option), then evidence, then address. `--limit N` rows (default 30); `--json` for scripts.

Every answer is also a row of **`answers`** in the module database (`question_id, question_set_version, qhash,
rva, choice, prob, p_yes, score, evidence, model, input_tokens, trimmed, with_text, ts`) and the view
**`answers_v`** adds the function's name and size, so the rest of the toolbox applies:

```
reverseme sql haloreach.dll "SELECT func_name, p_yes, size FROM answers_v
    WHERE question_id = 'unhandled-exception' AND choice = 'yes' ORDER BY p_yes DESC LIMIT 20"
reverseme sql haloreach.dll "SELECT a.func_name, a.p_yes FROM answers_v a JOIN fn_text t ON t.rva = a.rva
    WHERE a.question_id = 'unhandled-exception' AND a.choice = 'yes'
    AND t.id IN (SELECT rowid FROM code.fn_fts WHERE fn_fts MATCH 'sub_180001250 AND 0x40')"
reverseme sql haloreach.dll "SELECT a.func_name FROM answers_v a WHERE a.question_id = 'unhandled-exception'
    AND a.choice = 'yes' AND NOT EXISTS (SELECT 1 FROM callers_v c WHERE c.func = a.rva)"
```

`--apply` (or `--tag NAME`, which names the tag of a single question) writes the candidates whose first option wins
with p >= `--min-conf` (0.70) and evidence >= `--evidence-min` (0.50) to the annotation store as a tag (the
question id by default) with `by=jev:<model>` (or `ai:<model>`, `llm:<model>` for the other classifiers), confidence high at p >= 0.85 and the numbers in `evidence`,
merged onto the record like `classify` does; a human's record keeps its confidence. `find <module> --tag
unhandled-exception` lists them, `untag` removes them.

## Resuming and caching

Key: (question id, question-set version, hash of the question's text + options + criteria + whether text was
sent, function). A re-run asks only the pairs with no row; an edited question or a new set version is a new
question; `--force` asks again and replaces the rows. Answers are written after every batch (`--batch`, 400
functions), so a run that is killed, rate-limited or out of budget loses nothing: run the same command again.
The `answers` table lives in the module database and survives its rebuilds; deleting `<cache>/<sha16>.sqlite`
deletes the cache with it.

A run stops by itself when the key is rejected (HTTP 401/403: exit 2) or after 25 failures in a row. Individual
failures (a 422, a response that is not JSON, a transport error after 4 attempts) are counted, summarised by
message on stderr, left unanswered for the next run, and make the exit status 4.

## Reading the list

A probability is **not a proof**. The list is for triage: it orders what a human should read first.

- High p(yes) with evidence 1.00 is a lead; evidence below 1.00 means the model saw fragments (the digest was
  shortened, or the interesting part hides behind an unidentified callee).
- The model sees one function. `unhandled-exception`, `null-deref-unchecked` and the like are about guards
  *inside* it; a caller may check what the callee does not.
- `unclear` is information too: sort `answers` by it to find where more context (`--with-text`) would help.
- Probabilities are calibrated across the options, not across questions: compare rows within a question.
- Verify before acting: `reverseme func <module> <addr>`, `callers`, `explain`.

## Testing without a key

`$REVERSEME_JEV_URL=http://127.0.0.1:PORT` sends requests to a local server (plain http is accepted for a loopback
host only); `tests/ask_mock.py` is a deterministic mock of the endpoint and `tests/ask.sh` drives the whole
pipeline against it (selection, ranking, caching and resume, tags, the answers table and joins, dry-run, 401,
429 with Retry-After, timeouts, malformed responses, the concurrency limit, the budget). `$REVERSEME_JEV_TIMEOUT`
sets the per-request timeout in seconds (default 30).

## Via MCP

With `reverseme mcp --allow-write` the tool `ask` (module, question, where / names / functions / all, dry_run,
with_text, apply, limit) runs this; `run` with verb `ask` and `--dry-run` or `--list-questions` is read-only.
`code_search` and `code_symbols` (read-only) search the code index (`docs/SQL.md`, "Searching code").
