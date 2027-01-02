// HelpVerbsNames.cpp -- help entries (category: names): names, label, tag, untag, tags, find,
// show, ask, autotag, registrations, sigs, classify, symbols.
#include "help/HelpData.h"

// The --dll option, worded once (string literal so it concatenates into option blocks).
#define RMH_DLL_OPT \
    "--dll <path>    analyse this file under the module name. WARNING: also records the path\n" \
    "                in .reverseme/dllpaths.txt, replacing what that module name means for\n" \
    "                later runs\n"

namespace rmhelp {

void AddVerbsNames(std::vector<VerbDoc>& v) {
    v.push_back({"names", "", "names",
        "see, resolve, audit, import and export function names",
        "reverseme names <module> stats [--json]\n"
        "reverseme names <module> list [pattern] [--regex] [--source S] [--by WHO] [--template T] [--guesses|--no-guesses]\n"
        "reverseme names <module> resolve <name|addr>...\n"
        "reverseme names <module> audit [--all] [--dups] [--json]\n"
        "reverseme names <module> check-refs <dir|file>... [--json]\n"
        "reverseme names <module> import --from ida <db.i64> [--native|--idalib] | ghidra <proj> <program> |\n"
        "                                proj <file.proj> | file <names.json|.csv|.txt> | map <file.map>\n"
        "reverseme names import-map <module> <file.map> [--apply] [--force] [--max N]\n"
        "reverseme names <module> export --format ida-py|ghidra-py|ghidra-java|json|csv\n"
        "reverseme names demangle <?decorated|@file>...\n",
        "<module>    the binary, by file name (see help modules)\n"
        "stats       where this binary's names come from: file, SHA-256, counts per source/writer\n"
        "list        every name in effect; [pattern] = case-insensitive substring of the name, or a\n"
        "            case-insensitive ECMAScript regex with --regex or when it contains | ^ $ ( [ or .*\n"
        "resolve     how each token resolves (address -> name, name -> address) and which source won\n"
        "audit       check names against the assert text that tests their return value, and list\n"
        "            every name carried by more than one address (DUPLICATE)\n"
        "check-refs  scan text files for `Name @0xADDR` style references and check each against the\n"
        "            store and the function index: OK, MOVED, WRONG, NOT-A-FUNCTION, UNKNOWN\n"
        "import      add names to the annotation store from IDA, Ghidra, a GUI .proj, a file or an MSVC link map\n"
        "import-map  the link-map source on its own: lists proposals; --apply writes them (by=map)\n"
        "export      print a script/file that applies our names inside IDA or Ghidra\n"
        "demangle    MSVC-decorated names -> the short form an import stores (no module needed);\n"
        "            @file reads one name per line\n",
        "--source project|store|export   (list, export) only names from that layer\n"
        "--by WHO        (list) only names written by WHO (proj, ida, label, registrations,\n"
        "                sig:<set>, ...); (import) the by= value to write instead of the default\n"
        "--template T    (list) only members of template T (scope::name or scope::name::member)\n"
        "--full-names    (any verb) print template names as stored, not compacted\n"
        "--guesses       (list) only low-confidence names;  --no-guesses (list, export) hide them\n"
        "--max N         (list) print at most N names\n"
        "--regex, -E     (list) read the pattern as a regex even without | ^ $ ( [ .*\n"
        "--dups          (audit) only the duplicate-name report (skips the assert scan)\n"
        "--json          (stats, list, audit, check-refs) one JSON document\n"
        "--all           (audit) also single-site suggestions; (export) also PE exports\n"
        "--from KIND     (import) ida | ghidra | proj | file | map\n"
        "--apply         (import-map) write the proposals to the store (default: print the report and a sample)\n"
        "--native        (import --from ida) require the native .idb/.i64 reader (no fallback to idalib)\n"
        "--idalib        (import --from ida) use IDA's idalib exporter (Python) instead of the native reader\n"
        "--no-copy       (import --from ida --idalib) open the .i64 in place, not a temporary copy\n"
        "--block NAME    (import --from proj) use this [binary] block of the project file\n"
        "--force         (import) overwrite existing real names; accept a failed build check\n"
        "--dry-run, -n   (import) print the counts, write nothing\n"
        "--funcs-only    (import) functions only, no data labels\n"
        "--confidence high|med|low   (import) the confidence written (default med)\n"
        "--format F      (export) ida-py | ghidra-py | ghidra-java | json | csv\n"
        "--out-file FILE (export) write to FILE instead of stdout (global; --out works too)\n"
        RMH_DLL_OPT,
        "One name provider serves every verb. For each address the first layer with a name wins:\n"
        "project (.proj labels from the GUI) > store (.reverseme/annotations/<sha16>.jsonl, last\n"
        "write wins) > PE exports > the sub_<VA> fallback. The store is keyed by the binary's\n"
        "SHA-256, so names never leak onto another build. Auto names (sub_, FUN_, g_, loc_, ...)\n"
        "are never treated as names in any layer.\n"
        "\n"
        "Imports never replace a real name already in the store unless --force; IDA and Ghidra\n"
        "exports carry the input file's SHA-256 and a mismatch is refused (exit 5). A .proj has no\n"
        "hash, so each block is scored by how many of its labels land on this binary's function\n"
        "starts; under 60% it is refused. --from ida reads the .idb/.i64 natively (no IDA, idalib or\n"
        "Python; an IDA 9.x database); a database it cannot read falls back to idalib, which --idalib\n"
        "forces (REVERSEME_IDA_PYTHON, REVERSEME_IDADIR); --from ghidra runs analyzeHeadless\n"
        "(REVERSEME_GHIDRA_HOME). The exported scripts check the database's input SHA-256 and keep\n"
        "names a user set by hand.\n"
        "\n"
        "import-map reads an MSVC link map ('Publics by Value' with Rva+Base and Lib:Object; the plain x64 layout and the\n"
        "Xbox 360 one, binary data after the listing is ignored). Each symbol's address is Rva+Base minus the preferred\n"
        "load address, which must equal the image's base; the map is refused (exit 5) when under 40% of its functions\n"
        "start on the image's function table. Functions are the 'f' symbols in code, `__imp_*` are import slots, string\n"
        "literal pool and EH/unwind labels are skipped. Names are demangled like `names demangle`; the record's note keeps\n"
        "`decorated:` (the full mangled name: it encodes parameter and return types), `obj:` (library:object file) and\n"
        "`size:`. Existing real names win. `func` prints `// from foo.obj`; SQL table map_symbols (docs/XEX.md).\n"
        "\n"
        "A NAME on more than one address is never guessed: every verb that takes it (func, callers,\n"
        "xref, explain, names resolve, ...) refuses with exit 2 and lists each address with its\n"
        "size, where the name came from, and a one-line hint (first string, callees, constant\n"
        "return). Pass the address instead; `names <m> audit --dups` lists all of them (template\n"
        "and compiler names such as `scalar_deleting_destructor' and free are listed too).\n"
        "\n"
        "check-refs recognises `Name @0xADDR`, `Name @ 0xVA`, `// 0xADDR Name` (also # ; /* --),\n"
        "`Name (0xADDR)` (a space before the parenthesis) and `sub_<VA>`, as RVAs or VAs. OK = the\n"
        "address carries the name (sub_<VA>: it is a function start); MOVED = the name now lives\n"
        "elsewhere (suggested); WRONG = the address now has another name; NOT-A-FUNCTION = not a\n"
        "function start (mid-function: `inside F+0xNN`) or outside the image; UNKNOWN = an\n"
        "unnamed function or data address and a name the store does not have. Binary files (a NUL\n"
        "in the first 8 KB) and dot-directories are skipped. Exit 1 when any MOVED / WRONG /\n"
        "NOT-A-FUNCTION is found.\n"
        "\n"
        "An unknown subcommand prints one `did you mean` line and the synopsis line, exit 2.\n"
        "Exit codes: 0 ok, 1 usage / check-refs problems, 2 file/store error, ambiguous name or\n"
        "unknown subcommand, 3 exporter failed, 5 build mismatch.\n",
        "stderr always starts with two lines: `[ReverseMe] store: <dir> (<rule that chose it>)`\n"
        "and `[ReverseMe] names: <module> sha <sha16> store=N project=N export=N`. If you expected\n"
        "names and see sub_<VA>, read these first (help store).\n"
        "\n"
        "list: `+0xRVA  0xVA  name  source:by conf=high|med|low  [guess]`, then `// N name(s)`.\n"
        "  A trailing `?` (foo_PROP?) and [guess] mark a low-confidence name (confidence low or a\n"
        "  propagated *_PROP name); every verb prints it that way and accepts it back.\n"
        "resolve: `<token> -> +0xRVA (VA 0x...)  <name>  [store:<by> conf=... GUESS]`, or\n"
        "  `[no name; sub_<VA> fallback]`.\n"
        "stats: binary path, sha256, store file (lines / records after last-write-wins), counts\n"
        "  by source and writer, `shared stubs` (one handler carrying many registered names,\n"
        "  printed as shared_stub_<VA>), and records for OTHER builds (not applied).\n"
        "Writers of analysis names (all follow \"an existing real name always wins\"; proposals first, --apply to write):\n"
        "  by=rpc    generic names derived from an interface id (`rpc M --names --apply`)\n"
        "  by=label  (the writer of your own `label` verb, confidence high; the pass below writes med / low) names from LABEL STRINGS: an RPC client wrapper that references exactly one identifier-like ASCII string (what it passes to a\n"
        "            trace helper, a __FUNCTION__-style name), or a logging helper only it calls, or exactly one TraceLogging event, becomes\n"
        "            <Interface>_<Label>, its opnum inherits the label and the server routine in another module of the scan set is proposed as\n"
        "            <Label>_server (confidence low). `rpc M --names [--with SPEC] [--apply]`, `rpc scan SPEC --names [--apply]` (help rpc)\n"
        "  by=etw    a function that emits exactly one TraceLogging/manifest event: Etw_<Event> (thin emitter, med) or <Event>_emitter (low) (`etw M --apply`)\n"
        "  Filter with `names M list --by label`; a label name replaces only the generic by=rpc name an earlier run wrote, never a real one.\n"
        "audit: `CONFLICT +0xRVA <current name> asserts say <name> (k/n site(s))` = the assert\n"
        "  texts disagree with the name; `suggest +0xRVA sub_<VA> asserts say <name>` = an unnamed\n"
        "  function with a consistent vote. It writes nothing; apply a finding with `label`.\n"
        "audit: then `DUPLICATE <name>  +0xRVA(source:by) +0xRVA(...)` per duplicated name.\n"
        "check-refs: `<STATUS>  file:line  <the reference>  -> now at 0x...  (note)`, then counts;\n"
        "  --json: {module, files, binary_files_skipped, problems, refs:[{file, line, text, name,\n"
        "  addr, rva, status, now, suggest, note}], counts}.\n"
        "import: counts new / overwritten / unchanged / kept (existing better name) / skipped.\n"
        "--json (list): {module, names:[{rva, va, name, source, by, confidence, guess}], count}.\n",
        "reverseme names mylib.dll stats\n"
        "reverseme names mylib.dll import --from ida mylib.dll.i64 --dry-run\n"
        "reverseme names reach_tag_test.exe list object_create --max 5\n"
        "    (example on a Halo build) names containing object_create, with source and confidence\n"
        "reverseme names reach_tag_test.exe resolve object_create 0x1D1F20\n"
        "    both directions; the second resolves to a name marked ? and GUESS\n"
        "reverseme names haloreach.dll list 'Boot|Kick'\n"
        "    names containing Boot or Kick (the | makes it a regex)\n"
        "reverseme names haloreach.dll audit --dups\n"
        "    every name on more than one address\n"
        "reverseme names haloreach.dll check-refs src/ notes.md\n"
        "    stale `Name @0x...` references in source comments and notes\n"
        "reverseme names reach_tag_test.exe export --format ida-py --out apply_names.py\n"
        "    an IDAPython script that applies the names (File > Script file in IDA)\n",
        "label tag registrations sigs builddiff topic:naming topic:store howto:import-names howto:stale-addresses "
        "howto:export-names",
        "all"});

    v.push_back({"label", "", "names",
        "name the function containing an address",
        "reverseme label <module> <addr|name> <new_name>\n"
        "reverseme label <module>+<rva> <new_name>\n",
        "<addr|name>  any address inside the function (the CONTAINING function is named), or its\n"
        "             current name\n"
        "<new_name>   the name to store\n",
        RMH_DLL_OPT,
        "Writes one record to the annotation store of this build: by=label, confidence=high, and\n"
        "evidence `hand label; replaced '<old>' (by <writer>)`. The name then appears in every\n"
        "verb's output and resolves as input. A hand label beats any guess; run `names <m> list`\n"
        "or `show` to see it. Use `tag --name` to also record tags, a note or evidence.\n",
        "One line: `labeled <module>+0xRVA (0xVA) -> <new_name>   (was '<old>')`.\n",
        "reverseme label mylib.dll 0x1A30 ParseHeader\n"
        "reverseme label reach_tag_test.exe 0x1D1F20 player_mapping_get_input_user\n"
        "    (example on a Halo build) fixes a guessed name that `names ... audit` flagged\n",
        "tag show names topic:annotations howto:rename-and-tag",
        "all"});

    v.push_back({"tag", "", "names",
        "record what a function is about: tags, name, note, evidence",
        "reverseme tag <module> <addr|name> [tag...] [--name N] [--note S] [--confidence C]\n"
        "              [--evidence S] [--by WHO] [--tag T] [--replace-note] [--json]\n",
        "<addr|name>  the function (any address inside it, or a name)\n"
        "[tag...]     free-form words (respawn, network, parser); tags add up, names do not\n",
        "--tag T          another tag (same as a positional tag)\n"
        "--name N         also (re)name the function\n"
        "--note S         free text; appended as `[user] S` to an existing note\n"
        "--replace-note   replace the existing note instead of appending\n"
        "--confidence high|med|low   how sure you are ('medium' = med)\n"
        "--evidence S     WHY you believe it (an assert text, a caller, a test)\n"
        "--by WHO         who wrote it (default: kept from the record, or `user` on a rename)\n"
        "--json           print the resulting record as JSON\n"
        RMH_DLL_OPT,
        "Annotations are what you learn, stored where every verb can query it: one JSON line per\n"
        "change in .reverseme/annotations/<sha16>.jsonl (last write wins per address), keyed by\n"
        "the binary's SHA-256. Tags make functions findable later by topic (`find --tag`, `ask`,\n"
        "`digest --where tag:X`). Confidence and evidence exist so a later reader can tell a\n"
        "verified fact from a guess; a confidence of low makes the name print as `name?`.\n",
        "`tagged <module>+0xRVA  (<name>)` followed by the record as it now stands:\n"
        "(a `// NOTE: your note was APPENDED` line first when a note already existed)\n"
        "  tags: a, b   confidence: <c>   by: <writer>   build: <sha16>   evidence: <text>\n",
        "reverseme tag mylib.dll ParseHeader parser io --confidence high --evidence \"reads 'MZ'\"\n"
        "reverseme tag reach_tag_test.exe object_create spawn --note \"creates any object\"\n"
        "    (example on a Halo build) adds the tag `spawn` next to the existing `registered`\n",
        "untag tags find show ask label topic:annotations howto:rename-and-tag",
        "all"});

    v.push_back({"untag", "", "names",
        "remove tags (or a whole record) from a function",
        "reverseme untag <module> <addr|name> <tag>...\n"
        "reverseme untag <module> <addr|name> --all\n",
        "<addr|name>  the function\n"
        "<tag>...     the tags to remove\n",
        "--all        drop the whole record (name, tags, note) for this address\n"
        RMH_DLL_OPT,
        "Appends a record without those tags (the store is append-only; last write wins). With\n"
        "--all the address goes back to having no annotation: its name falls back to the next\n"
        "layer (exports, else sub_<VA>).\n",
        "`untagged <module>+0xRVA;  tags now: <remaining tags>`, or\n"
        "`// nothing annotated at <module>+0xRVA` when there was no record.\n",
        "reverseme untag mylib.dll ParseHeader io\n"
        "reverseme untag reach_tag_test.exe object_create spawn\n"
        "    (example on a Halo build) leaves only the `registered` tag\n",
        "tag tags show",
        "all"});

    v.push_back({"tags", "", "names",
        "the tag vocabulary of a binary, with counts",
        "reverseme tags <module> [--json]\n",
        "<module>   the binary\n",
        "--json     {build, records, tags:{<tag>: count, ...}}\n"
        RMH_DLL_OPT,
        "Lists every tag that past sessions (you, `registrations`, `classify`, `autotag`) put on\n"
        "this build, so you know which topics `find --tag` and `ask --tag` can re-enter.\n",
        "Header `// annotations for <module>  build <sha16>  (N function(s), M revision(s) on disk)`\n"
        "then one `<tag>  <count>` line per tag, alphabetical. Common writers' tags: registered\n"
        "(from registrations), global (a named data label), domain/role words (from classify).\n",
        "reverseme tags mylib.dll\n"
        "reverseme tags reach_tag_test.exe\n"
        "    (example on a Halo build) global, registered, rendering, ... with counts\n",
        "find ask tag",
        "all"});

    v.push_back({"find", "", "names",
        "functions carrying given tags, name text or confidence",
        "reverseme find <module> --tag X [--tag Y] [--tag !Z] [--any] [--name TEXT] [--note TEXT]\n"
        "               [--evidence TEXT] [--text TEXT] [--by WHO] [--confidence C] [--json]\n",
        "<module>   the binary\n",
        "--tag X          must carry tag X (repeat = all of them); --tag !X = must NOT carry X\n"
        "--any            carry ANY of the --tag tags instead of all\n"
        "--name TEXT      name contains TEXT (case-insensitive; a leading ~ is allowed: ~foo)\n"
        "--note TEXT      note contains TEXT;  --evidence TEXT  evidence contains TEXT\n"
        "--text TEXT      name, note or evidence contains TEXT\n"
        "--by WHO         written by WHO (label, proj, registrations, jev:<model>, ...)\n"
        "--confidence C   high | med | low\n"
        "--json           {build, count, results:[{rva, va, name, confidence, by, note, evidence,\n"
        "                 tags}]}\n"
        RMH_DLL_OPT,
        "Searches the annotation store of this build (not the code): how you re-enter a topic\n"
        "after a break. To search the code by behaviour use `digest --where`; by name, `funcs`.\n",
        "`// find <module>: N match(es)  [build <sha16>]`, then per match:\n"
        "  <module>+0xRVA  (VA 0x...)  <name>\n"
        "     tags: ...   confidence: ...   by: ...   note: ...   evidence: ...\n",
        "reverseme find mylib.dll --tag parser --tag !deprecated\n"
        "reverseme find reach_tag_test.exe --tag registered --name object_create_\n"
        "    (example on a Halo build) registered functions whose name contains object_create_\n",
        "tag tags show ask digest topic:annotations",
        "all"});

    v.push_back({"show", "", "names",
        "everything the store knows about one address",
        "reverseme show <module> <addr|name> [--json]\n",
        "<addr|name>  the function (address inside it, or a name)\n",
        "--json       {found, rva, name, tags, note, confidence, evidence, by, ts, module}\n"
        RMH_DLL_OPT,
        "Prints the current (last-written) annotation record for the function. When there is\n"
        "none it also says whether other builds of any module have annotations (those are never\n"
        "applied: RVAs move between builds).\n",
        "`=== <module>+0xRVA (VA 0x...) build <sha16>` then name, tags, confidence, by + last\n"
        "update time, note (several writers' notes joined by `||`, yours prefixed [user]),\n"
        "evidence, and a NEXT: line with follow-up commands. No record:\n"
        "`// nothing annotated at <module>+0xRVA` plus NOTE lines about other builds.\n",
        "reverseme show mylib.dll ParseHeader\n"
        "reverseme show reach_tag_test.exe object_create\n"
        "    (example on a Halo build) name, tag `registered`, by registrations, confidence high\n",
        "tag find names",
        "all"});

    v.push_back({"ask", "", "names",
        "ask the classifier model a question about many functions (ranked list), or bundle a tagged topic",
        "reverseme ask <module> \"<question>\" (--where \"<SQL>\" | --names P | --fns FILE | --all | <addr>...) [options]\n"
        "reverseme ask <module> --question <id>[,<id>...] (same selectors) [--dry-run] [--apply] [--json]\n"
        "reverseme ask --list-questions [--json]\n"
        "reverseme ask <module> --tag <topic> [--tag <t2>] [--budget N] [--max N] [--no-guards]   (bundle form)\n"
        "reverseme ask <module> <addr|name> [<addr|name>...]                                      (bundle form)\n",
        "<question>        free text, or a library id (--list-questions), put to every selected function\n"
        "--tag <topic>     (bundle form) every annotated function carrying this tag (repeat = all tags)\n"
        "<addr|name>...    the functions to ask about / to bundle\n",
        "--question ID[,ID]  library questions (or `all`); --question-text \"...\" with --options a,b,c, --criteria\n"
        "                  opt=text, --id NAME;  --questions-file F.json (schema: docs/ASK.md)\n"
        "--where \"SQL\"     a WHERE expression over `functions`, or a SELECT whose first column is the rva\n"
        "                  (repeatable, AND); --names P (substring, * ?);  --fns FILE|- (rvas / names);  --all\n"
        "--min-size N, --max-size N   keep functions of this size only\n"
        "--dry-run, -n     print count, tokens, cost and time; send nothing (no API key needed)\n"
        "--yes, -y         needed to send more than 2,000 functions;  --budget-fns N  send at most N now (resume later)\n"
        "--force           ask again even where an answer is stored\n"
        "--with-text       also send the decompiled C (indexes it first with `code index --decompiled`)\n"
        "--limit N         ranked rows printed per question (default 30)\n"
        "--apply           tag the yes-candidates in the annotation store (by=<jev|ai|llm>:<model>);  --tag NAME names the tag\n"
        "--min-conf X      probability a candidate needs to be tagged (default 0.70);  --high-conf X (0.85: confidence high)\n"
        "--evidence-min X  evidence (0..1) below which nothing is tagged (default 0.50)\n"
        "--jobs N          concurrent requests (default 8, max 32);  --retries N (4);  --batch N functions per round (400)\n"
        "--classifier P[:M]  jev | ai | google | openai for this run (default: `reverseme classifier`);  --model M\n"
        "--json, --quiet\n"
        "--budget N, --max N, --no-guards   (bundle form only)\n"
        RMH_DLL_OPT,
        "Question form: for each selected function the classifier gets its `digest --json` (plus the imports behind its\n"
        "thunk calls, plus the decompiled C with --with-text) and the question(s), and answers each with an option\n"
        "(yes / no / unclear by default), a probability and an evidence score. The result is a list ranked by the\n"
        "probability of the first option. It is stored in table `answers` of the module database (see `sql`:\n"
        "view answers_v), which is also the cache: re-running asks only what has no answer (same question wording\n"
        "and question-set version); --force asks again. With --apply the winners become tags, like `classify`.\n"
        "Narrow with --where first: it is free, and every function sent costs input tokens (~2.5k per request).\n"
        "and question-set version, same classifier). A probability is not a proof; the list is for triage.\n"
        "The classifier is chosen with `reverseme classifier` (Jev, Claude with your own key, or\n"
        "any OpenAI-compatible endpoint, including a model on this computer); --classifier P[:model] for one run.\n"        "With no classifier set up it exits 2 (--dry-run works). Library: help topic ask-questions.\n"
        "\n"
        "Bundle form (the original `ask`): replaces dozens of hand-issued commands when you come back to a topic:\n"
        "what is known about each tagged function, a field roll-up, calls and strings, and the gating conditions.\n"
        "A command is the question form when it has a question in quotes, a library id, or any of the options\n"
        "above (--where, --question, --dry-run, --all, ...); otherwise it is the bundle.\n",
        "Question form: per question a header `== <id> -- <title>`, a tally of answers, then `# p(yes) choice evid. size\n"
        "function` rows (`[digest shortened]` marks a digest cut to fit), and a footer with the counts, input\n"
        "tokens and cost. --json: one document {selected, asked, failed, inputTokens, questions:[{id, results}]}.\n"
        "Exit 0 ok, 2 usage / no key / refused, 3 database or digest failure, 4 some requests failed.\n"
        "Bundle form: sections headed by `---` or `===`: `=== ASK <module> build <sha16>`, `--- KNOWN ---`, `---\n"
        "FIELDS, ROLLED UP ---`, `--- CALLS AND STRINGS ---`, `--- GATES ---`; `// $ reverseme ...` lines show the\n"
        "equivalent command; stops at --budget.\n",
        "reverseme ask --list-questions\n"
        "reverseme ask haloreach.dll --question unhandled-exception --dry-run --where \"rva IN (SELECT func FROM\n"
        "    import_calls_v WHERE import LIKE '%Throw%')\"\n"
        "    (example on haloreach.dll) the price of asking about every function that can reach a throw\n"
        "reverseme ask mylib.dll \"does this function parse a network packet?\" --names Packet --limit 10\n"
        "reverseme ask mylib.dll --question null-deref-unchecked --where \"size > 200\" --with-text --apply\n"
        "reverseme ask mylib.dll --tag parser --budget 6000\n"
        "    the bundle form: one report for the functions tagged `parser`\n",
        "classify find tag sql code digest topic:ask-questions howto:find-risky-functions topic:annotations",
        "all (the question form needs network access and an API key)"});

    v.push_back({"locate", "", "names",
        "find which function is responsible for something, by crawling the call graph with the classifier model",
        "reverseme locate <module> \"<question>\" [--seed-strings a,b] [options]\n",
        "<question>        free text, e.g. \"where is the function responsible for player respawn\"\n",
        "--seed-strings a,b   explicit seed keywords instead of deriving them from the question\n"
        "--seed-registrations s   seed from the engine's own name->handler registrar table (Halo builds,\n"
        "                  see `registrations`) instead of string_users_v: a HaloScript-registered\n"
        "                  function's own name almost never appears as a string IN ITS OWN BODY (it\n"
        "                  lives in the registrar's data table instead), so --seed-strings is structurally\n"
        "                  blind to it; try this first on an engine build before assuming no seed exists\n"
        "--classifier P[:M]  jev | ai | google | openai for this run (default: `reverseme classifier`); --model M\n"
        "--max-requests N  real classifier calls across the whole crawl (default 30; a backtrack re-ask also counts)\n"
        "--max-depth N     call-graph hops from a seed before giving up that path (default 8)\n"
        "--max-options N   callees offered per hop before the rest are cut on a cheap local keyword score (default 8)\n"
        "--min-conf X      probability a choice (SELF or a callee) needs to be acted on (default 0.70)\n"
        "--evidence-min X  evidence (0..1) a SELF choice needs to be REPORTED, not just acted on (default 0.5):\n"
        "                  a confident SELF with little of the digest actually bearing on the question is a\n"
        "                  content-free leaf's spurious guess, not a real answer -- rejected, not reported\n"
        "--verify-min X    a SELF that cleared --min-conf/--evidence-min still needs this much confidence (0..1,\n"
        "                  default 0.6) on a SECOND, skeptical request that shows the candidate's actual\n"
        "                  decompiled C and asks whether the code itself implements the answer, or merely\n"
        "                  references a matching string/name (a data table, a registration stub, a constructor)\n"
        "--no-verify       skip that second request; report a SELF the moment it clears --min-conf/--evidence-min\n"
        "                  (the old, unverified behaviour -- faster, cheaper, more exposed to false positives)\n"
        "--blind           hide real function/class names from the classifier (sub_<rva> placeholders only) -- proves the\n"
        "                  crawl works from structural evidence alone, not from a name that already gives it away\n"
        "--retries N       attempts per request (default 4)\n"
        "--model M, --dry-run/-n, --json, --quiet\n"
        RMH_DLL_OPT,
        "Seeds from string_users_v: functions referencing a string matching the question's own keywords (the\n"
        "most SPECIFIC keyword wins when they disagree -- a generic engine term like \"player\" would otherwise\n"
        "swamp a specific one like \"respawn\" in the same question). ALL seeds share one best-first open queue,\n"
        "ranked by path score (the product of every hop's chosen probability on the way to a function) -- so\n"
        "whichever lead currently looks most promising gets the next request, across every seed at once, instead\n"
        "of one weak seed's backtracking being able to burn the whole budget before a stronger seed is ever asked.\n"
        "At each function visited (a \"frontier\"), one classifier request shows the FULL path taken so far WITH each\n"
        "hop's own prior confidence (\"A(p=0.82) -> B(p=0.65) -> now at C\") and offers a closed choice: SELF (this\n"
        "function already is the answer), BACKTRACK (once the path is non-empty: \"I can now see this whole\n"
        "branch looks like a wrong turn, abandon it\"), or one of its not-yet-ruled-out callees (vtable/vcall\n"
        "calls included -- callees_v already resolves those). If a callee wins, the crawl descends into it; if\n"
        "that subtree (or a BACKTRACK) never produces a verified SELF, the callee is ruled out at the PARENT\n"
        "frontier and the same question is asked again there with it removed -- the model simply cannot re-pick\n"
        "an option that is no longer offered, and this propagates further up on its own if the parent also runs\n"
        "out of options. A SELF that clears --min-conf/--evidence-min is not reported yet: one more request shows\n"
        "it the candidate's actual decompiled C and asks, skeptically, whether the real code implements the\n"
        "answer (see --verify-min) -- this is what catches a data table or registration stub that merely\n"
        "references a matching string, which confidence+evidence alone cannot tell apart from real logic. Ends\n"
        "with a short, ranked list of hotspots instead of one guess; a probability is not a proof, read each one\n"
        "before believing it. The classifier is chosen with `reverseme classifier` (Jev, Claude with\n"
        "your own key, or any OpenAI-compatible endpoint, including a model on this computer);\n"
        "--classifier P[:model] for one run. With no classifier set up it exits 2 (--dry-run works). Costs scale\n"
        "with the crawl, not the module's whole function count, unlike `ask --all`.\n",
        "--dry-run: the seed list, the request/depth/option budget, nothing sent. A real run: progress lines\n"
        "`[locate] [k/N] <fn>: chose <option> (p=...)` as each request lands, a `[verify] <fn>: YES/NO (p=...)`\n"
        "line per SELF candidate checked, then `#1 <module>+0xRVA <name> p=<conf> verify=<v>` per hotspot with\n"
        "its full path from seed to there. --json: {question, requests, hotspots:[{rva, name, prob, verifyProb,\n"
        "path}]}. Exit 0 a hotspot was found, 1 none was (including --dry-run with no seed), 2 usage / no key /\n"
        "no seed keyword, 3 database error.\n",
        "reverseme locate reach_tag_test.exe \"where is the function responsible for player respawn\" --dry-run\n"
        "    (example) prints the seed function(s) string_users_v finds for \"respawn\", nothing sent\n"
        "reverseme locate mylib.dll \"what validates an incoming network packet\" --seed-strings packet,validate\n"
        "reverseme locate mylib.dll \"player respawn logic\" --blind --max-requests 15\n"
        "    the same crawl with every name hidden from the classifier, to see how much it can narrow down from structure alone\n",
        "ask classify callers callees calltree callpath digest sql topic:ask-questions",
        "all (needs network access and an API key; --dry-run does not)"});

    v.push_back({"autotag", "", "names",
        "propose structural tags (thunk, stub, loops, orphan) for all",
        "reverseme autotag <module> [--apply] [--max N]\n",
        "<module>   the binary\n",
        "--apply    write the tags to the store (by=autotag); without it nothing is written\n"
        "--max N    proposed rows listed (default 40; the counts always cover everything)\n"
        RMH_DLL_OPT,
        "Scans every function and proposes tags from structure only: thunk, stub:ret,\n"
        "stub:const / stub:const-true / stub:const-false, loops, has-latch, dispatch-heavy,\n"
        "orphan:no-static-refs. They are leads, not meanings: orphan:no-static-refs means no\n"
        "DIRECT reference was found; a vtable slot or computed address may still reach it (use\n"
        "`reach` before calling anything dead).\n",
        "`// autotag <module> build <sha16>  N function(s) scanned, M with a structural tag`, then\n"
        "`<tag>  <count>` per tag, `// proposal only -- nothing written` (unless --apply), then\n"
        "rows `<module>+0xRVA  <tag>` and `// ... +N more`.\n",
        "reverseme autotag mylib.dll\n"
        "reverseme autotag reach_tag_test.exe --max 5\n"
        "    (example on a Halo build) counts per structural tag over ~146k functions; dry run\n",
        "tag find reach classify",
        "all"});

    v.push_back({"registrations", "registry", "names",
        "names from the engine's own name->handler tables (Halo)",
        "reverseme registrations <module> [--min N] [--apply] [--json]\n",
        "<module>   the binary (a Halo engine build: HaloScript functions, console commands,\n"
        "           globals are registered by name at startup)\n",
        "--min N    a registrar must yield at least N pairs to count (default 6)\n"
        "--apply    write every name into the annotation store (by=registrations, confidence high)\n"
        "--json     {module, registrars:[{rva, registrations:[{name, handler, site, desc}]}]}\n"
        RMH_DLL_OPT,
        "Halo-engine specific. Reads the registrar initialisers' `lea name; lea handler; call`\n"
        "triples and the registration data tables, giving real names to a stripped build. Names\n"
        "from here are facts (the engine's own strings) and outrank GUI guesses and signature\n"
        "names. Many names can share one handler; it then prints as shared_stub_<VA> and every\n"
        "one of those names still resolves to it. Default is a dry run.\n",
        "`// registrations <module>: R registrar(s), N name->handler pair(s)`, then per table/\n"
        "registrar a header and rows `<module>+0xRVA  <name>  [SHARED by K names]` (handler\n"
        "address, the name it is registered under). Ends with a dry-run note unless --apply.\n",
        "reverseme registrations mylib.dll\n"
        "reverseme registrations haloreach.dll\n"
        "    (example on haloreach.dll, Halo: Reach) 5 registrars, ~2400 name->handler pairs\n"
        "reverseme registrations haloreach.dll --apply\n"
        "    stores them; afterwards `func haloreach.dll <name>` works by name\n",
        "names label tagdefs topic:naming",
        "all (meaningful on Halo engine builds)"});

    v.push_back({"sigs", "sig", "names",
        "name statically linked library functions (CRT/STL), FLIRT-like",
        "reverseme sigs stats [--json]\n"
        "reverseme sigs <module> match [--lib a,b*] [--list] [--ambiguous] [--json]\n"
        "                             [--min-concrete N]\n"
        "reverseme sigs <module> match [...] --apply [--dry-run]\n"
        "reverseme sigs <module> clear [--dry-run]\n"
        "reverseme sigs make --lib <set> <x.lib|y.obj>... [--toolset T] [--to FILE]\n"
        "reverseme sigs make <module> --from-names --lib <set> [--by WHO[,WHO]] [--rvas F]\n"
        "                    [--to FILE]\n",
        "stats      the signature sets found, with counts\n"
        "match      compare every function of <module> with the signatures\n"
        "clear      delete every by=sig:* record of <module> from the store\n"
        "make       build a set from COFF .lib/.obj files, or from a binary whose functions are\n"
        "           already named (--from-names)\n",
        "--lib a,b*        sets to use, by file stem; x* = prefix (default: all found); for make,\n"
        "                  the new set's name\n"
        "--list            (match) print each named function\n"
        "--ambiguous       (match) also print functions several names still fit\n"
        "--json            (stats, match) machine-readable results; stats: {dirs, sets:[{lib, path,\n"
        "                  sigs, code_bytes, refs, checkable_refs, toolset, source}], total}\n"
        "--min-concrete N  (match) strength needed: concrete bytes + 8 per confirmed reference\n"
        "                  (default 16)\n"
        "--apply           (match) write names to the store as by=sig:<set>, confidence med;\n"
        "                  never over an existing project/store/export name\n"
        "--dry-run, -n     (match --apply, clear) say what would be written, write nothing\n"
        "--toolset T       (make) record the compiler toolset in the set header\n"
        "--from-names      (make) signatures from <module>'s named functions\n"
        "--by WHO[,WHO]    (make --from-names) only names written by these (sig:* allowed)\n"
        "--rvas F          (make --from-names) only the RVAs listed in file F\n"
        "--to FILE         (make) output file (default <repo>/sigs/<set>.sig; --out is the\n"
        "                  global stdout redirect, not this)\n"
        RMH_DLL_OPT,
        "Each signature is a function's bytes with relocated bytes masked, plus checkable\n"
        "references (imported names, constant data, callee signatures). A match must cover the\n"
        "whole function, agree on imports/constants, be strong enough, and be the ONLY name that\n"
        "fits; otherwise the function is left unnamed on purpose (precision first). Sets are read\n"
        "from, in order: $REVERSEME_SIGDIR (':'-separated, ';' on Windows), sigs/ beside the\n"
        "executable (release archives), $REVERSEME_ROOT/sigs, the repo's sigs/ (next to build/,\n"
        "or beside the store), then .reverseme/sigs; a set found twice is read from the first.\n"
        "`sigs stats` prints the folders it searched. Signature names are the weakest real\n"
        "names: `names import` and `registrations --apply` replace them.\n",
        "stats: `// signature dirs: ...`, one row per set (sigs, code bytes, refs, size, toolset,\n"
        "  source), `// N set(s), M signature(s)`.\n"
        "match: `// sigs <module> match: S signature(s) from K set(s) over F function(s)`, then\n"
        "  `N named; ... rejected by a reference, ... ended early/late, ... ambiguous, ... too\n"
        "  weak, ... dropped`, per-set counts, and with --list rows\n"
        "  `+0xRVA  <name>  <set>  len <bytes>  conf <confirmed refs>  [has name: X by W]`\n"
        "  ([has name] = the function already had that name; --apply leaves it alone).\n"
        "`// no .sig files found` = no set directory was found (set REVERSEME_SIGDIR).\n",
        "reverseme sigs stats\n"
        "reverseme sigs mylib.dll match --list\n"
        "reverseme sigs haloreach.dll match --list\n"
        "    (example on haloreach.dll) ~50 CRT functions named, each with set and length\n"
        "reverseme sigs haloreach.dll match --apply --dry-run\n"
        "    what --apply would write, without writing\n",
        "names funcs topic:naming howto:library-functions",
        "all"});

    v.push_back({"comment", "", "names",
        "put a comment on any address (an instruction, a data item): IDA's ; / Ghidra's end-of-line comment",
        "reverseme comment <module> <addr> <text...> [--by WHO] [--json]\n"
        "reverseme comment <module> <addr> --delete [--json]\n",
        "<addr>     any address: VA, RVA (0x...), a name, name+off\n"
        "<text...>  the comment (the rest of the line; quote it to keep spacing)\n",
        "--delete   remove your comment at that address\n"
        "--by WHO   who wrote it (default user)\n"
        "--json     {module, rva, text, previous, changed} (previous = what it replaces, for undo)\n"
        RMH_DLL_OPT,
        "One comment per address, kept per build in <annotations>/comments/<sha16>.jsonl (append-only, last\n"
        "write wins, an empty text deletes). Separate from the function records, so a comment on a\n"
        "function's first instruction never mixes with the function's note (`tag --note`). The GUI shows\n"
        "comments beside the instruction and at the end of the C line the address maps to; `;` adds one.\n",
        "`// <module>+0xRVA: <text>   (was: <old>)`, `unchanged`, or `comment deleted`.\n",
        "reverseme comment mylib.dll 0x180012345 \"length is in 16-byte units\"\n"
        "reverseme comment mylib.dll parse_header+0x2C --delete\n",
        "comments tag show",
        "all"});

    v.push_back({"comments", "", "names",
        "list the comments of a module or one function: yours and those imported from IDA / Ghidra",
        "reverseme comments <module> [<fn>] [--user | --imported] [--json]\n",
        "<fn>        only the comments inside this function (its extent from the index)\n",
        "--user      only comments written with `comment` (or the GUI)\n"
        "--imported  only comments `import --from ida|ghidra` brought in\n"
        "--json      {module, count, comments:[{rva, text, source, kind}]}; source = user | import:<tool>\n"
        RMH_DLL_OPT,
        "Merges your comments (`comment`) with the comment blocks an import stored on the annotation\n"
        "record of their address (regular, repeatable, anterior, posterior, end-of-line, pseudocode).\n"
        "Sorted by address; an address can carry one of yours and several imported ones.\n",
        "`  +0xRVA  <text>   [<source>[, <kind>]]` rows, then `// N comment(s)`.\n",
        "reverseme comments mylib.dll parse_header\n"
        "reverseme comments halo3.dll --imported --json\n",
        "comment import show",
        "all"});

    v.push_back({"numfmt", "", "names",
        "show a number at one instruction as hex, decimal, signed, character or binary (IDA's H / _ / R / B)",
        "reverseme numfmt <module> <addr> <value> hex|dec|signed|char|bin|default [--json]\n",
        "<addr>     the instruction (VA, RVA, name+off)\n"
        "<value>    the number as it appears: 0x hex, decimal, negative (-1), or a character ('A')\n"
        "default    remove the override\n",
        "--json     {module, rva, value, fmt, previous} (previous = the format it replaces, for undo)\n"
        RMH_DLL_OPT,
        "Kept per build in <annotations>/numfmt/<sha16>.jsonl, keyed by (instruction, value). The GUI\n"
        "shows the value in that format in the instruction's operand and on the C lines the instruction\n"
        "maps to (a 32-bit spelling matches too: -1 and 0xFFFFFFFF are one value). `func` text output is\n"
        "not changed. `numfmts <module>` lists them.\n",
        "`// <module>+0xRVA: 0xVALUE shown as <fmt> (was <fmt>)`.\n",
        "reverseme numfmt mylib.dll 0x180012345 0x41424344 char\n"
        "reverseme numfmt mylib.dll 0x180012345 -1 hex\n",
        "numfmts comment",
        "all"});

    v.push_back({"numfmts", "", "names",
        "list the number display formats of a module (numfmt)",
        "reverseme numfmts <module> [--json]\n",
        "<module>   the binary\n",
        "--json     {module, count, formats:[{rva, value, fmt}]}\n"
        RMH_DLL_OPT,
        "Every (instruction, value) override written with `numfmt` or the GUI's H / _ / R / B keys.\n",
        "`  +0xRVA  0xVALUE  fmt` rows, then `// N number format(s)`.\n",
        "reverseme numfmts mylib.dll --json\n",
        "numfmt",
        "all"});

    v.push_back({"pool", "", "names",
        "share function names between builds, binaries and people (code-hash keys, like Lumina)",
        "reverseme pool stats [--pool DIR] [--json]\n"
        "reverseme pool <module> push [--pool DIR] [--team] [--as HANDLE] [--notes] [--fuzzy]\n"
        "                             [--guesses] [--with-sigs] [--dry-run]\n"
        "reverseme pool <module> pull [--pool DIR] [--no-bundled] [--team] [--fuzzy | --fuzzy-all] [--list] [--conflicts]\n"
        "                             [--min-strength N] [--include-self] [--json]\n"
        "reverseme pool <module> pull [...] --apply [--dry-run]\n"
        "reverseme pool <module> clear [--dry-run]\n",
        "stats      the pool folders and the builds in them, with counts\n"
        "push       add this build's named functions to the pool (one file per build; a re-push\n"
        "           replaces it)\n"
        "pull       look every function of <module> up in the pool; --apply stores the names\n"
        "clear      delete every by=pool:* name of <module> from the store\n",
        "--pool DIR        pool folder(s), ':'-separated (';' on Windows); default $REVERSEME_POOL,\n"
        "                  else .reverseme/pool. push writes to the first\n"
        "--no-bundled      (pull) leave out the names that ship with ReverseMe (sigs/pool: the MSVC CRT and\n"
        "                  STL, zlib, SQLite, Lua, cJSON, built with real symbols)\n"
        "--team            your team's PRIVATE pool on its team-server (`team connect` first). push: write\n"
        "                  the pool file as usual and upload it (editors and admins). pull: fetch the team's\n"
        "                  pool files into .reverseme/team-pool and read them with any --pool folders\n"
        "--as HANDLE       (push) contributor name recorded in the pool file (default\n"
        "                  $REVERSEME_POOL_AS, else empty; nothing is read from the system)\n"
        "--notes           (push) also share each function's tags and note\n"
        "--fuzzy           (push) also share IR fingerprints (they contain the binary's strings\n"
        "                  and constants); (pull) match fingerprints too: names across builds\n"
        "                  compiled differently, as guesses. Tier A (rare shared features) only\n"
        "--fuzzy-all       (pull) --fuzzy plus tier P (call-order alignment; less precise)\n"
        "--guesses         (push) include names with confidence low (they stay low)\n"
        "--with-sigs       (push) include names from `sigs` (left out: sigs hands them out)\n"
        "--list            (pull) print each proposed name that is not already there\n"
        "--conflicts       (pull) print the functions whose existing name differs from the pool\n"
        "--min-strength N  (pull) exact keys need N concrete bytes + 8 per import / constant\n"
        "                  string they reference (default 16)\n"
        "--include-self    (pull) also read this very build's pool file (testing)\n"
        "--apply           (pull) write the names as by=pool:<source module>: exact = med,\n"
        "                  fuzzy = low (printed with `?`); never over an existing name except a\n"
        "                  guess under an exact match\n"
        "--dry-run, -n     say what would be written, write nothing\n"
        "--jobs N          worker processes for the one-time fingerprinting (--fuzzy)\n"
        RMH_DLL_OPT,
        "A pool entry is a key, not code: a 64-bit hash of the function's bytes with relocated\n"
        "fields masked (call / branch targets, RIP-relative and base-relocated addresses), the\n"
        "imported API names and the constant strings it references. Both sides compute the key\n"
        "the same way, so the same code compiled the same way in another binary (a static\n"
        "library, a vendored SDK, an engine shared by several games, the next patch) gets the\n"
        "name. The name travels with its confidence; --notes adds tags and the note. Names\n"
        "pulled from a pool, guesses and signature names are not pushed again by default.\n"
        "Precision first: a key several names claim, a key found on several functions here, or a\n"
        "name that would land on two functions names nothing. A pool is a folder: share it\n"
        "through git, a network drive or any sync tool. --fuzzy runs xdiff's matcher (see\n"
        "`xdiff`) between the pool's fingerprints and this build's; the first run fingerprints\n"
        "the build (minutes; cached), and an older cached fingerprint file is reused.\n",
        "stats: `// pool dirs: ...`, one row per build (module, sha16, names, fingerprints, date,\n"
        "  contributor), `// N build(s), M name(s), K fingerprint(s)`.\n"
        "push: counts (shared, too short, named data, left out) and `// wrote <file>`.\n"
        "pull: `// pool <module> pull: B build(s) in the pool, F function(s) here`, then the exact\n"
        "  and fuzzy counts, ambiguous / dropped, and `N new, A agree, D differ` against this\n"
        "  build's names; --list / --conflicts rows `+0xRVA  <name>  exact|fuzzy-A|fuzzy-P  <n>\n"
        "  src  [has name: X by W]`.\n",
        "reverseme pool mylib.dll push --as alice\n"
        "reverseme pool otherlib.dll pull --list\n"
        "    names otherlib.dll can take from mylib.dll's code it also contains\n"
        "reverseme pool otherlib.dll pull --apply\n"
        "reverseme pool haloreach.dll pull --fuzzy --pool /mnt/share/pool\n"
        "    also matches by IR fingerprint (different compiler settings); fuzzy names print with ?\n",
        "sigs builddiff xdiff names topic:naming",
        "all"});

    v.push_back({"behaves", "", "names",
        "recognise functions by what they do and propose their names, also when the compiler or optimisation level differs",
        "reverseme behaves index <module> [--out FILE] [--jobs N] [--fresh]\n"
        "reverseme behaves match <module> <database|module> [--all | --limit N] [--apply] [--json] [--jobs N]\n"
        "reverseme behaves eval <module A> <module B> [--wrong] [--json] [--jobs N]\n",
        "<module>      a module name or a program file, x86-64 (Windows, or Linux)\n"
        "<database>    a file `behaves index` wrote: names and behaviour of one program, no code\n"
        "match: the first is the program to name, the second the one that has the names\n"
        "eval:  two builds that both have names (exports, or an imported PDB or map: help names)\n",
        "--out FILE    (index) the database file (default <module>.behaves in the current folder)\n"
        "--all         (match) print every proposal; --limit N prints N (default 60)\n"
        "--apply       (match) write the proposals as low-confidence names (by=behaves, shown with `?`)\n"
        "--wrong       (eval) list the wrong ones\n"
        "--jobs N      threads (default half the processors, at most 14)\n"
        "--fresh       run the functions again instead of using the result kept for this build\n"
        "--json        match: {module, from, functions, with_signal, paired, little_in_common, already_named,\n"
        "              guesses:[{rva, name, guess, from_rva, likeness, next_best, bits, neighbours}]};\n"
        "              eval: the counts\n",
        "Every function runs under Unicorn (help emulate) in 12 made-up situations: fixed arguments, fixed\n"
        "memory contents. Recorded is what does not depend on the build: the final contents of the memory it\n"
        "changed, what it read, the imports it called with what, what it returned. Calls inside the program\n"
        "are followed, so inlining does not show; four of the situations skip them, to tell apart functions\n"
        "that do the same. Pairs are one to one; matched callers and callees decide between near equals.\n"
        "\n"
        "EVERY NAME IS A GUESS: the two functions did the same on these inputs, which is not proof that they\n"
        "are the same. Nothing is proposed for functions that do too little (getters, constants), that several\n"
        "others equal, or that are short and have no matched neighbour. An existing name always wins, a name\n"
        "already in use in the program is not given twice, and guesses are not passed on from the source.\n"
        "When the programs have very little in common it says so, and --apply writes nothing.\n"
        "\n"
        "Measured with zlib, lua, SQLite and pugixml built by clang, gcc and MSVC at O1 to O3, every pair of\n"
        "builds: 97.7 to 100% of the proposed names were right. Of the functions with enough signal 35 to 97%\n"
        "got a name, fewest in C++ and between MSVC and the others. Weak at: functions that first check their\n"
        "argument's state (zlib's deflate: the made-up state is refused), small C++ members, changed source.\n"
        "Builds of the same compiler settings are better served by `builddiff`.\n"
        "Exit codes: 0 ok, 1 usage, 2 unreadable file, 3 no Unicorn / no names to give / too little in common.\n",
        "match: `+0xRVA  name?  likeness L (next N), B bits, K neighbour(s)`: likeness 0 to 1 to the function\n"
        "  whose name it is and to the next best, how rare the shared behaviour is, and how many matched\n"
        "  callers and callees agree; then why the others were withheld.\n"
        "eval: functions named in both, with enough signal, right, wrong, withheld; and the same for those\n"
        "  whose code differs (functions both builds compiled to the same bytes prove little).\n",
        "reverseme behaves index mylib_with_pdb.dll --out mylib.behaves\n"
        "reverseme behaves match game.exe mylib.behaves\n"
        "    names for the library functions linked into game.exe\n"
        "reverseme behaves match game.exe mylib.behaves --apply\n"
        "reverseme behaves eval mylib_O1.dll mylib_O3.dll --wrong\n",
        "builddiff sigs pool xdiff emulate topic:naming",
        "all (needs Unicorn)"});

    v.push_back({"rust", "", "names",
        "Rust binaries: compiler release, crates with versions, and the source file and line of every panic with its function -- even when stripped",
        "reverseme rust <file|module> [--crates | --locations | --funcs] [--own] [--match TEXT] [--json]\n",
        "<file|module> a Rust program or library: Windows PE, ELF or Mach-O\n",
        "--crates      every dependency: name, version, source files seen, panic locations\n"
        "--locations   every place that can panic: address of the record, file:line:column, the functions using it\n"
        "--funcs       the same by function: its address and the source lines known for it\n"
        "--own         (--locations, --funcs) only the program's own source, not the standard library or crates\n"
        "--match TEXT  only files (or crates) containing TEXT, any case\n"
        "--json        {file, format, rustc, commit, locations_total, locations_used, crates, own[, locations][, functions]}\n",
        "A Rust program keeps the source position of every index, unwrap, division and panic! for its messages,\n"
        "also when stripped. Those records (core::panic::Location) are found by their shape, and the function that\n"
        "uses one by the instruction that loads its address (x64 only; function starts from .pdata or .eh_frame_hdr).\n"
        "Code inlined from another function shows that function's lines too. The compiler release comes from the\n"
        "commit in the standard library's paths, or an ELF .comment; dependencies from cargo's folder names. A build\n"
        "with -Zlocation-detail=none or --remap-path-prefix has less or renamed paths.\n"
        "Exit codes: 0 ok, 1 usage, 2 unreadable / no Rust traces.\n",
        "Overview: compiler, crates, location counts, the program's own source files (most locations first).\n"
        "--locations: `0xVA  file:line:col  in 0xFUNCTION, ...`. --funcs: `0xVA  file:line,line; file:line`.\n",
        "reverseme rust tool.exe\n"
        "    which compiler and crates it was built with\n"
        "reverseme rust tool.exe --funcs --own\n"
        "    the program's own functions, each with where it is in the source\n",
        "go triage sdk",
        "all"});
    v.push_back({"il2cpp", "", "names",
        "Unity games (IL2CPP): every C# class, method, field and text with its address or offset; names the whole program",
        "reverseme il2cpp <GameAssembly.dll|module> [global-metadata.dat] [--json]\n"
        "reverseme il2cpp <GameAssembly.dll|module> [global-metadata.dat] --funcs [--match TEXT] [--json]\n"
        "reverseme il2cpp <GameAssembly.dll|module> [global-metadata.dat] --types [--c] [--match TEXT] [--json]\n"
        "reverseme il2cpp <GameAssembly.dll|module> [global-metadata.dat] --strings [--match TEXT] [--json]\n"
        "reverseme il2cpp <GameAssembly.dll|module> [global-metadata.dat] --globals [--match TEXT] [--json]\n"
        "reverseme il2cpp <GameAssembly.dll|module> [global-metadata.dat] --apply [--dry-run] [--force]\n",
        "<GameAssembly.dll>      the game's compiled C#, next to its .exe (Windows, 32 or 64 bit)\n"
        "[global-metadata.dat]   its description of the C#: found by itself in <Game>_Data/il2cpp_data/Metadata\n",
        "--funcs       every function: address, name (Namespace::Class::Method) and C# declaration; generic methods\n"
        "              once for each set of types they were compiled for\n"
        "--types       every class, struct, interface and enum as C#: fields with offsets, constants with values,\n"
        "              methods with addresses\n"
        "--c           (implies --types) the classes as a packed C header for `reverseme types <module> import`\n"
        "--strings     every text in the C#, with the address of the global the code loads it from\n"
        "--globals     every global that holds a class, method, field or text, and what it holds\n"
        "--match TEXT  only names (or texts) containing TEXT, any case\n"
        "--json        {file, metadata, format, unity, classes, methods, texts[, funcs|types|strings|globals:[...]]}\n"
        "--apply       store all of it for func, callers, sql and the rest, the way `import` does: function names\n"
        "              and prototypes, class layouts, static fields, virtual methods, texts. Names you gave are kept\n"
        "--dry-run, -n (--apply) say what would be written, write nothing\n"
        "--force       (--apply) replace names and types that are already there\n",
        "Unity's IL2CPP turns C# into C++ and compiles that, so the program has no C# in it, but its runtime\n"
        "still needs every name and type: they are in global-metadata.dat. The tables that tie them to addresses\n"
        "are found in the program by what they contain (assembly names, counts), so no version has to be given.\n"
        "Reads metadata formats 24 to 31, 35, 38, 39 and 104 to 108: Unity 2017.1 to 6000.6. Where the runtime\n"
        "keeps static fields and virtual methods differs by version and is measured in the game's own code\n"
        "(64-bit). Some games keep the metadata encrypted: that is said, and nothing is read. Android and iOS\n"
        "builds are not read yet. Exit codes: 0 ok, 1 usage, 2 or 3 unreadable, protected or not matching.\n",
        "Overview: metadata format and Unity versions, counts of classes, methods, functions, texts.\n"
        "--funcs: `0xVA  name  // declaration` rows. --types: C# with `/* +0xOFF */` before each field.\n",
        "reverseme il2cpp GameAssembly.dll\n"
        "    the Unity version range, how many classes and methods, which assemblies\n"
        "reverseme il2cpp GameAssembly.dll --types --match PlayerHealth\n"
        "    one class: its fields with offsets, its methods with addresses\n"
        "reverseme il2cpp GameAssembly.dll --apply\n"
        "    then `func`, `callers` and the GUI show C# names, fields and texts\n",
        "import types go rust",
        "all"});
    v.push_back({"delphi", "", "names",
        "Delphi and Free Pascal / Lazarus programs: units, classes with fields, methods and properties, forms with their event handlers",
        "reverseme delphi <file|module> [--json]\n"
        "reverseme delphi <file|module> --units | --classes | --interfaces | --funcs [--match TEXT] [--json]\n"
        "reverseme delphi <file|module> --classes --c [--match TEXT]\n"
        "reverseme delphi <file|module> --forms | --events [--match TEXT] [--json]\n"
        "reverseme delphi <file|module> --apply [--dry-run] [--force]\n",
        "<file|module> a program or library: Windows PE, 32 or 64 bit; Free Pascal also as ELF with fixed addresses\n",
        "--units       the units it is made of, and how many classes each has\n"
        "--classes     every class: parent, size, fields with offsets, methods and properties with addresses, virtual\n"
        "              methods it adds or overrides, message handlers, interfaces\n"
        "--c           (implies --classes) the classes as a C header for `reverseme types <module> import`\n"
        "--interfaces  every interface: GUID, parent, methods where kept, and the classes that have it\n"
        "--funcs       every function that gets a name, and where the name is from\n"
        "--forms       every form as text (what the .dfm or .lfm file says), then its events as below\n"
        "--events      `Button1.OnClick = Button1Click -> 0xADDRESS` for every event of every form\n"
        "--match TEXT  only names containing TEXT, any case\n"
        "--json        {file, format, layout, compiler, extended_rtti, counts, notes[, units|classes|interfaces|funcs|forms:[...]]}\n"
        "--apply       (PE) store names, prototypes and class layouts for the other commands, the way `import` does.\n"
        "              Names you gave are kept\n"
        "--dry-run, -n (--apply) say what would be written, write nothing\n"
        "--force       (--apply) replace names and types that are already there\n",
        "These compilers write a record for each class, which the running program needs: name, parent, size, tables.\n"
        "Where the record keeps what differs by version; the version is found by which layout makes the records\n"
        "consistent, and when none does, or only for a part of them, nothing is listed. Layouts: Delphi 2, 3,\n"
        "4 to 2007, 2009, 2010 and later (32 bit), XE2 and later (64 bit), Free Pascal 3.0 and 3.2.\n"
        "  every version     published fields, methods and properties, virtual methods by address, forms\n"
        "  Delphi 2010 on    also private fields, public methods with parameters, unless the program was built without\n"
        "Names not in the program are made from what is (`get_Caption`, `on_WM_PAINT`, `virtual_1B0`) and marked so.\n"
        "32-bit programs: all lists work and --apply stores the names, but `func` and `types` read 64-bit code only.\n"
        "A packed program shows nothing until unpacked. Exit codes: 0 ok, 1 usage, 2 or 3 unreadable or refused.\n",
        "Overview: compiler generation, counts of units, classes, fields, methods, forms, events.\n"
        "--classes: Object Pascal with `{ +0xOFF }` before each field and the address behind each method.\n",
        "reverseme delphi tool.exe\n"
        "    which compiler, how many classes and forms\n"
        "reverseme delphi tool.exe --events --match MainForm\n"
        "    what runs when a button of the main form is clicked\n"
        "reverseme delphi tool.exe --apply\n"
        "    then `func tool.exe TMainForm::Button1Click` shows `Self->Edit1` and the handler's parameters\n",
        "import types triage resources",
        "all"});
    v.push_back({"go", "", "names",
        "Go binaries: version, every function name with source file and lines, types with fields and methods, interface tables -- even when stripped",
        "reverseme go <file|module> [--funcs [--lines]] [--match TEXT] [--json]\n"
        "reverseme go <file|module> --types [--c] [--match TEXT] [--json]\n"
        "reverseme go <file|module> --itabs [--match TEXT] [--json]\n"
        "reverseme go <file|module> --abi [--match TEXT] [--json]\n"
        "reverseme go <file|module> --apply [--dry-run]\n",
        "<file|module> a Go program or library: Windows PE, ELF (Linux, Android) or Mach-O, any Go since 1.2\n",
        "--funcs       every function: address and Go name (pkg.Func, pkg.(*T).Method, closures .func1)\n"
        "--lines       (implies --funcs) with each function's source file and first-last line (Go 1.16+)\n"
        "--types       the named types as Go declarations: fields with offsets and tags, method signatures and\n"
        "              addresses (Go 1.16+)\n"
        "--c           (implies --types) the structs as a packed C header for `reverseme types <module> import`\n"
        "--itabs       which type is used as which interface, and the function behind each method\n"
        "--abi         (64-bit Windows, Go 1.17+) the registers each function takes and returns, with their sizes in\n"
        "              bytes: what `func` prints as parameters and results. Worked out from the code\n"
        "--match TEXT  only names containing TEXT (any case); with --types also the predeclared and unnamed ones\n"
        "--json        {file, format, go, pclntab, main, functions, main_functions[, funcs:[{va, name[, file, first, last]}]]};\n"
        "              --types: types:[{va, name, is, size, fields, methods}]; --itabs: itabs:[{va, interface, type, methods}];\n"
        "              --abi: functions:[{va, name, args, results, noreturn, kind}]\n"
        "--apply       (PE) store the names (by=go:pclntab, confidence high) for func, callers, sql and the\n"
        "              rest. Replaces guesses, signature, pool and autotag names; keeps names you or an\n"
        "              import gave\n"
        "--dry-run, -n (--apply) say what would be written, write nothing\n",
        "Every Go binary carries the table the runtime uses for stack traces (runtime.pclntab), and\n"
        "it survives `-ldflags=-s -w`, which strips the ELF / PE symbol tables. It is found by its\n"
        "header (magic, instruction quantum, pointer size) and checked by walking the function table\n"
        "(sorted entries, each _func repeating its entry, readable names), so no section name is\n"
        "needed. Layouts: Go 1.2-1.15, 1.16-1.17, 1.18-1.19 and 1.20+. Types and interface tables are what the\n"
        "runtime keeps for reflection: read from its module record, through Go 1.27. The Go version and the main\n"
        "module come from the build info blob (Go 1.18+). A packed binary (UPX and the like) shows no\n"
        "table until unpacked. Exit codes: 0 ok, 1 usage, 2 unreadable / no Go symbol table.\n",
        "Overview: `// <file>`, `// Go go1.N (pclntab layout ...), PE|ELF, pointer size 8`, the main\n"
        "module, the function count (and how many are in package main), the largest packages.\n"
        "--funcs: `0xVA  name` rows and `// N function(s)`. --apply: the counts and `// wrote ...`.\n",
        "reverseme go tool.exe\n"
        "    Go version, main module, how many functions, which packages dominate\n"
        "reverseme go tool.exe --funcs --match main.\n"
        "    the program's own functions (package main)\n"
        "reverseme go tool.exe --apply\n"
        "    then `func tool.exe main.main` decompiles by Go name\n",
        "names elf funcs topic:naming",
        "all"});

    v.push_back({"templates", "template", "names",
        "C++ template families: every instantiation of one template, clusters, name transfer",
        "reverseme templates <module> [pattern] [--members] [--min N] [--max N] [--no-sigs] [--no-rtti] [--json]\n"
        "reverseme templates <module> --instances <template[::member]> [--json]\n"
        "reverseme templates <module> clusters [--min-insns N] [--template] [--names] [--top N] [--json]\n"
        "reverseme templates <module> transfer [--list] [--apply [--dry-run] [--force]] [--min-insns N]\n"
        "                                      [--holdout PCT[,SEED]] [--type-sizes F.json] [--no-low] [--json]\n"
        "reverseme names <module> list --template <scope::name[::member]>\n",
        "<module>    the binary, by file name (see help modules)\n"
        "pattern     substring (or regex when it has | ^ $ ( [) of `scope::template`\n"
        "clusters    functions whose machine code is identical up to constants, registers and\n"
        "            callees (instantiations of one template, ICF twins, inlined copies)\n"
        "transfer    name the unnamed members of those clusters from their named members\n",
        "--instances T   list the functions of template T, or of one member (c_static_array::get):\n"
        "                rva, size, source, the concrete template arguments, the name\n"
        "--members       one row per (template, member) instead of per template\n"
        "--min N, --max N   only families with at least N instances; at most N rows\n"
        "--no-sigs       leave out library-signature hits (STL instantiations from sigs/)\n"
        "--no-rtti       leave out virtual functions of RTTI template classes\n"
        "--min-insns N   (clusters, transfer) ignore functions shorter than N instructions (default 6)\n"
        "--template      (clusters) only clusters that contain a template-named function\n"
        "--names         (clusters) print up to 6 named members of each cluster\n"
        "--list          (transfer) print every proposal\n"
        "--apply         (transfer) write the proposals as by=template-transfer (never over a real\n"
        "                name; --force overrides); --dry-run prints the counts and writes nothing\n"
        "--holdout P[,S] (transfer) hide P% of the template-named functions, transfer from the rest,\n"
        "                compare with the hidden names: the precision report; never writes\n"
        "--type-sizes F  (transfer) JSON {type name: size} added to the user types (struct sizes\n"
        "                that let a constant be read back as a type argument)\n"
        "--no-low        (transfer) only proposals whose arguments are all known\n"
        "--json          machine-readable results\n"
        RMH_DLL_OPT,
        "A template instantiation is one function per type: c_static_array<s_item,64>::get and\n"
        "c_static_array<s_other,12>::get are the same code with another element size. `templates`\n"
        "parses every name into scope, template, arguments and member (a real C++ name model, not\n"
        "regexes: nested templates, pointers, function types, lambdas, anonymous namespaces, IDA's\n"
        "underscored spellings) and groups the instances by template. Instances come from the name\n"
        "provider, from library-signature hits (their decorated MSVC names are demangled in-tool)\n"
        "and from the virtual functions of RTTI template classes, which need no name at all.\n"
        "\n"
        "Display: everywhere a name prints, long STL spellings are shortened: std::basic_string<char,\n"
        "std::char_traits<char>,std::allocator<char>> is std::string, std::vector<T,std::allocator<T>>\n"
        "is std::vector<T>, std::map<K,V,std::less<K>,std::allocator<std::pair<const K,V>>> is\n"
        "std::map<K,V>; class/struct words go; Foo<T>::Foo<T> is Foo<T>::Foo; a scalar deleting\n"
        "destructor is `delete Foo<T>`. The compact spelling also resolves (names resolve, func).\n"
        "`--full-names` (any verb) or REVERSEME_FULL_NAMES=1 prints names as stored. Names without a\n"
        "template argument list never change.\n"
        "\n"
        "clusters/transfer: the instruction stream of each function is hashed with registers renamed,\n"
        "immediates, displacements and scales removed and direct calls replaced by the callee list.\n"
        "A cluster whose named members are all one template member (and none is a plain name) names\n"
        "its unnamed members scope::template<A,?>::member. Arguments are filled only where the code\n"
        "says what they are: a value that appears as a constant in every named member (read back\n"
        "from the unnamed member's constant), a type whose sizeof appears (matched against user\n"
        "types and sizes learned from the named members; one match only), a class or argument\n"
        "named by the same callee in every named member, or the arguments of the RTTI class the\n"
        "function is a virtual slot of. Everything else stays `?`. Records are by=template-transfer,\n"
        "confidence med (all arguments known) or low (shown with a trailing ?); a project, store or\n"
        "export name is never replaced without --force, and `sigs` / `names import` replace these.\n"
        "\n"
        "SQL: tables `templates` and `template_instances` (help sql). func prints a comment above a\n"
        "template function (`// template c_static_array<T0,T1>::get with T0 = s_item, T1 = 64`) and,\n"
        "when the linker folded identical instantiations onto one address, `// also: A<int>::f, ...`.\n",
        "templates: `// templates <m>: N template(s), M instance(s) [names, sigs, rtti ...]`, then\n"
        "  `<scope::name<…>>  arity A  N inst  sizes lo-hi  member(count) ...`.\n"
        "--instances: `// <T>: N instance(s), sizes lo-hi bytes`, then `+0xRVA size source args name`\n"
        "  (`[vtable]` marks a vtable, whose size is its slots * 8).\n"
        "clusters: `N fn  I insns  K named (T template)  U unnamed  V varying const(s)  <template>`.\n"
        "transfer: counts (new / replaced / unchanged / kept, med / low) and why clusters were\n"
        "  skipped; --holdout adds coverage, template+member correct, arguments right / known-right /\n"
        "  wrong and the split by confidence.\n",
        "reverseme templates haloreach.dll\n"
        "reverseme templates mylib.dll c_static_array --members\n"
        "reverseme templates mylib.dll --instances c_static_array::get\n"
        "    (example) 41 instances, sizes 12-48, each with its element type and length\n"
        "reverseme templates mylib.dll clusters --template --names --top 10\n"
        "reverseme templates mylib.dll transfer --holdout 50\n"
        "reverseme templates mylib.dll transfer --apply --dry-run\n"
        "reverseme names mylib.dll list --template std::vector\n",
        "names sigs classes sql topic:naming howto:work-with-templates",
        "all"});

    v.push_back({"classify", "jev", "names",
        "tag functions by asking the classifier model (Jev, Claude, or your own model)",
        "reverseme classify <module> <addr|name>... [--apply] [options]\n"
        "reverseme classify <module> --where <trait> [--max N] [--apply]\n"
        "reverseme classify <module> --where <trait> --ask \"<yes/no question>\" [--top N]\n",
        "<addr|name>...    the functions to classify\n"
        "--where <trait>   or: every function matching a `digest --where` trait (repeatable)\n",
        "--apply           write the tags (default: dry run, nothing written)\n"
        "--max N           at most N functions from --where (default 64)\n"
        "--addrs FILE|-    read addresses from a file or stdin (for very large pools)\n"
        "--jobs N          concurrent requests (default 8, max 32)\n"
        "--classifier P[:M]  jev | ai | google | openai for this run (default: `reverseme classifier`)\n"
        "--model M         model id (default: jev-1.13.0 for Jev, claude-haiku-5-5 for Claude)\n"
        "--questions F     a JSON file that replaces the built-in question set\n"
        "--ask \"Q\"         rank the pool by a yes/no question instead of tagging (repeatable)\n"
        "--top N           rows printed per --ask (default 15)\n"
        "--min-conf X      a choice below this is not a tag (default 0.70)\n"
        "--high-conf X     at or above this the record is confidence high (default 0.85)\n"
        "--noul-min X      a yes/no answer at or above this becomes a tag (default 0.80)\n"
        "--evidence-min X  below this evidence score nothing is written (default 0.75)\n"
        "--retries N       attempts per request (default 4)\n"
        "--all             also print functions that got no tag\n"
        "--json            machine-readable results\n"
        RMH_DLL_OPT,
        "Sends each function's `digest --json` to the classifier model and turns the answers (a\n"
        "closed set of options with a probability each) into tags such as domain=rendering or\n"
        "role=worker. The classifier is Jev (TypeSafe; calibrated probabilities; $TYPESAFE_API_KEY),\n"
        "Claude with your own API key, or any OpenAI-compatible endpoint, including a\n"
        "model on this computer: see `reverseme classifier`. An LLM's stated confidence is not\n"
        "calibrated like Jev's, and the thresholds were tuned on Jev. On Linux it loads OpenSSL\n"
        "(libssl) at run time. Tags are written with by=<jev|ai|llm>:<model> and the answers in\n"
        "`evidence`, so a model claim is never mistaken for a verified one. Exit 2 when no\n"
        "classifier is set up.\n",
        "Per tagged function: `<module>+0xRVA <name>`, then one line per question:\n"
        "  `<question> <choice> conf 0.93   choiceA 0.93 | choiceB 0.04` (multiple choice),\n"
        "  `<question> 0.85  <- tag` (yes/no; <- tag when it passes --noul-min),\n"
        "  then `-> tags: ... (confidence high|med) [dry run]` or `-> NOT TAGGED: <reason>`.\n"
        "Footer: `// N function(s): T tagged, B below threshold, F failed -- time, input tokens\n"
        "(~$cost)`. With --ask: a ranked list `k. <p> <module>+0xRVA <name>`.\n",
        "reverseme classify mylib.dll 0x1A30 0x2B40\n"
        "    dry run: what tags two functions would get\n"
        "reverseme classify mylib.dll --where string:~shader --max 50 --apply\n"
        "reverseme classify mylib.dll --where calls:fopen --ask \"parses a config file\"\n",
        "tag find ask digest classifier topic:environment",
        "all (needs a classifier: network access and a key, or a local model)"});

    v.push_back({"symbols", "sym", "names",
        "query offline Halo symbol corpora (no binary needed)",
        "reverseme symbols list\n"
        "reverseme symbols find <corpus> <pattern>\n"
        "reverseme symbols show <corpus> <name|0xaddr>...\n"
        "reverseme symbols grep <corpus> <pattern> [--in strings|labels|name|all]\n"
        "reverseme symbols callers <corpus> <name>\n"
        "reverseme symbols callees <corpus> <name>\n"
        "reverseme symbols tree <corpus> <name> [--depth N] [--in]\n",
        "<corpus>   a corpus tag (reach, haloreach, halo3, halo4, mcc, groundhog, ...; `list`\n"
        "           shows them) or a path to a *_components.jsonl file\n"
        "<pattern>  substring (case-insensitive) unless --regex / --exact\n",
        "--regex          pattern is a regular expression\n"
        "--exact          whole-name match\n"
        "--max N          at most N results (default 200)\n"
        "--json           machine-readable output\n"
        "--all-strings    (show) do not shorten string lists\n"
        "--mem            (show) also the READS/WRITES memory accesses\n"
        "--in WHERE       (grep) search strings, labels, name or all (default all)\n"
        "--depth N        (tree) depth (default 3)\n"
        "--in             (tree) walk callers instead of callees\n"
        "--down, --out    (tree) walk callees, the default. symbols owns --out, so its output\n"
        "                 redirect is spelled --out-file FILE\n",
        "Halo-specific. Pre-analysed builds (*_components.jsonl) carry real symbol names whose\n"
        "addresses differ from your binary but whose names, strings, asserts and call graph\n"
        "transfer: use them to name what you find in your build. Corpora are looked up in\n"
        "$REVERSEME_SYMBOL_DIRS (';'-separated; default ~/.local/share/ReverseMe/symbols). The\n"
        "first query of a corpus builds a <corpus>.rmidx index; later queries seek directly.\n",
        "list: `CORPUS  SIZE  RECORDS  PATH` per corpus. find: `NAME  ADDR  INSNS  BBS` rows.\n"
        "show / grep: one `### <name>  0x<addr>  [n insns, n bbs]` block per record with\n"
        "`STR:`, `ASSERT:`, `LABEL:`, `CALLS:`, `CALLERS:`, `IMM:` lines (`READS:`/`WRITES:` with\n"
        "--mem). Addresses are the CORPUS build's, not yours. `-> 0 match(es)` = not in it.\n",
        "reverseme symbols list\n"
        "reverseme symbols find haloreach Player --max 3\n"
        "    (example, Halo corpora) function names containing Player in the haloreach corpus\n"
        "reverseme symbols grep reach player_mapping_get_input_user --max 2\n"
        "    which corpus functions reference that assert text\n",
        "names builddiff findstr",
        "all (needs the corpus files)"});
}

} // namespace rmhelp
