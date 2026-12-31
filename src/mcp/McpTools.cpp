// McpTools.cpp -- the MCP tool table: names, descriptions and input schemas.
//
// A curated, typed set rather than one tool per verb: small models choose better
// among ~25 well-described tools than among 100 verbs. Everything else is one
// `run` call away. How each tool becomes a command line is McpToolsRun.cpp.
#include "mcp/McpInternal.h"
#include "help/Help.h"
#include <set>
#include <string_view>

namespace rmmcp {

// Schema fragments shared by most tools (adjacent literals concatenate).
#define S_MODULE R"J("module":{"type":"string","description":"The binary's file name, e.g. mylib.dll or game.exe (not a path). list_modules shows the names this server can resolve."})J"
#define S_FN(k, what) "\"" k "\":{\"type\":\"string\",\"description\":\"" what " A name, an RVA (0x1A30), a VA (0x180001A30) or sub_<VA>; an address inside a function means that function.\"}"
#define S_PAGE(unit, def) R"J("limit":{"type":"integer","minimum":1,"maximum":5000,"description":"At most this many )J" unit R"J( in this response (default )J" def R"J()."},"offset":{"type":"integer","minimum":0,"description":"Skip this many )J" unit R"J( first; use the next_offset a previous response gave to page."})J"
#define S_TIMEOUT R"J("timeout_sec":{"type":"integer","minimum":1,"maximum":3600,"description":"Kill the command after this many seconds (default: the server's --timeout)."})J"
#define OBJ(props, req) R"J({"type":"object","properties":{)J" props "," S_TIMEOUT R"J(},"required":[)J" req R"J(],"additionalProperties":false})J"

static const char* kNoArgs = R"J({"type":"object","properties":{},"additionalProperties":false})J";

static std::vector<ToolDef> MakeTools() {
    std::vector<ToolDef> t;
    // name, title, description, schema, access, readOnly, idempotent, destructive, openWorld, needsVerb
    t.push_back({"list_modules", "List known binaries",
        "List the binaries (modules) this server can analyse: the profile, the remembered paths "
        "(.reverseme/dllpaths.txt) and the files under REVERSEME_DLL_ROOTS. Every other tool takes "
        "one of these file names as `module`. Start here.",
        kNoArgs, Access::Read, true, true, false, false, nullptr});
    t.push_back({"functions", "Find functions",
        "List functions of a module whose name contains `pattern` (case-insensitive), in address "
        "order, with rva, va, size and name. Without a pattern: every function (paged). Returns "
        "JSON: {module, functions:[{rva,va,size,name}], matched}.",
        OBJ(S_MODULE R"J(,"pattern":{"type":"string","description":"Substring of the function name, e.g. Widget or object_create."},)J"
            S_PAGE("functions", "100"), R"J("module")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"decompile", "Decompile a function",
        "Decompile one function to C pseudo-code (Hex-Rays style). Unnamed callees print as "
        "sub_<VA>; pass that back as `function` to follow them. Long functions are paged by line.",
        OBJ(S_MODULE "," S_FN("function", "The function to decompile.")
            R"J(,"types":{"type":"boolean","description":"Use the whole-program type DB (struct-pointer params, p->field_1CC). Slow the first time per binary."},)J"
            R"J("linemap":{"type":"boolean","description":"Return JSON lines instead of C: each printed line with the instructions it came from, then the instruction -> line index (see `help func`)."},)J"
            S_PAGE("lines", "400"), R"J("module","function")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"disasm", "Disassemble a function",
        "Annotated disassembly of one function (basic blocks, bytes, instructions). Optionally only "
        "the instructions around one address.",
        OBJ(S_MODULE "," S_FN("function", "The function to disassemble.")
            R"J(,"around":{"type":"string","description":"Only show instructions around this address (rva, VA or +offset)."},)J"
            R"J("context":{"type":"integer","minimum":1,"maximum":500,"description":"Instructions either side of `around` (default 20)."},)J"
            S_PAGE("lines", "400"), R"J("module","function")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"xrefs", "Cross-references to an address",
        "Who references a function or global: direct call sites, then indirect references "
        "(vtable slots, function-pointer tables, data pointers). JSON with sites[] and indirect[].",
        OBJ(S_MODULE "," S_FN("target", "The referenced function or global.")
            R"J(,"all":{"type":"boolean","description":"Also list address-taken code sites (lea/mov of the address)."},)J"
            R"J("direct":{"type":"boolean","description":"Omit the indirect references."},)J"
            S_PAGE("sites", "100"), R"J("module","target")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"callers", "Callers of a function",
        "The functions that call `function` (direct call/tail-jmp edges, plus indirect edges: "
        "vtable, function-pointer table, data pointer). JSON {fn, callers[], indirect[], inlined[]}; "
        "inlined = functions with no call that probably contain its body, pasted in by the compiler or linker.",
        OBJ(S_MODULE "," S_FN("function", "The callee.")
            R"J(,"direct":{"type":"boolean","description":"Only direct call and tail-jmp edges."},)J"
            S_PAGE("callers", "200"), R"J("module","function")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"callees", "Callees of a function",
        "The functions `function` calls (direct, then indirect targets). JSON {fn, callees[], indirect[], inlined[]}; inlined = functions "
        "whose body was probably pasted in here instead of called.",
        OBJ(S_MODULE "," S_FN("function", "The caller.")
            R"J(,"direct":{"type":"boolean","description":"Only direct call and tail-jmp targets."},)J"
            S_PAGE("callees", "200"), R"J("module","function")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"calltree", "Call tree",
        "The call tree under a function (direction down = callees, the default) or above it "
        "(up = callers, callers of callers, ...), as indented text.",
        OBJ(S_MODULE "," S_FN("function", "The root function.")
            R"J(,"direction":{"type":"string","enum":["down","up"],"description":"down = what it calls (default); up = who calls it."},)J"
            R"J("depth":{"type":"integer","minimum":1,"maximum":12,"description":"Levels to expand (default 3)."},)J"
            R"J("max_nodes":{"type":"integer","minimum":1,"maximum":5000,"description":"Stop after this many nodes (default 200)."},)J"
            R"J("direct":{"type":"boolean","description":"Follow only direct call edges."},)J"
            S_PAGE("lines", "400"), R"J("module","function")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"explain", "Explain a function or global",
        "A compact summary: for a function, the strings it uses, what it calls, who calls it and "
        "the struct fields it touches; for a global, who writes it and with what. Good first look "
        "before decompiling.",
        OBJ(S_MODULE "," S_FN("target", "A function, or a global (g_<VA>, a data address or a data name).")
            R"J(,"max_writers":{"type":"integer","minimum":1,"maximum":200,"description":"(global) decompile at most this many writer functions (default 24)."})J",
            R"J("module","target")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"table", "Read a function-pointer table",
        "Read a table of function pointers (dispatch table, vtable-like array) from the file: each "
        "slot's value, the function's name and a one-line gist.",
        OBJ(S_MODULE R"J(,"address":{"type":"string","description":"The table's first cell: RVA, VA or a data name."},)J"
            R"J("count":{"type":"integer","minimum":1,"maximum":100000,"description":"Read exactly this many slots (default: stop at the first slot that is not a function pointer)."})J",
            R"J("module","address")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"strings", "String literals",
        "ASCII and UTF-16 string literals in the file's data sections, optionally only those "
        "containing `pattern` (case-insensitive; a|b|c = any of). One per line: address, then the text.",
        OBJ(S_MODULE R"J(,"pattern":{"type":"string","description":"Keep literals containing this (case-insensitive)."},)J"
            R"J("min_length":{"type":"integer","minimum":1,"maximum":1000,"description":"Minimum length (default 4)."},)J"
            R"J("encoding":{"type":"string","enum":["both","ascii","utf16"],"description":"Default both."},)J"
            R"J("section":{"type":"string","description":"Only this section, e.g. .rdata."},)J"
            S_PAGE("lines", "200"), R"J("module")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"sql", "SQL query (read-only)",
        "Run read-only SQLite SQL over the whole analysis of a module (tables functions, xrefs, "
        "strings, string_refs, globals, names, classes, vtables, fields, ...; see sql_schema). The "
        "database is built on first use. Rows come back as JSON objects, addresses as \"0x..\" strings.",
        OBJ(S_MODULE R"J(,"query":{"type":"string","description":"One or more SQL statements separated by ';' (SELECT/WITH/PRAGMA/EXPLAIN; writes are refused), or .tables / .schema [table]."},)J"
            S_PAGE("rows", "200"), R"J("module","query")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"sql_schema", "SQL schema",
        "The SQL database's tables and columns. With `module`: that module's live schema (and row "
        "counts with table omitted). Without: the documented schema and example queries.",
        R"J({"type":"object","properties":{"module":{"type":"string","description":"Optional: the binary's file name."},)J"
        R"J("table":{"type":"string","description":"Optional: only this table's columns."}},"additionalProperties":false})J",
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"code_search", "Search source and decompiled code",
        "Full-text search (SQLite FTS5, ranked by bm25) over the code index: your source trees and the decompiled C of "
        "modules (`code index` builds it; `run` with verb code and args [index, ...] if it is empty). Words are letters, "
        "digits and _ (so __readgsqword, sub_180001250 and 0x40 are single words); syntax: AND OR NOT, \"phrase\", "
        "NEAR(a b, 10), prefix*. Returns JSON hits with path/line or module/rva/name, score and a snippet.",
        R"J({"type":"object","properties":{"query":{"type":"string","description":"FTS5 query, e.g. \"_CxxThrowException AND sub_18078933C\"."},)J"
        R"J("in":{"type":"string","enum":["all","source","decompiled"],"description":"Where to search (default all)."},)J"
        R"J("module":{"type":"string","description":"Only decompiled functions of this module."},)J"
        R"J("lang":{"type":"string","description":"Only source files of these languages, comma-separated (c,cpp,python,...)."},)J"
        R"J("context":{"type":"integer","minimum":0,"maximum":20,"description":"Lines of context around hit lines (text output only; JSON carries hit_lines)."},)J"
        S_PAGE("hits", "20") "," S_TIMEOUT R"J(},"required":["query"],"additionalProperties":false})J",
        Access::Read, true, true, false, false, "code"});
    t.push_back({"code_symbols", "Find symbols in source and decompiled code",
        "Definitions found by the code index scanner (functions, methods, types, macros, headings, ...) whose name matches "
        "`pattern` (substring, * and ? wildcards), plus decompiled function names. JSON: path/line/kind/scope/name.",
        R"J({"type":"object","properties":{"pattern":{"type":"string","description":"Symbol name or part of it; Class::method works."},)J"
        R"J("kind":{"type":"string","description":"function, method, struct, class, enum, macro, typedef, namespace, heading, ..."},)J"
        R"J("lang":{"type":"string","description":"Languages, comma-separated."},)J"
        R"J("exact":{"type":"boolean","description":"Whole-name match."},)J"
        S_PAGE("symbols", "20") "," S_TIMEOUT R"J(},"required":["pattern"],"additionalProperties":false})J",
        Access::Read, true, true, false, false, "code"});
    t.push_back({"ask", "Ask the classifier model a question about many functions (writes answers; may send digests off-machine)",
        "Put a question (a library id such as unhandled-exception, null-deref-unchecked, unchecked-bounds, "
        "integer-overflow-in-size, ...; or free text) to every selected function and get a ranked candidate list: "
        "probability of the first option (yes), evidence, size. Stores the answers (table `answers`, a cache) and, with apply, "
        "tags. Select with `where` (SQL over the module database: an expression on `functions`, or a SELECT whose first column is "
        "the rva), `names`, `functions` or `all`. SENDS function digests to the classifier set up on the server (`reverseme classifier`: Jev, Claude with "
        "their own key, or an OpenAI-compatible endpoint, possibly local); narrow first and price with dry_run (the `run` tool with verb ask and --dry-run is read-only). A probability is "
        "not a proof: triage list. Only available with --allow-write.",
        OBJ(S_MODULE R"J(,"question":{"type":"string","description":"A library question id (comma-separated for several; list_questions shows them) or a free-text question."},)J"
            R"J("list_questions":{"type":"boolean","description":"Only list the library questions (no module needed)."},)J"
            R"J("where":{"type":"string","description":"SQL WHERE expression over functions (size > 200 AND ...) or a SELECT rva ... query."},)J"
            R"J("names":{"type":"string","description":"Function-name substring (* and ? wildcards)."},)J"
            R"J("functions":{"type":"array","items":{"type":"string"},"description":"Explicit functions (rva, VA, name)."},)J"
            R"J("all":{"type":"boolean","description":"Every function in the index except stubs and thunks."},)J"
            R"J("dry_run":{"type":"boolean","description":"Only count, estimate tokens, cost and time; send nothing."},)J"
            R"J("with_text":{"type":"boolean","description":"Also send the decompiled C (indexes it first)."},)J"
            R"J("apply":{"type":"boolean","description":"Tag the yes-candidates in the annotation store."},)J"
            R"J("yes":{"type":"boolean","description":"Confirm a run of more than 2000 functions."},)J"
            R"J("force":{"type":"boolean","description":"Ask again even where an answer is stored."},)J"
            R"J("budget_fns":{"type":"integer","minimum":1,"description":"Send at most this many functions now."},)J"
            R"J("limit":{"type":"integer","minimum":1,"maximum":500,"description":"Ranked rows returned per question (default 30)."})J",
            R"J("module")J"),
        Access::Write, false, true, false, true, nullptr});
    t.push_back({"names_list", "List names",
        "Every name in effect for a module (annotation store, project, exports), optionally "
        "filtered by a substring or regex. JSON {names:[{rva,va,name,source,by,confidence,guess}]}.",
        OBJ(S_MODULE R"J(,"pattern":{"type":"string","description":"Substring of the name, or a regex when it contains | ^ $ ( [ or .*"},)J"
            R"J("source":{"type":"string","enum":["project","store","export"],"description":"Only names from this layer."},)J"
            S_PAGE("names", "200"), R"J("module")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"names_resolve", "Resolve names and addresses",
        "How each token resolves: an address to its name (and containing function), a name to its "
        "address, and which name source won.",
        OBJ(S_MODULE R"J(,"items":{"type":"array","items":{"type":"string"},"minItems":1,"maxItems":200,"description":"Names and/or addresses."})J",
            R"J("module","items")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"names_set", "Name a function (writes the store)",
        "Record a name (and optionally tags, a note, evidence, confidence) for the function at "
        "`target` in the annotation store; every later decompile shows it. Replaces the stored name. "
        "Only available when the server runs with --allow-write.",
        OBJ(S_MODULE "," S_FN("target", "The function to name (any address inside it, or its current name).")
            R"J(,"name":{"type":"string","description":"The new name (a C identifier; Class::method is fine)."},)J"
            R"J("note":{"type":"string","description":"Free text appended to the record's note."},)J"
            R"J("tags":{"type":"array","items":{"type":"string"},"description":"Free-form tags (respawn, network, ...)."},)J"
            R"J("confidence":{"type":"string","enum":["high","med","low"],"description":"How sure you are (default med)."},)J"
            R"J("evidence":{"type":"string","description":"Why: an assert text, a caller, a string."})J",
            R"J("module","target","name")J"),
        Access::Write, false, true, true, false, nullptr});
    t.push_back({"types_show", "Show types",
        "Show a struct type's layout, a function's prototype with its pointer parameters' types, "
        "or a global's type, from the type DB (inferred + user types).",
        OBJ(S_MODULE R"J(,"items":{"type":"array","items":{"type":"string"},"minItems":1,"maxItems":50,"description":"Type names, functions or globals."})J",
            R"J("module","items")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"types_apply", "Apply a user type (writes the store)",
        "Give a function parameter, return value, local or global a C type from your imported "
        "types, remove one (unset), or apply many at once (apply, with `records`). Use dry_run to "
        "check first. Only available with --allow-write.",
        OBJ(S_MODULE R"J(,"op":{"type":"string","enum":["set-arg","set-ret","set-global","set-local","unset","apply"],"description":"set-arg: target + slot aN + type. set-ret: target + type. set-global: target (a global) + type. set-local: target + slot vN + type. unset: target [+ slot aN|ret|vN|all]. apply: records."},)J"
            R"J("target":{"type":"string","description":"The function (or the global for set-global)."},)J"
            R"J("slot":{"type":"string","description":"a1.. for set-arg, v1.. for set-local; for unset also ret or all."},)J"
            R"J("type":{"type":"string","description":"A C type, e.g. \"struct s_widget *\"."},)J"
            R"J("records":{"type":"object","description":"For op=apply: {args:[...], rets:[...], globals:[...], locals:[...]} as documented in `help types`."},)J"
            R"J("dry_run":{"type":"boolean","description":"Check and report; store nothing."})J",
            R"J("module","op")J"),
        Access::Write, false, true, true, false, nullptr});
    t.push_back({"fieldio", "Who reads/writes a struct field",
        "Every instruction that reads and/or writes the field at displacement `disp` (e.g. 0x1CC) "
        "of any struct, with its function and how the value is used. Narrow with `in` (a function) "
        "or `via` (only the object a global points to). JSON with sites[].",
        OBJ(S_MODULE R"J(,"disp":{"type":"string","description":"The field offset in hex, e.g. 0x1CC."},)J"
            R"J("mode":{"type":"string","enum":["both","reads","writes"],"description":"Default both."},)J"
            R"J("in":{"type":"string","description":"Only inside this function."},)J"
            R"J("via":{"type":"string","description":"Only accesses through the object pointer stored in this global (fieldio only)."},)J"
            S_PAGE("sites", "100"), R"J("module","disp")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"bytesearch", "Search bytes",
        "Find a byte pattern (\"48 8B 05 ?? ?? ?? ??\", ?? = any byte) or an 8-byte value (one 0x "
        "number, e.g. a vtable VA stored in data) in the file. JSON {hits, results:[{rva,va,section,code}]}.",
        OBJ(S_MODULE R"J(,"pattern":{"type":"string","description":"Hex bytes with ?? wildcards, or one 0x<QWORD> value."},)J"
            R"J("range":{"type":"string","description":"Only hits inside lo-hi (RVA or VA), e.g. 0x1000-0x2000."},)J"
            S_PAGE("results", "100"), R"J("module","pattern")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"readstatic", "Read bytes from the file",
        "Hex dump of bytes at an address, straight from the file on disk (no process needed), with "
        "qword/pointer interpretation.",
        OBJ(S_MODULE R"J(,"address":{"type":"string","description":"RVA, VA or a name."},)J"
            R"J("size":{"type":"integer","minimum":1,"maximum":1048576,"description":"Bytes to read (default 64)."})J",
            R"J("module","address")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"sigs_match", "Match library signatures",
        "Compare every function with the library signature sets (CRT, STL, ...) and report which "
        "are known library functions. Read-only (does not store names).",
        OBJ(S_MODULE R"J(,"lib":{"type":"string","description":"Sets to use, comma-separated; x* = prefix (default all)."},)J"
            R"J("list":{"type":"boolean","description":"Also list each matched function."},)J"
            S_PAGE("hits", "200"), R"J("module")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"templates", "C++ template families",
        "Group a module's C++ template instantiations by template (scope + name + arity), from its "
        "names, library-signature hits and RTTI: for each template the number of instances, the "
        "code sizes and the commonest members. With `instances`: the functions of one template or "
        "template member (e.g. c_static_array or c_static_array::get) with their concrete arguments. "
        "Read-only. JSON {templates, instances, rows:[...]} or {instances:[...]}.",
        OBJ(S_MODULE R"J(,"pattern":{"type":"string","description":"Substring (or regex) of the template name, e.g. c_static_array or std::vector."},)J"
            R"J("instances":{"type":"string","description":"List the instances of this template or template::member instead of the template list."},)J"
            R"J("members":{"type":"boolean","description":"One row per (template, member) instead of per template."},)J"
            S_PAGE("rows", "100"), R"J("module")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"inlines", "Inlined function bodies",
        "Where the compiler inlined a function: regions of a function whose instructions repeat a small function of the "
        "module (field accesses and calls in order, registers renamed). JSON {module, sites:[{func, start, end, template, "
        "template_name, conf (2 high, 1 medium), matched, len, bindings}]}. Heuristic: conf 2 is right 80-95% of the time "
        "on a PDB ground truth. Read-only.",
        OBJ(S_MODULE R"J(,"function":{"type":"string","description":"Only the regions inside this function (name, RVA or VA)."},)J"
            R"J("template":{"type":"string","description":"Only the regions that inline this function (name, RVA or VA): who inlines it."},)J"
            R"J("all":{"type":"boolean","description":"Also low-confidence sites and repeated regions with no function of their own."},)J"
            S_PAGE("sites", "100"), R"J("module")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"sdk", "Embedded third-party SDKs",
        "Find third-party SDKs statically linked into a module (Havok, FMOD, OpenSSL, zlib, ...) and what belongs to them. "
        "action=list: the built-in profiles. detect: which SDKs are embedded (seeds, member functions, bytes, address runs). "
        "members: every function of `sdk` with a confidence and its evidence. classes: reflected classes with struct layouts "
        "(Havok; pass `class` for one). entry: the boundary (SDK functions the program calls, outside functions the SDK calls, "
        "class drivers). names: the names it can recover (proposals only, never written; `from` carries names over from another "
        "binary that embeds the same SDK; `ref` = a reference build directory made by `sdk refbuild` (public source of OpenSSL / libjpeg / zlib ...): every proposal has "
        "{rva, name, proposed_name, kind, tier T1 exact bytes|T2 shape|T3 anchor|T4 call graph|T5 layout order, confidence, score, evidence, library, ref_symbol, existing}; "
        "`holdout` F hides that fraction of the names known from anchors and scores recovery). auto: every library in the module with overlaps resolved plus unknown libraries. residual: "
        "the functions NO library owns (the game code to rebuild; json). types: the recovered struct header. version: this library's "
        "VERSION identification alone -- {tier: confirmed (a version string embedded AND referenced by a member function) | probable "
        "(best match against a cached `sdk refbuild` reference image) | era (a generation guess from a named legacy/modern symbol, "
        "e.g. zlib pre-1.2 vs 1.2.x) | unknown, value, evidence, runner_up}; detect/members/auto also carry this per library as a "
        "`version` field (set `no_version` to skip it). Read-only; `sdk extract`, "
        "`sdk auto --out` and `sdk names --apply` write and are `run`-only with --allow-write. Heuristic: membership is evidence-weighted, see `conf`.",
        OBJ(S_MODULE R"J(,"action":{"type":"string","enum":["list","detect","members","classes","entry","names","auto","residual","types","version"],"description":"What to ask (default detect)."},)J"
            R"J("no_version":{"type":"boolean","description":"detect/members/auto: skip per-library version detection (faster, omits the `version` field)."},)J"
            R"J("from":{"type":"string","description":"names/entry/members/types: another module that embeds the same SDK; matching functions and vtables carry its names over."},)J"
            R"J("ref":{"type":"string","description":"names only: directory of a reference build (ref.dll + ref.names.tsv from `sdk refbuild`); adds tiers T1/T2/T3/T4/T5."},)J"
            R"J("truth":{"type":"string","description":"names + ref + holdout: the module is itself a reference build in this directory (cross-flag experiment)."},)J"
            R"J("holdout":{"type":"number","minimum":0,"maximum":1,"description":"names + ref: hide this fraction of the known names, report precision / recall per tier (text)."},)J"
            R"J("min_sim":{"type":"number","minimum":0,"maximum":1,"description":"names + ref: structural similarity floor (default 0.55)."},)J"
            R"J("drop_unknown":{"type":"boolean","description":"residual only: also drop probable unknown libraries."},)J"
            R"J("no_stubs":{"type":"boolean","description":"residual only: leave out shared stubs / thunks."},)J"
            R"J("digest":{"type":"boolean","description":"entry only: a short report per entry point (callee tree, classes, fields, strings)."},)J"
            R"J("sdk":{"type":"string","description":"A built-in profile name (action=list shows them) or any name used with the seed_* arguments."},)J"
            R"J("class":{"type":"string","description":"classes only: one class name (or prefix*) to print as a struct."},)J"
            R"J("min_conf":{"type":"number","minimum":0,"maximum":1,"description":"Membership threshold (default 0.5)."},)J"
            R"J("seed_string":{"type":"string","description":"Regex: functions referencing a matching string are seeds."},)J"
            R"J("seed_source":{"type":"string","description":"Regex over source paths (assert / __FILE__ strings)."},)J"
            R"J("seed_name":{"type":"string","description":"Glob (hk*) or regex over existing function names."},)J"
            R"J("seed_range":{"type":"string","description":"Hex range LO-HI (rva or VA): every function inside is a seed."},)J"
            R"J("top":{"type":"integer","minimum":1,"maximum":200,"description":"entry only: rows per section (default 25)."},)J"
            S_PAGE("items", "100"), R"J("module")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"devirt", "Virtual call resolution",
        "Every virtual / indirect call site of a function (or the whole module) with the resolution the decompiler's "
        "devirtualisation reached. JSON {module, functions, virtual_sites, status:{exact, sole, candidates, unknown}, technique, "
        "sites:[{site, function, slot, status, technique, receiver, class, target, rewritten, candidates, why}]}. status: exact = one "
        "target proven; sole = the only implementation in the class family (CLOSED WORLD over the module's RTTI); candidates = a small "
        "set. Whole-module runs sweep every function (tens of seconds to minutes the first time). Read-only.",
        OBJ(S_MODULE R"J(,"function":{"type":"string","description":"Only this function (name, RVA or address); default the whole module."},)J"
            R"J("status":{"type":"string","enum":["exact","sole","candidates","unknown"],"description":"Only sites with this status."},)J"
            R"J("class":{"type":"string","description":"Only sites whose static class name contains this text."},)J"
            R"J("summary":{"type":"boolean","description":"Only the counts (status, receiver, technique, why unresolved)."},)J"
            R"J("local":{"type":"boolean","description":"Report the default (local-proof) level instead of the closed-world one."},)J"
            S_PAGE("sites", "100"), R"J("module")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"class", "Classes, members and constructors",
        "The class association layer (docs/CLASSES.md): which functions belong to which class and in what role (ctor, dtor, virtual slot, method), "
        "from RTTI, constructor scanning, call propagation and Class::method names, plus what the user assigned. action=list: every class with member counts "
        "(`pattern` filters; json {classes:[...]}). show (default): one class with bases, vtables, derived classes and counts. methods: every member "
        "(role, slot, address, size, name, source, confidence, override/new). ctors / dtors: the constructor or destructor candidates, best first. "
        "tree: ancestors and derived classes. layout: the [this+off] fields the members read and write. infer: the automatic proposals "
        "(never written here; `class_set` op=infer_apply stores them). eval: precision / recall of the inference against the module's own Class::method names. "
        "export: the rm-classes-v1 JSON. The first call on a module may take a minute (constructor scan, then cached). Read-only.",
        OBJ(S_MODULE R"J(,"action":{"type":"string","enum":["list","show","methods","ctors","dtors","tree","layout","infer","eval","export"],"description":"What to ask (default show)."},)J"
            R"J("class":{"type":"string","description":"A class name or a vtable address (not for list / eval)."},)J"
            R"J("pattern":{"type":"string","description":"list only: keep classes whose name contains this text."},)J"
            R"J("all":{"type":"boolean","description":"include automatic guesses the user overrode (methods) / every proposal (infer)."},)J"
            R"J("min_conf":{"type":"string","enum":["low","med","high"],"description":"infer only: proposals at this confidence or better."},)J"
            S_PAGE("items", "200"), R"J("module")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"class_set", "Define classes, assign functions to them (writes the store)",
        "Edit the class association layer (docs/CLASSES.md). op=define: create / update a class (`class`, `bases`, `vtables`, `size`). assign: put `functions` "
        "into `class` with `role` (ctor, dtor, deleting-dtor, method, virtual[:slot], static, operator, thunk); `rename` also names each function Class::method. "
        "unassign: take functions out (`class` optional; the automatic guess is rejected too, `forget` takes only your record back). rename: rename a class "
        "(`new_name`). delete: remove a class. import: read an rm-classes-v1 / rm-import-v1 file (`file`). infer_apply: store the automatic proposals "
        "(by=infer; your records are never touched). Your records always win over inference. `dry_run` previews. Only available with --allow-write.",
        OBJ(S_MODULE R"J(,"op":{"type":"string","enum":["define","assign","unassign","rename","delete","import","infer_apply"],"description":"What to do."},)J"
            R"J("class":{"type":"string","description":"The class (define / assign / unassign / rename / delete; infer_apply: limit to this class)."},)J"
            R"J("functions":{"type":"array","items":{"type":"string"},"minItems":1,"maxItems":500,"description":"assign / unassign: addresses, rvas or names."},)J"
            R"J("role":{"type":"string","description":"assign: ctor | dtor | deleting-dtor | method | virtual[:slot] | static | operator | thunk."},)J"
            R"J("rename":{"type":"boolean","description":"assign: also name each function Class::method."},)J"
            R"J("name":{"type":"string","description":"assign + rename, one function: the member name."},)J"
            R"J("bases":{"type":"array","items":{"type":"string"},"description":"define: direct base classes."},)J"
            R"J("vtables":{"type":"array","items":{"type":"string"},"description":"define: vtable addresses."},)J"
            R"J("size":{"type":"integer","minimum":0,"description":"define: sizeof the class."},)J"
            R"J("new_name":{"type":"string","description":"rename: the new class name."},)J"
            R"J("forget":{"type":"boolean","description":"unassign: drop only your record (undo), do not reject the guess."},)J"
            R"J("file":{"type":"string","description":"import: path of the JSON file."},)J"
            R"J("dry_run":{"type":"boolean","description":"Print what would be written, write nothing."})J",
            R"J("module","op")J"),
        Access::Write, false, true, true, false, nullptr});
    t.push_back({"winapp", "Windows app stack (offline)",
        "Read an OFFLINE Windows installation (a mounted volume, read-only) to follow the Xbox / Store / Gaming Services stack. "
        "action=inventory: batch PE listing of `path` (version, arch, exports, imports, capability tags; with `win` also the services that run each file). "
        "services: the service table of the SYSTEM hive (`name` or glob; `by` = which services a DLL implements). "
        "winmd: WinRT metadata (.winmd) or a .NET assembly: namespaces, classes, interfaces with IIDs, signatures and vtable slots; with `win` a class is linked to its hosting DLL. "
        "com: CLSID / IID / AppID / ProgID / name from the SOFTWARE hive (servers, DCOM permissions, proxy/stub). "
        "appx: an AppxManifest / .msix / package folder / WindowsApps folder / MicrosoftGame.config. "
        "reg: query a hive (cmd=ls|get|find|info|tree|sd). Read-only; nothing is written to the volume. See docs/WINAPP.md.",
        OBJ(R"J("action":{"type":"string","enum":["inventory","services","winmd","com","appx","reg"],"description":"What to read."},)J"
            R"J("path":{"type":"string","description":"inventory/winmd/appx: a directory, file or glob on this machine."},)J"
            R"J("win":{"type":"string","description":"The Windows installation: the volume root, the Windows folder or System32 (needed for services, com, reg by name, and for linking winmd classes to DLLs)."},)J"
            R"J("name":{"type":"string","description":"services: a service name or glob; com: a CLSID, IID, AppID, ProgID or text; reg: the hive name (SYSTEM, SOFTWARE, ...) or a hive file."},)J"
            R"J("by":{"type":"string","description":"services: only services implemented by this file name."},)J"
            R"J("match":{"type":"string","description":"inventory/appx: keep entries containing this text."},)J"
            R"J("tag":{"type":"string","description":"inventory: capability tag (rpc, rpc-server, com, winrt, crypto, net, auth, service, tpm, etw, kernel, xbox, ...)."},)J"
            R"J("kind":{"type":"string","description":"inventory: dll|exe|driver|winmd|dotnet; winmd: class|interface|enum|struct|delegate|contract."},)J"
            R"J("recursive":{"type":"boolean","description":"inventory: descend into subdirectories."},)J"
            R"J("type":{"type":"string","description":"winmd: one type, by full name (full detail, with the hosting DLL when `win` is given)."},)J"
            R"J("namespace":{"type":"string","description":"winmd: list this namespace."},)J"
            R"J("find":{"type":"string","description":"winmd: types or members containing this text."},)J"
            R"J("activation":{"type":"boolean","description":"winmd: list where each class is registered (needs win)."},)J"
            R"J("members":{"type":"boolean","description":"winmd: also list the members of the interfaces a class implements."},)J"
            R"J("cmd":{"type":"string","enum":["ls","get","find","info","tree","sd"],"description":"reg: the subcommand."},)J"
            R"J("key":{"type":"string","description":"reg: key path below the hive root (backslash separated)."},)J"
            R"J("value":{"type":"string","description":"reg: value name (get, sd) or the text to search (find)."},)J"
            R"J("permissions":{"type":"boolean","description":"com: also print the decoded DCOM launch/access ACLs."},)J"
            S_PAGE("items", "100"), R"J("action")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"hermes", "Hermes bytecode bundle (offline)",
        "Read a Hermes bytecode (HBC v96) bundle such as the Xbox app's Bundle/index.bundle, read-only: exact string boundaries, functions, the Metro module graph, "
        "endpoint URLs, disassembly and a best-effort pseudo-JS rendering. The bundle is `path` (a file on this machine) or `win` (a mounted Windows volume; the newest "
        "Microsoft.GamingApp_*/Bundle/index.bundle is used). action=info: header, counts, version. strings: the string table (`match` regex, `kind`, `refs` to list the functions that load each). "
        "funcs: functions (`match` on the name, `module`, `min_size`). dis: bytecode of `function` (id or unique name). decomp: LEVEL 1 pseudo-JS of `function` (best effort, labelled as such). "
        "xref: the functions that load strings matching `match` (regex), with module and the statement around the use. modules: the Metro modules (`module` = one module in full; `match` filters on its export-name hint). "
        "urls: URLs, host names and path templates grouped by host (`hosts` = one line per host). Nothing is written. See docs/HERMES.md.",
        OBJ(R"J("action":{"type":"string","enum":["info","strings","funcs","dis","decomp","xref","modules","urls"],"description":"What to read (default info)."},)J"
            R"J("path":{"type":"string","description":"The bundle file on this machine."},)J"
            R"J("win":{"type":"string","description":"Instead of path: the Windows volume (or its WindowsApps folder); finds Microsoft.GamingApp_*/Bundle/index.bundle."},)J"
            R"J("match":{"type":"string","description":"strings/funcs/modules/urls: a regular expression (case-insensitive); xref: the string regex (required)."},)J"
            R"J("kind":{"type":"string","enum":["identifier","string"],"description":"strings: only property-name identifiers or only other strings."},)J"
            R"J("function":{"type":"string","description":"dis/decomp: a function id (12345 or fn12345) or a unique exact function name."},)J"
            R"J("module":{"type":"integer","minimum":0,"description":"funcs: only functions of this Metro module id; modules: show this one module in full."},)J"
            R"J("min_size":{"type":"integer","minimum":0,"description":"funcs: at least this many bytecode bytes."},)J"
            R"J("refs":{"type":"boolean","description":"strings: list the functions that load each string."},)J"
            R"J("hosts":{"type":"boolean","description":"urls: one line per host."},)J"
            R"J("no_context":{"type":"boolean","description":"xref: skip the pseudo-JS context lines (faster)."},)J"
            S_PAGE("items", "100"), R"J()J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"rpc", "RPC / COM-RPC interfaces",
        "Recover the RPC, ALPC and COM-RPC interfaces of a Windows binary from its MIDL tables: interface UUID and version, endpoints, procedures (opnum, server routine rva, "
        "signature decoded from the NDR format strings), the client call sites of NdrClientCall*, and COM proxy/stub interfaces with their method counts. "
        "action=list: the interfaces of `module` (JSON). interface: one interface in full (`interface` = UUID prefix or name). idl: an IDL skeleton (text). calls: the NDR client call sites (text). "
        "names: the names `rpc --apply` would write (generic ones and the label names of client wrappers; dry run; this tool never writes). scan: many binaries at once (`path` = directory or glob, optionally `win` to join services). "
        "topology: one graph over a scan set (`path`, `win`): services -> DLLs -> interfaces -> procedures with the client call sites and server routines, nodes + edges JSON; narrow it with `interface`, `service`, `module` (a DLL) or `proc` (a label). "
        "Read-only. See docs/RPC.md.",
        OBJ(R"J("action":{"type":"string","enum":["list","interface","idl","calls","names","scan","topology"],"description":"What to do (default list)."},)J"
            R"J("module":{"type":"string","description":"list/interface/idl/calls/names: a module name (resolved like the other tools) or a file path. topology: keep this DLL and its counterparts."},)J"
            R"J("interface":{"type":"string","description":"interface/idl/topology: a UUID (or its prefix) or the proxy-table name."},)J"
            R"J("service":{"type":"string","description":"topology: keep the modules hosted by this service (needs `win`) and their counterparts."},)J"
            R"J("proc":{"type":"string","description":"topology: keep the procedures whose name (the label of their client wrapper) contains this text."},)J"
            R"J("path":{"type":"string","description":"scan/topology: a directory or glob of PE files on this machine."},)J"
            R"J("win":{"type":"string","description":"A Windows installation (volume root, Windows folder or System32): resolves `module` there; with scan it joins each binary to the service that runs it."},)J"
            R"J("match":{"type":"string","description":"scan: keep binaries whose name, description or service contains this text."},)J"
            R"J("recursive":{"type":"boolean","description":"scan: descend into subdirectories."},)J"
            R"J("procedures":{"type":"boolean","description":"scan: include every procedure signature."},)J"
            R"J("strings":{"type":"boolean","description":"list/scan: include endpoint, ALPC port and binding strings."},)J"
            S_PAGE("items", "100"), R"J("action")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"etw", "ETW providers and TraceLogging",
        "ETW provider manifests (the WEVT_TEMPLATE resource: providers, channels, levels, keywords, tasks, opcodes, events with id/version/level/keyword/message, "
        "templates with field names and types, value/bit maps; message strings from the MESSAGETABLE or the .mui) and TraceLogging metadata (provider name + GUID + group, "
        "event names, fields, level, keyword) of a binary, with the functions that register providers and emit events (RVAs). `module` or `path` names the file; `provider` narrows to "
        "a provider (name or GUID prefix) or to an event (numeric id, or part of a TraceLogging event name). scan=true with `path` (a directory or glob) summarises many binaries. "
        "JSON {module, messages, manifest_providers:[...], tracelogging:{providers, events}, notes}. Read-only. See docs/ETW.md.",
        OBJ(R"J("module":{"type":"string","description":"The binary's file name this server can resolve (see list_modules)."},)J"
            R"J("path":{"type":"string","description":"A file on this machine (instead of module), or with scan a directory / glob."},)J"
            R"J("provider":{"type":"string","description":"Provider name / GUID prefix, an event id, or part of a TraceLogging event name."},)J"
            R"J("scan":{"type":"boolean","description":"Summarise every binary under `path` instead of one module."},)J"
            R"J("recursive":{"type":"boolean","description":"scan: descend into subdirectories."},)J"
            R"J("events":{"type":"boolean","description":"scan: include every event."},)J"
            R"J("brief":{"type":"boolean","description":"Providers only, no events."},)J"
            R"J("manifest_only":{"type":"boolean","description":"Only WEVT_TEMPLATE manifests."},)J"
            R"J("tracelogging_only":{"type":"boolean","description":"Only TraceLogging metadata."},)J"
            R"J("no_sites":{"type":"boolean","description":"Skip the call-site scan (faster)."},)J"
            S_PAGE("items", "100"), ""),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"driver", "Kernel-mode driver analysis",
        "Analyse an x64 kernel driver (.sys): kind (WDM, KMDF, minifilter, NDIS, storport, bus, ...), the real DriverEntry behind GsDriverEntry, DRIVER_OBJECT dispatch table "
        "(IRP_MJ_* handlers, DriverUnload, StartIo, AddDevice), device / symbolic link / port names, the IOCTLs of the device-control handlers decoded as CTL_CODE with the code each one runs, "
        "KMDF framework calls named from the WdfFunctions[] index and the callbacks handed to WdfDriverCreate/WdfIoQueueCreate, minifilter FLT_REGISTRATION operations and "
        "contexts, and routines registered with Ps/Ob/Cm/Io/Ke notification APIs, plus imports grouped by kernel subsystem. scan=true with `path` summarises many drivers. "
        "JSON {module, kind, entry, driver_entry, slots, dispatch, names, ioctls, callbacks, filter, kmdf, imports, notes}. Read-only. See docs/DRIVER.md.",
        OBJ(R"J("module":{"type":"string","description":"The driver's file name this server can resolve (see list_modules)."},)J"
            R"J("path":{"type":"string","description":"A .sys file on this machine (instead of module), or with scan a directory / glob."},)J"
            R"J("scan":{"type":"boolean","description":"Summarise every .sys under `path`."},)J"
            R"J("recursive":{"type":"boolean","description":"scan: descend into subdirectories."},)J"
            S_PAGE("items", "100"), ""),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"resources", "PE resources",
        "The module's PE resources: the type/name/language tree (default), the VERSIONINFO "
        "(FileVersion, CompanyName, ... and the fixed file info), the embedded manifest, STRINGTABLE "
        "entries, icon/cursor group sizes, or the Rich header (which MSVC tools built each object). "
        "Read-only (does not extract to a file).",
        OBJ(S_MODULE R"J(,"section":{"type":"string","enum":["list","version","manifest","strings","icons","rich"],"description":"What to read (default list)."},)J"
            R"J("type":{"type":"string","description":"list only: keep this resource type (VERSION, MANIFEST, ICON, STRING, RCDATA, an id...)."},)J"
            S_PAGE("entries", "100"), R"J("module")J"),
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"triage", "PE triage",
        "First look at the module's file: MD5/SHA-1/SHA-256, imphash (VirusTotal's), Rich hash, link time, PDB path, "
        "mitigations, Authenticode signer/issuer/time with the file digest re-checked (chain not verified), "
        "packer/protector/compiler/installer identification with evidence, entropy (overall, per section, "
        "high-entropy regions), overlay, embedded PE/archives, notable imports by behaviour, and header anomalies. "
        "Reads the file only.",
        OBJ(S_MODULE, R"J("module")J"),
        Access::Read, true, true, false, false, "triage"});
    t.push_back({"crypto", "Crypto constants",
        "Find cryptographic and hashing constants (AES/DES tables, MD5/SHA/SHA-3/CRC constants, ChaCha, RSA DigestInfo, "
        "curve parameters, Base64 alphabets, zlib tables) and the functions that hold or reference them. weak=true marks "
        "single common constants. Read-only (the CLI's --tag is not offered here).",
        OBJ(S_MODULE R"J(,"all":{"type":"boolean","description":"Also include weak matches and matches inside the Authenticode certificates."})J", R"J("module")J"),
        Access::Read, true, true, false, false, "crypto"});
    t.push_back({"yara_scan", "YARA scan",
        "Match YARA rules (a .yar file, a directory of rule files, or compiled rules; a path on this machine) against "
        "the module. Each match lists its strings with VA, section and function.",
        OBJ(S_MODULE R"J(,"rules":{"type":"string","description":"Path of a .yar file, a directory of them, or a yarac-compiled file."})J", R"J("module","rules")J"),
        Access::Read, true, true, false, false, "yara"});
    t.push_back({"yara_gen", "YARA rule from functions or strings",
        "Generate a YARA rule for the module: from functions (bytes with addresses and call targets wildcarded) or, "
        "with strings=true, from its most distinctive strings plus imphash. The rule is verified to match its sample.",
        OBJ(S_MODULE R"J(,"functions":{"type":"array","items":{"type":"string"},"description":"Function names or addresses."},)J"
            R"J("strings":{"type":"boolean","description":"Build the rule from strings instead of functions."},)J"
            R"J("name":{"type":"string","description":"Rule name."})J", R"J("module")J"),
        Access::Read, true, true, false, false, "yara"});
    t.push_back({"help", "ReverseMe help",
        "The reference for any verb (e.g. callers, fieldio, sql), concept topic (addresses, "
        "modules, naming, output, database, ...) or recipe. Without `topic`: the verb list.",
        R"J({"type":"object","properties":{"topic":{"type":"string","description":"A verb, topic or recipe id; or 'topics', 'recipes', 'search <words>'."}},"additionalProperties":false})J",
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"howto", "Task recipes",
        "Step-by-step recipes for common questions (find a function by a string, who writes a "
        "field, map a dispatch table, ...). `query` is a recipe id or free words.",
        R"J({"type":"object","properties":{"query":{"type":"string","description":"A recipe id or words, e.g. 'who writes a global'."}},"additionalProperties":false})J",
        Access::Read, true, true, false, false, nullptr});
    t.push_back({"run", "Run any reverseme verb",
        "Escape hatch: run any reverseme verb with arguments, exactly as on the command line "
        "(`help` lists verbs). Verbs that write the store need the server's --allow-write, live-"
        "process verbs need --allow-live; --dll is refused without --allow-write. Output is paged "
        "by line; set json=true when you pass --json to get structured content.",
        OBJ(R"J("verb":{"type":"string","description":"The verb, e.g. digest, guards, cases, reach, rtti."},)J"
            R"J("args":{"type":"array","items":{"type":"string"},"description":"The arguments after the verb, one per element (no shell quoting)."},)J"
            R"J("json":{"type":"boolean","description":"Parse stdout as JSON (pass --json in args too)."},)J"
            S_PAGE("lines", "400"), R"J("verb")J"),
        Access::Read, false, false, false, false, nullptr});

    // ---- live process (listed only with --allow-live) ----
#define S_LADDR R"J("address":{"type":"string","description":"module+0xOFFSET (resolved against the live base) or a hex VA. Names are not accepted: get the offset with a static tool first."})J"
    t.push_back({"attach", "Attach to a process (live)",
        "Attach the live backend to a running process by main-module file name or pid. The live "
        "tools then act on that process until detach.",
        OBJ(R"J("target":{"type":"string","description":"process.exe or a pid."})J", R"J("target")J"),
        Access::Live, false, true, false, true, nullptr});
    t.push_back({"read", "Read process memory (live)",
        "Read bytes from the attached process.",
        OBJ(S_LADDR R"J(,"size":{"type":"integer","minimum":1,"maximum":1048576,"description":"Bytes to read."})J",
            R"J("address","size")J"),
        Access::Live, true, true, false, true, nullptr});
    t.push_back({"write", "Write process memory (live)",
        "Write bytes into the attached process. Changes the running program.",
        OBJ(S_LADDR R"J(,"hex":{"type":"string","description":"The bytes, e.g. 90 or 4889C3."})J", R"J("address","hex")J"),
        Access::Live, false, true, true, true, nullptr});
    t.push_back({"bp", "Set a breakpoint (live)",
        "Set a software/hardware breakpoint or a data watchpoint in the attached process. Without "
        "auto the hitting thread is paused.",
        OBJ(S_LADDR R"J(,"kind":{"type":"string","enum":["sw","hw","write","access"]},)J"
            R"J("size":{"type":"integer","enum":[1,2,4,8],"description":"Watched bytes for write/access."},)J"
            R"J("auto":{"type":"boolean","description":"Log the hit and continue."},)J"
            R"J("cond":{"type":"string","description":"Only fire when e.g. rcx==0x10."})J", R"J("address")J"),
        Access::Live, false, false, true, true, nullptr});
    t.push_back({"hook", "Hook a function (live)",
        "Record every call of the function at `address` (arguments, return value) in the attached process.",
        OBJ(S_LADDR, R"J("address")J"),
        Access::Live, false, true, true, true, nullptr});
    t.push_back({"call", "Call a function (live)",
        "Call a hooked function again inside the attached process, with the arguments of recorded call `slot`.",
        OBJ(S_LADDR R"J(,"slot":{"type":"integer","minimum":0,"description":"Index into the calls recorded by hook (0 = oldest kept)."})J",
            R"J("address","slot")J"),
        Access::Live, false, false, true, true, nullptr});
    t.push_back({"status", "Live session status",
        "Whether a process is attached, and its breakpoints and hooks.",
        kNoArgs, Access::Live, true, true, false, true, nullptr});
    t.push_back({"detach", "Detach (live)",
        "Detach from the process and remove breakpoints and hooks.",
        kNoArgs, Access::Live, false, true, false, true, nullptr});
    t.push_back({"trace", "Trace calls (live)",
        "Trace function calls in the attached process (the `trace` verb; `help trace` for its arguments).",
        OBJ(R"J("args":{"type":"array","items":{"type":"string"},"description":"Arguments to the trace verb."},)J" S_PAGE("lines", "400"), R"J("args")J"),
        Access::Live, false, false, true, true, "trace"});
    t.push_back({"instrument", "Instrument code (live)",
        "Instrument code in the attached process (the `instrument` verb; `help instrument` for its arguments).",
        OBJ(R"J("args":{"type":"array","items":{"type":"string"},"description":"Arguments to the instrument verb."},)J" S_PAGE("lines", "400"), R"J("args")J"),
        Access::Live, false, false, true, true, "instrument"});
    return t;
}

const std::vector<ToolDef>& AllTools() {
    static const std::vector<ToolDef> t = MakeTools();
    return t;
}

// Specialized/narrow-domain tools: each one is only ever relevant for a
// specific binary shape or investigation (Unreal reflection, Hermes/React
// Native bytecode, RPC/COM interface recovery, ETW providers, kernel
// drivers, C++ RTTI classes, third-party SDK detection, name-signature
// matching, template instantiation clustering, inlined-copy detection, the
// cross-file code/symbol search, and `ask`, which also costs real money per
// call). None of these is dropped in --lean mode -- every one is still a
// single `run <verb> ...` call away -- only the ~22 general-purpose tools
// (confirmed: list_modules, functions, decompile, disasm, xrefs, callers,
// callees, calltree, explain, table, strings, sql, sql_schema, names_list,
// names_resolve, types_show, fieldio, bytesearch, readstatic, help, howto,
// run) are offered as their own schema-validated tool, since those are what
// almost every session actually reaches for. This cut the real tools/list
// payload from 36 tools / ~57KB of JSON to far less -- the whole reason a
// small-context local model was burning most of its window before doing
// any real work at all.
static const std::set<std::string_view> kNicheTools = {
    "code_search", "code_symbols", "ask", "sigs_match", "templates", "inlines",
    "sdk", "devirt", "class", "class_set", "winapp", "hermes", "rpc", "etw", "driver", "resources", "triage", "crypto", "yara_scan", "yara_gen",
};

bool ToolVisible(const ToolDef& t, const Options& opt) {
    if (t.access == Access::Write && !opt.allowWrite) return false;
    if (t.access == Access::Live && !opt.allowLive) return false;
    if (t.needsVerb && !rmhelp::IsKnownVerb(t.needsVerb)) return false;
    if (opt.lean && kNicheTools.count(t.name)) return false;
    return true;
}

} // namespace rmmcp
