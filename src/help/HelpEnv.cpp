// HelpEnv.cpp -- every environment variable the code reads (`help environment`).
// `help --selfcheck` compares this table with the getenv() calls build.sh finds in src/.
#include "help/HelpData.h"

namespace rmhelp {

void AddEnvVars(std::vector<EnvVar>& v) {
    const char* S = "Store and files";
    v.push_back({"REVERSEME_ROOT", S, "directory that CONTAINS the .reverseme store (names, tags, index,\n"
        "profile). Use it to share one store from anywhere (help store)."});
    v.push_back({"REVERSEME_ANNOT_DIR", S, "the annotations directory itself (overrides REVERSEME_ROOT for names\n"
        "and tags). Point it at a COPY of the store to experiment safely."});
    v.push_back({"REVERSEME_TOOLS", S, "the tools/ directory `sdk refbuild` reads its recipes (sdk/recipes/*.json) and tools/msvc/cl_wine.sh from\n"
        "(default: tools/ next to the binary or above it; never the current folder or REVERSEME_ROOT). RM_SDKNAMES_CACHE moves the source / reference cache."});
    v.push_back({"RM_SDKNAMES_CACHE", S, "moves `sdk refbuild`'s source / reference-build cache (default ~/.cache/reverseme-sdknames).\n"
        "`sdk detect|members|auto`'s tier-2 version detection (docs/SDK.md \"version detection\") looks for already-built\n"
        "references under <this>/refs/<lib>-* the same way; it never builds one itself."});
    v.push_back({"REVERSEME_CACHE_DIR", S, "the analysis-cache directory itself (index, callee summaries, type\n"
        "facts). Give each tool build its own when several builds share a store."});
    v.push_back({"REVERSEME_PROFILE", S, "path of the profile file (`dll=<path>` lines) instead of\n"
        ".reverseme/profile."});
    v.push_back({"REVERSEME_PDB_PATH", S, "extra directories (':'-separated) `profile`, `crash` and `symbolize` search for a\n"
        "module's .pdb when auto-finding debug symbols, besides next to the module; a .pdb is used only when its GUID\n"
        "matches the module's build."});
    v.push_back({"REVERSEME_SYMSTORE", S, "symbol store roots (':'-separated; `symstore add` writes the first) where old builds'\n"
        "exe + pdb are kept, symsrv layout. `crash`, `symbolize` and `profile` look there. Default\n"
        "~/.cache/reverseme/symstore."});
    v.push_back({"DEBUGINFOD_URLS", S, "debuginfod servers (space-separated) `symstore fetch` would ask for an ELF program's debug\n"
        "file; without it /etc/debuginfod/*.urls, else the public one. Nothing is asked without --yes."});
    v.push_back({"RM_MSVC_CL", S, "the cl `msvcbuild` runs when --cl is not given: cl.exe, or a wrapper that runs it under wine\n"
        "(default: ~/tools/msvc/cl.sh, else cl on PATH)."});
    v.push_back({"RM_MSVC_TOOL", S, "the tool of the toolset a wine cl wrapper runs in place of cl.exe (link.exe, lib.exe); `msvcbuild --link` sets it."});
    v.push_back({"INCLUDE", S, "the header folders MSVC's cl searches. `msvcbuild` compiles a file again when it changes."});
    v.push_back({"RM_MSVC_VER", S, "the toolset version a wine cl wrapper selects (tools/msvc/cl_wine.sh: 14.16 = VS 2017,\n"
        "14.29 = VS 2019); `msvcbuild --msvc-ver V` sets it for its compilers."});
    v.push_back({"REVERSEME_DLL_ROOTS", S, "folders searched (two levels deep) for a module given by name\n"
        "(':' Linux, ';' Windows). The alternative to --dll (help modules)."});
    v.push_back({"REVERSEME_PROJECT", S, "a GUI project (.proj) file, or a project name looked up in\n"
        "REVERSEME_PROJECT_DIR / XDG_DATA_HOME; its labels are the top name layer\n"
        "(default name: mcc)."});
    v.push_back({"REVERSEME_PROJECT_DIR", S, "folder holding .proj files (before $XDG_DATA_HOME/ReverseMe/projects)."});
    v.push_back({"REVERSEME_SIGDIR", S, "extra folders with library signature sets for `sigs` (':' Linux, ';' Windows).\n"
        "Search order: REVERSEME_SIGDIR, <dir of the executable>/sigs (release archives),\n"
        "REVERSEME_ROOT/sigs, the repo's sigs/ (next to build/ or beside the store), then\n"
        ".reverseme/sigs. A set found twice is read from the first folder."});
    v.push_back({"REVERSEME_SYMBOL_DIRS", S, "folders with pre-analysed symbol corpora (*_components.jsonl) for\n"
        "`symbols` (';'-separated on both; default ~/.local/share/ReverseMe/symbols)."});
    v.push_back({"REVERSEME_REF_DIR", S, "folder of cached IDA/Ghidra reference pseudocode for `compare`\n"
        "(checked before .reverseme/ref and .refcache)."});
    v.push_back({"REVERSEME_CRASH_DIRS", S, "extra folders `crash` searches for the newest .dmp."});
    v.push_back({"REVERSEME_DRIVE_MAP", S, "for `crash`: map Windows drive letters in a dump's module paths to\n"
        "local folders, e.g. \"C=/path/to/c;E=/path/to/e\"."});
    v.push_back({"REVERSEME_TOOLS_DIR", S, "folder holding the helper scripts (ref_ida.sh, ida_export_names.py,\n"
        "ghidra/...) used by `compare` fetches and `names import --from ida --idalib|ghidra`."});
    v.push_back({"HOME", S, "home directory: ~/.cache and ~/.local/share defaults, ~/.env (classify key)."});
    v.push_back({"XDG_CACHE_HOME", S, "per-user cache root (decompiled text): $XDG_CACHE_HOME/ReverseMe/cache,\n"
        "else ~/.cache/ReverseMe/cache."});
    v.push_back({"XDG_DATA_HOME", S, "per-user data root: ReverseMe/projects (.proj) and ReverseMe/symbols."});
    v.push_back({"XDG_RUNTIME_DIR", S, "Linux live session: $XDG_RUNTIME_DIR/reverseme/session.json\n"
        "(else /tmp/reverseme-<uid>/)."});
    v.push_back({"TMPDIR", S, "scratch folder for `names import` (IDA database copies -- use a real disk\n"
        "for big databases) and `script -` (stdin). Default /tmp."});
    v.push_back({"LOCALAPPDATA", S, "Windows: per-user folder for caches, projects and the live session."});
    v.push_back({"USERPROFILE", S, "Windows: home folder (for ~/.env, the classify API key)."});
    v.push_back({"PAGER", S, "program `docs` pipes text through on a terminal (default: less -R)."});
    const char* P = "Performance and caches";
    v.push_back({"REVERSEME_PRIORITY", P, "CPU priority: below (default, nice 10), normal, idle/low (nice 19),\n"
        "high (needs privilege). Keeps big scans from lagging the desktop."});
    v.push_back({"REVERSEME_JOBS", P, "upper limit on worker threads for the heavy scan verbs (dgrep,\n"
        "callchain, digest, ripxref, index)."});
    v.push_back({"REVERSEME_KEEP_FREE", P, "MB of memory to leave free for other programs (default: an eighth of\n"
        "the RAM, 512 to 4096). Below it, work runs in fewer processes; 0 = off."});
    v.push_back({"REVERSEME_NO_CACHE", P, "1 = bypass the analysis index and the decompile cache (always scan\n"
        "live; slow). Useful to rule out a stale cache."});
    v.push_back({"REVERSEME_NO_AUTOINDEX", P, "1 = use an existing index but never build one automatically."});
    v.push_back({"REVERSEME_NO_PREFETCH", P, "1 = after `func`, do not decompile the neighbouring functions in\n"
        "the background."});
    v.push_back({"REVERSEME_CACHE_STAMP", P, "exe = key the decompile cache on this executable's size+mtime (the\n"
        "old per-build rule) instead of the decompiler's format version."});
    v.push_back({"REVERSEME_PDATA_ONLY", P, "1 = take functions from .pdata only (turn off function discovery:\n"
        "call targets, code pointers, gap sweep)."});
    v.push_back({"REVERSEME_QUIET_NAMES", P, "1 = do not print the `[ReverseMe] names: ...` line on stderr."});
    v.push_back({"REVERSEME_NAME_GUESS_MARK", P, "0 = print low-confidence names without the trailing `?`."});
    v.push_back({"REVERSEME_FULL_NAMES", P, "1 = print C++ template names as stored (same as --full-names), not compacted\n"
        "(std::string, std::vector<T>, no class/struct words); see `help templates`."});
    const char* D = "Decompiler, types, emit";
    v.push_back({"REVERSEME_DC_NOCACHE", D, "1 = do not read or write the callee-summary cache (<cache>/<sha16>.dcsum)."});
    v.push_back({"REVERSEME_DC_DEPTH", D, "limit how deep callee summaries recurse (also disables the summary cache)."});
    v.push_back({"REVERSEME_DC_NOPTR", D, "1 = print pointer parameters, returns and locals as integers (__int64) instead of typed pointers (_QWORD *, void *)."});
    v.push_back({"REVERSEME_DC_NO_TRY", D, "1 = do not recover C++ try / catch statements (the function is printed as if nothing throws)."});
    v.push_back({"REVERSEME_DC_NOREFINE", D, "1 = skip dc's structure-refinement pass (debugging the structurer)."});
    v.push_back({"REVERSEME_SEM_NOAST", D, "1 = the semantic gate (compare --semantic) interprets only the IR, not the structured AST the C text is printed from."});
    v.push_back({"REVERSEME_DC_NOFOR", D, "1 = print counted loops as while loops (no `for ( init; cond; step )` header)."});
    v.push_back({"REVERSEME_DC_UNREAD_LOG", D, "<file> = append one line (caller callee slot) per call argument passed as 0 because the callee never reads that parameter."});
    v.push_back({"REVERSEME_DC_NO_INLINES", D, "1 = readable `func` output without the inlined-body comments (src/dc/Inline.cpp, `inlines`); the module scan then does not run."});
    v.push_back({"REVERSEME_DC_COLLAPSE_INLINES", D, "1 = lift inlined regions the scan proves collapsible as calls of their template (same as `--collapse-inlines`; src/dc/Inline.cpp). Off by default; summaries are cached apart (<sha16>.k.dcsum)."});
    v.push_back({"REVERSEME_DC_NO_DEAD_FRAME_STORES", D, "1 = keep stores to address-taken frame slots that every path overwrites before anything reads them (MSVC reusing one slot for "
        "short-lived locals: `v19 = a2;` before the slot holds a `new` temporary). By default readable output (func, the GUI) drops them, except where an EH cleanup funclet of the call's "
        "EH state reads the slot (C++ FH3 tables; functions with SEH, try/catch or FH4 handlers keep every store). Compilable output keeps them all."});
    v.push_back({"REVERSEME_DC_NO_RETUSE", D, "1 = compilable output keeps the written return even where no caller reads the result (no void rule)."});
    v.push_back({"REVERSEME_DC_READABLE_VOID", D, "a = readable output (func, compare) prints void where every direct caller ignores the result (99% of those are void in the source; the first use "
        "scans the whole module once and caches it as <cache>/<sha16>.dcvoid); 1 = the compilable-mode analysis for every function (void for results no caller reads, int for results read as eax). "
        "Off by default: IDA keeps those results __int64 and the agreement gate scores against it (a: -0.2 composite, 1: -0.3)."});
    v.push_back({"REVERSEME_DC_NX", D, "narrow a variable that holds sign/zero-extended values when reads of its low half * N >= full-width reads (default 1000: whenever some read takes only the low half); -1 = never (NarrowExt.cpp)."});
    v.push_back({"REVERSEME_DC_NOFRAMEARR", D, "1 = frame regions that stay arrays print as _BYTE v[n] (no element type from the accesses and the callees' pointer parameters)."});
    v.push_back({"REVERSEME_DC_PROF", D, "<dir> = per-pass CPU profile: every process (decompile-all workers included) leaves <dir>/prof.<pid>.tsv with the CPU seconds each pass of dc took, exclusive of the passes nested in it; add the columns of the files up to get the total per pass."});
    v.push_back({"REVERSEME_DC_UNINIT_NOTES", D, "1 = annotate variables read before being set (// [dc] uninit: ...)."});
    v.push_back({"REVERSEME_DC_SHAPES", D, "1 = print the shape of every loop the structurer could not give a condition (stderr: `SHAPE <rva> <kinds>`), and why a do-while rewrite was refused (`WHY`); for structuring work."});
    v.push_back({"REVERSEME_CFG_STRUCT", D, "1 = legacy engine: use the CFG structurer for the body."});
    v.push_back({"REVERSEME_SIGS", D, "legacy engine: path of a signature file used to name unnamed call targets."});
    v.push_back({"REVERSEME_EMIT_READABLE", D, "1 = decompile-all prints the readable form instead of the\n"
        "compilable one."});
    v.push_back({"REVERSEME_TYPES_ANY_BUILD_FACTS", D, "1 = accept a type-fact cache written by another build of the tool\n"
        "(like `types --any-build-facts`); safe when only the solver or printer changed."});
    v.push_back({"REVERSEME_TYPES_NORULES", D, "bit mask turning off the type solver's anti-collapse rules (A/B tests)."});
    v.push_back({"REVERSEME_TYPES_VERBOSE", D, "1 = verbose progress from `types` (like -v)."});
    v.push_back({"REVERSEME_UNICORN", D, "path of libunicorn.so.2 / unicorn.dll for `emulate`, `behavecmp`,\n"
        "`func --check` and `compare --semantic`."});
    v.push_back({"XDG_CONFIG_HOME", S, "(Linux) the per-user config base: AI, classifier and team settings live in\n"
        "$XDG_CONFIG_HOME/reverseme (default ~/.config/reverseme)."});
    v.push_back({"APPDATA", S, "(Windows) the per-user config base: those settings live in %APPDATA%\\ReverseMe."});
    v.push_back({"REVERSEME_POOL", D, "pool folder(s) for `pool` (':'-separated; ';' on Windows); push writes to the\n"
        "first. Default: the store's .reverseme/pool."});
    v.push_back({"REVERSEME_POOL_AS", D, "contributor name `pool push` records in the pool file (default: none; nothing\n"
        "is read from the system)."});
    const char* T = "External tools and network";
    v.push_back({"REVERSEME_IDA_PYTHON", T, "python that can `import idapro` (idalib), for names import / import --from ida --idalib\n"
        "and a database the native reader cannot read (import also tries ~/.cache/reverseme/idavenv/bin/python, then python3)."});
    v.push_back({"REVERSEME_IDADIR", T, "IDA installation folder, passed to that python as IDADIR."});
    v.push_back({"IDADIR", T, "IDA installation folder (read by the IDA exporter; REVERSEME_IDADIR sets it)."});
    v.push_back({"REVERSEME_GHIDRA_HOME", T, "Ghidra installation (default /opt/ghidra), for names import / import --from ghidra."});
    v.push_back({"RM_IMPORT_OUT", T, "inside the IDA GUI: where tools/import/ida_export.py writes its rm-import-v1 file\n"
        "(default <database>.rm-import.json). Set in IDA's environment, not reverseme's."});
    v.push_back({"RM_IMPORT_ONLY", T, "inside the IDA GUI: categories ida_export.py exports (names,types,protos,locals,comments,\n"
        "funcs,bookmarks; default all)."});
    v.push_back({"REVERSEME_UNDNAME", T, "MSVC demangler used when the built-in one cannot (default llvm-undname)."});
    v.push_back({"TYPESAFE_API_KEY", T, "API key for the Jev classifier (`classifier`; or JEV_API_KEY, or api_key= in ~/.env)."});
    v.push_back({"JEV_API_KEY", T, "alternative name for TYPESAFE_API_KEY."});
    v.push_back({"REVERSEME_POLICY_FILE", T, "read the administrator policy from this file instead of /etc/reverseme/policy.json\n"
        "(%ProgramData%\\ReverseMe\\policy.json on Windows): {\"ai\": false} turns `ai` and every classifier that sends code off this computer off."});
    v.push_back({"REVERSEME_CLASSIFIER", T, "the classifier behind ask / locate / classify for this shell: jev | ai | google | openai, or\n"
        "provider:model (beats classifier.json; --classifier beats this). See `reverseme classifier`."});
    v.push_back({"REVERSEME_CLASSIFIER_URL", T, "the OpenAI-compatible endpoint of the openai classifier, e.g. http://127.0.0.1:8080/v1\n"
        "(google: another server for the Decisions API instead of https://generativelanguage.googleapis.com/v1beta)."});
    v.push_back({"REVERSEME_CLASSIFIER_KEY", T, "the key sent to that endpoint (or name a variable with `classifier use openai --key-env NAME`)."});
    v.push_back({"ANTHROPIC_API_KEY", T, "your Anthropic API key, for `ai` and the ai classifier (beats a key saved with `ai key`)."});
    v.push_back({"ANTHROPIC_AUTH_TOKEN", T, "a bearer token to use instead of an API key (for example from `ant auth print-credentials --access-token`)."});
    v.push_back({"ANTHROPIC_BASE_URL", T, "another server for the Claude API (a proxy, or a test server); default https://api.anthropic.com."});
    v.push_back({"GEMINI_API_KEY", T, "the Gemini API key for the google classifier (Google's Decisions API)."});
    v.push_back({"GOOGLE_API_KEY", T, "read for the google classifier when $GEMINI_API_KEY is not set."});
    v.push_back({"REVERSEME_JEV_URL", T, "send `classify` / `ask` requests to this server instead of https://api.typesafe.ai:\n"
        "https://host[:port][/prefix], or http://127.0.0.1:PORT (plain http is accepted for a loopback\n"
        "host only: the key would travel in clear). For tests against a local mock (tests/ask_mock.py)."});
    v.push_back({"REVERSEME_JEV_TIMEOUT", T, "seconds a `classify` / `ask` request waits for the server before it counts as failed\n"
        "(default 30, max 600; Linux)."});
    v.push_back({"REVERSEME_CODE_DB", T, "the code index database `code index|search` and `sql` use (default <cache>/code.sqlite)."});
    const char* M = "MCP server (reverseme mcp)";
    v.push_back({"REVERSEME_MCP_TOKEN", M, "bearer token the HTTP transport requires (`Authorization: Bearer ...`);\n"
        "needed to listen on a non-loopback address. Same as --token, but not visible in `ps`."});
    v.push_back({"REVERSEME_MCP_TIMEOUT", M, "default deadline of one tool call in seconds (default 300; = --timeout)."});
    v.push_back({"REVERSEME_MCP_JOBS", M, "tool calls that run at the same time (default 2; = --jobs)."});
    v.push_back({"PATH", "The gui verb (reverseme gui)", "`gui` looks for reverseme-gui in the folders of PATH (after the folder of reverseme itself)."});
    v.push_back({"REVERSEME_BRIDGE_PORT", T, "Windows legacy Ghidra-bridge port (old builds); unused by the native verbs."});
    const char* B = "Benchmark scripts (development tools, not part of the release)";
    v.push_back({"TRUTHBENCH_CACHE", B, "where run.sh keeps exports, units and results, per binary sha16\n"
        "(default ~/.cache/reverseme-truthbench/bench)."});
    v.push_back({"TRUTHBENCH_OUT", B, "where the benchmark build script writes the corpus binaries and PDBs\n"
        "(default ~/.cache/reverseme-truthbench/build)."});
    v.push_back({"TRUTHBENCH_PY", B, "python with unicorn, capstone and pefile (default ~/repos/reverseme/tools/.uvenv)."});
    v.push_back({"RM_MSVC", B, "MSVC cl.exe wrapper build.sh calls (default ~/tools/msvc/cl.sh)."});
    v.push_back({"RM_MSVC_DIR", B, "MSVC + SDK tree whose headers the C++ shim of IDA/Ghidra output uses, and that `sdk refbuild`\n"
        "compiles and links against (default ~/tools/msvc)."});
    v.push_back({"REVERSEME_IDA_VENV", B, "idalib venv for the IDA exporters (default ~/.cache/reverseme/idavenv)."});
    v.push_back({"REVERSEME_GHIDRA", B, "Ghidra installation for the Ghidra exporters (default /opt/ghidra)."});
    v.push_back({"REVERSEME_GHIDRA_MAXMEM", B, "Ghidra headless heap (default 4G for ref_ghidra.sh, 6G for truthbench)."});
    v.push_back({"RTT_EXE", B, "reach_tag_test.exe for `run.sh --corpus reach_tag_test`."});
    v.push_back({"RTT_GHIDRA_PROJECT", B, "its analyzed Ghidra project (<dir>/<name>, copied before use)."});
    const char* G = "Debugging reverseme itself (output on stderr)";
    v.push_back({"RM_INL_DEBUG", G, "1 = `inlines` prints one `[collapse-reject] N` line per matched region the collapse rules refuse (N = the rule: 1 stack or branch in the template, 2 rsp, 3 a non-argument input, 4/5 an unbound argument, 7-10 an unbindable result, 11 a temporary read afterwards, 12 flags read afterwards, 13 a vector result read afterwards)."});
    v.push_back({"REVERSEME_TIMING", G, "1 = print per-phase timings ([t] lines)."});
    v.push_back({"REVERSEME_DC_TRACE", G, "1 = trace dc decisions (switch trees, structuring)."});
    v.push_back({"REVERSEME_DC_DUMP", G, "<rva hex> = print the dc IR of that function after every stage."});
    v.push_back({"REVERSEME_DC_DEVIRT_TRACE", G, "1 = trace dc's virtual-call resolution."});
    v.push_back({"REVERSEME_DC_DEVIRT_PROF", G, "1 = print the time dc's devirtualisation pass spent (effects, observations) at exit."});
    v.push_back({"REVERSEME_DC_SYNC_TRACE", G, "1 = trace dc's summary-cache mode changes (devirt level / facts)."});
    v.push_back({"REVERSEME_DEVIRT_PROGRESS", G, "1 = `devirt` / `--devirt=cha` / the level-parallel summary warm-up (decompile-all, compare --corpus) print their progress; 2 = every function; 3 = every call-graph level."});
    v.push_back({"REVERSEME_SDK_PREFILTER_CHECK", G, "1 = `sdk` also runs every marker regex the literal prefilter skipped and aborts if one matches (development check of src/sdk/Prefilter.h)."});
    v.push_back({"REVERSEME_DEVIRT_ROUNDS", G, "<n> = sweeps that build the closed-world facts (default 3: two rounds of observations, then the\n"
        "report); a stable round ends it early."});
    v.push_back({"REVERSEME_DEVIRT_SAMPLE", G, "<n> = devirt sweeps only n evenly spaced functions (timing and development)."});
    v.push_back({"REVERSEME_DEVIRT_FACTS_ANYTOOL", G, "1 = reuse the cached closed-world facts across rebuilds of the tool (development)."});
    v.push_back({"REVERSEME_SEM_TRACE", G, "1 = for `--check` / `compare --semantic`: the machine trace, every dc\n"
        "branch decision and seed markers (debug a MISMATCH)."});
    v.push_back({"REVERSEME_SIG_DEBUG", G, "<rva hex> = `sigs match` prints every candidate signature for that\n"
        "function and why it passed or failed."});
    v.push_back({"REVERSEME_TYPES_TRACE", G, "<RTTI class> or '*' = print type merges that push a node past 32 KB."});
    v.push_back({"REVERSEME_ACCESS_AUDIT", G, "1 = at exit, report memory operands whose modelled access disagreed\n"
        "with the disassembler's flags (on stdout, as // ACCESS AUDIT lines)."});
    v.push_back({"REVERSEME_LIVE_NO_DISPLACE", G, "1 = Linux live agent: continue software breakpoints with the old\n"
        "restore-byte + single-step instead of displaced execution from the scratch block (other\n"
        "threads can then pass the address unseen while the byte is restored)."});
    v.push_back({"REVERSEME_INSTR_STATS", G, "1 = `instrument` prints, at the end, how many hook callbacks ran and the mean time\n"
        "each took inside the script (no ptrace time)."});
    v.push_back({"REVERSEME_AGENT_TIMEOUT", G, "seconds a one-shot live command (status, bp, hook, call, detach, ...)\n"
        "waits for the Linux ptrace agent's reply (default 30). On a timeout the command fails;\n"
        "`detach` then kills the stuck agent and restores the target's code from the patch journal."});
    v.push_back({"MSVC_CL_", S, "MSVC_CL_<tag> = the cl `msvcbuild` and `bytecmp` run for files with that compiler tag (as in the\n"
        "generated Makefile); characters of the tag other than letters, digits, . + - become _."});
    v.push_back({"RM_MSVC_LINK", S, "the linker `msvcbuild` runs. Unset: lld-link when installed (it accepts the .pdata of bytes.S), else link.exe."});
    v.push_back({"RM_CLANG", T, "clang used by `hybrid` (default clang)."});
    v.push_back({"RM_CLR_WINEPREFIX", T, "Wine prefix the .NET stack helper runs in (default ~/.cache/reverseme/clr-prefix). Never a Proton prefix."});
    v.push_back({"WINEPREFIX", T, "Wine prefix of a running target, read from the target's own environment (default ~/.wine)."});
    v.push_back({"TEMP", T, "directory for the temporary output of `hybrid`'s compiler runs on Windows."});
    v.push_back({"REVERSEME_MCP_LEAN", M, "1 = the same as `mcp --lean`."});
    v.push_back({"REVERSEME_R1_NOFORK", G, "1 = `recomp1 --behave` checks each candidate in this process instead of a forked child."});
    v.push_back({"REVERSEME_BEHAVE_TIME", G, "1 = print how long each behaviour check took."});
    v.push_back({"RM_BEHAVE_DEBUG", G, "1 = `behavecmp`: print both runs of every world: end state, calls, differences, writes."});
    v.push_back({"RM_BEHAVE_NO_GUIDE", G, "1 = `behavecmp`: random worlds only, no worlds built from the constants the code compares with."});
    v.push_back({"RM_BEHAVE_STRICT", G, "1 = `behavecmp`: also count differences that involve the null page or a NaN compare."});
    v.push_back({"REVERSEME_DC_AST", G, "1 = print the structured tree of the function before and after refinement."});
    v.push_back({"REVERSEME_DC_ARITY_LOG", G, "FILE = append each indirect call that passes fewer arguments than its call site sets."});
    v.push_back({"REVERSEME_DC_ARGNARROW_LOG", G, "FILE = append each call argument that was narrowed."});
    v.push_back({"REVERSEME_DC_TABLE_LOG", G, "FILE = append each call typed from a function table."});
    v.push_back({"REVERSEME_DC_TIE_LOG", G, "FILE = append each argument slot decided as a float where both registers were set."});
    v.push_back({"REVERSEME_DC_CLOBBER_LOG", G, "FILE = append each address built on an undefined value (function, instruction)."});
    v.push_back({"REVERSEME_DC_ZEROFOLD_LOG", G, "1 = print how many zero-valued variables were folded per function."});
    v.push_back({"REVERSEME_DC_TRACE_GO", G, "1 = print the instruction that shows each argument and result register of a Go function."});
    v.push_back({"REVERSEME_DC_TRACE_CLOB", G, "1 = print the registers each call is taken to clobber."});
    v.push_back({"REVERSEME_DC_NO_CALLEE_EXTENT", G, "1 = do not size stack objects from what their callees access."});
    v.push_back({"REVERSEME_DC_NO_EH_OBJECTS", G, "1 = do not recover stack objects from exception-handling data."});
    v.push_back({"REVERSEME_DC_NO_UNROTATE", G, "1 = keep rotated loops as the compiler left them."});
    v.push_back({"REVERSEME_DC_NO_ZEROFOLD", G, "1 = do not fold variables that only ever hold zero."});
    v.push_back({"REVERSEME_DC_VARIANT", G, "comma-separated names of alternative decompiler output forms to use."});
    v.push_back({"REVERSEME_EMIT_RAXTRACE", G, "1 = `emit`: print where each call's return value is read."});
    v.push_back({"RM_IDB_DEBUG", G, "1 = print each structure the IDA type merge handles."});
    v.push_back({"RM_IDB_DUMP", G, "NAME = print the raw record of this type while importing from an IDA database."});
    v.push_back({"RM_LIVE_TRACE", G, "FILE = append the live server's requests and replies."});
    v.push_back({"SYMEQ_DUMP", G, "1 = `symeq`: print both canonical summaries."});
    v.push_back({"RM_ARITY_DEBUG", G, "1 = legacy engine: trace argument-count (arity) recovery."});
}

} // namespace rmhelp
