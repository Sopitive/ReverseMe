// HelpVerbsScript.cpp -- help entries (category: script): script, repl.
#include "help/HelpData.h"

namespace rmhelp {

void AddVerbsScript(std::vector<VerbDoc>& v) {
    v.push_back({"script", "rms", "script",
        "run many commands from a file in one process",
        "reverseme script <file.rms|-> [<module>] [--json] [--stop-on-error] [--no-echo]\n",
        "<file.rms>   a text file, one command per line; `-` reads the lines from stdin\n"
        "<module>     optional: the module for every line (same as a `module` directive)\n",
        "--json            one JSON object per line, then a summary object\n"
        "--stop-on-error   stop at the first failing line (default: report it and continue)\n"
        "--no-echo         do not print `$ <command>` before each result\n"
        "--module <name>   same as the <module> argument\n"
        "--dll <path>      add `--dll <path>` to every line. WARNING: --dll records the path in\n"
        "                  .reverseme/dllpaths.txt, replacing what that module name means later\n",
        "Each line is a normal command WITHOUT `reverseme` and without the module: `callers Foo`\n"
        "runs as `reverseme callers <module> Foo`. Every line goes through the same dispatcher\n"
        "as the command line, so every verb and flag works, but the file is parsed and indexed\n"
        "once instead of once per command (each separate process costs about 0.1-1 s).\n"
        "Line syntax:\n"
        "  # comment, // comment, blank lines   ignored (comments are echoed)\n"
        "  module <name.dll>                    the module for the following lines\n"
        "  dll <path>                           as --dll above (records the path; use with care)\n"
        "  $x = <value>  (or set x = <value>)   a variable; write $x or ${x} in later lines\n"
        "  !<verb> ...                          run the line verbatim: no module injection\n"
        "A line whose first argument already looks like a module (name.dll / name.exe) keeps\n"
        "it. help, howto, apropos, docs, version, symbols, status, resume and getlogs never get\n"
        "a module. Refused inside a script: script, repl, attach, detach, watch.\n"
        "Exit status: 0 when every line succeeded, 1 when any failed.\n",
        "Text mode, per line: `$ <the command as actually run, module included>`, the verb's\n"
        "normal output, anything it wrote to stderr (e.g. the `[ReverseMe] store:` lines), then\n"
        "`// [N ms]`. A failed line adds `!! line N FAILED (exit C)`. At the end:\n"
        "  === script summary: N command(s), K ok, F failed - T ms total (one process, ...) ===\n"
        "--json, per line: {\"line\", \"cmd\", \"ok\", \"exit\", \"ms\", \"result\", \"error\"?}. \"result\"\n"
        "is the verb's own JSON when the line used --json, else {\"text\", \"bytes\", \"lines\"}.\n"
        "Last line: {\"summary\":true, \"kind\":\"script\", \"commands\", \"ok\", \"failed\",\n"
        "\"command_ms\", \"elapsed_ms\", \"aborted\", \"shared_analysis\"}.\n",
        "reverseme script queries.rms mylib.dll\n"
        "    queries.rms:   entry 0x1A47\n"
        "                   callers CreateWidget\n"
        "                   $f = CreateWidget\n"
        "                   func $f\n"
        "reverseme script t.rms --stop-on-error\n"
        "    (example) t.rms = `module haloreach.dll`, `entry 0x45830`, `addr 0x45814`,\n"
        "    `callers Player_SetUnit`: 3 commands, one process, ~0.5 s\n"
        "printf 'entry 0x45830\\naddr 0x45814\\n' | reverseme script - haloreach.dll --json\n"
        "    (example on haloreach.dll) script from stdin, one JSON object per line + summary\n",
        "repl topic:output howto:batch-script",
        "all"});

    v.push_back({"repl", "", "script",
        "interactive prompt: commands from stdin, analysis kept warm",
        "reverseme repl [<module>] [--json] [--stop-on-error] [--no-echo]\n",
        "<module>   optional: the module for every line (same as a `module` directive)\n",
        "--json            one JSON object per command (and a summary at the end); no prompt\n"
        "--stop-on-error   exit at the first failing command\n"
        "--no-echo         do not print `$ <command>` before each result\n"
        "--module <name>   same as the <module> argument\n"
        "--dll <path>      add `--dll <path>` to every command. WARNING: --dll records the path\n"
        "                  in .reverseme/dllpaths.txt, replacing what that module name means\n",
        "Reads commands from stdin one at a time and prints each result immediately (flushed),\n"
        "keeping the loaded file, index and decompiler caches in memory between commands. Same\n"
        "line grammar as `script` (module/dll/$x directives, `!` lines, comments; see\n"
        "`reverseme help script`). Use it when the next question depends on the last answer, or\n"
        "drive it from another program through a pipe. On a terminal it shows an `rm> ` prompt.\n"
        "`quit`, `exit`, `:q` or end of input (Ctrl-D) ends it. Exit status 0 when every command\n"
        "succeeded, else 1.\n",
        "A banner line first (text mode), then for every command the same block as `script`:\n"
        "`$ <command as run>`, the output, stderr lines, `// [N ms]`, and `!! line N FAILED` on\n"
        "failure. At the end: `=== repl summary: N command(s), K ok, F failed - T ms ... ===`.\n"
        "With --json: one object per command, {\"line\", \"cmd\", \"ok\", \"exit\", \"ms\", \"result\"},\n"
        "and a final {\"summary\":true, \"kind\":\"repl\", ...}.\n",
        "reverseme repl mylib.dll\n"
        "    then type: funcs Widget / func CreateWidget / quit\n"
        "printf 'module reach_tag_test.exe\\nentry object_create\\nquit\\n' | reverseme repl\n"
        "    (example on reach_tag_test.exe) object_create: entry 0x140678780, then the summary\n",
        "script topic:output howto:batch-script",
        "all"});

    v.push_back({"gui", "", "misc",
        "open the graphical front-end (reverseme-gui) on a file",
        "reverseme gui [file.exe|file.dll]\n",
        "<file>   optional: the binary to open straight away\n",
        "",
        "Starts `reverseme-gui`, the graphical front-end that drives this command line (function list,\n"
        "decompile and disassembly views, graphs, strings, SQL console, renaming). The GUI is a separate\n"
        "program so this binary stays free of a GUI toolkit: it is looked for next to this executable,\n"
        "then on PATH. When it is not found `gui` says how to get it and exits 1. See docs/GUI.md.\n",
        "  gui: reverseme-gui was not found ...   (to stderr, exit 1) when the GUI is not installed;\n"
        "  otherwise the GUI window opens and `gui` returns its exit code\n",
        "reverseme gui\n"
        "reverseme gui mylib.dll\n",
        "mcp docs",
        "all"});

    v.push_back({"mcp", "", "script",
        "Model Context Protocol server: the analysis as tools for AI agents (Claude Desktop, ...)",
        "reverseme mcp [--allow-write] [--allow-live] [--lean] [--root DIR] [--timeout SECS] [--jobs N]\n"
        "reverseme mcp --http [HOST:]PORT [--token TOKEN] [--allow-origin ORIGIN] [...]\n",
        "",
        "--http [HOST:]PORT   serve Streamable HTTP on HOST:PORT/mcp instead of stdio (HOST\n"
        "                     default 127.0.0.1; PORT 0 = any free port, printed on stderr). A\n"
        "                     non-loopback HOST is refused unless a token is set\n"
        "--token TOKEN        HTTP: require `Authorization: Bearer TOKEN` on every request\n"
        "                     (prefer REVERSEME_MCP_TOKEN: a command line is visible to others)\n"
        "--allow-origin O     HTTP: also accept this Origin header (default: loopback origins\n"
        "                     only; requests without Origin are accepted). Repeatable\n"
        "--allow-write        offer names_set and types_apply, and let `run` use every verb that is not\n"
        "                     live: ones that write the store or files, change settings, send data, or start a\n"
        "                     compiler or another program. Without it only verbs on a fixed read-only list run\n"
        "--allow-live         offer the live-process tools (attach, read, write, bp, hook, call,\n"
        "                     status, detach, and trace/instrument when built in)\n"
        "--lean               hide the ~15 narrow-domain tools (sdk, winapp, hermes, rpc, etw, driver,\n"
        "                     class, devirt, templates, inlines, sigs_match, code_search, code_symbols,\n"
        "                     resources, ask) -- every one is still a single `run <verb> ...` call away.\n"
        "                     Cuts tools/list from 36 tools/~57KB of JSON to 22/~26KB: for a client with\n"
        "                     a small context window (confirmed: a 32K-context local model spent most\n"
        "                     of its window on tools/list alone before --lean existed), that's the\n"
        "                     difference between usable and not. = REVERSEME_MCP_LEAN (any non-empty,\n"
        "                     non-\"0\" value)\n"
        "--root DIR           the directory that contains .reverseme (sets REVERSEME_ROOT for\n"
        "                     every call, and the working directory)\n"
        "--timeout SECS       default deadline per call (default 300; a call may ask for less or\n"
        "                     more, up to 3600); = REVERSEME_MCP_TIMEOUT\n"
        "--jobs N             calls run at the same time (default 2); = REVERSEME_MCP_JOBS\n",
        "Serves the static analysis over MCP (protocol 2025-06-18, or 2025-03-26 when the client\n"
        "asks for it) so an agent without a shell can use it. stdio by default: newline-delimited\n"
        "JSON-RPC on stdin/stdout, logs on stderr. Every tool call runs `reverseme <verb> ...` as a\n"
        "child process: calls cannot disturb each other, a call past its deadline or cancelled by\n"
        "the client (notifications/cancelled) is killed, and a crash in one call is an error result,\n"
        "not a dead server.\n"
        "\n"
        "Tools: list_modules, functions, decompile, disasm, xrefs, callers, callees, calltree,\n"
        "explain, table, strings, sql, sql_schema, names_list, names_resolve, types_show, fieldio,\n"
        "bytesearch, readstatic, sigs_match, help, howto, and run (any verb + arguments). Every\n"
        "verb is classified read-only, writes-store or live; without the matching --allow-* flag\n"
        "the write and live tools are not listed and `run` refuses such command lines. Results:\n"
        "the verb's --json as structured content when it has one, else text; long results are\n"
        "paged (limit/offset; the response names the next offset). Resources:\n"
        "reverseme://docs/<NAME>, reverseme://help/<verb>, reverseme://schema/sql. Prompts:\n"
        "investigate_function, find_global_writers, find_by_string. Setup per client: docs/MCP.md\n"
        "(also `reverseme docs mcp`).\n",
        "stdout: JSON-RPC messages only. stderr: one line per call (`[mcp hh:mm:ss] tools/call\n"
        "decompile: ok (0.4 s)`). HTTP mode prints `[mcp] listening on http://HOST:PORT/mcp`.\n"
        "Exit status 0 when stdin closes (after running calls finish), 2 on a bad option.\n",
        "reverseme mcp\n"
        "    the stdio server, read-only tools (what Claude Desktop / Claude Code start)\n"
        "reverseme mcp --allow-write --root /path/to/project\n"
        "    also names_set / types_apply, against the store in /path/to/project/.reverseme\n"
        "reverseme mcp --http 127.0.0.1:8765\n"
        "    Streamable HTTP at http://127.0.0.1:8765/mcp\n",
        "script repl help docs topic:mcp-clients",
        "all"});
}

} // namespace rmhelp
