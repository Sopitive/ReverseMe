# ReverseMe as an MCP server

`reverseme mcp` turns the binary into a [Model Context Protocol](https://modelcontextprotocol.io)
server. Agents that cannot run shell commands (Claude Desktop, IDE assistants, any MCP
client) get ReverseMe's static analysis as a small set of typed tools: decompile, xrefs,
callers, strings, SQL over the whole analysis, and so on. The server is part of the
`reverseme` executable on Linux and Windows; there is nothing else to install.

- Transports: **stdio** (default) and **Streamable HTTP** (`--http`).
- Protocol: MCP **2025-06-18**; a client that asks for **2025-03-26** gets that.
- Read-only by default. Writing the annotation store and touching live processes are
  separate opt-ins (`--allow-write`, `--allow-live`).

## Quick start

### Claude Code

```sh
claude mcp add reverseme -- /path/to/reverseme mcp
```

Options for the server go after `mcp`, for example a project folder that holds the
`.reverseme` store and the binaries' search path:

```sh
claude mcp add reverseme --env REVERSEME_DLL_ROOTS=/path/to/binaries -- \
    /path/to/reverseme mcp --root /path/to/project
```

### Claude Desktop

Edit `claude_desktop_config.json` (Settings > Developer > Edit Config):

```json
{
  "mcpServers": {
    "reverseme": {
      "command": "/path/to/reverseme",
      "args": ["mcp"],
      "env": { "REVERSEME_DLL_ROOTS": "/path/to/binaries" }
    }
  }
}
```

On Windows use the full path of `reverseme.exe` with doubled backslashes,
`"command": "C:\\tools\\reverseme\\reverseme.exe"`, and `;` between folders in
`REVERSEME_DLL_ROOTS`. Restart Claude Desktop after editing.

### Other clients

Any client that launches stdio servers: command `reverseme`, arguments `["mcp"]`. A client
that connects to a URL: start `reverseme mcp --http 127.0.0.1:8765` and use
`http://127.0.0.1:8765/mcp`.

## How binaries are found

Tools take a `module`: the binary's **file name** (`mylib.dll`), not a path. The server
resolves it exactly like the command line (`reverseme help modules`): the profile
(`.reverseme/profile`, `dll=<path>` lines), the remembered paths
(`.reverseme/dllpaths.txt`), then the folders in `REVERSEME_DLL_ROOTS` (two levels deep).
The `list_modules` tool shows what resolves. Set `REVERSEME_DLL_ROOTS` in the client's
`env`, or point `--root` at a folder whose `.reverseme/profile` lists the binaries.

The server never passes `--dll` itself (it would rewrite `dllpaths.txt`), and `run`
refuses `--dll` unless the server was started with `--allow-write`.

## Options

```
reverseme mcp [--allow-write] [--allow-live] [--lean] [--root DIR] [--timeout SECS] [--jobs N]
reverseme mcp --http [HOST:]PORT [--token TOKEN] [--allow-origin ORIGIN] [...]
```

| Option | Meaning |
|---|---|
| `--allow-write` | Offer `names_set`, `types_apply` and `class_set`; let `run` use verbs that write the store or files (`tag`, `label`, `--apply`, `--dll`, `--out`, `emit`, ...). |
| `--allow-live` | Offer the live-process tools: `attach`, `read`, `write`, `bp`, `hook`, `call`, `status`, `detach` (plus `trace` / `instrument` when the build has those verbs). |
| `--lean` | For models with a small context: 22 core tools instead of 40, which cuts the tool descriptions from about 61 KB to 25 KB. `run` still reaches every other verb. Env: `REVERSEME_MCP_LEAN=1`. |
| `--root DIR` | The folder that contains `.reverseme` (sets `REVERSEME_ROOT` for every call, and the working directory). |
| `--timeout SECS` | Default deadline of one call (300). A call can pass `timeout_sec` (up to 3600). Env: `REVERSEME_MCP_TIMEOUT`. |
| `--jobs N` | Calls that run at once (2); more wait their turn. Env: `REVERSEME_MCP_JOBS`. |
| `--http [HOST:]PORT` | Serve Streamable HTTP instead of stdio. HOST defaults to 127.0.0.1; PORT 0 picks a free port (printed on stderr). |
| `--token TOKEN` | HTTP: require `Authorization: Bearer TOKEN`. Prefer the env var `REVERSEME_MCP_TOKEN` (a command line is visible to other users). |
| `--allow-origin ORIGIN` | HTTP: also accept this `Origin` (repeatable). |

## Tools

All tools are read-only unless marked. Addresses are RVAs (`0x1A30`), VAs (`0x180001A30`),
names, or `sub_<VA>`; an address inside a function means that function. `function`, `target` and `address` may stand in
for each other. Warnings of a command are returned with its result; when they are very long, the result says how many were left out.

| Tool | Arguments (required in bold) | Runs |
|---|---|---|
| `list_modules` | none | (in the server) profile + dllpaths + DLL roots |
| `functions` | **module**, pattern | `funcs <m> [pattern] --json` |
| `decompile` | **module**, **function**, types, linemap | `func <m> <fn> [--types] [--linemap]` (linemap: JSON lines, each C line with the instructions it came from, then the instruction -> line index; `help func`) |
| `disasm` | **module**, **function**, around, context | `func <m> <fn> --raw [--around A --ctx N]` |
| `xrefs` | **module**, **target**, all, direct | `xref <m> <t> --json` |
| `callers` / `callees` | **module**, **function**, direct | `callers <m> <fn> --json` (or `callees`) |
| `calltree` | **module**, **function**, direction (down/up), depth, max_nodes, direct | `calltree <m> <fn>` |
| `explain` | **module**, **target**, max_writers | `explain <m> <t> --json` |
| `table` | **module**, **address**, count | `table <m> <a> --json` |
| `strings` | **module**, pattern, min_length, encoding, section | `strings <m> [pattern]` |
| `sql` | **module**, **query** | `sql <m> "<query>" --json` (read-only database) |
| `sql_schema` | module, table | `sql <m> ".schema"`, or `help database` |
| `code_search` | **query**, in (all/source/decompiled), module, lang | `code search <q> --json` (FTS5 over the code index, docs/SQL.md) |
| `code_symbols` | **pattern**, kind, lang, exact | `code symbols <p> --json` |
| `ask` (write) | **module**, **question**, where, names, functions, all, dry_run, with_text, apply, yes, force, budget_fns | `ask <m> --question <id> ... --json` (sends digests to Jev, docs/ASK.md) |
| `names_list` | **module**, pattern, source | `names <m> list --json` |
| `names_resolve` | **module**, **items** | `names <m> resolve ...` |
| `names_set` (write) | **module**, **target**, **name**, note, tags, confidence, evidence | `tag <m> <t> --name N --by mcp --json` |
| `types_show` | **module**, **items** | `types <m> show ...` |
| `types_apply` (write) | **module**, **op**, target, slot, type, records, dry_run | `types <m> set-arg`, `set-ret`, `set-global`, `set-local`, `unset`, `apply` |
| `fieldio` | **module**, **disp**, mode (both/reads/writes), in, via | `fieldio <m> <disp> --json` (`fieldread`, `fieldwrite` for one direction) |
| `bytesearch` | **module**, **pattern**, range | `bytesearch <m> <pattern> --json` |
| `readstatic` | **module**, **address**, size | `readstatic <m> <a> [size]` |
| `sigs_match` | **module**, lib, list | `sigs <m> match --json` (never `--apply`) |
| `sdk` | **module**, action (list/detect/members/classes/entry/names/auto/residual/types), sdk, class, from, drop_unknown, no_stubs, digest, min_conf, seed_string, seed_source, seed_name, seed_range, top | `sdk <action> <m> <sdk> --json` (read-only; `extract` and `names --apply` are `run`-only with `--allow-write`; docs/SDK.md) |
| `inlines` | **module**, function, template, all | `inlines <m> [fn] [--of T] [--all] --json` (read-only scan; conf 2 right about 80% on a PDB ground truth) |
| `devirt` | **module**, function, status, class, summary, local | `devirt <m> [fn] [--status S] [--class C] [--summary] [--local] --json` (read-only; whole-module runs sweep every function, the first one builds the closed-world facts) |
| `class` | **module**, action, class, pattern, all, min_conf | `classes <m> --members [pattern] --json` (list), `class <m> <C> --methods\|--ctors\|--dtors\|--tree\|--layout --json`, `class infer <m> [<C>] [--min-conf C] --json`, `class infer <m> --eval --json`, `class export <m> [<C>] --auto` (read-only; the first call on a module scans its constructors, then cached; docs/CLASSES.md) |
| `class_set` (write) | **module**, **op**, class, functions, role, rename, name, bases, vtables, size, new_name, forget, file, dry_run | `class define\|assign\|unassign\|rename\|delete\|import <m> ... --json` and `class infer <m> --apply --json` (`infer_apply`); `dry_run` previews. Through `run`, the set commands of `class` need `--allow-write` unless `--dry-run` |
| `winapp` | **action** (inventory/services/winmd/com/appx/reg), path, win, name, by, match, tag, kind, recursive, type, namespace, find, activation, members, cmd, key, value, permissions | `inventory` / `inventory services` / `winmd` / `com` / `appx` / `reg` `--json` over an OFFLINE Windows install (read-only; docs/WINAPP.md) |
| `rpc` | **action** (list/interface/idl/calls/names/scan/topology), module (name or path; a DLL filter for topology), interface (uuid or name), service, proc (topology filters), path (scan/topology), win, match | `rpc ... --json`: RPC / ALPC / COM-RPC interfaces, decoded procedures and client call sites from MIDL tables; label names of client wrappers; `topology`: services -> DLLs -> interfaces -> procedures graph as `{nodes, edges}` (docs/RPC.md) |
| `resources` | **module**, section (list/version/manifest/strings/icons/rich), type | `resources <m> <section> --json` (never `extract --out`) |
| `templates` | **module**, pattern, instances, members | `templates <m> [pattern] [--instances T] [--members] --json` (read-only; never `transfer --apply`) |
| `help` | topic | `help [topic]` |
| `howto` | query | `howto [words]` |
| `run` | **verb**, args, json | any verb (see below) |
| `attach` ... `detach` (live) | see `tools/list` | `attach`, `read`, `write`, `bp`, `hook`, `call`, `status`, `detach` |
| `trace`, `instrument` (live) | **args** | the verb of that name, when the build has it |

Every tool except `list_modules`, `help` and `howto` also takes `limit`, `offset` (paging)
and `timeout_sec`. Each tool carries MCP annotations (`readOnlyHint`, `destructiveHint`,
`idempotentHint`, `openWorldHint`); the live tools are `openWorldHint: true`, and the ones
that change the target process are `destructiveHint: true`.

### `run`: any verb

`run` executes `reverseme <verb> <args...>` (no shell; one argument per array element). Each
command line is classified before it runs:

- **read-only**: the commands on a fixed list (`src/mcp/McpReadOnly.cpp`), always allowed. They change nothing but the
  analysis cache, start no other program and send nothing off the machine. A command that is not on the list, or a form of
  one that is not (`types set-arg`, `uesdk --usmap`), is not read-only, so a new command is refused until someone has looked at it.
- **writes**: everything else that is not live. Needs `--allow-write`. That includes commands that start a compiler or another
  program (`rebuild`, `msvcbuild`, `hybrid`, `autofix`, `import --from ida|ghidra`), change settings (`ai`, `classifier`, `team`),
  or send data to a service you set up (`ask` with a question, `classify`, `locate`, `symstore fetch`), and any command line with
  `--dll`, `--out`/`-o`/`--out-file`, `--apply` or `--import-*`. `--dry-run` lifts this only for commands that document it.
- **live**: the verbs of the live category (`help live`), `trace`, `instrument`, `patches --live`, the live
  form of `vtable`. Needs `--allow-live`. `script` can run anything, so it needs both flags.
- **blocked**: `mcp`, `repl` (interactive), internal `__*` workers.

A refused command comes back as an error result that names the flag the server would need.

## What protects you

Text from an analysed program (names, strings, comments) reaches the model, and can be written to give it orders. Without the
two flags it does not matter what the model is talked into:

- The list above decides what runs.
- On Linux 5.13 and later the kernel (Landlock) also confines every command: it cannot write outside the analysis cache, start
  any program but `reverseme`, or (6.7 and later) make or accept TCP connections. The server says at start whether this is in force. There
  is no such second wall on Windows, macOS or older kernels; there the list alone decides.
- Reading is not confined: a tool that takes a path can open any file you can read, and its content goes to the model.

`reverseme ai chat` gives its model the same read-only tools under the same rules. With `--allow-write` a model can start compilers
and programs by path through `rebuild --cl` and others; with `--allow-live` it can change running processes. Turn them on only for work
you watch, and not for programs you do not trust.

## Results, errors and paging

- A verb with `--json` returns its JSON as **structured content** (`structuredContent`) and the
  same JSON as text. A JSON array becomes `{"items": [...]}` (`{"rows": [...]}` for `sql`).
- Other verbs return their text output.
- A command that fails (non-zero exit, crash, refused, timed out) is a **tool result with
  `isError: true`** whose text is the CLI's own message (stderr) and any partial output. Only
  an unknown tool or malformed request is a JSON-RPC protocol error.
- **Paging.** `limit` (items for JSON results, lines for text) and `offset`. Text beyond the
  window ends with a line such as
  `[reverseme-mcp] lines 1-400 of 2311 shown. More: call again with offset=400.`;
  a paged JSON result carries `"_page": {"offset", "limit", "next_offset", "arrays": {...}}`
  (every top-level list of the document is cut to the same window). One response holds at
  most about 120 KB of text.
- **Timeouts and cancellation.** Every call has a deadline (`timeout_sec`, default
  `--timeout`). A client's `notifications/cancelled` stops the call: the child process is
  killed and no response is sent (over HTTP the open request gets a `-32800` error).

## Resources and prompts

Resources (`resources/list`, `resources/read`):

| URI | Content |
|---|---|
| `reverseme://docs/USAGE`, `LIVE`, `PLATFORMS`, `MCP` | the guides built into the binary (`reverseme docs`) |
| `reverseme://docs/COMMANDS` | the full command reference (`help --markdown`) |
| `reverseme://docs/<NAME>` | in a source checkout, the other `docs/*.md` beside the build (`SQL`, `TYPES`, `EMIT`, ...) |
| `reverseme://help/<id>` | `reverseme help <id>`: a verb, alias, topic or recipe (also a resource template) |
| `reverseme://schema/sql` | the SQL tables, columns and example queries |

Prompts (`prompts/list`, `prompts/get`):

- `investigate_function(module, function)`: explain, decompile, callers, strings, then a
  summary with a proposed name.
- `find_global_writers(module, global)`: explain, xrefs, the writers decompiled, fieldio
  through the global.
- `find_by_string(module, text)`: strings, xrefs to the literal, decompile the users.

## HTTP mode

```sh
reverseme mcp --http 127.0.0.1:8765
# [mcp] listening on http://127.0.0.1:8765/mcp
```

- One endpoint, `/mcp`. `POST` one JSON-RPC message; a request gets one `application/json`
  response, a notification `202 Accepted`. `GET` (server-sent event stream) is not offered
  (`405`); `DELETE` with `Mcp-Session-Id` ends a session. `initialize` returns an
  `Mcp-Session-Id` header; send it back on later requests (an unknown id gets `404`).
- **Loopback by default.** A non-loopback address (`--http 0.0.0.0:8765`) is refused unless
  a token is set (`REVERSEME_MCP_TOKEN` or `--token`); with a token, every request must
  carry `Authorization: Bearer <token>` (else `401`). There is no TLS: put a reverse proxy
  in front for anything beyond a trusted network.
- **Origin check.** A request with an `Origin` header is accepted only from a loopback
  origin (`http://localhost:*`, `http://127.0.0.1:*`) or one listed with `--allow-origin`
  (else `403`). On a loopback listener the `Host` header must also be a loopback name, which
  stops DNS-rebinding attacks from web pages.
- `MCP-Protocol-Version` is checked when present (`400` for an unsupported version).

## Notes

- **One process per call.** Each tool call runs `reverseme <verb> ...` as a child process
  of the server. The CLI keeps per-command state in globals and statics and some failure
  paths exit the process, so running verbs inside the server could leak state between calls
  or take the server down; a child per call gives isolation, hard timeouts and
  cancellation. The cost is process start plus loading the module's cached index, a few
  milliseconds to a second; the analysis index and decompile cache on disk make repeated
  calls fast.
- **stdout is the protocol.** Over stdio, only JSON-RPC messages go to stdout; the server's
  log (one line per call) goes to stderr, which clients usually save to their MCP log.
- **First calls are slower.** The first call on a binary builds its analysis index, and
  `sql` builds the database once; later calls reuse them.
- Nothing in a client's configuration is changed by `reverseme`; the snippets above are for
  you to add.
