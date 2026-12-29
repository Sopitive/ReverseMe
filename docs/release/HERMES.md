# Hermes bytecode bundles: strings, functions, modules, endpoints, disassembly, pseudo-JS

The Xbox app for Windows (Microsoft.GamingApp) is a React Native for Windows application. Its logic is not a
.NET or native binary you can decompile: it is one **Hermes bytecode** bundle (`Bundle/index.bundle`, about 19.5 MB,
magic `c6 1f bc 03 c1 03 19 1f`). `strings` on it glues URLs to their neighbours (the string table is one character
blob) and nothing else reads it. `hermes` is a from-scratch reader for that format, written from the public
file-format description of the open-source Hermes project (no Hermes source is vendored).

```
reverseme hermes <bundle | --win DIR> info                      header, counts, version, module table, debug-info state
reverseme hermes <bundle | --win DIR> strings [--match RE] [--kind identifier|string] [--refs]
reverseme hermes <bundle | --win DIR> funcs [--match RE] [--module ID] [--min-size N]
reverseme hermes <bundle | --win DIR> dis <fn id | name>        bytecode with resolved operands
reverseme hermes <bundle | --win DIR> decomp <fn id | name>     pseudo-JS, level 1 (BEST EFFORT)
reverseme hermes <bundle | --win DIR> xref <string-regex>       who loads a string: function, module, the statement around it
reverseme hermes <bundle | --win DIR> modules [<id>]           the Metro module graph
reverseme hermes <bundle | --win DIR> urls [--hosts]            endpoint inventory grouped by host
reverseme db --hermes <bundle>  /  reverseme sql --hermes <bundle> "<query>"      all of it as a SQLite database
```

Every list takes `--json` (top-level arrays) and `--limit N`. `--win DIR` takes the mounted Windows volume (or its
`WindowsApps` folder) and finds the newest `Microsoft.GamingApp_*/Bundle/index.bundle` by itself. The same text is
`reverseme help hermes`; MCP clients have the read-only `hermes` tool.

## Scope

An offline reader for **your own installation**: it parses a file, prints, and writes nothing (not next to the
bundle, not anywhere but the cache of `db --hermes`). It executes no JavaScript and makes no network request. It
contains no licence, entitlement or DRM logic and recovers no secrets: the point is to learn how the app signs in,
asks the Store for the catalogue and the library, and hands an install to the platform, so that an
interoperability client can do the same for the same account. The worked example below names functions, modules,
URLs and header names only; it contains no token, account or identifier of a person.

## Supported format

Hermes bytecode **version 96** (React Native 0.72/0.73 era; the version of the Xbox app's bundle). The reader
checks the magic and the version word and stops with `unsupported version N` for anything else; it also stops on
a truncated file or a segment layout that runs past the end. Parsed: the 128-byte header (counts, source hash,
options byte), small and large (overflowed) function headers, the exception-handler tables, the string kinds
(identifier or plain, run-length), identifier hashes, the small string table with its overflow table (UTF-8 or
UTF-16, exact boundaries), the array and object key/value literal buffers (tagged runs of null, true, false,
numbers, integers and short/long/byte string ids), the regexp and bigint tables, the CommonJS module table and the
function-source table (counted, not decoded) and the debug-info header, file names and file regions. Source
locations are not decoded: the Xbox bundle has its debug info stripped (`info` says so).

The opcode table (192 opcodes of version 96, with operand types and which operands are string / function / literal
ids) is `src/hermes/HbcOpsTable.inc`, generated from the public `BytecodeList.def` by `tests/hermes/gen_ops.py`.
It is validated by the bundle itself: all 2,577,945 instructions of the 68,943 functions decode with no unknown
opcode, no truncated operand and no jump that lands inside an instruction.

## Metro modules

React Native bundles are built by Metro: every JavaScript module is a *factory* function, and the global function
registers them with `__d(factory, moduleId, [dependencyIds])` calls. The CommonJS table of the file is empty
(`info` says so); `hermes` recognises the `__d` calls instead (the callee loaded from the global `__d`, the
closure, the id constant and the dependency array literal, all read from the bytecode) and gives you:

- `modules`: id, factory function, size, how many functions the module owns, dependencies in `dependencyMap` order,
  dependents, and a **hint**: the names the factory assigns to its `exports` (`exports.x =` or
  `Object.defineProperty(exports, "x", ...)`); barrel modules are named after what they pull in. Module names do not
  exist in a production bundle; the hint is how you tell `CollectionsService` from `HttpClient` at a glance.
- the **module of a function**: the nearest enclosing factory, found from the `CreateClosure` tree. `funcs`,
  `xref` and `urls` show it as `[module #1781]`.
- `require(dependencyMap[k])` calls, in `decomp`, are annotated `/*#1056*/` with the module id they load, and the
  slot that receives the module is named `m1056` (`d1056` for `importDefault`, `a1056` for `importAll`) in every
  nested function that uses it, with a legend at the top of the output.

## Pseudo-JS, level 1 (`decomp`) - what it is and what it is not

A best-effort rendering, labelled as such in every output. It is meant for reading request-building code, not for
running or recompiling it. What it does:

- registers become variables (`r5`) or are folded away: a value read exactly once, soon, with nothing in between
  that could change it, is inlined into its user; constants and parameters (`this`, `a1`, `exports`,
  `dependencyMap`) read as themselves everywhere; dead pure loads vanish;
- property reads and writes, calls (`obj.method(args)` when the receiver is the call's `this`, `f.call(this, ...)`
  otherwise, `new C(...)`), object and array literals (including `PutNewOwnById` sequences folded into
  `{ k: v }`), string concatenation as template literals, `typeof`/`in`/arithmetic/comparison operators;
- environment (closure) variables: `outer.v3`, or a **name** when the slot holds a parameter, an imported module, a
  numeric or short string constant, or a named closure written exactly once in the enclosing function
  (`require`, `m1056`, `processHeaders#21335`);
- control flow: forward conditional jumps over a closed region become `if` / `if-else`, back edges become
  `do { } while` / `while (true) { }` with `break`/`continue`, everything else stays a labelled `goto`;
- async functions (generators): `StartGenerator`, `ResumeGenerator` (`<resumed value>`, `<resume-is-return>`) and
  `SaveGenerator` (shown as an *await / yield* comment with the resume label) are kept visible; the state machine is
  not turned back into `await`.

Limits, honestly: exception handlers are comments (`// try {`, `// catch handler`), not `try`/`catch`; `for-in`,
iterator protocols and getters/setters appear as opaque pseudo-calls (`IteratorBegin(r7)`); the interleaving of
effects may differ from the original where a read is moved across a call (property reads feeding a call are
treated as movable); register reuse can make a variable carry two unrelated values; builtin calls are numbered
(`builtin#3`); `eval`, `with` and `arguments` are only roughly handled; a function that does not reach a fixpoint
of the constant analysis falls back to a more verbose but always sound output. It is deterministic and has been
run over every function of the real bundle (68,943 functions, no crashes, under 30 s in total).

The calling convention it relies on (found by measurement on the real bundle, 2,000+ call sites): a generic
`Call` / `Construct` with N arguments reads them from registers `frameSize - 7 - i` for argument `i`, argument 0
being `this`; `Call1` .. `Call4` carry `this` and the arguments in their operands.

## SQL

`reverseme db --hermes <bundle>` (or `--win DIR`) builds a separate SQLite file in the cache directory (about 0.6 s
for the Xbox bundle, 41 MB); `reverseme sql --hermes <bundle> "<query>"` builds it on first use and queries it.
The per-module databases and their schema version are untouched. `reverseme help hermes-tables` lists them:

| table | one row per |
|---|---|
| `hermes_strings(id, kind, utf16, length, offset, hash, text)` | string-table entry |
| `hermes_funcs(id, name, offset, size, params, frame, env_size, flags, module_id, parent)` | function |
| `hermes_xrefs(string_id, func_id)` | function that loads a string |
| `hermes_modules(id, func_id, size, functions, hint, deps, deps_complete)` | Metro module |
| `hermes_deps(module_id, slot, dep_id)` | `dependencyMap` entry |
| `hermes_urls(string_id, kind, host, text)` | URL / bare host / path template |

```
reverseme sql --hermes index.bundle "SELECT f.id, f.name, f.module_id FROM hermes_xrefs x JOIN hermes_strings s ON s.id = x.string_id JOIN hermes_funcs f ON f.id = x.func_id WHERE s.text LIKE '%collections/query%'"
reverseme sql --hermes index.bundle "SELECT module_id FROM hermes_deps WHERE dep_id = 770"      -- every module that reads the endpoint config
```

## MCP

The `hermes` tool (read-only) takes `action` (info, strings, funcs, dis, decomp, xref, modules, urls), `path` or
`win`, and the filters above (`match`, `kind`, `function`, `module`, `min_size`, `refs`, `hosts`, `no_context`);
lists are paged with `limit`/`offset` like the other tools.

## Worked example: how the Xbox app signs in, reads the library and installs

All numbers are from `Microsoft.GamingApp_2606.1001.29.0` (Hermes v96): 68,943 functions, 102,635 strings
(53,958 identifiers), 2,577,945 instructions, 7,742 Metro modules, no debug info. `info` takes 0.2 s (parse 0.03 s,
whole-bundle index 0.1 s), `urls` 0.2 s, `db --hermes` 0.6 s, `decomp` of every function 15 to 30 s in total.
Function and module numbers are specific to this build; the method is what carries over.

**1. Where do the requests go?** `hermes <bundle> urls --hosts` lists 175 hosts (1,214 URL, host and path strings),
among them `sisu.xboxlive.com`, `thirdpartytokens.xboxlive.com`, `gssv-auth-prod.xboxlive.com`,
`catalog.gamepass.com`, `catalog.exp.xboxservices.com`, `titlehub.xboxlive.com`, `peoplehub.xboxlive.com`,
`collections.mp.microsoft.com`, `displaycatalog.md.mp.microsoft.com`, `purchase.mp.microsoft.com`,
`silver.xboxservices.com`, `xai.xboxservices.com`, `accounts.xboxlive.com`, `userpresence.xboxlive.com`. Each carries
the functions and modules that load it. Most services are one class per module (`XblPeopleService`,
`CollectionsService`, `TileService`); module **#770** (factory `fn10221`) is a pure configuration table, one
`exports.somethingUrl = "https://..."` per endpoint, imported by 166 modules: `collectionsServiceUrl`,
`catalogServiceUrl`, `catalogRp`, `streamingTokenUrl = https://gssv-auth-prod.xboxlive.com`,
`purchaseTokenUrl = https://silver.xboxservices.com`, `authUrlOverride`, and the install deep links.

**2. Sign-in and tokens.** `hermes <bundle> modules --match 'Auth|Token'` lists the authenticator classes
(`MSAAuthenticator`, `TokenAuthenticator`, `XTokenAuthenticator`, `FDAuthenticator`, `XApproveAuthenticator`) and
`xref 'XBL3\.0|Authorization|sisu'` the header code:

- The token is **not made in JavaScript**. Module #1940 (`fn21336`) exports `authManager =
  LoadNativeModule("AuthModule")`; the sign-in itself (Microsoft account, Xbox Live, Store account) happens in the
  native module, which wraps the platform's Xbox auth manager. JavaScript only asks it for a token:
  `authManager.getTokenAndSignatureSilently({ url, method, forceRefresh })`, answered with `{ token, signature }`.
  The **url** selects the relying party: `fn52025` (`getXToken`, module #5555) passes the config's `purchaseTokenUrl`,
  `fn55125` (`getStreamingXtoken`, #5851) passes `streamingTokenUrl`, `fn58558` (#6335) passes `https://xboxlive.com`.
- `fn21334` (`getTokenAndSignature`, module #1939) wraps that call with an offline check and a 10 s timeout, and
  `fn21405` (the `authenticate` method of `XTokenAuthenticator`, module #1944) turns the answer into two request
  headers, `Authorization: <token>` and `Signature: <signature>`; the third-party http client of module #1056 does the
  rest (`HttpClientBuilder.authenticator(...)`, `requestInterceptor(...)`, `RequestFactory.withBaseUrl(...)`).
- The `XBL3.0 x=<userhash>;<token>` form is built by `constructAuthTokenFromXTokenModel` (`fn23237` in module #2182,
  a copy as `fn44260` in #4782) from `{ DisplayClaims.xui[0].uhs, Token }`. The Microsoft-account authenticator
  (module #1512) formats `msaauth1.0 bearer=t=<ticket>`; Store calls use a `StoreAccountAuthenticator` that sends the
  token in an `X-Store-Authorization` header (`fn42973`, module #4649).
- Header names that appear on Xbox Live calls: `x-xbl-contract-version` (1 on titlehub, 3 in the generic
  `buildRequestOptions`, `fn45942`), `x-xbl-client-type: UWA`, `x-xbl-client-name: GamingApp`, `xa-Origin*`.
- `sisu.xboxlive.com` is **account linking**, not the primary sign-in: module #1659 (`XblAccountLinkingClient`,
  `createOAuthSession` = `fn19135`) does `POST https://sisu.xboxlive.com/connect/<provider>` with `Accept: application/json`,
  `x-xbl-contract-version: 1` and a JSON body `{ ReturnUri, TwoWay }`, and reads `RedirectTo` / `SessionId` from the
  answer; `thirdpartytokens.xboxlive.com/users/me/networks/<id>/link` (DELETE, `fn19126`) unlinks.

**3. The library (ownership).** `xref 'collections/query|entitlement'`, then `decomp` the hit. `CollectionsService`
(module #1781; hint `CollectionsServiceInterface,CollectionsService`) is built in `fn19965`: an http client with the
`TokenAuthenticator`, `AcceptLanguageInterceptor` and `CorrelationVectorInterceptor`, base URL
`https://collections.mp.microsoft.com`, 3 retries. `getGameEntitlements` (wrapper `fn19967`, body `fn19969`) is, as the
pseudo-JS reads:

```
r20 = { beneficiaries: null, market: null, includeDuplicates: true, checkSatisfyingEntitlements: true, expandSatisfyingItems: true,
        showSatisfiedBy: true, maxPageSize: 1000, validityType: "ValidAndFuture" };
r20.beneficiaries = [];  r20.market = <market of the signed-in user>;  r20.entitlementFilters = ["*:Game"];
r20.continuationToken = <"" first, then the token of the previous page>;
r2 = httpClient.execute(requestFactory.post("v7.0/collections/query", JSON.stringify(r20), { headers: { Content-Type: "application/json" } }));
... loop while the page had 1000 items and a continuationToken ...
```

`getSubscriptionEntitlements` (`fn19971`/`fn19973`) is the sibling. The caller is the title saga
`handleGetUserEntitlements` (`fn19926`, module #1777): `call(collectionsService.getGameEntitlements)`, a count log
line, a mapping step (`fn19927`) and a join with the product-to-title map. The product metadata comes from
`DisplayCatalogMetadataService` (module #1780, base URL `https://displaycatalog.md.mp.microsoft.com/`, same
authenticator): `getProducts` (`fn19962`) is `GET v7.0/products?bigIds=<up to 1000 ids, comma separated>[&actionFilter=...]`.

**4. Install and download.** There is no package URL, licence or installer logic in the bundle. `xref
'^LoadNativeModule$'` lists the 32 native modules the JavaScript is a front end for, among them `AuthModule`,
`StoreAccount`, `GameCatalogModule`, `AppInstall`, `PackageInstall`, `GamingRepairModule`, `TitleMonitor`,
`WindowsLauncher`, `FullTrust`. An install is `GameCatalogModule.startItemInstallAsync(identifier, options)`: the
facade is module #2720 (76 functions: `startItemInstallAsync` = `fn27086`, `pauseItemInstallAsync`,
`cancelItemInstallAsync`, `prioritizeItemInstallAsync`, `moveItemInstallationAsync`, `repairItemInstallationAsync`,
`launchItemAsync`, `getItemInstallLocationOptions`, `getPackageFeatureSelectionAsync`, ...) and the saga that calls it is
`startItemInstall` (`fn53425`, module #5684), which can run a network speed test first (feature-gated sampling).
`msixvc` occurs only as the flags `isMSIXVC` / `allMsixvcGames`; `GetPackageUrls` and `storeedgefd` do not occur
at all. The download and install requests are made by the **native** side (the native module and the Gaming
Services behind it), so that is where an interoperability client has to be studied next (`inventory`, `winmd` and
`rpc` of the Windows app-stack tools point at it); the JavaScript tells you what arguments it is handed.

### What a better tool would automate

The hunt took about 40 commands; these steps were manual, in order of cost:

1. **Naming modules.** A production bundle has no module names; the export-name hint recovers most (7,453 of 7,742
   modules have one) but a person still reads three or four hints to find "the collections client". A fuzzy
   `modules --about "collections entitlements"` over strings + hints + dependents would shortcut this.
2. **Following environment slots across closures.** `outer.v6(...)` is a named function of an enclosing scope; the
   decompiler names slots written once by a parameter, import, constant or closure, but not values that arrive any
   other way (results of calls, conditional writes).
3. **Async state machines.** Every `async` function is a `StartGenerator`/`ResumeGenerator` loop; reading it means
   mentally replacing "resume at L218" with `await`. An `await` rendering is the biggest readability win left.
4. **Native boundaries.** Listing the native modules (`LoadNativeModule`) and their JavaScript facades needed an `xref`
   plus a grep; a `natives` view (module name, facade module, methods called, callers) would be one command.
5. **Request shape from call sites.** The pieces of a request (base URL in a constructor, path in a method, headers in
   an interceptor, token in an authenticator) live in different functions of one module; a per-module "requests"
   summary would join them. The SQL tables make that a query rather than a command.
6. **Traffic joins.** Matching these templates against captured traffic of your own account (HAR, mitmproxy flows)
   is not done yet; `hermes_urls` is the table to join on.

## Format notes (for the next person)

- File layout after the 128-byte header, each part padded to 4 bytes, in this order: function headers (16 bytes each),
  string kinds, identifier hashes, small string table, overflow string table, string storage, array buffer, object key
  buffer, object value buffer, bigint table and storage, regexp table and storage, CommonJS table, function-source
  table, then function bodies and their info (large headers, exception tables, debug offsets), debug info, and a
  20-byte SHA-1 footer. A small header whose `overflowed` flag is set stores the offset of its 31-byte large header
  split over `infoOffset:offset`.
- Small string entries are `isUTF16:1 | offset:23 | length:8`; length 255 means "look in the overflow table". String
  kinds are runs: bit 31 set = identifier, the low bits the run length.
- A `SwitchImm` jump table sits after the function's opcodes, 4-byte aligned in the *file*; entries are relative to the
  instruction.
- The regexp table points at compiled regexp code, not source text; the pattern and flags are the two string operands of
  `CreateRegExp`.
