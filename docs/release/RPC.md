# RPC, ALPC and COM-RPC interfaces recovered from MIDL tables

Windows services talk to each other through RPC over ALPC ports (`ncalrpc`) or named pipes. The contract is
compiled by MIDL into tables inside the DLL: an `RPC_SERVER_INTERFACE` (UUID, version, transfer syntax), a
`MIDL_SERVER_INFO` with a dispatch table and a *procedure format string* that encodes every parameter of
every procedure. `reverseme rpc` reads those tables from a PE file and prints the interface the way the IDL
author wrote it, minus the names (the binary holds none): `long Proc2([in, context_handle] void* a1, ...)`.
It also finds the other side, the `NdrClientCall*` call sites, so a client stub in one DLL joins the server
routine in another by UUID and opnum.

```
reverseme rpc <module|path>                       interfaces: UUID, version, kind, syntax, procedures, endpoint / proxy name
reverseme rpc <module> <uuid|name> [--idl]        one interface: every procedure with opnum, server routine address, signature
reverseme rpc <module> --calls | --strings        client call sites / endpoints and ALPC port names
reverseme rpc <module> --names [--apply]          generic names for the server routines and MIDL tables (by=rpc, an existing name wins)
reverseme rpc <module> --names --with <glob>      + the label names of client wrappers and of the server routines in the other modules
reverseme rpc scan <dir|glob>... --win DIR        every binary of a folder, joined to the service that runs it
reverseme rpc scan <dir|glob>... --names [--apply]   label names for a whole scan set
reverseme rpc topology <dir|glob>... --win DIR    one graph: services -> DLLs -> interfaces -> procedures (--iface/--service/--module/--proc, --json, --dot)
reverseme db <module> --rpc                       tables rpc_interfaces, rpc_procs, rpc_params, rpc_calls
reverseme db --winapp DIR                         + wa_rpc_nodes, wa_rpc_edges and the view wa_rpc_topology (schema 12)
```

`--json` and `--csv` work on all of them; MCP clients have the read-only `rpc` tool. The same text is
`reverseme help rpc`.

## Scope

An interoperability reader for **your own installation**. It reads PE files (and, with `--win`, the offline
registry hives of a mounted volume, read-only, exactly as `inventory --services` and `com` do). It recovers
interface *shape*: no licence, entitlement or device-key logic, no decryption. It does not call anything.

## What is decoded

* **Server side**: `RPC_SERVER_INTERFACE` (validated: NDR32/NDR64 transfer syntax, every pointer inside the image),
  `MIDL_SERVER_INFO`, dispatch table, server routine table, `MIDL_STUB_DESC`, procedure and type format strings.
* **Parameters** (NDR32 `/Oicf`): base types, pointers (ref/unique/full), `[string]`, `[size_is]`/`[length_is]`/`[range]`,
  structures (simple, conformant, complex), unions, fixed and conformant arrays, interface pointers, context
  handles, system handles, enums, pipes. The NDR64 twin of each procedure is compared (count, direction, stack offsets).
* **COM-RPC proxies/stubs**: `ProxyFileInfo` with `CInterfaceProxyVtbl` / `CInterfaceStubVtbl`, found by scan and through
  the arrays passed to `NdrDllGetClassObject`; interface names from the proxy name table, or (`--win`) the registry.
* **Client side**: calls to `NdrClientCall2/3/4`, `NdrAsyncClientCall`, `Ndr64AsyncClientCall`; the interface is recovered
  from the stub-info argument, and the opnum from the format-string offset.
* **Endpoints**: `RpcServerUseProtseqEp*`, `RPC_ENDPOINT_TEMPLATE`, `\RPC Control\...` literals, string bindings.

Anything it cannot decode is flagged (`/*undecoded FC_0x..*/`, `hard struct`, `union has arms not expanded`), never guessed.
x64 and arm64 images only; 32-bit images are refused (exit 3).

## Names

`--names` proposes `<Interface>_Proc<N>` for server routines, `<Interface>_RpcServerInterface`, the MIDL tables, proxy
vtables and client stubs (`_ClientProc<N>`); `<Interface>` is the proxy/registry name when there is one, otherwise
`Rpc_<uuid8>_v<major>`. `--apply` writes them as `by=rpc`, confidence `med`, and never overwrites a name from the store,
the project or the export table. Re-running writes nothing new.

## Labels: naming procedures from their client wrappers

A client DLL that was built with tracing names the API it is in: the stub that calls `NdrClientCall3` for opnum 17 also loads the
string `"WLIDCAcquireTokensEx"` for its failure log. The label pass uses that: a function with **exactly one** recovered NDR client call
(interface and opnum known) that references **exactly one** identifier-like ASCII string (`[A-Za-z_][A-Za-z0-9_]*`, optionally `Scope::Member`,
at least 6 characters, a lower-case word in it and an upper-case letter or `_`: `FALSE`, `kernel32` and `zWrLh` are not labels, format strings and
file names are not identifiers) gets the label. Two fallbacks, both lower confidence: the string is in a small logging helper (at most 512 bytes)
that **only** that wrapper calls (`label_src` = `callee-string`), or the wrapper emits exactly one TraceLogging event (`etw`; the event name).
A label used for two different opnums is thrown away (a generic `ClientRpcRecoverableError` event names nothing), and so is a label of a function
with two strings or several calls.

What a label names, all proposals (`--names`) until `--apply`, written as `by=label` and never over a real name:

* the wrapper function: `<Interface>_<Label>` (confidence `med`; `low` for the fallbacks);
* the **procedure**: `rpc` output, `--idl`, `--json` (`name`, `name_src: "label"`) and SQL (`rpc_procs.name`, `name_src`; `rpc_calls.label`, `label_src`) call
  opnum 17 `WLIDCAcquireTokensEx` instead of `Rpc_cc105610_v1_ClientProc17`. When several wrappers share an opnum (an old and an `Ex` API over
  one procedure) the label of the most wrappers wins and the rest are listed (`also labelled`, `aliases`);
* the **server routine** of that opnum, when a module that serves the interface is in the same set (`--with GLOB`, `rpc scan ... --names`, or the topology):
  `<Label>_server`, confidence `low` (a name for what the client calls, not a claim about the server's own code).

```
reverseme rpc XblAuthManager.dll cc105610 --with wlidsvc.dll --names           dry run: 9 wrappers + 9 server routines in wlidsvc.dll
reverseme rpc scan 'System32/*.dll' --names --apply                              the whole set, written to the annotation store
reverseme names wlidsvc.dll list --by label                                      what was written
```

A later `rpc --names --apply` run replaces only the generic `Rpc_..._ClientProc<N>` name an earlier run wrote with the label (the same record, by=label);
any other existing name wins, and applying twice writes nothing new.

**On a real install.** XblAuthManager.dll has 48 API-name strings in `.rdata`, but they belong to the WinRT/COM layer
(`GetAccessTokenAndPKSignature`, ...): each is referenced by a failure-logging lambda that nothing calls directly, not by an RPC stub.
The 9 real RPC client stubs of cc105610 are the statically linked WLID client (`wlidclient.cpp`) and carry the WLIDC* names
(`WLIDCCreateContextEx` opnum 12, `WLIDCDeleteContextEx` 15, `WLIDCAcquireTokensEx` 17, `WLIDCGetIdentityProperty` 25, ...); XblAuthManager.dll alone
therefore names 9 of the 88 procedures (6 of them through the single-caller logging helper). Over all of System32 (the same client library is
linked into 14 modules) **78 of the 88** procedures of cc105610 carry a name, and the label join proposes 81 names in wlidsvc.dll (server routines). Across the System32
DLLs 584 wrappers are labelled (459 own string, 109 helper string, 16 TraceLogging event).

## Topology: one graph over a scan set

`rpc topology <dir|glob>... [--win DIR]` joins what `rpc scan` lists into a graph, so "who handles opnum 17 of cc105610" and "who calls it from where"
are one query. Nodes: `service`, `module` (DLL), `interface` (UUID, version, name, endpoints), `proc` (opnum, name; `label` when it is a label name).
Edges: `hosted-by` (module to service, from the offline registry as in `inventory --services`), `serves` (module to interface), `calls` (module to proc, or to the
interface when the opnum was not recovered; with the call-site RVA and the calling function's name), `implements` (proc to module; the server routine and its name).
COM proxy/stub interfaces are not part of it.

```
reverseme rpc topology 'System32/*.dll' --win /mnt/win --iface cc105610       text tree for one interface
reverseme rpc topology ... --service XblAuthManager                             the modules the service hosts and their counterparts
reverseme rpc topology ... --module TokenBroker.dll                             what it serves and calls, and who is on the other side
reverseme rpc topology ... --proc WLIDCAcquireTokensEx --json                   one procedure with every call site
reverseme rpc topology ... --dot | dot -Tsvg > rpc.svg                         Graphviz
```

The text form is a per-interface tree (served by / called by with the hosting service in brackets, then each named or called procedure with `called from
module+site in function` and `served by module+routine`) followed by a `hosting` list. A filter keeps the matched nodes and everything across their interfaces
(the other side of each interface a matched module serves or calls) and the services hosting them. `--json` is `{nodes, edges}`; MCP: the `rpc` tool with
`action=topology` (`path`, `win`, `interface`, `service`, `module`, `proc`).

SQL: `reverseme db --winapp DIR` (or `--only rpc`, about 7 s for System32) adds `wa_rpc_nodes`, `wa_rpc_edges` and the view `wa_rpc_topology`
(schema version 12; the module databases only gain `rpc_procs.name_src` and `rpc_calls.label` / `label_src`):

```
-- who handles opnum 17 of cc105610, and which routine
SELECT dst, func, func_name FROM wa_rpc_topology WHERE kind = 'implements' AND uuid LIKE 'cc105610%' AND opnum = 17;
-- every call site of it
SELECT src, func_name, site FROM wa_rpc_topology WHERE kind = 'calls' AND uuid LIKE 'cc105610%' AND opnum = 17;
```

The sign-in chain, as the graph shows it on one Windows 11 install: XboxIdp -> XblAuthManager.dll (service XblAuthManager) calls cc105610 (9 procedures), served by
wlidsvc.dll (service wlidsvc) and called by 13 other modules; TokenBroker.dll (service TokenBroker) calls the 7-procedure c0d930f0 (served by lsasrv.dll, also
called by IDStore, CertPolEng, sspicli, usermgr, dsreg, wlidprov, wlidsvc, ClipRenew) and the 1-procedure 51a227ae (KeyIso, also tokenbinding.dll); ClipSVC.dll serves
64d1d045, called by Clipc.dll. System32 as a whole: 138 services, 585 modules, 495 interfaces, 7220 procedures, 8049 call sites, 6751 server routines.

## Results on a real install (read-only)

One Windows 11 installation, scanned from a mounted volume. Counts are generic; no per-user data is involved.

| Module | Interfaces | Procedures | Decoded | Notes |
|---|---|---|---|---|
| ClipSVC.dll | 1 server | 4 | 4 | context handles; client twin in Clipc.dll, same 4 |
| TokenBroker.dll | 2 client | 8 | 8 | a 7-procedure interface shared with lsasrv (server) and 8 other clients |
| XblAuthManager.dll | 2 client | 88 | 88 | the 88-procedure interface is served by wlidsvc.dll |
| XblGameSave.dll | 1 server | 1 | 1 | client twin in the game-save task |
| XboxNetApiSvc.dll | 1 client | 4 | 4 | served by iphlpsvc.dll |
| cloudAP.dll | 4 client | 3 | 3 | the 3-procedure interface is served by LsaIso.exe; 3 interfaces have no procedures reached |
| ngcsvc.dll | 10 (8 server, 2 client) | 107 | 107 | 30 client call sites |
| AppXDeploymentServer.dll | 3 (2 server, 1 client) | 85 | 85 | the 80-procedure server interface matches the client in AppXDeploymentClient.dll |
| gamingservices.dll (Gaming Services package) | 2 server | 6 | 6 | |
| gameplatformservices.dll | 0 | 0 | 0 | no MIDL tables: it hosts no RPC interface (reported, not invented) |
| gamingservicesproxy.dll (COM proxy) | 241 com | 1207 | 1200 | 7 parameters flagged undecoded |
| **System32 scan** | 16450 (15288 com, 716 client, 446 server) | 93439 | 92941 | 4510 files, 2342 analysed, 936 with interfaces, 0 failed, 8480 client call sites, 147 modules joined to a service; about 6 s |

**Cross-checks.** Where the same UUID has a server and a client table in different modules, the procedure counts
agree in 603 of 647 pairs; the 44 others are clients that were compiled against a subset of a larger interface
(e.g. a 133-procedure server and 36-procedure client libraries) (a client table lists what that client was built against). Every decoded interface was also cross-checked against its NDR64 twin. Server interfaces and COM proxies almost never share a UUID (DCOM versus RPC); the only two overlaps (`rpcss` server
versus a `combase` proxy, 5 versus 2 procedures) are not the same table and are not counted as agreement.

## Limits

* Names of procedures and parameters are not in the binary; the tool never invents them (`Proc<N>`, `a1`, `a2`). The one exception is a label (above):
  a string the client wrapper itself carries, applied only when it is unambiguous, and shown as `name_src: label`.
* A label names the procedure as the *client* calls it; the server routine proposal is `low` confidence. An API that wraps another one (two wrappers, one opnum)
  has several labels; the most common wins. Labels in a stub that has no string of its own (or two) are not guessed.
* Format strings: `/Oicf` and the NDR64 twin; anything else is flagged.
* Interfaces with no static table (built at runtime) are not found; their call sites still are.
* A client table only lists the procedures that client uses; the server is the authority for the procedure count.
* The service join needs the offline SYSTEM hive (`--win`); `ServiceDll` indirections through `svchost` use the same
  rules as `inventory --services`.
