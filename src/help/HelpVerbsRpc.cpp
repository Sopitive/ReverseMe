// HelpVerbsRpc.cpp -- help entry (category: winapp): rpc.
#include "help/HelpData.h"

namespace rmhelp {

void AddVerbsRpc(std::vector<VerbDoc>& v) {
    v.push_back({"rpc", "", "winapp",
        "recover RPC / ALPC / COM-RPC interfaces from MIDL tables: UUIDs, endpoints, procedures with decoded signatures, client call sites",
        "reverseme rpc <module|path> [<uuid|name>] [--idl] [--json|--csv] [--calls] [--strings] [--all] [--summary] [--win DIR]\n"
        "reverseme rpc <module|path> --names [--apply] [--with <dir|glob>]...\n"
        "reverseme rpc scan <dir|glob>... [-r] [--win DIR] [--match S] [--procs] [--strings] [--names [--apply]] [--json|--csv] [--limit N] [--jobs N]\n"
        "reverseme rpc topology <dir|glob>... [-r] [--win DIR] [--match S] [--iface <uuid|name>] [--service NAME] [--module DLL] [--proc LABEL] [--procs] [--json|--dot]\n"
        "reverseme db <module> --rpc        (tables rpc_interfaces, rpc_procs, rpc_params, rpc_calls)\n"
        "reverseme db --winapp DIR          (tables wa_rpc_nodes, wa_rpc_edges, view wa_rpc_topology; --only rpc)\n",
        "<module|path>   a module name (resolved like the other verbs: dllpaths.txt, REVERSEME_DLL_ROOTS), a file, or with --win a file of that\n"
        "                Windows installation's System32\n"
        "<uuid|name>     one interface: a UUID (any case, braces optional), a unique prefix, or a name from the proxy name table\n"
        "scan            inventory many binaries (a folder such as System32, or globs) and list which expose which interfaces\n"
        "topology        the same scan as one graph: services -> DLLs -> interfaces -> procedures, with the call sites and server routines\n",
        "--idl           print an IDL skeleton: uuid, version, structure/union definitions and one prototype per procedure\n"
        "                (parameter names are not in the binary: a1, a2, ...). `/* opnum N, server +0xRVA */` comments carry the addresses\n"
        "--json, --csv   machine output (the whole result / one row per procedure)\n"
        "--calls         the NDR client call sites: instruction, containing function, interface, opnum and how they were recovered\n"
        "--strings       endpoints (RpcServerUseProtseqEp*, RPC_ENDPOINT_TEMPLATE, literals of the registering function), ALPC port names\n"
        "                (\\RPC Control\\...), string bindings (ncalrpc:[...]) and protocol-sequence literals\n"
        "--all           also the handle description, stack size, parameter type offsets and NDR64 cross-check of every procedure\n"
        "--summary       with --json: interfaces without their procedure lists\n"
        "--win DIR       a Windows installation (volume root, Windows folder or System32, read-only): resolves a bare module name there;\n"
        "                with scan it joins each binary to the service that runs it (SYSTEM hive, as `inventory --services`)\n"
        "--names         print the generic names that would be written (server routines, MIDL tables, proxy vtables, client stubs)\n"
        "--apply         write those names into the annotation store as by=rpc, confidence med. A name that already exists (store,\n"
        "                project or export) always wins; re-running writes nothing new\n"
        "                Label names: a client wrapper (one NdrClientCall* whose interface and opnum were recovered) that references exactly one\n"
        "                identifier-like ASCII string (the name it passes to a trace helper: \"WLIDCAcquireTokensEx\"), or whose only caller-private\n"
        "                logging helper does, or that emits exactly one TraceLogging event, is named <Interface>_<Label> (by=label); its opnum inherits\n"
        "                the label in `rpc` output, IDL, JSON and SQL (rpc_procs.name, name_src = label); and with --with FILE/GLOB (or in `scan --names`)\n"
        "                the server routine of that opnum in the other module is proposed as <Label>_server, confidence low. A label that two\n"
        "                opnums share, a wrapper with two strings, a function with several calls: no name. Several wrappers of one opnum (an old and\n"
        "                an Ex API): the most common label names it, the others show as `also labelled`\n"
        "--with SPEC     rpc M --names: also scan these modules (a file, folder or glob) so server routines and clients across modules are joined\n"
        "--procs, --match S, --limit N, -r, --jobs N   scan/topology: list every procedure, filter by text, cap the rows, recurse, threads\n"
        "topology        one graph: nodes service | module | interface | proc, edges hosted-by (module -> service), serves (module -> interface),\n"
        "                calls (module -> proc, with the call-site RVA and the calling function's name) and implements (proc -> module, the server\n"
        "                routine). Text is a per-interface tree (who serves it, who calls it, each named procedure with its call sites and its\n"
        "                server routine) plus a hosting list; --json {nodes, edges}; --dot Graphviz. COM proxy interfaces are not in it\n"
        "--iface X, --service S, --module M, --proc P   topology: keep what matches (interface UUID/prefix/name, service, DLL, procedure name or\n"
        "                label, case-insensitive) and everything across its interfaces: the other side of every interface a matched module serves\n"
        "                or calls, and the services hosting them. --procs lists every procedure, not only the named or called ones\n",
        "What it reads: the 0x60-byte RPC_SERVER_INTERFACE / RPC_CLIENT_INTERFACE structures in the data sections (validated: the transfer syntax is NDR32\n"
        "or NDR64 and every pointer lies in the image), their MIDL_SERVER_INFO / MIDL_STUBLESS_PROXY_INFO / MIDL_STUB_DESC, the procedure and type\n"
        "format strings, the server routine table, ProxyFileInfo with CInterfaceProxyVtbl / CInterfaceStubVtbl (found by scan and through the arrays\n"
        "handed to NdrDllGetClassObject), and the calls to NdrClientCall2/3/4, NdrAsyncClientCall, Ndr64AsyncClientCall, RpcServerRegisterIf*,\n"
        "RpcServerUseProtseqEp*, RpcServerInterfaceGroupCreate*. Parameters are decoded from the NDR32 /Oicf format strings: basetypes, pointers,\n"
        "[string], [size_is]/[length_is]/[range], structures, unions, arrays, interface pointers, context handles, system handles, enums, pipes.\n"
        "The NDR64 twin of each procedure is compared (parameter count, direction, stack offsets). x64 and arm64 images only; 32-bit not supported.\n"
        "Anything it cannot decode is flagged (`/*undecoded FC_0x..*/`, `union U.. has arms that are not expanded`, `hard struct`), never guessed. See docs/RPC.md.\n",
        "A listing: UUID, version, kind (server | client | com), syntax, procedure count, how many decode fully, endpoint or proxy name. `rpc M <uuid>`\n"
        "prints one block per procedure: opnum, server routine address (so `func`, `names`, `callers` work on it), and `long Name([in] ..., [out] ...)`.\n"
        "Exit 0; 2 usage; 3 not found / unreadable; 4 names could not be written.\n",
        "reverseme rpc XblGameSave.dll\n"
        "    the interfaces of the module\n"
        "reverseme rpc ClipSVC.dll 64d1d045 --idl\n"
        "    an IDL skeleton of the interface starting 64d1d045\n"
        "reverseme rpc scan /mnt/win/Windows/System32 --win /mnt/win --match svc\n"
        "    which service DLLs expose which RPC interfaces, with the service that runs each\n"
        "reverseme rpc ngcsvc.dll --names --apply\n"
        "    name the server routines <Interface>_Proc<N> in the annotation store (by=rpc)\n"
        "reverseme rpc scan /mnt/win/Windows/System32/*.dll --names --apply\n"
        "    label names for every client wrapper in the set and for the server routines of the interfaces they call (by=label)\n"
        "reverseme rpc topology /mnt/win/Windows/System32/*.dll --win /mnt/win --iface cc105610\n"
        "    who serves interface cc105610, who calls which opnum from where, and the service behind each DLL\n"
        "reverseme rpc topology /mnt/win/Windows/System32/*.dll --win /mnt/win --service XblAuthManager --dot\n"
        "    the graph around one service, as Graphviz\n",
        "inventory com winmd names callers db",
        "all"});
}

} // namespace rmhelp
