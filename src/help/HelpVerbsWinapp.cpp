// HelpVerbsWinapp.cpp -- help entries (category: winapp): inventory, reg, winmd, com.
#include "help/HelpData.h"

namespace rmhelp {

static void AddInventory(std::vector<VerbDoc>& v) {
    v.push_back({"inventory", "inv", "winapp",
        "batch list of PE files (version, arch, exports, imports, tags) and which Windows service runs each",
        "reverseme inventory <dir|glob>... [-r] [--match S]... [--tag T] [--kind K] [--sort KEY] [--imports] [--json | --csv]\n"
        "reverseme inventory <dir|glob>... --services (--win DIR | --hive SYSTEM [--software SOFTWARE])\n"
        "reverseme inventory services [<name|glob>...] (--win DIR | --hive SYSTEM) [--by FILE] [--start S] [--type T] [--json]\n",
        "<dir|glob>   a directory (its files; -r for every level), a file, or a pattern with * and ? in any\n"
        "             path component; matching is case-insensitive, so a case-sensitive mount of NTFS works\n"
        "services     subcommand: query the service table of an offline SYSTEM hive instead of listing files\n"
        "<name|glob>  (services) service names, exact or with * ?; none = every service\n",
        "-r, --recursive     descend into subdirectories\n"
        "--match S           keep files whose name, description, product, company, original name, path or\n"
        "                    service name contains S (case-insensitive; repeatable, all must hit)\n"
        "--tag T             keep files with capability tag T: rpc rpc-server com com-server winrt winrt-server\n"
        "                    crypto net auth service tpm etw kernel alpc pipe package xbox dotnet\n"
        "--kind K            dll | exe | driver | winmd | dotnet\n"
        "--services          add the SERVICES column: the services whose image or ServiceDll is that file\n"
        "--win DIR           a Windows installation (volume root, Windows dir or System32): implies --services\n"
        "--hive FILE         SYSTEM hive file for the service map;  --software FILE the SOFTWARE hive (svchost groups)\n"
        "--imports           list each file's import DLLs and the imports of interest\n"
        "--sort KEY          name (default) | size | version | exports | imports\n"
        "--ext LIST          extensions to read (default dll,exe,sys,ocx,cpl,drv,winmd,efi,scr,ax,mui); --all = any\n"
        "--paths, --limit N, --jobs N, --quiet, --json, --csv\n"
        "--by FILE           (services) the services implemented by FILE (ServiceDll or image)\n"
        "--start S, --type T (services) filter: auto|manual|disabled|boot|system; share|own|driver|user\n"
        "--table             (services) one line per service even for 5 or fewer hits\n"
        "--drivers           (services) only kernel / file-system drivers\n",
        "Reads only each file's PE headers, export and import directories, the VERSIONINFO resource and\n"
        "the debug, security and CLR directory entries, through a small block cache, so System32 (4,500\n"
        "files) lists in about a second. Columns: version (FileVersion), machine, kind (dll, exe, driver,\n"
        "winmd, dotnet-*), subsystem, export and import-DLL counts, SIGNED (`embedded` Authenticode only:\n"
        "files signed through a security catalog show `none`), capability TAGS inferred from imports and\n"
        "exports, and the description. The service map comes from the SYSTEM hive's CurrentControlSet:\n"
        "ImagePath, the svchost group (`-k netsvcs`), Parameters\\ServiceDll, start type, account, triggers\n"
        "and required privileges; the SOFTWARE hive adds the other members of the svchost group. The\n"
        "answer to `which DLL implements XblAuthManager` is one `inventory services XblAuthManager`.\n"
        "Offline only: nothing is written to the Windows volume. Limits: string resources (`@dll,-100`)\n"
        "in service names are shown raw; a hive with unflushed .LOG changes is read as last flushed.\n"
        "See docs/WINAPP.md.\n",
        "text table; `// N file(s) listed ...` footer; --json: {scanned,not_pe,failed,count,files:[...]} with\n"
        "every field, tags and (with --services) the services per file; --csv: one header row.\n",
        "reverseme inventory /mnt/win/Windows/System32 --tag rpc-server --kind dll --win /mnt/win/Windows\n"
        "    RPC-serving DLLs of System32 and the services that host them\n"
        "reverseme inventory services XblAuthManager ClipSVC wlidsvc --win /mnt/win/Windows\n"
        "    implementation, svchost group, account, dependencies and privileges of each\n"
        "reverseme inventory services --by TokenBroker.dll --hive SYSTEM.hive\n"
        "reverseme inventory '/mnt/win/Program Files/WindowsApps/Microsoft.GamingServices_*' -r --json\n",
        "reg winmd com appx db classes exports",
        "all"});
}

static void AddReg(std::vector<VerbDoc>& v) {
    v.push_back({"reg", "", "winapp",
        "query an offline Windows registry hive (regf): list keys and values, get, search, decode security descriptors",
        "reverseme reg <hive-file | SYSTEM|SOFTWARE|SAM|SECURITY|DEFAULT... --win DIR> info\n"
        "reverseme reg <hive> ls [<key>] | tree [<key>] [--depth N] | get <key> [<value>]\n"
        "reverseme reg <hive> find <text> [--under <key>] [--keys | --values | --data] [--limit N]\n"
        "reverseme reg <hive> sd <key> <value> [--com | --service]\n",
        "<hive>     a hive file, or a hive name resolved under <DIR>\\Windows\\System32\\config with --win DIR\n"
        "<key>      a path below the hive root, backslash separated, case-insensitive (no HKLM\\SOFTWARE prefix)\n"
        "info       size, last-written time, the primary/secondary sequence numbers (dirty = unflushed .LOG data)\n"
        "ls         the key's subkeys (with counts and times) and values;  tree: subkey names only\n"
        "get        one value, or all values of the key without <value>;  `(Default)` names the default value\n"
        "find       keys, value names and string data containing <text>\n"
        "sd         decode a SECURITY_DESCRIPTOR value (DCOM LaunchPermission, service Security, ...)\n",
        "--win DIR     a Windows installation, to resolve hive names\n"
        "--json        machine output\n"
        "--raw         binary values as a full hex dump\n"
        "--depth N     (tree) levels, default 2;  --limit N  rows (tree, find), default 200\n"
        "--under KEY   (find) search below this key;  --keys --values --data  restrict what is searched\n"
        "--com, --service  (sd) spell the access mask as COM or service rights\n",
        "A small read-only regf reader (no external dependencies): keys, values (all REG_* types, big data\n"
        "blocks), key last-write times. Transaction logs (.LOG1/.LOG2) are not replayed; `info` and a warning\n"
        "tell you when a hive has unflushed changes. Nothing is ever written. The ControlSet to use is in\n"
        "SYSTEM\\Select. See docs/WINAPP.md.\n",
        "ls: `[key]` lines (subkey count, last write) then `[value]` lines (type, data); get: `name = [TYPE] data`.\n",
        "reverseme reg SYSTEM --win /mnt/win/Windows get 'ControlSet001\\Services\\ClipSVC\\Parameters'\n"
        "reverseme reg SOFTWARE --win /mnt/win/Windows find XblAuth --under Classes\\CLSID --keys --data\n"
        "reverseme reg SOFTWARE --win /mnt/win/Windows sd 'Classes\\AppID\\{2A947841-0594-48CF-9C53-A08C95C22B55}' LaunchPermission --com\n",
        "inventory com winmd",
        "all"});
}

static void AddWinmd(std::vector<VerbDoc>& v) {
    v.push_back({"winmd", "", "winapp",
        "read a .winmd (WinRT) or .NET assembly: namespaces, runtime classes, interfaces with IIDs, signatures, vtable slots, hosting DLL",
        "reverseme winmd <file.winmd|assembly.dll|dir|glob>... [--ns N] [--type T] [--find TEXT] [--kind K] [--members] [--iids] [--summary] [--limit N] [--json]\n"
        "reverseme winmd <...> --type <Namespace.Class> --win DIR [--link]      (hosting DLL of a runtime class)\n"
        "reverseme winmd <...> --activation --ns <Namespace> --win DIR           (every class of a namespace and its DLL)\n",
        "<file|dir>   a metadata file, a directory (every .winmd inside; the C:\\Windows\\System32\\WinMetadata folder) or a glob\n"
        "--ns N       types of namespace N (and below; `N*` = prefix)\n"
        "--type T     one type, by full name or short name: the full detail view\n"
        "--find TEXT  types, methods, properties, events or fields whose name contains TEXT\n"
        "--kind K     class | interface | enum | struct | delegate | contract | attribute\n",
        "--members       (with --type) also list the members of each implemented interface\n"
        "--iids          add the IID (GuidAttribute) to type listings\n"
        "--activation    for every class: where it is registered (registry or package) and the DLL\n"
        "--win DIR       a Windows installation: reads HKLM\\SOFTWARE\\Microsoft\\WindowsRuntime\\ActivatableClassId, ...\\Server,\n"
        "                Classes\\ActivatableClasses and the <ActivatableClass> entries of every package under\n"
        "                Program Files\\WindowsApps (--no-packages / --no-registry skip one source)\n"
        "--software F, --hive F, --packages DIR   explicit SOFTWARE hive, SYSTEM hive (service servers), WindowsApps folder\n"
        "--link          after each hosting DLL run `classes` on it (a child process, with REVERSEME_DLL_ROOTS naming the DLL's\n"
        "                folder: nothing is recorded in dllpaths.txt) for RTTI classes of that name\n"
        "--meta DIR      where to look for other .winmd files to resolve interface IIDs (default: the file's folder)\n"
        "--summary       no types: per module the assembly, type counts, contracts and the namespace table (the old bare output)\n"
        "--json, --limit N   --limit caps the list (with no flags the default is 100; --limit 0 = all)\n",
        "An ECMA-335 metadata reader (tables, heaps, coded indexes, signatures, custom attributes): WinRT\n"
        "metadata (.winmd) and .NET assemblies. Per type: kind, contract and version (ContractVersionAttribute:\n"
        "`Windows.Foundation.UniversalApiContract v6.0`), IID (GuidAttribute; a class shows its default\n"
        "interface IID, which is also its activation CLSID), default interface, interfaces with their IIDs,\n"
        "activation factories and statics (ActivatableAttribute / StaticAttribute), threading and marshaling,\n"
        "methods with parameter types and directions, properties, events, enum values and struct fields. Methods\n"
        "of an interface carry their VTABLE SLOT (IUnknown and IInspectable take slots 0 to 5, so the first\n"
        "method is slot 6): that names the entries of a vtable found in the implementing DLL. With --win the\n"
        "runtime class is joined to its registration, so `Windows.Security.Authentication.Web.Core.WebTokenRequest`\n"
        "leads to the DLL, its on-disk file and version, and (--link) RTTI classes in it. Classes installed by\n"
        "Store packages (Gaming Services, Xbox identity) come from the packages' manifests.\n"
        "Limits: the .ctor entries of a runtime class are placeholders (the real constructors are the factory\n"
        "interface methods); generic instantiations print as written in the signature; attribute arguments of\n"
        "enum type are shown as their number. See docs/WINAPP.md.\n",
        "no flags: one `// path: assembly, N type(s); kinds` line per module, then the types by namespace / kind / name as `kind full-name contract`\n"
        "  (the first 100; the footer says how to see more: --limit 0, --ns, --kind, --find, --summary);\n"
        "--summary: assembly, metadata version, type counts, contracts, namespaces; list: `kind full-name contract`;\n"
        "detail: identity lines then `members` with `[slot N]` for interface methods; --json: modules, count, types.\n",
        "reverseme winmd /mnt/win/Windows/System32/WinMetadata/Windows.Security.winmd\n"
        "    the first 100 types (namespace.name, kind, contract); --summary for the namespace table\n"
        "reverseme winmd /mnt/win/Windows/System32/WinMetadata --type Windows.Security.Authentication.Web.Core.WebTokenRequest --win /mnt/win/Windows\n"
        "    IID, interfaces, factories and the hosting DLL of the class\n"
        "reverseme winmd /mnt/win/Windows/System32/WinMetadata --ns Windows.Services.Store --kind class --activation --win /mnt/win/Windows\n"
        "reverseme winmd Windows.Foundation.winmd --type IAsyncAction --members\n",
        "com inventory appx classes cil",
        "all"});

    v.push_back({"cil", "", "winapp",
        "disassemble the CIL (MSIL) bytecode of .NET / C++-CLI method bodies, with tokens and strings resolved",
        "reverseme cil <assembly.dll> [--type T] [--method M] [--list] [--limit N]\n",
        "<assembly>   a managed PE (a .NET assembly or a C++/CLI mixed-mode DLL like ManagedBlam.dll)\n"
        "--type T     only methods whose owner type name contains T (case-insensitive)\n"
        "--method M   only methods whose name contains M\n",
        "--list       one line per method (signature + body RVA), no disassembly\n"
        "--limit N    cap the number of methods disassembled (default 200)\n",
        "Reads the MethodDef table (ECMA-335): each method's RVA points at its body -- a tiny or fat header\n"
        "followed by the IL stream -- which this decodes opcode by opcode. Inline tokens are resolved against\n"
        "the metadata: TypeDef/Ref/Spec -> type name (with generic arguments), MethodDef/MemberRef -> method\n"
        "name (`Class::Name`), Field -> field name, and ldstr -> the literal string from the #US heap. Branch\n"
        "operands print as `IL_xxxx` targets. .winmd files carry metadata only (method RVAs are 0, no bodies);\n"
        "a real assembly (mscorlib.dll, ManagedBlam.dll) has them. This is the managed counterpart to `func`.\n",
        "Per method a `// <ret> <Type>::<name>(<params>)   (MethodDef 0x06......, rva 0x...)` header, then the\n"
        "IL lines `IL_OFFS:  opcode operand`. --list gives just the signature + rva lines and a count footer.\n",
        "reverseme cil ManagedBlam.dll --type Corinth.Tags.TagFieldPath --method Parse\n"
        "    the IL of TagFieldPath.Parse (newarr/Split/ParseTagFieldPath/stfld m_parent ...)\n"
        "reverseme cil /usr/lib/mono/4.5/mscorlib.dll --type System.Boolean --method ToString\n"
        "    ldarg.0; ldind.u1; brtrue.s IL_000A; ldstr \"False\"; ret; ldstr \"True\"; ret\n"
        "reverseme cil ManagedBlam.dll --type Corinth --list --limit 50\n",
        "winmd classes func",
        "all"});
}

static void AddCom(std::vector<VerbDoc>& v) {
    v.push_back({"com", "", "winapp",
        "COM registrations from an offline SOFTWARE hive: CLSID to server, ProgID, AppID and DCOM permissions, IID to proxy/stub",
        "reverseme com <clsid|iid|appid|typelib|progid|name>... (--win DIR | --software HIVE [--hive SYSTEM]) [--sd] [--link] [--json] [--limit N]\n"
        "reverseme com --server <file> | --interfaces <text> | --defaults (--win DIR)\n",
        "<guid>      {XXXXXXXX-...} with or without braces: looked up as CLSID, IID, AppID and TypeLib at once\n"
        "<progid>    a ProgID (or its CurVer)\n"
        "<name>      text: matched against class names, ProgIDs, server paths and interface names\n",
        "--win DIR     a Windows installation;  --software F / --hive F  explicit SOFTWARE / SYSTEM hives\n"
        "--sd          print the DCOM LaunchPermission / AccessPermission ACLs\n"
        "--link        run `classes` on each server file (child process, REVERSEME_DLL_ROOTS = its folder) for RTTI classes named like the coclass\n"
        "--server F    every class whose InprocServer32 / LocalServer32 path contains F\n"
        "--interfaces  interfaces whose registered name contains the text\n"
        "--defaults    the machine-wide DCOM default and restriction ACLs (HKLM\\SOFTWARE\\Microsoft\\Ole)\n"
        "--limit N     rows for name searches (default 25);  --json\n",
        "Reads HKLM\\SOFTWARE\\Classes (the machine view of HKCR) and its WOW6432Node, plus PackagedCom. A class\n"
        "shows its servers (InprocServer32 with ThreadingModel, LocalServer32, InprocHandler32, LocalService,\n"
        "packaged executables), the file on disk with its version, and the AppID block: LocalService (resolved\n"
        "through the SYSTEM hive to the service's DLL), RunAs, DllSurrogate and the launch / access permission\n"
        "ACLs. An interface shows NumMethods, the TypeLib and its ProxyStubClsid32 resolved to the proxy DLL: the\n"
        "MIDL-generated stub whose NDR tables describe the interface. Nothing is written. Limits: classes\n"
        "registered per user (HKCU) are not in a machine hive; AppX COM servers come from PackagedCom only.\n"
        "See docs/WINAPP.md.\n",
        "CLSID / IID / AppID / TypeLib blocks, indented; name searches list `CLSID {..} name server` lines.\n",
        "reverseme com '{0134A8B2-3407-4B45-AD25-E9F7C92A80BC}' --win /mnt/win/Windows --sd\n"
        "    the XblAuthManager coclass: AppID, LocalService, the service DLL, the launch permissions\n"
        "reverseme com 097AD6B8-203B-4506-A509-02E4B11B6BB5 --win /mnt/win/Windows\n"
        "    an interface IID: its proxy/stub class and DLL\n"
        "reverseme com --server XblAuthManagerProxy.dll --win /mnt/win/Windows\n",
        "winmd reg inventory classes",
        "all"});
}

void AddVerbsWinapp(std::vector<VerbDoc>& v) { AddInventory(v); AddReg(v); AddWinmd(v); AddCom(v); }

} // namespace rmhelp
