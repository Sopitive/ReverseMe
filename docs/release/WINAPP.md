# The Windows app stack, offline: inventory, services, registry, WinRT metadata, COM, packages, tokens

Understanding how Windows signs a user in, brokers a token and installs a Store or Game Pass package means
following a chain: a *service* hosts a *DLL*, which implements a *WinRT class* or a *COM server*, which a
*package manifest* or the *registry* names. None of that is in the binary you decompile; it is in the registry
hives, the `.winmd` metadata files and the package manifests that sit next to it. These verbs read all of it from
a Windows installation that is **not running** (a mounted volume, or copies of the files), so a name such as
`Windows.Security.Authentication.Web.Core.WebTokenRequest` or `XblAuthManager` leads to a file you can open
with `decompile`, `classes` or `sdk`.

```
reverseme inventory <dir|glob>... [--services --win DIR]    every PE file: version, arch, exports, imports, tags, owning service
reverseme inventory services [name] --win DIR               service -> image, svchost group, ServiceDll, account, start
reverseme reg <hive> ls|get|find|tree|sd                    an offline registry hive (regf)
reverseme winmd <file.winmd|dir> --type T --win DIR         WinRT / .NET metadata, IIDs, vtable slots, hosting DLL
reverseme cil <assembly.dll> --type T --method M            disassemble .NET / C++-CLI method IL (tokens + strings resolved)
reverseme com <clsid|iid|appid|progid|name> --win DIR       COM registrations, DCOM permissions, proxy/stub
reverseme appx <package|folder|manifest|config>             AppxManifest, blockmap, signature presence, MicrosoftGame.config
reverseme token inspect <file|->                            decode a token YOU pass in (redacted)
reverseme db --winapp DIR  /  reverseme sql --winapp DIR    all of the above as one SQLite database
```

The same text is `reverseme help <verb>`; MCP clients have the read-only `winapp` tool.

## Scope

These are interoperability readers for **your own installation and your own account**. They read; nothing is
written to the volume (hives are opened read-only and read into memory). They contain no entitlement, licence or
DRM logic and recover no keys: `appx` identifies a `.msixvc`/`.xvd` container header and stops (no decryption,
no hash or signature validation); `token` decodes structure only, redacts every signature, token body and
secret-looking value, never opens a file you did not name, never touches the network, and does not validate
signatures. Names in the examples (`Contoso.*`) are invented; no private data ships in the package or the tests.

## Naming a Windows installation

Everywhere `--win DIR` takes the volume root, the `Windows` folder or `System32` itself. The hives come from
`System32\config` (`SYSTEM`, `SOFTWARE`, ...), the files from `System32`, `Program Files\WindowsApps` and the volume.
Lookups are case-insensitive, so a case-sensitive mount of NTFS works (hive files are often lower-case on disk).
`--hive FILE` / `--software FILE` name hive files directly. Windows keeps recent registry writes in
`*.LOG1/LOG2` until a hive is flushed; they are not replayed, and `reg info` and a warning say when a hive has
unflushed changes (a hibernated or fast-startup volume often does).

## inventory

`inventory <dir|glob>... [-r]` reads only each file's headers, export and import directories, the VERSIONINFO resource
and the debug/security/CLR directory entries, on a small thread pool: System32 (4,500 files) lists in about a second.
Per file: version, product, company, description, machine, subsystem, kind (`dll exe driver winmd dotnet-dll`), export
and import-DLL counts, `signed` (`embedded` Authenticode only; catalog-signed files, which is most of Windows, show
`none`), the PDB name, and capability **tags** inferred from imports and exports:

| tag | meaning |
|---|---|
| `rpc`, `rpc-server` | imports rpcrt4 / registers an RPC interface (`RpcServerRegisterIf*`, `NdrServerCall*`) |
| `com`, `com-server` | uses COM / exports `DllGetClassObject` |
| `winrt`, `winrt-server` | calls `Ro*` / exports `DllGetActivationFactory` |
| `service` | exports `ServiceMain` / `SvchostPushServiceGlobals` or calls the service control dispatcher |
| `crypto`, `net`, `auth`, `tpm`, `etw`, `alpc`, `pipe`, `package`, `kernel`, `xbox`, `dotnet` | the obvious imports |

Filters: `--match S` (name, description, product, company, path, service name; repeatable), `--tag T`, `--kind K`,
`--sort`, `--limit`. Output: a table, `--json` (`{scanned, not_pe, failed, count, files:[...]}`), `--csv`, `--imports`
for the import DLLs and the imports of interest. With `--services --win DIR` every file also lists the services whose
image or ServiceDll it is.

`inventory services [name|glob...] --win DIR` reads `ControlSet` (from `SYSTEM\Select`) `\Services`: type
(`share-process`, `own-process`, `kernel-driver`, `package-service`, ...), start (`auto-delayed`), account, image path
split into executable and arguments, the svchost group (`-k netsvcs`, with the other members from
`SOFTWARE\...\Svchost`), `Parameters\ServiceDll` and `ServiceMain`, dependencies, required privileges, triggers, and
the implementing file on disk with its version. `--by FILE` answers "which service runs this DLL".

## reg

`reg <hive> info | ls [key] | tree [key] | get <key> [value] | find <text> | sd <key> <value>`. A small read-only regf
reader (keys, all `REG_*` types, big-data segments, last-write times). `sd` decodes a security-descriptor value
(DCOM `LaunchPermission`/`AccessPermission`, service `Security`) into owner, group and ACEs with well-known SIDs named and
the mask spelled as COM or service rights (`--com`, `--service`). `--json`, `--raw` (full hex).

## winmd

An ECMA-335 reader for WinRT metadata (`C:\Windows\System32\WinMetadata\*.winmd`, a package's `.winmd`) and .NET
assemblies. `winmd <file|dir>` with no flags prints one header line per module (assembly, type counts) and the types by namespace, kind and name (the first 100; `--limit 0` for all); `--summary` is the namespace and contract table; `--ns`, `--kind`, `--find` list; `--type T` shows one
type: contract (`Windows.Foundation.UniversalApiContract v6.0`), IID (`GuidAttribute`), default interface, implemented
interfaces with their IIDs (resolved across `.winmd` files), activation factories, statics, `ExclusiveTo`, threading,
methods with parameter types and `in`/`out`, properties, events, enum values, struct fields. Interface methods carry
their **vtable slot**: `IUnknown` and `IInspectable` use slots 0 to 5, so the first method is slot 6, which names the entries
of a vtable found in the implementing DLL.

With `--win DIR` a runtime class is joined to its registration: `SOFTWARE\Microsoft\WindowsRuntime\ActivatableClassId`
(in-process `DllPath`, or an out-of-process `Server` resolved through `...\Server` and the SYSTEM hive to a service's DLL),
`Classes\ActivatableClasses`, and the `<ActivatableClass>` entries of every package manifest under
`Program Files\WindowsApps` (`--no-registry`, `--no-packages`, `--packages DIR` adjust the sources). `--link` also runs
`classes` on the hosting DLL in a child process (`REVERSEME_DLL_ROOTS` names the DLL's folder, so nothing is recorded in
`dllpaths.txt`). Nested types of a .NET assembly appear as `Outer.Inner` in the outer type's namespace. `--activation --ns N` lists every class of a namespace with its DLL.

## cil

`cil <assembly.dll> [--type T] [--method M] [--list] [--limit N]` disassembles the CIL (MSIL) bytecode of
.NET and C++/CLI method bodies -- the managed counterpart to `func`. It reads the `MethodDef` table (each
method's RVA points at its body: a tiny or fat header then the IL stream) and decodes the opcodes, resolving
inline tokens against the metadata: `TypeDef`/`TypeRef`/`TypeSpec` to the type name (with generic arguments),
`MethodDef`/`MemberRef` to `Class::Name`, `Field` to the field name, and `ldstr` to the literal string from
the `#US` heap. Branch operands print as `IL_xxxx` targets. `--type` / `--method` are case-insensitive
substring filters; `--list` prints one signature + body-RVA line per method instead of disassembling.

```
reverseme cil ManagedBlam.dll --type Corinth.Tags.TagFieldPath --method Parse
reverseme cil mscorlib.dll --type System.Boolean --method ToString
    IL_0000:  ldarg.0
    IL_0001:  ldind.u1
    IL_0002:  brtrue.s IL_000A
    IL_0004:  ldstr "False"
    IL_0009:  ret
    IL_000A:  ldstr "True"
    IL_000F:  ret
```

Works on mixed-mode C++/CLI assemblies (e.g. Halo's `ManagedBlam.dll`): `cil` covers the managed IL side;
the native (C++ compiled to machine code) side still goes through the x64 `func` / `dc` engine. A `.winmd`
file carries metadata only (method RVAs are 0, no bodies) -- point `cil` at a real assembly. Not yet decoded:
local-variable types (shown as indices), exception-handler clauses, and `MethodSpec` / `StandAloneSig` tokens
(shown as `methodspec#N` / `sig#N`).

## com

`com <clsid|iid|appid|typelib|progid|name>`: a GUID is looked up as CLSID, IID, AppID and TypeLib at once. A class
shows `InprocServer32` (with `ThreadingModel`), `LocalServer32`, `InprocHandler32`, `LocalService`, PackagedCom servers,
ProgID, the WOW64 view when it differs, the file on disk with its version, and the AppID block: `LocalService` (resolved
through the SYSTEM hive to the DLL), `RunAs`, `DllSurrogate` and, with `--sd`, the launch and access ACLs. An interface
shows `NumMethods`, its TypeLib and `ProxyStubClsid32` resolved to the proxy DLL: the MIDL-generated stub that holds the
interface's NDR format strings. `--server FILE`, `--interfaces TEXT`, `--defaults`, `--link`.

## appx

See `reverseme help appx`. `.msix/.appx/.msixbundle` (a zip: central directory and inflate are built in), package folders,
`AppxManifest.xml`, `AppxBlockMap.xml`, `MicrosoftGame.config`, and a folder of installed packages. Identity and the
computed package family name, dependencies, capabilities, applications, every `Extension` (activatable classes, COM
servers, services, protocols, file types, background tasks, app execution aliases), block-map and signature
*presence*. Container headers (`.msixvc`, `.xvc`, `.xvd`) are identified from their public header fields only.

Installed games on a mounted drive: a drive root follows its `.GamingRoot` (`RGBX`, a count, then UTF-16 folder names:
the Xbox app's `XboxGames`) and its `WindowsApps` folders; a GDK game keeps its manifest in `<game>/Content`.
`WindowsApps` entries are junctions, and ntfs3 shows one that pointed at another drive as a broken relative link on
this one (`C:\Program Files\WindowsApps\Microsoft.Chelan_..` -> `../../WindowsApps/..`). Its tail is looked up on every
mounted Windows volume (`/proc/mounts`, plus `--volume DIR`), and the note says where it was found.

`appx <package> --triage` says, for each `.exe` / `.dll` / `.sys` / `.winmd`, whether it is a plain PE, encrypted (the
Xbox app's protected EXEs: no `MZ`, random-looking bytes; or valid headers over a ciphertext-like code section), a
placeholder (empty or zero-filled: never downloaded), packed (VMProtect / Themida / SteamStub / UPX / Enigma / Denuvo
sections over high-entropy code), or damaged. Only headers and a 256 KiB code sample are read.

## uwp gaps

`reverseme uwp gaps <package> [--prefix WINEPREFIX]` lists the WinRT runtime classes the package's binaries activate
(their `Windows.*` / `Microsoft.*` string literals, and whether the binary imports `RoGetActivationFactory` /
`RoActivateInstance`). Windows metadata (`System32\WinMetadata` on a mounted volume, or `--winmd`) keeps the runtime
classes and says which are activatable or have statics. Each class is then checked against the prefix: registered
(`ActivatableClassId\<class>` in `system.reg`) and implemented (the DLL its `DllPath` names contains the class name;
a placeholder DLL is looked up in Wine's `x86_64-windows` directory). The default output is the to-do list, ranked:
missing first, then registered without a factory. Wine is never run; the prefix is only read.

## token

See `reverseme help token`. `token inspect <file|->` decodes JWT/JWS/JWE, XSTS-style envelopes, OAuth responses,
`Bearer` / `XBL3.0 x=` header values and SAML assertions. By default it shows claim names, issuer, audience / relying
party, times (with "valid for 59m" / "expired 3h ago") and scopes. `--show-claims` adds non-secret values;
`--show-ids` unmasks identifier claims. Signatures and token bodies are never printed.

## SQL

`reverseme db --winapp DIR [--only inventory,services,com,winmd,appx,rpc] [--scan DIR]...` builds a standalone SQLite database
(`<cache>/winapp-<hash>.sqlite`, or `--out`; about 15 seconds and 115 MB for a full Windows 11 install) and
`reverseme sql --winapp DIR "<query>"` queries it read-only (it is built on first use). The per-module databases are
unchanged apart from the rpc_* columns below; the schema version is 12 (9 introduced this database, 12 added the `wa_rpc_*` tables). `reverseme help winapp-tables` prints every table with an example. In short:
`wa_files`, `wa_imports`, `wa_services`, `wa_com_classes`, `wa_com_appids`, `wa_com_interfaces`, `wa_winrt_types`,
`wa_winrt_members` (with the vtable `slot`), `wa_winrt_interfaces`, `wa_activation`, `wa_packages`,
`wa_package_items`, `wa_meta`, and the RPC topology graph `wa_rpc_nodes`, `wa_rpc_edges` and the view `wa_rpc_topology` (services -> DLLs -> interfaces -> procedures with
call sites and server routines; `rpc topology`, docs/RPC.md).

```
-- every WinRT class of a namespace and the DLL that implements it
SELECT t.full_name, a.source, a.dll_on_disk FROM wa_winrt_types t JOIN wa_activation a ON a.class = t.full_name
 WHERE t.namespace = 'Windows.Security.Authentication.Web.Core' AND t.kind = 'class';
-- services and the file that implements them, with its capability tags
SELECT s.name, s.start, f.version, f.tags FROM wa_services s JOIN wa_files f ON lower(f.path) = lower(s.on_disk) WHERE f.tags LIKE '%rpc-server%';
```

## MCP

The `winapp` tool (read-only) takes `action` = `inventory | services | winmd | com | appx | reg` and the arguments above
(`path`, `win`, `name`, `type`, ...); output is JSON, paged by the usual `limit` / `offset`.

## Worked example: following the Xbox sign-in chain on a Windows 11 22H2 install (read-only)

All numbers are from one install (Windows 11 build 22621, Gaming Services 36.113, Xbox app 2606). Paths are written
with `/mnt/win` for the volume.

**Inventory.** `inventory /mnt/win/Windows/System32 --win /mnt/win/Windows` lists 4,510 PE files in 0.8 s with none
unreadable: 188 carry the `rpc-server` tag, 511 `winrt-server`, 250 `service`, 399 `auth`.
`inventory '/mnt/win/Windows/System32/DriverStore/FileRepository/*/*.sys'` lists 465 drivers in 0.5 s
(`xvdd.sys`, `gameflt.sys` among them). The four packages `Microsoft.GamingServices*`, `Microsoft.XboxIdentityProvider*`,
`Microsoft.GamingApp*` and `Microsoft.WindowsStore*` hold 727 PE files; the largest are `WinStore.App.dll`,
`XboxPcApp.exe`, `XboxIdp.dll` (16.8 MB) and `gamingservices.dll` (11.3 MB, tags `com rpc-server service package`).

**Services** (940 in `ControlSet001`; 791 have their image on disk). `inventory services XblAuthManager XblGameSave
XboxNetApiSvc ClipSVC TokenBroker wlidsvc GamingServices GamingServicesNet --win /mnt/win/Windows` resolves all eight:

| service | hosted by | implementation |
|---|---|---|
| XblAuthManager, XblGameSave, XboxNetApiSvc, TokenBroker, wlidsvc | svchost `-k netsvcs` (69 services share it) | `System32\XblAuthManager.dll`, `XblGameSave.dll`, `XboxNetApiSvc.dll`, `TokenBroker.dll`, `wlidsvc.dll` |
| ClipSVC | svchost `-k wsappx` (2 share it) | `System32\ClipSVC.dll` (Client License Service) |
| GamingServices, GamingServicesNet | own process, **package service** (`Type 0x210`) | `Program Files\WindowsApps\Microsoft.GamingServices_*\GamingServices.exe` / `GamingServicesNet.exe` |

`cloudap` is not a service: it is a built-in LSA authentication package (`cloudAP.dll`, with the plug-ins `aadcloudap.dll` and
`MicrosoftAccountCloudAP.dll`), so `inventory services cloudap` reports no match and `inventory` lists the three files.

**WinRT metadata.** `winmd /mnt/win/Windows/System32/WinMetadata --type Windows.Security.Authentication.Web.Core.WebTokenRequest
--win /mnt/win/Windows` prints the class (contract `UniversalApiContract v1.0`), its three interfaces with IIDs, the factory
interface, and the host: `registry: in-process  C:\Windows\System32\Windows.Security.Authentication.Web.Core.dll`, on disk
10.0.22621.5415 "Token Broker WinRT API". The class's default-interface IID `{B77B4D68-ADCB-4673-B364-0CF7B35CAF97}` equals
the `CLSID` value of its `ActivatableClassId` key: metadata and registry agree. `Windows.Security.Authentication.Web.Core` has 11
classes (9 registered), 23 interfaces, 4 enums; `Windows.ApplicationModel.Store` 9 classes, all registered in
`Windows.ApplicationModel.Store.dll`; `Windows.Services.Store` 31 classes of which 20 are activatable (`StoreContext` is also in
`Windows.ApplicationModel.Store.dll`; the rest are result types returned by factories). All 20 `WinMetadata` files hold 14,225 types and
119,346 members; the registry names 4,829 activatable classes and the installed packages' manifests 41,523 more.
The package side works the same way: `winmd '/mnt/win/Program Files/WindowsApps/Microsoft.GamingServices_*/microsoft.gameplatform.services.winmd'
--type Microsoft.GamePlatform.Services.Identity.XboxAuthManager --win /mnt/win/Windows` shows `AddUserWithUiAsync`,
`TryAddDefaultUserSilentlyAsync`, `AddUserWithTransferTokenAsync` and the three copies of `microsoft.gameplatform.services.dll`
(Gaming Services, Xbox app, Store) that host it, each with its file version.

**COM.** `com '{0134A8B2-3407-4B45-AD25-E9F7C92A80BC}' --win /mnt/win/Windows --sd`: coclass `XblAuthManager`, AppID
`{2A947841-...}`, `LocalService XblAuthManager`, implemented by `XblAuthManager.dll`; launch and access permissions allow Everyone
and ALL APPLICATION PACKAGES. `com 097AD6B8-203B-4506-A509-02E4B11B6BB5` is `IXblAuthManager`; its `ProxyStubClsid32` is
`XblAuthManagerProxyStubFactory` in `XblAuthManagerProxy.dll`. 45 COM classes are `LocalService GamingServices`
(`ApplicationLicenseManager {4FF525D5-AC7F-4D25-8CEC-23686C02A7C9}`, `XboxPackageManager {05BE69B0-B0CD-4DDF-B3F4-735165435D93}`);
the `wlidprov.dll` classes (`Windows Live ID Provider`, `Microsoft Account Device Ticket Manager`) are in-process servers.

**Packages.** `appx` on the Gaming Services folder: 3 applications, 8 capabilities (`packagedServices`, `localSystemServices`,
`packageManagement`, ...), 31 activatable-class rows (27 `Microsoft.GamePlatform.Services.*` classes in
`microsoft.gameplatform.services.dll`, the rest in `TCUI-App.dll`) and the two services above. `Microsoft.XboxIdentityProvider`:
4 classes (`XboxIdp.Native.dll`: `AuthManHelper`, `Utilities`; `XboxIdp.dll`: `GetTokenSilentlyTask`, `SignOutHelpers`), a
`windows.webAccountProvider` extension for `https://xsts.auth.xboxlive.com` and the `xboxidp` protocol. The whole
`WindowsApps` folder parses in about 7 s: 271 packages, 87 folders without a manifest (resource and `Deleted` folders), no XML failures.

**One database.** `db --winapp /mnt/win/Windows` takes 17 s and writes 115 MB: `wa_files` 5,024, `wa_imports` 116,771, `wa_services` 940,
`wa_com_classes` 15,430, `wa_com_interfaces` 56,401, `wa_com_appids` 538, `wa_winrt_types` 14,225, `wa_winrt_members` 119,346,
`wa_activation` 46,380, `wa_packages` 271, `wa_package_items` 45,032.

## Limits

* Registry transaction logs are not replayed. Per-user (HKCU) registrations are not in a machine hive.
* String resources (`@%systemroot%\system32\x.dll,-100`) in service and display names are shown raw.
* `signed` reports embedded Authenticode only; catalog signatures are not looked up, and nothing is verified.
* `winmd` shows the metadata as authored: the `.ctor` entries of a runtime class are placeholders (the constructors are the factory
  interface's methods), attribute arguments of enum type print as numbers, and a class whose interface lives in a `.winmd` that is not in
  the same folder (or in `--meta`/the installation's `WinMetadata`) shows no IID for it.
* The `.msixvc`/`.xvd` header layout is the community-documented one and is checked only against a synthetic header.
* The next step for the auth chain is the interface layer these readers point at: RPC/ALPC interfaces (`RPC_SERVER_INTERFACE`,
  NDR format strings, endpoints) of `TokenBroker.dll`, `ClipSVC.dll`, `XblAuthManager.dll` and `gamingservices.dll`.
