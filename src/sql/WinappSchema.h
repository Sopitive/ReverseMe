#pragma once
// sql/WinappSchema.h -- the tables of the standalone Windows app-stack database (`reverseme db --winapp DIR`,
// queried with `reverseme sql --winapp "<query>"`; docs/WINAPP.md). SCHEMA VERSION 9 (12 for the wa_rpc_* tables, at the end) -- the whole addition lives here
// and in src/winapp/Db*.cpp; the per-module databases are unchanged. Plain data, no I/O.
#include <cstring>
#include <string>

namespace rmsql {

struct WinappTable { const char* name; const char* ddl; const char* doc; const char* example; };

static const WinappTable kWinappTables[] = {
{ "wa_meta", "CREATE TABLE wa_meta(key TEXT PRIMARY KEY, value TEXT)",
  "key, value   kind=winapp, schema_version, win_dir, built_utc, build_seconds, rows_<table>\n", "SELECT * FROM wa_meta;" },
{ "wa_files",
  "CREATE TABLE wa_files(path TEXT PRIMARY KEY, name TEXT, size INTEGER, version TEXT, product TEXT, company TEXT, description TEXT, original_name TEXT, machine TEXT, "
  "subsystem TEXT, kind TEXT, is_driver INTEGER, is_dll INTEGER, exports INTEGER, imports INTEGER, signed TEXT, dotnet INTEGER, tags TEXT, pdb TEXT, timestamp INTEGER)",
  "one row per PE file (`reverseme inventory`): kind = dll|exe|driver|winmd|dotnet-dll|dotnet-exe;\n"
  "signed = embedded|none (catalog signatures are not looked up);  tags = comma list (rpc, rpc-server, com, winrt, crypto, net, auth, service, tpm, etw, kernel, xbox, ...)\n",
  "SELECT name, version, description FROM wa_files WHERE tags LIKE '%rpc-server%' AND kind = 'dll';" },
{ "wa_imports", "CREATE TABLE wa_imports(path TEXT, dll TEXT, delayed INTEGER)",
  "the import DLLs of each wa_files row (lower case; delayed = delay-load directory)\n",
  "SELECT f.name FROM wa_imports i JOIN wa_files f USING(path) WHERE i.dll = 'winhttp.dll';" },
{ "wa_services",
  "CREATE TABLE wa_services(name TEXT PRIMARY KEY, display TEXT, description TEXT, type TEXT, start TEXT, account TEXT, image_path TEXT, exe TEXT, svchost_group TEXT, "
  "service_dll TEXT, service_main TEXT, implementation TEXT, on_disk TEXT, depends_on TEXT, privileges TEXT, triggers TEXT, group_size INTEGER, split_disable INTEGER)",
  "the SYSTEM hive's CurrentControlSet\\Services: implementation = ServiceDll when present else the image;\n"
  "on_disk = where that file is on the mounted volume (NULL if not found);  join with wa_files on on_disk = path\n",
  "SELECT name, start, account, implementation FROM wa_services WHERE name LIKE 'Xbl%';" },
{ "wa_com_classes",
  "CREATE TABLE wa_com_classes(clsid TEXT, view TEXT, name TEXT, progid TEXT, appid TEXT, typelib TEXT, server_kind TEXT, server TEXT, threading TEXT, on_disk TEXT, package TEXT)",
  "one row per (class, server): server_kind = InprocServer32|LocalServer32|InprocHandler32|LocalService|PackagedCom (a class with no server has one row with NULLs);\n"
  "view = native|wow64\n",
  "SELECT clsid, name, server FROM wa_com_classes WHERE server LIKE '%XblAuthManager%';" },
{ "wa_com_appids",
  "CREATE TABLE wa_com_appids(appid TEXT PRIMARY KEY, name TEXT, local_service TEXT, run_as TEXT, dll_surrogate TEXT, launch_acl TEXT, access_acl TEXT)",
  "DCOM identity of a server: launch_acl / access_acl are the decoded permission ACLs (`ALLOW sid name rights | ...`)\n",
  "SELECT appid, name, local_service FROM wa_com_appids WHERE local_service IS NOT NULL LIMIT 20;" },
{ "wa_com_interfaces",
  "CREATE TABLE wa_com_interfaces(iid TEXT, view TEXT, name TEXT, proxy_clsid TEXT, proxy_dll TEXT, proxy_on_disk TEXT, num_methods TEXT, typelib TEXT)",
  "HKCR\\Interface: proxy_dll is the ProxyStubClsid32 server (the MIDL proxy that holds the interface's NDR tables)\n",
  "SELECT iid, name, proxy_dll FROM wa_com_interfaces WHERE proxy_dll LIKE '%Xbl%';" },
{ "wa_winrt_types",
  "CREATE TABLE wa_winrt_types(module TEXT, namespace TEXT, name TEXT, full_name TEXT, kind TEXT, iid TEXT, contract TEXT, extends TEXT, default_interface TEXT, exclusive_to TEXT, "
  "default_ctor INTEGER, factories TEXT, statics TEXT)",
  "every type of the .winmd files (kind = class|interface|enum|struct|delegate|contract|attribute); iid of a class = its default interface's IID;\n"
  "contract = `Windows.Foundation.UniversalApiContract v6.0`\n",
  "SELECT full_name, contract FROM wa_winrt_types WHERE kind = 'class' AND namespace LIKE 'Windows.Services.Store%';" },
{ "wa_winrt_members",
  "CREATE TABLE wa_winrt_members(type TEXT, kind TEXT, name TEXT, signature TEXT, slot INTEGER, accessor TEXT)",
  "methods (slot = vtable slot of an interface method: 6 is the first after IUnknown + IInspectable), properties, events, fields/enum values (signature = type, or `= value`)\n",
  "SELECT type, name, slot FROM wa_winrt_members WHERE type = 'Windows.Security.Authentication.Web.Core.IWebTokenRequest' ORDER BY slot;" },
{ "wa_winrt_interfaces", "CREATE TABLE wa_winrt_interfaces(type TEXT, interface TEXT, iid TEXT, is_default INTEGER)",
  "InterfaceImpl rows: the interfaces each runtime class implements\n", "SELECT * FROM wa_winrt_interfaces WHERE type LIKE '%WebTokenRequest';" },
{ "wa_activation",
  "CREATE TABLE wa_activation(class TEXT, source TEXT, kind TEXT, dll TEXT, dll_on_disk TEXT, clsid TEXT, server TEXT, service TEXT, threading TEXT, trust TEXT, package TEXT)",
  "WinRT activation: class -> DLL / server, from the registry (source=registry|registry-package) or a package manifest (source=package)\n",
  "SELECT t.full_name, a.dll FROM wa_winrt_types t JOIN wa_activation a ON a.class = t.full_name WHERE t.namespace = 'Windows.Gaming.XboxLive.Storage';" },
{ "wa_packages",
  "CREATE TABLE wa_packages(full_name TEXT PRIMARY KEY, name TEXT, version TEXT, arch TEXT, publisher TEXT, family_name TEXT, display_name TEXT, dir TEXT, n_apps INTEGER, n_activations INTEGER)",
  "installed package folders (AppxManifest.xml) under WindowsApps\n", "SELECT name, version, n_activations FROM wa_packages ORDER BY n_activations DESC LIMIT 10;" },
{ "wa_package_items", "CREATE TABLE wa_package_items(package TEXT, kind TEXT, name TEXT, value TEXT)",
  "kind = capability | dependency | app | extension | protocol | filetype | service | activation: the manifest facts of each package\n",
  "SELECT package, name FROM wa_package_items WHERE kind = 'service';" },
// ---- RPC topology (`db --winapp --rpc`, `rpc topology`; SCHEMA VERSION 12 -- the whole addition lives in this block and src/winapp/DbRpc.cpp) ----
{ "wa_rpc_nodes",
  "CREATE TABLE wa_rpc_nodes(id TEXT PRIMARY KEY, type TEXT, name TEXT, uuid TEXT, version TEXT, opnum INTEGER, parent TEXT, label TEXT, path TEXT, endpoints TEXT, procs INTEGER, named INTEGER)",
  "the nodes of the RPC topology graph: type = service | module | interface | proc;  id is `service:<name>`, `module:<dll>`, `interface:<uuid>:<ver>`, `proc:<uuid>:<ver>#<opnum>` (lower case)\n"
  "interface: uuid, version, name (proxy name or Rpc_<id>_v<ver>), endpoints, procs = procedures, named = procedures named from a client wrapper label;  proc: parent = its interface id, label = the label name or NULL\n",
  "SELECT name, uuid, version, procs, named FROM wa_rpc_nodes WHERE type = 'interface' ORDER BY named DESC LIMIT 10;" },
{ "wa_rpc_edges",
  "CREATE TABLE wa_rpc_edges(kind TEXT, src TEXT, dst TEXT, site INTEGER, func INTEGER, func_name TEXT, opnum INTEGER, how TEXT)",
  "edges of the graph: hosted-by (module -> service), serves (module -> interface), calls (module -> proc, or interface when the opnum is unknown;\n"
  "site = the NdrClientCall instruction rva, func = the calling function, func_name its name), implements (proc -> module; func = the server routine)\n",
  "SELECT count(*) FROM wa_rpc_edges WHERE kind = 'calls';" },
{ "wa_rpc_topology",
  "CREATE VIEW wa_rpc_topology AS SELECT e.kind AS kind, s.type AS src_type, s.name AS src, d.type AS dst_type, d.name AS dst, COALESCE(d.uuid, s.uuid) AS uuid, "
  "COALESCE(d.opnum, s.opnum) AS opnum, COALESCE(d.label, s.label) AS label, e.site AS site, e.func AS func, e.func_name AS func_name "
  "FROM wa_rpc_edges e JOIN wa_rpc_nodes s ON s.id = e.src JOIN wa_rpc_nodes d ON d.id = e.dst",
  "(view) wa_rpc_edges joined to wa_rpc_nodes: who calls / serves what, by readable names\n"
  "\"who handles opnum 12 of cc105610\": SELECT dst, func, func_name FROM wa_rpc_topology WHERE kind = 'implements' AND uuid LIKE 'cc105610%' AND opnum = 12\n",
  "SELECT src, label, func_name FROM wa_rpc_topology WHERE kind = 'calls' AND uuid LIKE 'cc105610%' ORDER BY opnum LIMIT 10;" },
};

inline std::string WinappSchemaDoc() {
    std::string s;
    for (const auto& t : kWinappTables) { s += std::string(t.name) + "\n"; for (const char* p = t.doc; *p;) { const char* e = strchr(p, '\n'); s += "    " + std::string(p, e ? e - p : strlen(p)) + "\n"; if (!e) break; p = e + 1; } s += "    e.g. " + std::string(t.example) + "\n"; }
    return s;
}

} // namespace rmsql
