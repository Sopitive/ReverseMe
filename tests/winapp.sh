#!/usr/bin/env bash
# tests/winapp.sh [path/to/reverseme] -- the Windows app-stack readers (docs/WINAPP.md): inventory + services, reg, winmd, com, appx,
# token, `db --winapp` / `sql --winapp`, and the MCP `winapp` tool.
#
# Every fixture is generated here (tests/winapp/fx_*.py, stdlib python): a fake offline Windows install with Contoso.* names, a
# synthetic regf hive pair, PE files and a .winmd. Nothing private or copyrighted. Checks against the REAL install (read-only,
# W=/run/media/<user>/<volume>) run when it is mounted and skip cleanly otherwise. Scratch under ~/.cache/reverseme-winapp.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$(cd "$(dirname "${1:-$ROOT/build/reverseme}")" && pwd)/$(basename "${1:-$ROOT/build/reverseme}")"
W="${RM_WINAPP_SCRATCH:-$HOME/.cache/reverseme-winapp/test}"
mkdir -p "$W"; T="$W/tree"; mkdir -p "$T"
export REVERSEME_CACHE_DIR="$W/cache"; mkdir -p "$REVERSEME_CACHE_DIR"
FAIL=0
ok()   { echo "ok    $1"; }
bad()  { echo "FAIL  $1"; [ -n "${2:-}" ] && echo "      $(printf '%s' "$2" | head -c 600)"; FAIL=$((FAIL + 1)); }
has()  { case "$2" in *"$1"*) return 0;; esac; return 1; }        # has <needle> <haystack>
chk()  { if has "$2" "$3"; then ok "$1"; else bad "$1 (expected: $2)" "$3"; fi; }
nochk(){ if has "$2" "$3"; then bad "$1 (must not contain: $2)" "$3"; else ok "$1"; fi; }
rc()   { local want="$1" what="$2"; shift 2; local out; out="$("$@" 2>&1)"; local got=$?; if [ "$got" = "$want" ]; then ok "$what (exit $want)"; else bad "$what: exit $got, wanted $want" "$out"; fi; }
pyj()  { python3 -I -c "import sys,json; d=json.load(sys.stdin); print($1)" 2>&1; }

python3 -I "$ROOT/tests/winapp/fx_tree.py" "$T" || { echo "fixture generation failed"; exit 2; }
WIN="$T/root/Windows"; S32="$WIN/System32"
CLSID_SVC='{CCCCCCCC-1111-2222-3333-444444444444}'; CLSID_A='{AAAAAAAA-1111-2222-3333-444444444444}'; IID='{EEEEEEEE-1111-2222-3333-444444444444}'

echo "== reg"
o="$("$B" reg SYSTEM --win "$WIN" info 2>&1)"; chk "reg info (hive name resolved with --win)" "CMI-CreateHive{FIXTURE}" "$o"; chk "reg info: clean hive" "(clean)" "$o"
o="$("$B" reg SYSTEM --win "$WIN" get 'ControlSet001\Services\ContosoAuth\Parameters' ServiceDll 2>&1)"; chk "reg get an expand-string value" "REG_EXPAND_SZ" "$o"; chk "reg get value text" 'contosoauth.dll' "$o"
o="$("$B" reg SYSTEM --win "$WIN" get 'controlset001\SERVICES\contosoauth' DependOnService 2>&1)"; chk "reg: key path is case-insensitive; REG_MULTI_SZ" "RpcSs; Contoso Dep" "$o"
o="$("$B" reg SYSTEM --win "$WIN" get 'many\KEY17' v 2>&1)"; chk "reg: case-insensitive lookup in a key with 30 sub-keys (name index)" "0x00000011 (17)" "$o"
rc 3 "reg: missing sub-key of a big key" "$B" reg SYSTEM --win "$WIN" get 'Many\Key99' v
o="$("$B" reg SYSTEM --win "$WIN" ls 'ControlSet001\Services' 2>&1)"; chk "reg ls lists sub-keys" "ContosoDrv" "$o"; chk "reg ls reports the count" "4 subkey(s)" "$o"
o="$("$B" reg SOFTWARE --win "$WIN" find Interactive --data 2>&1)"; chk "reg find in string data" "RunAs = Interactive User" "$o"
o="$("$B" reg SOFTWARE --win "$WIN" sd 'Classes\AppID\{DDDDDDDD-1111-2222-3333-444444444444}' LaunchPermission --com 2>&1)"
chk "reg sd: SYSTEM ACE decoded" "NT AUTHORITY\\SYSTEM" "$o"; chk "reg sd: COM rights spelled" "EXECUTE|EXECUTE_LOCAL|EXECUTE_REMOTE|ACTIVATE_LOCAL|ACTIVATE_REMOTE" "$o"; chk "reg sd: Everyone ACE with its own mask" "Everyone  EXECUTE|EXECUTE_LOCAL|ACTIVATE_LOCAL" "$o"
python3 -I -c "
import sys; sys.path.insert(0,'$ROOT/tests/winapp'); import fx_hive
open('$W/big.hive','wb').write(fx_hive.build({'keys':{'K':{'values':{'big':('bin',bytes(range(256))*100),'n':('qword',2**40+5)}}}}))"
o="$("$B" reg "$W/big.hive" get K big --json 2>&1)"; n="$(printf '%s' "$o" | pyj 'len(json.loads(json.dumps(d))[0]["hex"])//2')"; [ "$n" = "25600" ] && ok "reg: 25,600-byte value reassembled from big-data segments" || bad "reg big value size ($n)" "$o"
o="$("$B" reg "$W/big.hive" get K n 2>&1)"; chk "reg: REG_QWORD" "0x10000000005" "$o"
head -c 5000 "$W/big.hive" > "$W/trunc.hive"; : > "$W/empty.hive"; echo junk > "$W/junk.hive"
rc 3 "reg on a truncated hive" "$B" reg "$W/trunc.hive" ls ""; rc 3 "reg on an empty file" "$B" reg "$W/empty.hive" info; rc 3 "reg on a non-hive" "$B" reg "$W/junk.hive" info
rc 3 "reg: missing key" "$B" reg SYSTEM --win "$WIN" ls 'No\Such\Key'; rc 3 "reg: hive name without --win" "$B" reg SYSTEM ls ""
rc 2 "reg: unknown option" "$B" reg SYSTEM --win "$WIN" ls --bogus

echo "== inventory"
o="$("$B" inventory "$S32" -r --win "$WIN" --json 2>&1)"
chk "inventory --json counts: 5 PE candidates, 1 not PE" '"scanned":5,"not_pe":1,"failed":0,"count":4' "$o"
row() { printf '%s' "$o" | pyj "[f for f in d['files'] if f['name']=='$1'][0]$2"; }
[ "$(row contosoauth.dll "['version']")" = "10.0.22621.1" ] && ok "inventory: version from VERSIONINFO" || bad "inventory version" "$(row contosoauth.dll "['version']")"
[ "$(row contosoauth.dll "['company']")" = "Contoso Ltd" ] && ok "inventory: company" || bad "inventory company"
[ "$(row contosoauth.dll "['exports']")" = "3" ] && ok "inventory: export count" || bad "inventory exports" "$(row contosoauth.dll "['exports']")"
[ "$(row contosoauth.dll "['machine']")" = "x64" ] && ok "inventory: machine" || bad "inventory machine"
[ "$(row contoso.sys "['kind']")" = "driver" ] && [ "$(row contoso.sys "['is_driver']")" = "True" ] && ok "inventory: native-subsystem kernel importer is a driver" || bad "inventory driver kind" "$(row contoso.sys "['kind']")"
[ "$(row Contoso.Auth.winmd "['kind']")" = "winmd" ] && [ "$(row Contoso.Auth.winmd "['dotnet']")" = "True" ] && ok "inventory: .winmd is dotnet/winmd" || bad "inventory winmd kind"
[ "$(row contosoauth.dll "['tags']")" = "['com-server', 'rpc', 'rpc-server', 'service', 'winrt-server']" ] && ok "inventory: tags from exports and imports" || bad "inventory tags" "$(row contosoauth.dll "['tags']")"
[ "$(row contosoauth.dll "['services'][0]['name']")" = "ContosoAuth" ] && ok "inventory: ServiceDll maps the DLL to its service" || bad "inventory service join" "$(row contosoauth.dll "['services']")"
[ "$(row contosoown.exe "['services'][0]['name']")" = "ContosoOwn" ] && ok "inventory: ImagePath (with arguments) maps the EXE to its service" || bad "inventory exe join"
[ "$(row contoso.sys "['services'][0]['type']")" = "kernel-driver" ] && ok "inventory: relative System32\\drivers image path maps the driver" || bad "inventory driver join"
o2="$("$B" inventory "$S32/*.DLL" --json 2>&1)"; chk "inventory: glob matches case-insensitively" '"name":"contosoauth.dll"' "$o2"
o2="$("$B" inventory "$S32" -r --match 'own service' 2>&1)"; chk "inventory --match on the description" "contosoown.exe" "$o2"; nochk "inventory --match filters others out" "contoso.sys" "$o2"
o2="$("$B" inventory "$S32" -r --tag rpc-server --kind dll 2>&1)"; chk "inventory --tag/--kind" "contosoauth.dll" "$o2"; nochk "inventory --tag excludes non-tagged" "contosoown.exe" "$o2"
o2="$("$B" inventory "$S32" -r --csv 2>&1)"; chk "inventory --csv header" "path,name,size,version,product,company,description,machine,subsystem,kind,exports,imports,signed,tags" "$o2"
o2="$("$B" inventory "$S32/contosoauth.dll" --imports 2>&1)"; chk "inventory --imports lists import DLLs and calls of interest" "rpcrt4.dll" "$o2"; chk "inventory --imports calls of interest" "RpcServerRegisterIf3" "$o2"
rc 3 "inventory: nothing matches" "$B" inventory "$S32/nothing_here_*.dll"; rc 3 "inventory: an empty argument is not the current directory" "$B" inventory ""
rc 2 "inventory: no pattern" "$B" inventory --json; rc 2 "inventory: --json with --csv" "$B" inventory "$S32" --json --csv
rc 3 "inventory --win on a non-Windows folder" "$B" inventory "$S32" --win "$W"

echo "== services"
o="$("$B" inventory services ContosoAuth --win "$WIN" 2>&1)"
chk "services: share-process type" "share-process" "$o"; chk "services: svchost group" "contosogrp (2 services share it)" "$o"; chk "services: ServiceDll" 'service dll    %SystemRoot%\System32\contosoauth.dll' "$o"
chk "services: resolved on disk" "contosoauth.dll" "$(printf '%s' "$o" | grep 'on disk')"; chk "services: dependencies" "RpcSs, Contoso Dep" "$o"; chk "services: privileges" "SeTcbPrivilege, SeImpersonatePrivilege" "$o"; chk "services: file facts" "Contoso Auth Service  Contoso Ltd" "$o"
o="$("$B" inventory services ContosoOwn --win "$WIN" 2>&1)"; chk "services: delayed auto start" "auto-delayed" "$o"; chk "services: own-process image split from arguments" "contosoown.exe" "$o"
o="$("$B" inventory services ContosoDrv --win "$WIN" 2>&1)"; chk "services: driver type and boot start" "kernel-driver" "$o"; chk "services: boot start" "boot" "$o"
o="$("$B" inventory services --by contosoauth.dll --win "$WIN" --json 2>&1)"; [ "$(printf '%s' "$o" | pyj 'd["count"]')" = "1" ] && ok "services --by FILE: reverse lookup" || bad "services --by" "$o"
o="$("$B" inventory services 'Contoso*' --win "$WIN" --json 2>&1)"; [ "$(printf '%s' "$o" | pyj 'd["count"]')" = "4" ] && ok "services: glob" || bad "services glob" "$o"
o="$("$B" inventory services ContosoOther --win "$WIN" 2>&1)"; chk "services: ServiceDll missing on disk is reported" "missing.dll" "$o"; nochk "services: ... and not claimed as found" "on disk       /" "$o"
rc 3 "services: unknown service" "$B" inventory services NoSuchService --win "$WIN"; rc 2 "services: needs a hive source" "$B" inventory services ContosoAuth

echo "== winmd"
WM="$S32/WinMetadata/Contoso.Auth.winmd"
o="$("$B" winmd "$WM" 2>&1)"; chk "winmd summary: WinRT metadata" "(WinRT)" "$o"; chk "winmd summary: type kinds" "class 2; enum 1; interface 2; struct 1" "$o"; chk "winmd summary: contract" "Windows.Foundation.UniversalApiContract v1.0" "$o"
chk "winmd default: lists the types (kind + namespace.name)" "class     Contoso.Auth.ContosoToken" "$o"; chk "winmd default: ... all 6 and no 'showing' note for a small file" "// 6 type(s)" "$o"
nochk "winmd default: no namespace table (that is --summary)" "namespaces (" "$o"
o2="$("$B" winmd "$WM" --summary 2>&1)"; chk "winmd --summary: the namespace table" "namespaces (" "$o2"; nochk "winmd --summary: ... without the type list" "class     Contoso.Auth.ContosoToken" "$o2"
o2="$("$B" winmd "$WM" --limit 2 2>&1)"; chk "winmd default: --limit caps the list" "// 6 type(s) (showing 2)" "$o2"
o="$("$B" winmd "$WM" --type Contoso.Auth.IContosoToken --json 2>&1)"
t() { printf '%s' "$o" | pyj "d['types'][0]$1"; }
[ "$(t "['iid']")" = "11112222-3333-4444-5555-666677778888" ] && ok "winmd: IID from GuidAttribute" || bad "winmd iid" "$(t "['iid']")"
[ "$(t "['contract']")" = "Windows.Foundation.UniversalApiContract v1.0" ] && ok "winmd: ContractVersionAttribute" || bad "winmd contract"
[ "$(t "['methods'][1]['signature']")" = "Int32 GetToken(in String resource, out Int32 status)" ] && ok "winmd: method signature with in/out parameters" || bad "winmd signature" "$(t "['methods'][1]['signature']")"
[ "$(t "['methods'][2]['returns']")" = "Windows.Foundation.Collections.IVector<String>" ] && ok "winmd: generic instantiation in a signature" || bad "winmd generic" "$(t "['methods'][2]['returns']")"
[ "$(t "['methods'][0]['slot']"),$(t "['methods'][1]['slot']"),$(t "['methods'][4]['slot']")" = "6,7,10" ] && ok "winmd: vtable slots start at 6 (after IUnknown + IInspectable)" || bad "winmd slots"
[ "$(t "['methods'][0]['accessor']"),$(t "['methods'][3]['accessor']"),$(t "['methods'][4]['accessor']")" = "get,add,remove" ] && ok "winmd: property and event accessors" || bad "winmd accessors"
[ "$(t "['properties'][0]['name']"),$(t "['properties'][0]['getter']")" = "Scope,get_Scope" ] && ok "winmd: property" || bad "winmd property"
[ "$(t "['events'][0]['name']")" = "Changed" ] && ok "winmd: event" || bad "winmd event"
o="$("$B" winmd "$WM" --type Contoso.Auth.ContosoToken --json 2>&1)"
[ "$(t "['default_interface']")" = "Contoso.Auth.IContosoToken" ] && ok "winmd: DefaultAttribute on an InterfaceImpl" || bad "winmd default interface" "$(t "['default_interface']")"
[ "$(t "['iid']")" = "11112222-3333-4444-5555-666677778888" ] && ok "winmd: a class carries its default interface's IID" || bad "winmd class iid"
[ "$(t "['factories'][0]")" = "Contoso.Auth.IContosoTokenFactory" ] && ok "winmd: ActivatableAttribute factory (assembly suffix stripped)" || bad "winmd factory" "$(t "['factories']")"
[ "$(t "['interfaces'][0]['iid']")" = "11112222-3333-4444-5555-666677778888" ] && ok "winmd: implemented interface IID" || bad "winmd interface iid"
o="$("$B" winmd "$WM" --type Contoso.Auth.IContosoTokenFactory --json 2>&1)"; [ "$(t "['exclusive_to']")" = "Contoso.Auth.ContosoToken" ] && ok "winmd: ExclusiveToAttribute" || bad "winmd exclusive" "$(t "['exclusive_to']")"
o="$("$B" winmd "$WM" --type ContosoStatus --json 2>&1)"; [ "$(t "['kind']")" = "enum" ] && [ "$(t "['fields'][1]['name']"),$(t "['fields'][1]['value']")" = "Failed,1" ] && ok "winmd: enum members and values" || bad "winmd enum" "$o"
o="$("$B" winmd "$WM" --type ContosoPoint 2>&1)"; chk "winmd: struct fields" "Int32 X" "$o"
o="$("$B" winmd "$WM" --type Contoso.Auth.ContosoPoint.Detail 2>&1)"; chk "winmd: nested type is named Outer.Inner in the outer namespace" "class Contoso.Auth.ContosoPoint.Detail" "$o"
o="$("$B" winmd "$S32/WinMetadata" --ns Contoso.Auth --kind enum 2>&1)"; chk "winmd: a directory of .winmd files" "enum      Contoso.Auth.ContosoStatus" "$o"
o="$("$B" winmd "$WM" --find GetToken 2>&1)"; chk "winmd --find matches a method" "method Int32 GetToken" "$o"
o="$("$B" winmd "$WM" --type Contoso.Auth.ContosoToken --win "$WIN" --no-packages 2>&1)"
chk "winmd + --win: runtime class -> registered DLL" 'in-process  C:\Windows\System32\contosoauth.dll' "$o"; chk "winmd + --win: on-disk file facts" "10.0.22621.1  Contoso Auth Service" "$o"; chk "winmd + --win: CLSID" "clsid={11112222-3333-4444-5555-666677778888}" "$o"
rc 0 "winmd --link runs (RTTI cross-link) without error" "$B" winmd "$WM" --type Contoso.Auth.ContosoToken --win "$WIN" --link --no-packages
o="$("$B" winmd "$WM" --activation --win "$WIN" --no-packages 2>&1)"; chk "winmd --activation lists the class's registration" "registry: in-process" "$o"
head -c 300 "$WM" > "$W/trunc.winmd"; rc 3 "winmd: truncated file" "$B" winmd "$W/trunc.winmd"; rc 3 "winmd: a PE without a CLI header" "$B" winmd "$S32/contosoown.exe"; rc 3 "winmd: not a PE" "$B" winmd "$S32/notpe.dll"
rc 2 "winmd: unknown option" "$B" winmd "$WM" --bogus

echo "== com"
o="$("$B" com "$CLSID_A" --win "$WIN" 2>&1)"
chk "com: class name" "Contoso Auth Class" "$o"; chk "com: InprocServer32 + ThreadingModel" 'InprocServer32 C:\Windows\System32\contosoauth.dll   [Both]' "$o"; chk "com: ProgID" "Contoso.Auth.1" "$o"; chk "com: AppID block (RunAs)" "RunAs            Interactive User" "$o"; chk "com: server file on disk" "Contoso Auth Service" "$o"
o="$("$B" com "$CLSID_A" --win "$WIN" --json 2>&1)"; [ "$(printf '%s' "$o" | pyj 'len(d["results"])')" = "2" ] && ok "com: the WOW64 view with a different server is a second result" || bad "com wow64 view" "$o"
o="$("$B" com "$CLSID_SVC" --win "$WIN" --sd 2>&1)"; chk "com: LocalService resolved through the SYSTEM hive to its DLL" "service implemented by %SystemRoot%\System32\contosoauth.dll" "$o"; chk "com: launch ACL decoded" "allow S-1-1-0  Everyone" "$o"
o="$("$B" com "$CLSID_SVC" --win "$WIN" 2>&1)"; nochk "com: ACLs only with --sd" "allow S-1-1-0" "$o"; chk "com: ACE count still shown" "LaunchPermission  2 ACE(s)" "$o"
o="$("$B" com "$IID" --win "$WIN" 2>&1)"; chk "com: interface -> proxy/stub class -> DLL" "ProxyStub    {FFFFFFFF-1111-2222-3333-444444444444} -> C:\Windows\System32\contosoauth.dll" "$o"; chk "com: NumMethods" "NumMethods   9" "$o"
o="$("$B" com Contoso.Auth.1 --win "$WIN" 2>&1)"; chk "com: ProgID lookup" "CLSID $CLSID_A" "$o"
o="$("$B" com ContosoProxy --win "$WIN" 2>&1)"; chk "com: name search (single hit shows detail)" "ContosoProxyStub" "$o"
o="$("$B" com --server contosoauth.dll --win "$WIN" --json 2>&1)"; [ "$(printf '%s' "$o" | pyj 'len(d["results"])')" -ge 2 ] && ok "com --server: classes served by a file" || bad "com --server" "$o"
o="$("$B" com '{99999999-1111-2222-3333-444444444444}' --win "$WIN" 2>&1)"; chk "com: TypeLib" "1.0 [0] win64  C:\Windows\System32\contosoauth.dll" "$o"
o="$("$B" com '{00000000-0000-0000-0000-000000000000}' --win "$WIN" 2>&1)"; chk "com: unknown GUID is reported, not invented" "not found as CLSID, IID, AppID or TypeLib" "$o"
rc 1 "com: nothing found exits 1" "$B" com NoSuchThingAnywhere --win "$WIN"; rc 3 "com: no hive" "$B" com "$CLSID_A"; rc 2 "com: bad option" "$B" com "$CLSID_A" --bogus

echo "== db --winapp / sql --winapp"
DB="$W/wa.sqlite"
o="$("$B" db --winapp "$WIN" --out "$DB" --quiet 2>&1)"; chk "db --winapp builds the standalone database" "wa_services 4" "$o"
q() { "$B" sql --winapp "$WIN" --db "$DB" "$@" 2>/dev/null; }
[ "$(q "SELECT value FROM wa_meta WHERE key='schema_version'" --csv | tail -1)" -ge 12 ] && ok "sql --winapp: schema version recorded" || bad "winapp schema version"
[ "$(q "SELECT count(*) FROM wa_files" --csv | tail -1)" = "4" ] && ok "wa_files: 4 PE files (the non-PE is not a row)" || bad "wa_files count"
[ "$(q "SELECT implementation FROM wa_services WHERE name='ContosoAuth'" --csv | tail -1)" = '%SystemRoot%\System32\contosoauth.dll' ] && ok "wa_services: implementation" || bad "wa_services implementation"
[ "$(q "SELECT s.name FROM wa_services s JOIN wa_files f ON lower(f.path) = lower(s.on_disk) WHERE f.name='contosoauth.dll'" --csv | tail -1)" = "ContosoAuth" ] && ok "join wa_services -> wa_files on the on-disk path" || bad "service/file join"
[ "$(q "SELECT group_size FROM wa_services WHERE name='ContosoAuth'" --csv | tail -1)" = "2" ] && ok "wa_services: svchost group size" || bad "group size"
[ "$(q "SELECT count(*) FROM wa_imports WHERE dll='rpcrt4.dll'" --csv | tail -1)" = "1" ] && ok "wa_imports" || bad "wa_imports"
[ "$(q "SELECT server FROM wa_com_classes WHERE clsid='$CLSID_A' AND view='wow64'" --csv | tail -1)" = 'C:\Windows\SysWOW64\contosoauth.dll' ] && ok "wa_com_classes: WOW64 view row" || bad "wa_com_classes wow64"
[ "$(q "SELECT launch_acl LIKE '%Everyone%' FROM wa_com_appids WHERE local_service='ContosoAuth'" --csv | tail -1)" = "1" ] && ok "wa_com_appids: decoded ACL" || bad "wa_com_appids"
[ "$(q "SELECT proxy_dll FROM wa_com_interfaces WHERE iid='$IID'" --csv | tail -1)" = 'C:\Windows\System32\contosoauth.dll' ] && ok "wa_com_interfaces: proxy DLL" || bad "wa_com_interfaces"
[ "$(q "SELECT slot FROM wa_winrt_members WHERE type='Contoso.Auth.IContosoToken' AND name='GetToken'" --csv | tail -1)" = "7" ] && ok "wa_winrt_members: vtable slot" || bad "wa_winrt_members"
[ "$(q "SELECT t.iid FROM wa_winrt_types t JOIN wa_activation a ON a.class=t.full_name WHERE a.source='registry' AND t.kind='class'" --csv | tail -1)" = "11112222-3333-4444-5555-666677778888" ] && ok "join wa_winrt_types -> wa_activation" || bad "winrt/activation join"
[ "$(q "SELECT service FROM wa_activation WHERE class='Contoso.Auth.RemoteThing'" --csv | tail -1)" = "ContosoAuth" ] && ok "wa_activation: out-of-process server resolved to its service" || bad "out-of-process activation"
[ "$(q "SELECT dll FROM wa_activation WHERE class='Contoso.Pkg.Widget' AND source='package'" --csv | tail -1)" = "contosopkg.dll" ] && ok "wa_activation: class from a package manifest" || bad "package activation"
[ "$(q "SELECT count(*) FROM wa_packages WHERE name='Contoso.Example'" --csv | tail -1)" = "1" ] && ok "wa_packages" || bad "wa_packages"
[ "$(q "SELECT count(*) FROM wa_package_items WHERE kind='capability' AND name LIKE '%runFullTrust%'" --csv | tail -1)" = "1" ] && ok "wa_package_items: capability" || bad "wa_package_items"
[ "$(q "SELECT count(*) >= 0 FROM wa_rpc_nodes" --csv | tail -1)" = "1" ] && [ "$(q "SELECT count(*) >= 0 FROM wa_rpc_topology" --csv | tail -1)" = "1" ] && ok "wa_rpc_nodes / wa_rpc_edges / view wa_rpc_topology exist (schema 12)" || bad "wa_rpc tables"
o="$("$B" db --winapp "$WIN" --out "$W/rpc.sqlite" --only rpc --quiet 2>&1)"; chk "db --winapp --only rpc" "wa_rpc" "$(REVERSEME_X=1 "$B" db --winapp "$WIN" --out "$W/rpc.sqlite" --only rpc 2>&1)"
o="$("$B" sql --winapp "$WIN" --db "$DB" "DROP TABLE wa_files" 2>&1)"; rc=$?; { [ $rc -ne 0 ] && [ -f "$DB" ] && [ "$(q "SELECT count(*) FROM wa_files" --csv | tail -1)" = "4" ]; } && ok "sql --winapp is read-only (DROP refused, table intact)" || bad "sql --winapp write protection (rc=$rc)" "$o"
o="$("$B" db --winapp "$WIN" --out "$W/part.sqlite" --only com --quiet 2>&1)"; chk "db --winapp --only com" "wa_com_classes" "$o"; [ "$("$B" sql --winapp "$WIN" --db "$W/part.sqlite" "SELECT count(*) FROM wa_files" --csv 2>/dev/null | tail -1)" = "0" ] && ok "--only leaves the other tables empty" || bad "--only"
rc 3 "db --winapp on a non-Windows directory" "$B" db --winapp "$W" --out "$W/x.sqlite" --quiet; rc 2 "db --winapp --only with a bad part" "$B" db --winapp "$WIN" --out "$W/x.sqlite" --only nonsense
chk "help sql documents the tables" "wa_activation" "$("$B" help winapp-tables 2>&1)"

echo "== MCP winapp tool"
python3 -I "$ROOT/tests/winapp/mcp_check.py" "$B" "$WIN" > "$W/mcp.out" 2>&1; mrc=$?; cat "$W/mcp.out"; FAIL=$((FAIL + mrc))

echo "== appx / token (their own fixtures)"
for s in appx token; do bash "$ROOT/tests/winapp/$s.sh" "$B" > "$W/$s.out" 2>&1; r=$?; grep -c '^ok' "$W/$s.out" | sed "s/^/ok    $s.sh: checks passed: /"; grep '^FAIL' "$W/$s.out"; FAIL=$((FAIL + r)); done

echo "== the real Windows install (read-only; skipped when not mounted)"
RW=""; for c in /run/media/*/*/Windows/System32/config /mnt/*/Windows/System32/config; do [ -d "$c" ] && { RW="$(dirname "$(dirname "$(dirname "$c")")")/Windows"; break; }; done
if [ -z "$RW" ] || [ ! -r "$RW/System32/config" ]; then
  echo "skip  no mounted Windows installation found (checks against a real install were not run)"
else
  RDB="$W/real_rpc.sqlite"; "$B" db --winapp "$RW" --out "$RDB" --only services,rpc --quiet >/dev/null 2>&1
  rq() { "$B" sql --winapp "$RW" --db "$RDB" "$@" --csv 2>/dev/null | tail -1; }
  [ "$(rq "SELECT count(*) FROM wa_rpc_topology WHERE kind='implements' AND uuid LIKE 'cc105610%' AND opnum=17 AND dst='wlidsvc.dll'")" = "1" ] && ok "real: wa_rpc_topology: who handles opnum 17 of cc105610 -> wlidsvc.dll" || bad "real: wa_rpc_topology implements"
  [ "$(rq "SELECT label FROM wa_rpc_nodes WHERE id LIKE 'proc:cc105610%#17'")" = "WLIDCAcquireTokensEx" ] && ok "real: ... named WLIDCAcquireTokensEx" || bad "real: wa_rpc_nodes label"
  [ "$(rq "SELECT count(*) FROM wa_rpc_topology WHERE kind='hosted-by' AND src='XblAuthManager.dll'")" = "1" ] && ok "real: hosted-by edge XblAuthManager.dll -> its service" || bad "real: hosted-by"
  o="$("$B" inventory services XblAuthManager --win "$RW" 2>&1)"; chk "real: XblAuthManager is implemented by XblAuthManager.dll" "service dll    %SystemRoot%\\System32\\XblAuthManager.dll" "$o"
  chk "real: ... in the netsvcs svchost group" "svchost group  netsvcs" "$o"
  o="$("$B" inventory services GamingServices --win "$RW" 2>&1)"; chk "real: GamingServices is a packaged service" "package-service" "$o"; chk "real: ... whose image is in a WindowsApps package" "WindowsApps" "$o"
  o="$("$B" inventory services ClipSVC TokenBroker wlidsvc --win "$RW" --json 2>&1)"; [ "$(printf '%s' "$o" | pyj 'd["count"]')" = "3" ] && ok "real: ClipSVC, TokenBroker, wlidsvc resolved" || bad "real: auth-chain services" "$o"
  WM="$RW/System32/WinMetadata/Windows.Security.winmd"
  if [ -r "$WM" ]; then
    o="$("$B" winmd "$WM" --type Windows.Security.Authentication.Web.Core.WebTokenRequest --win "$RW" --no-packages --json 2>&1)"
    iid="$(printf '%s' "$o" | pyj 'd["types"][0]["iid"]')"; reg="$(printf '%s' "$o" | pyj 'd["types"][0]["activation"][0]["clsid"]')"
    [ -n "$iid" ] && [ "{$iid}" = "$reg" ] && ok "real: WebTokenRequest default-interface IID == the registry activation CLSID ($iid)" || bad "real: WebTokenRequest IID vs CLSID" "$iid / $reg"
    chk "real: WebTokenRequest is hosted by Windows.Security.Authentication.Web.Core.dll" "Windows.Security.Authentication.Web.Core.dll" "$o"
  else echo "skip  Windows.Security.winmd not found"; fi
  o="$("$B" com '{0134A8B2-3407-4B45-AD25-E9F7C92A80BC}' --win "$RW" 2>&1)"; chk "real: the XblAuthManager coclass is a LocalService" "LocalService   XblAuthManager" "$o"
  o="$("$B" com 097AD6B8-203B-4506-A509-02E4B11B6BB5 --win "$RW" 2>&1)"; chk "real: IXblAuthManager proxy/stub is XblAuthManagerProxy.dll" "XblAuthManagerProxy.dll" "$o"
  o="$("$B" inventory "$RW/System32" --win "$RW" --json 2>&1)"; n="$(printf '%s' "$o" | pyj 'd["scanned"]')"; f="$(printf '%s' "$o" | pyj 'd["failed"]')"
  [ "${n:-0}" -gt 2000 ] && [ "$f" = "0" ] && ok "real: System32 inventory ($n files, 0 unreadable)" || bad "real: System32 inventory ($n files, $f unreadable)"
fi

echo
if [ "$FAIL" -eq 0 ]; then echo "winapp: all checks passed"; else echo "winapp: $FAIL failure(s)"; fi
exit "$FAIL"
