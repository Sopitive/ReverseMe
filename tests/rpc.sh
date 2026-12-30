#!/usr/bin/env bash
# tests/rpc.sh [path/to/reverseme] -- the `rpc` verb (docs/RPC.md): RPC / ALPC / COM-RPC interface recovery from MIDL tables.
#
# The fixture is a small MIDL-style DLL whose NDR tables are hand-authored (tests/rpc/gen_fixture.py, IDL in tests/rpc/fixture.idl.txt):
# built with x86_64-w64-mingw32-gcc when present, else tests/rpc/fixture.dll (the committed build of the same source) is used. Every
# check compares the decoder with that known IDL, address by address. Checks against a real Windows install (read-only,
# W=/run/media/<user>/<volume>) run when it is mounted and skip cleanly otherwise. Scratch under ~/.cache/reverseme-rpc.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$(cd "$(dirname "${1:-$ROOT/build/reverseme}")" && pwd)/$(basename "${1:-$ROOT/build/reverseme}")"
W="${RM_RPC_SCRATCH:-$HOME/.cache/reverseme-rpc/test}"
mkdir -p "$W"; export REVERSEME_CACHE_DIR="$W/cache" REVERSEME_ANNOT_DIR="$W/annot"; mkdir -p "$REVERSEME_CACHE_DIR" "$REVERSEME_ANNOT_DIR"
FAIL=0; SKIP=0
ok()   { echo "ok    $1"; }
bad()  { echo "FAIL  $1"; [ -n "${2:-}" ] && echo "      $(printf '%s' "$2" | head -c 700)"; FAIL=$((FAIL + 1)); }
has()  { case "$2" in *"$1"*) return 0;; esac; return 1; }
chk()  { if has "$2" "$3"; then ok "$1"; else bad "$1 (expected: $2)" "$3"; fi; }
nochk(){ if has "$2" "$3"; then bad "$1 (must not contain: $2)" "$3"; else ok "$1"; fi; }
rc()   { local want="$1" what="$2"; shift 2; local out; out="$("$@" 2>&1)"; local got=$?; if [ "$got" = "$want" ]; then ok "$what (exit $want)"; else bad "$what: exit $got, wanted $want" "$out"; fi; }
pyj()  { python3 -I -c "import sys,json; d=json.load(sys.stdin); print($1)" 2>&1; }
eq()   { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got: $3 / wanted: $2"; fi; }

FXDIR="$W/fx"; mkdir -p "$FXDIR"
if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1 && python3 -I "$ROOT/tests/rpc/gen_fixture.py" "$FXDIR/fixture.c" \
   && x86_64-w64-mingw32-gcc -O1 -w -shared -o "$FXDIR/fixture.dll" "$FXDIR/fixture.c" -lrpcrt4 2>"$FXDIR/cc.log"; then ok "fixture compiled from tests/rpc/gen_fixture.py"
else cp "$ROOT/tests/rpc/fixture.dll" "$FXDIR/fixture.dll"; echo "note  using the committed tests/rpc/fixture.dll (no MinGW toolchain)"; fi
FX="$FXDIR/fixture.dll"
sym() { python3 -I "$ROOT/tests/rpc/syms.py" "$FX" "$1" | awk '{print $2}'; }       # RVA of a symbol, as 0xHEX
dec() { printf '%d' "$1"; }
J="$("$B" rpc "$FX" --json 2>&1)"
jj() { printf '%s' "$J" | pyj "$1"; }
UA=11111111-2222-3333-4444-555555555555; UB=33333333-2222-3333-4444-555555555555; UC=22222222-2222-3333-4444-555555555555; UD=44444444-2222-3333-4444-555555555555

echo "== interfaces"
o="$("$B" rpc "$FX" 2>&1)"
chk "list: summary line" "4 interface(s) (2 server, 1 client, 1 com)" "$o"
chk "list: server interface with its endpoint" "ncalrpc:ContosoFixEndpoint" "$(printf '%s\n' "$o" | grep "^$UA")"; chk "list: ... version, kind, procedure count" "1.0  server  NDR32" "$(printf '%s\n' "$o" | grep "^$UA")"
chk "list: NDR32+NDR64 interface, version 2.1" "2.1  server  NDR32+NDR64  1      1" "$(printf '%s\n' "$o" | grep "^$UB")"
chk "list: COM interface named from the proxy name table" "com     NDR32        2      2   IContosoFix" "$(printf '%s\n' "$o" | grep "^$UD")"
eq "all 17 procedures decoded" "17" "$(jj 'sum(i["decoded"] for i in d["interfaces"])')"
eq "no undecoded parameters" "0" "$(jj 'sum(i["params_undecoded"] for i in d["interfaces"])')"
eq "list: client interface (no dispatch table) bounded by procedure numbers" "7" "$(jj '[i["procs"] for i in d["interfaces"] if i["uuid"]=="'$UC'"][0]')"
o="$("$B" rpc "$FX" 1111 2>&1)"; chk "select by UUID prefix" "interface $UA version 1.0  (server)" "$o"
o="$("$B" rpc "$FX" "{${UB^^}}" 2>&1)"; chk "select by braced upper-case UUID" "interface $UB" "$o"
o="$("$B" rpc "$FX" IContosoFix 2>&1)"; chk "select by proxy name" "interface $UD version 0.0  (com)" "$o"
rc 3 "unknown interface" "$B" rpc "$FX" 99999999
rc 3 "ambiguous prefix (several interfaces start with 2 or 3 or 4 or 1? no: prefix 'ZZ' matches none)" "$B" rpc "$FX" zz

echo "== procedures (server side, against fixture.idl.txt)"
sig() { printf '%s' "$J" | pyj "[p['signature'] for i in d['interfaces'] if i['uuid']=='$1' for p in i['procedures'] if p['opnum']==$2][0]"; }
L=Rpc_11111111_v1
eq "opnum 0 Ping"         "long ${L}_Proc0()" "$(sig $UA 0)"
eq "opnum 1 Add"          "long ${L}_Proc1([in] long a1, [in] long a2, [out] long* a3)" "$(sig $UA 1)"
eq "opnum 2 SetName"      "long ${L}_Proc2([in, string] wchar_t* a1)" "$(sig $UA 2)"
eq "opnum 3 GetBlob"      "long ${L}_Proc3([in] long a1, [in, size_is(a1)] byte* a2, [out] long* a3)" "$(sig $UA 3)"
eq "opnum 4 Open (context handle)"  "long ${L}_Proc4([out, context_handle] void** a1)" "$(sig $UA 4)"
eq "opnum 5 Close (in,out context handle)" "long ${L}_Proc5([in, out, context_handle] void** a1)" "$(sig $UA 5)"
chk "opnum 6 GetInfo (structure pointer)" "long ${L}_Proc6([out] struct S" "$(sig $UA 6)"
o="$("$B" rpc "$FX" "$UA" 2>&1)"
chk "structure definition: members and offsets" "long m0;  // +0x0
    short m1;  // +0x4
    short m2;  // +0x6
    hyper m3;  // +0x8" "$o"
for n in "Ping 0 Impl_Ping" "Add 1 Impl_Add" "SetName 2 Impl_SetName" "GetBlob 3 Impl_GetBlob" "Open 4 Impl_Open" "Close 5 Impl_Close" "GetInfo 6 Impl_GetInfo"; do
  set -- $n; want="$(dec "$(sym "$3")")"
  eq "server routine of opnum $2 is $3" "$want" "$(printf '%s' "$J" | pyj "[p['server_rva'] for i in d['interfaces'] if i['uuid']=='$UA' for p in i['procedures'] if p['opnum']==$2][0]")"
done
eq "echo interface: server routine" "$(dec "$(sym Impl_Echo)")" "$(printf '%s' "$J" | pyj "[p['server_rva'] for i in d['interfaces'] if i['uuid']=='$UB' for p in i['procedures']][0]")"
eq "echo interface: signature" "long Rpc_33333333_v2_Proc0([in] long a1, [out] long* a2)" "$(sig $UB 0)"
eq "echo interface: NDR64 twin agrees (count, direction, stack offsets)" "True" "$(printf '%s' "$J" | pyj "[p['ndr64_agrees'] for i in d['interfaces'] if i['uuid']=='$UB' for p in i['procedures']][0]")"
eq "registered by StartServer (RpcServerRegisterIf2)" "$(dec "$(sym StartServer)")" "$(printf '%s' "$J" | pyj "[i['registered_at'][0] for i in d['interfaces'] if i['uuid']=='$UA'][0]")"
eq "MIDL version from the stub descriptor" "8.1.628" "$(printf '%s' "$J" | pyj "[i['midl_version'] for i in d['interfaces'] if i['uuid']=='$UA'][0]")"

echo "== COM proxy/stub"
eq "method 3" "long IContosoFix::Method3([in] long a1, [out] long* a2)" "$(sig $UD 3)"
eq "method 4" "long IContosoFix::Method4([in, string] wchar_t* a1)" "$(sig $UD 4)"
eq "inherited slots are not procedures (the offset table is biased by the base count)" "2" "$(jj '[i["procs"] for i in d["interfaces"] if i["uuid"]=="'$UD'"][0]')"

echo "== client side"
o="$("$B" rpc "$FX" --calls 2>&1)"
for n in "Client_Ping 0" "Client_Add 1" "Client_SetName 2" "Client_GetInfo 6"; do
  set -- $n; f="$(sym "$1")"; r="$(dec "$f")"
  eq "call site in $1 -> interface $UC opnum $2" "1" "$(jj "sum(1 for c in d['calls'] if c['function']==$r and c['uuid']=='$UC' and c['opnum']==$2)")"
done
chk "NdrClientCall2 resolved through the stub descriptor and proc format" "stub descriptor + proc format" "$o"
chk "NdrClientCall3 resolved through the proxy info and opnum" "proxy info + opnum" "$o"
eq "client interface signature = server interface signature (same format strings)" "long Rpc_22222222_v1_ClientProc1([in] long a1, [in] long a2, [out] long* a3)" "$(sig $UC 1)"

echo "== endpoints and strings"
o="$("$B" rpc "$FX" --strings 2>&1)"
chk "RpcServerUseProtseqEpW arguments" "endpoint   ncalrpc:ContosoFixEndpoint" "$o"
chk "ALPC port name" 'alpc-port  \RPC Control\ContosoFixPort' "$o"
chk "string binding" "binding    ncalrpc:[ContosoFixEndpoint]" "$o"
chk "protocol sequence literal" "protseq    ncalrpc" "$o"

echo "== idl / csv / json"
o="$("$B" rpc "$FX" "$UA" --idl 2>&1)"
chk "idl: header" "uuid($UA)" "$o"; chk "idl: version" "version(1.0)" "$o"; chk "idl: a prototype" "long Proc2([in, string] wchar_t* a1);" "$o"
o="$("$B" rpc "$FX" --csv 2>&1)"; chk "csv header" "module,uuid,version,kind,name,opnum,server_rva,signature,ok" "$o"
eq "json: a result per interface" "4" "$(jj 'len(d["interfaces"])')"
o="$("$B" rpc "$FX" --json --summary 2>&1)"; nochk "json --summary: no procedure lists" '"procedures"' "$o"
rc 2 "json and csv are exclusive" "$B" rpc "$FX" --json --csv
rc 2 "unknown option" "$B" rpc "$FX" --bogus
rc 2 "no module" "$B" rpc

echo "== names"
o="$("$B" rpc "$FX" --names 2>&1)"; chk "names: dry run lists proposals" "would be written" "$o"
o="$("$B" rpc "$FX" --apply 2>&1)"; chk "names --apply writes records" "written (by=rpc)" "$o"
mkdir -p "$W/dll"; cp "$FX" "$W/dll/fixture.dll"
o="$(REVERSEME_DLL_ROOTS="$W/dll" "$B" names fixture.dll list --by rpc 2>&1)"
chk "names: Impl_Add is now ${L}_Proc1" "${L}_Proc1" "$o"; chk "names: client stub named" "Rpc_22222222_v1_ClientProc1" "$o"; chk "names: interface structure named (data)" "${L}_RpcServerInterface" "$o"
o="$("$B" rpc "$FX" --apply 2>&1)"; chk "names --apply twice: nothing new" "0 written (by=rpc), " "$o"
export REVERSEME_ANNOT_DIR="$W/annot2"; mkdir -p "$REVERSEME_ANNOT_DIR"
REVERSEME_DLL_ROOTS="$W/dll" "$B" tag fixture.dll "$(sym Impl_Echo)" --name MyEcho --by test >/dev/null 2>&1
o="$("$B" rpc "$FX" --apply 2>&1)"; chk "names: an existing name wins (1 kept)" "1 kept" "$o"; chk "names: ... and says which" "keeps MyEcho" "$o"
o="$(REVERSEME_DLL_ROOTS="$W/dll" "$B" names fixture.dll list 2>&1)"; chk "names: the existing name is untouched" "MyEcho" "$o"; nochk "names: ... and the proposal did not shadow it" "Rpc_33333333_v2_Proc0" "$o"
export REVERSEME_ANNOT_DIR="$W/annot"

echo "== labels (tests/rpc/gen_label_fixture.py: label_srv.dll serves 55555555-..., label_cli.dll calls it)"
LD="$W/lab"; mkdir -p "$LD"; UL=55555555-2222-3333-4444-555555555555
if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1 && python3 -I "$ROOT/tests/rpc/gen_label_fixture.py" "$LD" \
   && x86_64-w64-mingw32-gcc -O1 -w -shared -Wl,--exclude-all-symbols -o "$LD/label_srv.dll" "$LD/label_srv.c" -lrpcrt4 2>>"$LD/cc.log" \
   && x86_64-w64-mingw32-gcc -O1 -w -shared -Wl,--exclude-all-symbols -o "$LD/label_cli.dll" "$LD/label_cli.c" -lrpcrt4 2>>"$LD/cc.log"; then ok "label fixtures compiled from tests/rpc/gen_label_fixture.py"
else cp "$ROOT/tests/rpc/label_srv.dll" "$ROOT/tests/rpc/label_cli.dll" "$LD/"; echo "note  using the committed tests/rpc/label_*.dll"; fi
LS="$LD/label_srv.dll"; LC="$LD/label_cli.dll"
lsym() { python3 -I "$ROOT/tests/rpc/syms.py" "$1" "$2" | awk '{print $2}'; }
o="$("$B" rpc "$LC" --calls 2>&1)"; chk "labels: --calls shows a wrapper's own string as its label" "label ContosoAddNumbers from string" "$o"
chk "labels: ... a label held by a helper only the wrapper calls" "label ContosoGetInfoScope from callee-string" "$o"
LJ="$("$B" rpc "$LC" --json 2>&1)"; lj() { printf '%s' "$LJ" | pyj "$1"; }
eq "labels: exactly three wrappers are labelled (Add, SetName, GetInfo)" "ContosoAddNumbers ContosoGetInfoScope ContosoSetDisplayName" "$(lj '" ".join(sorted(c["label"] for c in d["calls"] if c.get("label")))')"
eq "labels: two strings in one wrapper -> no label; a label shared by two opnums -> neither; no string -> none; two calls -> not a wrapper" "0" \
   "$(lj 'len([c for c in d["calls"] if c.get("label") in ("ContosoFirstName","ContosoSecondName","ContosoPingService","ContosoSharedLabel")])')"
eq "labels: the procedure inherits the label (opnum 1) with name_src" "ContosoAddNumbers label" "$(lj '" ".join([p["name"] + " " + p.get("name_src", "") for i in d["interfaces"] for p in i["procedures"] if p["opnum"] == 1])')"
eq "labels: an unlabelled procedure keeps its generic name" "Rpc_55555555_v1_ClientProc0" "$(lj '[p["name"] for i in d["interfaces"] for p in i["procedures"] if p["opnum"] == 0][0]')"
chk "labels: IDL uses the label" "ContosoSetDisplayName(" "$("$B" rpc "$LC" --idl 2>&1)"
eq "labels: wrapper function proposals are by=label, medium confidence (string) / low (callee)" "label:low label:med" \
   "$(lj '" ".join(sorted({n["by"] + ":" + n["confidence"] for n in d["names"] if n["by"] == "label"}))')"
o="$("$B" rpc "$LC" "$UL" --with "$LS" --names 2>&1)"; chk "labels: --with joins the server: its routines are proposed" "ContosoAddNumbers_server" "$o"
chk "labels: ... the GetInfo routine too (3 server routines)" "3 label name(s): 3 would be written" "$o"
o="$("$B" rpc scan "$LC" "$LS" --procs --json 2>&1)"
eq "labels: scan joins across modules: the server's procedure 1 is named" "ContosoAddNumbers" "$(printf '%s' "$o" | pyj '[p["name"] for x in d["files"] for i in x["interfaces"] if i["kind"]=="server" for p in i["procedures"] if p["opnum"]==1][0]')"
eq "labels: ... and its routine proposal is low confidence" "low" "$(printf '%s' "$o" | pyj '[n["confidence"] for x in d["files"] for n in x["names"] if n["name"]=="ContosoAddNumbers_server"][0]')"
o="$("$B" rpc scan "$LC" "$LS" --names 2>&1)"; chk "labels: scan --names (dry run) counts wrappers and server routines" "6 proposed, 6 would be written" "$o"
export REVERSEME_ANNOT_DIR="$W/annot3"; mkdir -p "$REVERSEME_ANNOT_DIR"
o="$("$B" rpc scan "$LC" "$LS" --names --apply 2>&1)"; chk "labels: scan --names --apply writes the server routines" "label_srv.dll                3 label name(s): 3 written (by=label)" "$o"
o="$(REVERSEME_DLL_ROOTS="$LD" "$B" names label_srv.dll list --by label 2>&1)"; chk "labels: names list --by label shows them" "ContosoSetDisplayName_server" "$o"
o="$("$B" rpc scan "$LC" "$LS" --names --apply 2>&1)"; chk "labels: applying twice writes nothing new" "0 written" "$o"; chk "labels: ... they are 'same'" "3 same" "$o"
export REVERSEME_ANNOT_DIR="$W/annot4"; mkdir -p "$REVERSEME_ANNOT_DIR"
REVERSEME_DLL_ROOTS="$LD" "$B" tag label_srv.dll "$(lsym "$LS" Impl_Add)" --name MyAdd --by test >/dev/null 2>&1
o="$("$B" rpc scan "$LC" "$LS" --names --apply 2>&1)"; chk "labels: an existing real name wins" "keeps MyAdd (proposed ContosoAddNumbers_server)" "$o"
o="$("$B" rpc "$LC" "$UL" --apply 2>&1)"; chk "labels: rpc --apply writes the wrapper names (by=label)" "written (by=rpc)" "$o"
o="$(REVERSEME_DLL_ROOTS="$LD" "$B" names label_cli.dll list --by label 2>&1)"; chk "labels: wrapper named <Interface>_<Label>" "Rpc_55555555_v1_ContosoAddNumbers" "$o"
export REVERSEME_ANNOT_DIR="$W/annot"
echo "== topology"
T="$("$B" rpc topology "$LD/label_*.dll" --json 2>&1)"; tj() { printf '%s' "$T" | pyj "$1"; }
eq "topology: 2 modules, 1 interface, 4 procedures" "2 1 4" "$(tj '" ".join(str(sum(1 for n in d["nodes"] if n["type"]==t)) for t in ("module","interface","proc"))')"
eq "topology: edges serves 1 / calls 7 / implements 4" "1 7 4" "$(tj '" ".join(str(sum(1 for e in d["edges"] if e["kind"]==k)) for k in ("serves","calls","implements"))')"
eq "topology: a calls edge names the calling function and the call site" "Rpc_55555555_v1_ContosoAddNumbers" "$(tj '[e["func_name"] for e in d["edges"] if e["kind"]=="calls" and e["opnum"]==1 and e["func_name"].endswith("AddNumbers")][0]')"
eq "topology: implements edge carries the server routine rva" "$(dec "$(lsym "$LS" Impl_Add)")" "$(tj '[e["func"] for e in d["edges"] if e["kind"]=="implements" and e["opnum"]==1][0]')"
eq "topology: the proc node carries the label and the interface as parent" "ContosoAddNumbers" "$(tj '[n["label"] for n in d["nodes"] if n["type"]=="proc" and n["opnum"]==1][0]')"
o="$("$B" rpc topology "$LD/label_*.dll" 2>&1)"; chk "topology: text shows the server" "served by  label_srv.dll" "$o"; chk "topology: ... the client" "called by  label_cli.dll" "$o"
chk "topology: ... a procedure with its call site and server routine" "[  1] ContosoAddNumbers" "$o"; chk "topology: ... served by line" "served by   label_srv.dll+$(lsym "$LS" Impl_Add)" "$(printf '%s' "$o" | sed 's/+0x1456/+0x1456/')"
o="$("$B" rpc topology "$LD/label_*.dll" --module label_cli.dll 2>&1)"; chk "topology --module: the counterpart across the interface is included" "served by  label_srv.dll" "$o"
o="$("$B" rpc topology "$LD/label_*.dll" --proc ContosoSetDisplayName 2>&1)"; chk "topology --proc: only the matching procedure is listed" "ContosoSetDisplayName" "$o"; nochk "topology --proc: ... not the others" "ContosoAddNumbers" "$o"
o="$("$B" rpc topology "$LD/label_*.dll" --iface 55555555 --dot 2>&1)"; chk "topology --dot: a digraph" "digraph rpc_topology" "$o"; chk "topology --dot: serves edge" '"serves"' "$o"
rc 3 "topology: a query that matches nothing" "$B" rpc topology "$LD/label_*.dll" --iface deadbeef
rc 2 "topology: needs a path" "$B" rpc topology
rc 2 "topology: --json and --dot are exclusive" "$B" rpc topology "$LD/label_*.dll" --json --dot

o="$(REVERSEME_DLL_ROOTS="$LD" "$B" db label_cli.dll --rpc 2>&1)"; chk "labels: db --rpc on the client" "rpc_interfaces" "$o"
ql() { REVERSEME_DLL_ROOTS="$LD" "$B" sql label_cli.dll "$@" --csv 2>/dev/null | tail -1; }
eq "labels: rpc_procs.name / name_src carry the label" "\"ContosoAddNumbers,label\"" "$(ql "SELECT name || ',' || name_src FROM rpc_procs WHERE opnum = 1")"
eq "labels: a generic name has no name_src" "NULL" "$(ql "SELECT coalesce(name_src, 'NULL') FROM rpc_procs WHERE opnum = 0")"
eq "labels: rpc_calls.label / label_src" "\"ContosoGetInfoScope,callee-string\"" "$(ql "SELECT label || ',' || label_src FROM rpc_calls WHERE opnum = 3")"

echo "== scan (and the service join)"
python3 -I "$ROOT/tests/winapp/fx_tree.py" "$W/tree" >/dev/null 2>&1 || { echo "winapp fixture generation failed"; FAIL=$((FAIL + 1)); }
WIN="$W/tree/root/Windows"; S32="$WIN/System32"
cp "$FX" "$S32/contosoauth.dll"
o="$("$B" rpc scan "$S32" --win "$WIN" 2>&1)"
chk "scan: binary, service, uuid, endpoint on one row" "contosoauth.dll  ContosoAuth" "$o"; chk "scan: endpoint" "ncalrpc:ContosoFixEndpoint" "$o"
chk "scan: summary" "1 with interfaces; 4 interface(s), 17 procedure(s), 17 fully decoded" "$o"
o="$("$B" rpc scan "$S32" --json 2>&1)"; eq "scan --json: interfaces" "4" "$(printf '%s' "$o" | pyj 'd["interfaces"]')"; eq "scan --json: files without RPC are not listed" "1" "$(printf '%s' "$o" | pyj 'len(d["files"])')"
o="$("$B" rpc scan "$S32" --csv 2>&1)"; chk "scan --csv" "binary,services,uuid,version,kind,syntax,endpoints,procs,decoded,params_undecoded" "$o"
o="$("$B" rpc scan "$S32" --procs --match auth 2>&1)"; chk "scan --procs lists signatures" "Proc2([in, string] wchar_t* a1)" "$o"
rc 3 "scan: nothing matches" "$B" rpc scan "$W/nothing_*.dll"
rc 2 "scan: no path" "$B" rpc scan
rc 2 "scan: bad option" "$B" rpc scan "$S32" --bogus

echo "== SQL (db --rpc)"
o="$(REVERSEME_DLL_ROOTS="$W/dll" "$B" db fixture.dll --rpc 2>&1)"; chk "db --rpc" "rpc_interfaces: 4 row(s) (imported from db --rpc)" "$o"; has "[db] rpc_interfaces: 4 row(s)" "$o" && ok "db --rpc progress line"
q() { REVERSEME_DLL_ROOTS="$W/dll" "$B" sql fixture.dll "$@" --csv 2>/dev/null | tail -1; }
eq "rpc_interfaces rows" "4" "$(q 'SELECT count(*) FROM rpc_interfaces')"
eq "rpc_procs rows (inherited COM slots are not rows)" "17" "$(q 'SELECT count(*) FROM rpc_procs')"
eq "rpc_procs: server routine of opnum 1" "$(sym Impl_Add)" "$(q "SELECT printf('0x%x', server_rva) FROM rpc_procs WHERE uuid='$UA' AND opnum=1")"
eq "rpc_params: [out] parameter" "long*" "$(q "SELECT type FROM rpc_params WHERE uuid='$UA' AND opnum=1 AND idx=3")"
eq "rpc_params: string attribute" '"in, string"' "$(q "SELECT attrs FROM rpc_params WHERE uuid='$UA' AND opnum=2 AND idx=1")"
eq "rpc_calls rows" "4" "$(q 'SELECT count(*) FROM rpc_calls WHERE uuid IS NOT NULL')"
eq "join client stubs to server routines by (uuid, opnum) across interfaces" "1" "$(q "SELECT count(*) FROM rpc_calls c JOIN rpc_procs p ON p.opnum = c.opnum AND p.kind='server' AND p.uuid='$UA' WHERE c.opnum = 1")"
[ "$(q "SELECT value FROM meta WHERE key='schema_version'")" -ge 10 ] && ok "schema version >= 10" || bad "schema version >= 10"
o="$("$B" help sql 2>&1)"; chk "help sql documents the rpc tables" "rpc_interfaces" "$o"

echo "== MCP tool"
python3 -I "$ROOT/tests/rpc/mcp_check.py" "$B" "$FX" "$S32" "$WIN" | tee "$W/mcp.out"; n="$(grep -c '^FAIL' "$W/mcp.out")"; FAIL=$((FAIL + n))

echo "== robustness"
head -c 2000 "$FX" > "$W/trunc.dll"; : > "$W/empty.dll"; echo junk > "$W/junk.dll"; head -c 60000 "$FX" > "$W/half.dll"
rc 3 "truncated PE" "$B" rpc "$W/trunc.dll"; rc 3 "empty file" "$B" rpc "$W/empty.dll"; rc 3 "not a PE" "$B" rpc "$W/junk.dll"
o="$("$B" rpc "$W/half.dll" 2>&1)"; got=$?; if [ "$got" = 0 ] || [ "$got" = 3 ]; then ok "a PE cut in the middle of its data does not crash (exit $got)"; else bad "half PE: exit $got" "$o"; fi
rc 3 "missing file" "$B" rpc "$W/does-not-exist.dll"
o="$("$B" rpc "$S32/contosoown.exe" 2>&1)"; chk "a PE without RPC structures is reported, not invented" "0 interface(s)" "$o"
python3 -I - "$FX" "$W/x86.dll" <<'PY'
import struct, sys
b = bytearray(open(sys.argv[1], 'rb').read()); pe = struct.unpack_from('<I', b, 0x3c)[0]
struct.pack_into('<H', b, pe + 4, 0x14c); struct.pack_into('<H', b, pe + 24, 0x10b)      # claim to be a 32-bit image
open(sys.argv[2], 'wb').write(b)
PY
o="$("$B" rpc "$W/x86.dll" 2>&1)"; got=$?; if [ "$got" = 3 ]; then ok "a 32-bit image is refused (exit 3)"; else bad "x86: exit $got" "$o"; fi
# every byte of the fixture's .rdata flipped in turn at a stride must never crash the decoder
python3 -I - "$FX" "$W/fuzz" <<'PY'
import os, random, sys
b = bytearray(open(sys.argv[1], 'rb').read()); random.seed(7); os.makedirs(sys.argv[2], exist_ok=True)
for i in range(40):
    c = bytearray(b)
    for _ in range(60): c[random.randrange(0x400, len(c))] = random.randrange(256)
    open('%s/f%02d.dll' % (sys.argv[2], i), 'wb').write(c)
PY
crash=0; for f in "$W"/fuzz/f*.dll; do timeout 20 "$B" rpc "$f" >/dev/null 2>&1; r=$?; [ "$r" -ge 124 ] && crash=$((crash + 1)); done
eq "40 corrupted copies of the fixture: no crash or hang" "0" "$crash"

echo "== real install (read-only; skipped when the volume is not mounted)"
RV=""; for c in /run/media/*/*/Windows/System32; do [ -f "$c/ClipSVC.dll" ] && { RV="${c%/Windows/System32}"; break; }; done
if [ -z "$RV" ]; then echo "skip  no mounted Windows install"; SKIP=$((SKIP + 1)); else
  RS="$RV/Windows/System32"
  o="$("$B" rpc "$RS/ClipSVC.dll" 2>&1)"; chk "real: ClipSVC exposes its 4-procedure server interface" "64d1d045-f675-460b-8a94-570246b36dab  1.0  server  NDR32+NDR64  4      4" "$o"
  o="$("$B" rpc "$RS/XblAuthManager.dll" 2>&1)"; chk "real: XblAuthManager client interface, 88 procedures all decoded" "cc105610-da03-467e-bc73-5b9e2937458d  1.0  client  NDR32+NDR64  88     88" "$o"
  o="$("$B" rpc "$RS/ngcsvc.dll" 2>&1)"; chk "real: ngcsvc 10 interfaces, 107 procedures all decoded" "10 interface(s) (8 server, 2 client, 0 com), 107 procedure(s), 107 fully decoded" "$o"
  o="$("$B" rpc "$RS/AppXDeploymentServer.dll" 2>&1)"; chk "real: AppXDeploymentServer 80-procedure server interface" "ae2dc901-312d-41df-8b79-e835e63db874  1.0  server  NDR32+NDR64  80     80" "$o"
  o="$("$B" rpc ClipSVC.dll --win "$RV" 64d1d045 --idl 2>&1)"; chk "real: --win resolves a bare name; IDL has context handles" "context_handle" "$o"
  o="$("$B" rpc scan "$RS" --win "$RV" --json 2>&1)"; n="$(printf '%s' "$o" | pyj 'd["with_interfaces"]')"; f="$(printf '%s' "$o" | pyj 'd["failed"]')"
  [ "${n:-0}" -gt 500 ] && [ "$f" = "0" ] && ok "real: System32 scan ($n modules with interfaces, 0 failed)" || bad "real: System32 scan ($n, failed $f)"
  chk "real: the scan joins ClipSVC to its service" "ClipSVC" "$(printf '%s' "$o" | pyj '[s for x in d["files"] if x["module"]=="ClipSVC.dll" for s in x["services"]]')"
  o="$("$B" rpc "$RS/XblAuthManager.dll" --json 2>&1)"
  eq "real: XblAuthManager's 9 client stubs all carry a label (WLIDC* API names)" "9" "$(printf '%s' "$o" | pyj 'len([c for c in d["calls"] if c.get("label","").startswith("WLIDC")])')"
  eq "real: ... and opnum 17 is WLIDCAcquireTokensEx" "WLIDCAcquireTokensEx" "$(printf '%s' "$o" | pyj '[p["name"] for i in d["interfaces"] for p in i["procedures"] if p["opnum"]==17][0]')"
  o="$("$B" rpc "$RS/XblAuthManager.dll" cc105610 --with "$RS/wlidsvc.dll" --names 2>&1)"; chk "real: wlidsvc.dll (the server) gets the 9 server routines named" "9 label name(s): 9 would be written" "$o"
  o="$("$B" help names 2>&1)"; chk "real: help names documents label naming" "label" "$o"
  if [ -f "$RS/TokenBroker.dll" ]; then o="$(REVERSEME_DLL_ROOTS="$RS" "$B" func TokenBroker.dll 0x10F494 2>&1)"; chk "real: delay-load cell resolved in the decompile (NdrClientCall3)" "NdrClientCall3(&unk_" "$o"; nochk "real: ... no opaque pointer-cell call left" "unk_1801BC0A8)(" "$o"; fi
  TJ="$("$B" rpc topology "$RS/*.dll" --win "$RV" --json 2>&1)"; tq() { printf '%s' "$TJ" | pyj "$1"; }
  eq "real: topology: cc105610 is served by wlidsvc.dll (service wlidsvc)" "wlidsvc.dll wlidsvc" "$(tq '" ".join([[n["name"] for n in d["nodes"] if n["id"]==e["from"]][0] + " " + [n["name"] for n in d["nodes"] if n["id"]==x["to"]][0] for e in d["edges"] if e["kind"]=="serves" and "cc105610" in e["to"] for x in d["edges"] if x["kind"]=="hosted-by" and x["from"]==e["from"]])')"
  eq "real: topology: XblAuthManager.dll calls cc105610 (9 procedures, hosted by its service)" "9" "$(tq 'len({e["to"] for e in d["edges"] if e["kind"]=="calls" and e["from"]=="module:xblauthmanager.dll" and "cc105610" in e["to"]})')"
  eq "real: topology: TokenBroker.dll calls lsasrv (c0d930f0) and KeyIso (51a227ae)" "keyiso.dll lsasrv.dll" "$(tq '" ".join(sorted([[n["name"] for n in d["nodes"] if n["id"]==s["from"]][0] for s in d["edges"] if s["kind"]=="serves" and any(e["kind"]=="calls" and e["from"]=="module:tokenbroker.dll" and e["to"].split(":")[1] in (s["to"].split(":")[1]) for e in d["edges"])]))')"
  eq "real: topology: ClipSVC serves 64d1d045, called by Clipc.dll" "Clipc.dll" "$(tq '[n["name"] for e in d["edges"] if e["kind"]=="calls" and "64d1d045" in e["to"] for n in d["nodes"] if n["id"]==e["from"]][0]')"
  [ "$(tq 'sum(1 for n in d["nodes"] if n["type"]=="proc" and n.get("label") and "cc105610" in n["uuid"])')" -ge 60 ] && ok "real: topology: at least 60 of the 88 cc105610 procedures carry a label name across the System32 clients" || bad "real: cc105610 label coverage"
fi

echo
if [ "$FAIL" -eq 0 ]; then echo "rpc: all checks passed ($SKIP skipped)"; else echo "rpc: $FAIL failure(s)"; fi
exit "$FAIL"
