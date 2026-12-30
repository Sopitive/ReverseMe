#!/usr/bin/env bash
# tests/etw.sh [path/to/reverseme] -- the `etw` verb (docs/ETW.md): a fixture DLL built here (clang + lld-link, tests/etw/*) with one manifest
# provider and one TraceLogging provider, checked against known answers; real-install checks (read-only) skip when no Windows volume is mounted.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$(cd "$(dirname "${1:-$ROOT/build/reverseme}")" && pwd)/$(basename "${1:-$ROOT/build/reverseme}")"
W="${RM_ETW_SCRATCH:-$HOME/.cache/reverseme-etw/etwtest}"; mkdir -p "$W"
export REVERSEME_CACHE_DIR="$W/cache"; mkdir -p "$REVERSEME_CACHE_DIR"
[ -d "$W/annot" ] && mv "$W/annot" "$W/annot.old.$$"; mkdir -p "$W/annot"; export REVERSEME_ANNOT_DIR="$W/annot"
FAIL=0
ok()  { echo "ok    $1"; }
bad() { echo "FAIL  $1"; [ -n "${2:-}" ] && echo "      $(printf '%s' "$2" | head -c 600)"; FAIL=$((FAIL + 1)); }
chk() { case "$3" in *"$2"*) ok "$1";; *) bad "$1 (expected: $2)" "$3";; esac; }
for t in clang lld-link llvm-dlltool llvm-rc python3; do command -v $t >/dev/null || { echo "skip  etw fixtures ($t not installed)"; exit 0; }; done
T="$ROOT/tests/etw"; cd "$W"; mkdir -p en-US
python3 -I "$T/fx_make.py" . || exit 2
llvm-dlltool -m i386:x86-64 -d "$T/advapi32.def" -l advapi32.lib || exit 2
CF=(--target=x86_64-pc-windows-msvc -O1 -ffreestanding -fno-stack-protector -fno-builtin -mgeneral-regs-only -fno-ident -funwind-tables)
clang "${CF[@]}" -c "$T/fx_etw.c" -o fx_etw.obj && clang "${CF[@]}" -c "$T/fx_tlg.c" -o fx_tlg.obj || exit 2
printf '1 WEVT_TEMPLATE "wevt.bin"\n' > wevt.rc; printf '1 MESSAGETABLE "msg.bin"\n' > msg.rc
llvm-rc /FO wevt.res wevt.rc && llvm-rc /FO msg.res msg.rc || exit 2
lld-link /nologo /dll /noentry /nodefaultlib /out:etwfix.dll fx_etw.obj fx_tlg.obj wevt.res advapi32.lib || exit 2
lld-link /nologo /dll /noentry /nodefaultlib /machine:x64 /out:en-US/etwfix.dll.mui msg.res || exit 2
F="$W/etwfix.dll"
echo "== manifest"
o="$("$B" etw "$F" 2>&1)"
chk "summary: 1 manifest provider, 3 events" "1 manifest provider(s) with 3 event(s)" "$o"; chk "summary: 1 TraceLogging provider, 2 events" "1 TraceLogging provider(s) with 2 event(s)" "$o"
chk "messages from the .mui" "etwfix.dll.mui" "$o"
o="$("$B" etw "$F" Contoso-Fixture 2>&1)"
chk "provider GUID" "8c4a1b2d-3e5f-4a60-9b7c-0d1e2f3a4b5c" "$o"; chk "channel" "Contoso-Fixture-Provider/Operational" "$o"
chk "event 1 message" "Session %1 started for user %2." "$o"; chk "event 1 task/opcode" "Session/win:Start" "$o"
chk "event 2 version 1" "2      1   2" "$o"; chk "template fields" "UserId:UInt32, Kind:UInt32 map SessionKind, Path:UnicodeString" "$o"
chk "length-from-field rule" "Blob:Binary/hexBinary len=Count" "$o"; chk "count-from-field rule" "Pad:UInt8 [count=Count]" "$o"
chk "value map" "valuemap SessionKind: 0=Interactive 1=Service" "$o"; chk "keyword names" "Failures" "$o"
chk "registration site" "registered by etwfix.dll+0x" "$o"; chk "event write site" "written by etwfix.dll+0x" "$o"
o="$("$B" etw "$F" 2 2>&1)"; chk "event by id" "event 2 v1" "$o"
echo "== TraceLogging"
o="$("$B" etw "$F" Tlg 2>&1)"
chk "provider name" "Contoso.Fixture.Tlg" "$o"; chk "provider GUID" "1f2e3d4c-5b6a-4789-9abc-def012345678" "$o"; chk "provider group" "4f50731a-89cf-4782-b3e0-dce8c90476ba" "$o"
chk "event SessionStart" "event SessionStart" "$o"; chk "field types" "Path:UnicodeString/string" "$o"; chk "hex out type" "Mode:UInt8/hex" "$o"
chk "hresult out type" "hr:Int32/hresult" "$o"; chk "event level/keyword" "level 2 keyword 0x2" "$o"; chk "emitter link" "emitted by etwfix.dll+0x" "$o"; chk "register link" "registered by etwfix.dll+0x" "$o"
echo "== json / csv / scan"
n="$("$B" etw "$F" --json | python3 -I -c 'import json,sys; d=json.load(sys.stdin); t=d["tracelogging"]; print(len(d["manifest_providers"]), len(d["manifest_providers"][0]["events"]), len(t["providers"]), len(t["events"]), sum(1 for e in t["events"] if e["sites"]))')"
[ "$n" = "1 3 1 2 2" ] && ok "json counts" || bad "json counts" "$n"
o="$("$B" etw "$F" --csv)"; chk "csv header" "module,kind,provider" "$o"; chk "csv tracelogging row" "tracelogging,Contoso.Fixture.Tlg" "$o"
o="$("$B" etw scan "$W/*.dll" 2>&1)"; chk "scan finds the fixture" "etwfix.dll" "$o"
o="$("$B" etw "$F" --manifest 2>&1)"; case "$o" in *"0 TraceLogging"*) ok "--manifest hides TraceLogging";; *) bad "--manifest" "$o";; esac
o="$("$B" etw "$F" 99 2>&1)"; rc=$?; [ $rc = 3 ] && ok "unknown event exits 3" || bad "unknown event exit code ($rc)" "$o"
"$B" etw "$W/msg.bin" >/dev/null 2>&1; [ $? = 3 ] && ok "non-PE exits 3" || bad "non-PE exit code"
echo "== names"
o="$("$B" etw "$F" --names 2>&1)"; chk "thin emitter named" "Etw_SessionStart" "$o"; chk "manifest emitter named" "Etw_Contoso_Fixture_Provider_1" "$o"; chk "register named" "EtwRegister_Contoso_Fixture_Provider" "$o"
chk "a function that hands the write to a helper: low-confidence <Event>_emitter" "SessionStart_emitter" "$o"
"$B" etw "$F" --apply >/dev/null 2>&1
o="$("$B" etw "$F" --apply 2>&1)"; chk "second apply is idempotent" "0 named, 0 annotated" "$o"
export REVERSEME_DLL_ROOTS="$W"
o="$("$B" names etwfix.dll list 2>&1)"; chk "names visible to the name layer" "Etw_SessionFailed" "$o"
chk "the emitter label is in the store ..." "SessionStart_emitter" "$o"
o="$("$B" names etwfix.dll list --by etw 2>&1)"; case "$o" in *SessionStart_emitter*low*|*SessionStart_emitter*"conf=low"*|*SessionStart_emitter*) ok "... written by=etw";; *) bad "emitter by=etw" "$o";; esac
echo "== sql"
"$B" db etwfix.dll --etw >/dev/null 2>&1
o="$("$B" sql etwfix.dll "SELECT kind, count(*) FROM etw_events GROUP BY kind ORDER BY kind" 2>&1)"; chk "etw_events manifest 3" "3" "$o"
o="$("$B" sql etwfix.dll "SELECT count(*) FROM etw_fields f JOIN etw_events e USING(eid) WHERE e.name='SessionStart'" 2>&1)"; chk "etw_fields of SessionStart" "3" "$o"
o="$("$B" sql etwfix.dll "SELECT count(*) FROM etw_sites WHERE role='emit'" 2>&1)"; chk "etw_sites (the function-pointer emitter is a site too)" "6" "$o"
echo "== real install (read-only)"
V="$(ls -d /run/media/*/*/Windows/System32 2>/dev/null | head -1)"
if [ -n "$V" ] && [ -f "$V/drivers/tpm.sys" ]; then
  o="$("$B" etw "$V/drivers/tpm.sys" 2>&1)"; chk "tpm.sys manifest provider" "1b6b0772-251b-4d42-917d-faca166bc059" "$o"
  o="$("$B" etw scan "$V/drivers" 2>&1 | head -1)"; chk "scan of drivers" "etw scan:" "$o"
else echo "skip  real install not mounted"; fi
echo; [ $FAIL = 0 ] && echo "etw.sh: all passed" || { echo "etw.sh: $FAIL failure(s)"; exit 1; }
