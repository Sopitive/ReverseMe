#!/usr/bin/env bash
# tests/driver.sh [path/to/reverseme] -- the `driver` verb (docs/DRIVER.md): kernel-driver fixtures built here with clang + lld-link from
# tests/driver/*.c (own declarations, invented names), checked against known answers; real-install checks (read-only) skip when absent.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$(cd "$(dirname "${1:-$ROOT/build/reverseme}")" && pwd)/$(basename "${1:-$ROOT/build/reverseme}")"
W="${RM_DRIVER_SCRATCH:-$HOME/.cache/reverseme-etw/drvtest}"; mkdir -p "$W"
export REVERSEME_ANNOT_DIR="$W/annot"; mkdir -p "$REVERSEME_ANNOT_DIR"; export REVERSEME_CACHE_DIR="$W/cache"; mkdir -p "$REVERSEME_CACHE_DIR"
FAIL=0
export REVERSEME_DLL_ROOTS="$W"
[ -d "$W/annot" ] && mv "$W/annot" "$W/annot.old.$$"; mkdir -p "$W/annot"
ok()  { echo "ok    $1"; }
bad() { echo "FAIL  $1"; [ -n "${2:-}" ] && echo "      $(printf '%s' "$2" | head -c 600)"; FAIL=$((FAIL + 1)); }
chk() { case "$3" in *"$2"*) ok "$1";; *) bad "$1 (expected: $2)" "$3";; esac; }
for t in clang lld-link llvm-dlltool; do command -v $t >/dev/null || { echo "skip  driver fixtures ($t not installed)"; exit 0; }; done
T="$ROOT/tests/driver"; cd "$W"
for d in ntoskrnl wdfldr fltmgr; do llvm-dlltool -m i386:x86-64 -d "$T/$d.def" -l $d.lib || exit 2; done
CF=(--target=x86_64-pc-windows-msvc -O1 -ffreestanding -fno-stack-protector -fno-builtin -mgeneral-regs-only -fno-ident -funwind-tables -Wno-tautological-constant-out-of-range-compare)
for n in wdm wdf flt; do clang "${CF[@]}" -c "$T/fx_$n.c" -o fx_$n.obj || exit 2; done
lnk() { lld-link /nologo /driver /subsystem:native /entry:GsDriverEntry /nodefaultlib /out:$1.sys "${@:2}"; }
lnk fxwdm fx_wdm.obj ntoskrnl.lib; lnk fxwdf fx_wdf.obj ntoskrnl.lib wdfldr.lib; lnk fxflt fx_flt.obj ntoskrnl.lib fltmgr.lib
echo "== WDM fixture"
o="$("$B" driver "$W/fxwdm.sys" 2>&1)"
chk "kind" "fxwdm.sys: WDM" "$o"; chk "GsDriverEntry recognised" "[GsDriverEntry]" "$o"
chk "device name" '\Device\ContosoFix' "$o"; chk "symlink" '\DosDevices\ContosoFix' "$o"
chk "MJ create" "IRP_MJ_CREATE" "$o"; chk "MJ device control" "IRP_MJ_DEVICE_CONTROL" "$o"; chk "DriverUnload" "DriverUnload" "$o"; chk "AddDevice" "AddDevice" "$o"
chk "process notify callback" "CreateProcessNotifyRoutineEx" "$o"
for c in 00222000 00222003 00222007 00222400 00226405 80010100; do chk "ioctl 0x$c" "0x$c" "$o"; done
chk "ctl_code decoded" "CTL_CODE(0x22, 0x901, METHOD_IN_DIRECT, FILE_READ_ACCESS)" "$o"
n="$("$B" driver "$W/fxwdm.sys" --json | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(len(d["ioctls"]), len(d["dispatch"]))')"
[ "$n" = "11 4" ] && ok "json: 11 ioctls, 4 dispatch entries" || bad "json counts" "$n"
echo "== KMDF fixture"
o="$("$B" driver "$W/fxwdf.sys" 2>&1)"
chk "kind KMDF" "fxwdf.sys: KMDF" "$o"; chk "version from bind info" "version 1.33" "$o"
for a in WdfDriverCreate WdfIoQueueCreate WdfDeviceCreate WdfDeviceInitSetPnpPowerEventCallbacks; do chk "wdf call $a named" "$a" "$o"; done
for a in EvtDriverDeviceAdd EvtDriverUnload EvtDeviceD0Entry EvtDevicePrepareHardware EvtIoDeviceControl; do chk "callback $a" "$a" "$o"; done
for c in 00222800 00222804 00222808; do chk "wdf ioctl 0x$c" "0x$c" "$o"; done
echo "== minifilter fixture"
o="$("$B" driver "$W/fxflt.sys" 2>&1)"
chk "kind" "fxflt.sys: minifilter" "$o"; chk "registration version" "version 2.03" "$o"
chk "create pre/post" "IRP_MJ_CREATE" "$o"; chk "write op" "IRP_MJ_WRITE" "$o"; chk "cleanup op" "IRP_MJ_CLEANUP" "$o"
chk "unload callback" "FilterUnloadCallback" "$o"; chk "instance context" "context instance" "$o"; chk "comm port callbacks" "MessageNotifyCallback" "$o"
echo "== names / sql / scan"
o="$("$B" driver "$W/fxwdm.sys" --names 2>&1)"; chk "name proposals" "DispatchDeviceControl" "$o"
"$B" driver "$W/fxwdm.sys" --apply >/dev/null 2>&1
o="$("$B" names fxwdm.sys list 2>&1)"; chk "applied names visible" "DriverUnload" "$o"
o="$("$B" driver "$W/fxwdm.sys" --apply 2>&1)"; chk "second apply is idempotent" "0 named, 0 annotated" "$o"
"$B" db fxwdm.sys --driver >/dev/null 2>&1
o="$("$B" sql fxwdm.sys "SELECT count(*) FROM drv_ioctls" 2>&1)"; chk "sql drv_ioctls" "11" "$o"
o="$("$B" driver scan "$W/fx*.sys" 2>&1)"; chk "scan lists three drivers" "fxflt.sys" "$o"
echo "== mcp tool"
o="$(python3 -I "$ROOT/tests/mcp_client.py" "$B" driver '{"path":"'"$W"'/fxwdm.sys"}' 2>&1 | head -c 400)"
echo "== real install (read-only)"
V="$(ls -d /run/media/*/*/Windows/System32 2>/dev/null | head -1)"
if [ -n "$V" ] && [ -f "$V/drivers/null.sys" ]; then
  o="$("$B" driver "$V/drivers/null.sys" 2>&1)"; chk "null.sys: device name" '\Device\Null' "$o"; chk "null.sys: DriverUnload" "DriverUnload" "$o"
else echo "skip  real install not mounted"; fi
echo; [ $FAIL = 0 ] && echo "driver.sh: all passed" || { echo "driver.sh: $FAIL failure(s)"; exit 1; }
