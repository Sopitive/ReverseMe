// HelpVerbsDriver.cpp -- help entry (category: winapp): driver.
#include "help/HelpData.h"

namespace rmhelp {

void AddVerbsDriver(std::vector<VerbDoc>& v) {
    v.push_back({"driver", "", "winapp",
        "analyse an x64 kernel-mode driver: kind, DriverEntry, dispatch table, device names, IOCTLs, KMDF calls, minifilter, callbacks",
        "reverseme driver <module|file.sys> [--json] [--ioctls | --dispatch | --callbacks | --imports | --devices | --wdf | --filter]\n"
        "reverseme driver <module|file.sys> --names [--apply [--dry-run]]\n"
        "reverseme driver scan <dir|glob>... [-r] [--json]\n",
        "<module|file.sys> a driver name (searched like other verbs: REVERSEME_DLL_ROOTS) or the path of a .sys file\n"
        "scan              one table row per driver of a directory or pattern\n",
        "--json                  machine-readable output\n"
        "--ioctls, --dispatch, --callbacks, --imports, --devices, --wdf, --filter   show only that section (--devices lists every\n"
        "                        registry / path string too;  --wdf lists every named KMDF framework call)\n"
        "--names                 list name / note proposals;  --apply writes them as by=driver (an existing name always wins);\n"
        "                        --dry-run counts only\n"
        "scan:  -r descend;  --jobs N threads\n",
        "Kind (minifilter, KMDF, NDIS, storport, display miniport, audio, HID, WFP callout, bus, WDM) comes from the imports and\n"
        "the framework tables. The entry point is usually GsDriverEntry (security cookie, then the real DriverEntry), which is\n"
        "recognised by its shape. DriverEntry is followed through register copies and calls that receive the DRIVER_OBJECT to find\n"
        "the stores into MajorFunction[] (IRP_MJ_* names), DriverUnload, DriverStartIo and DriverExtension->AddDevice.\n"
        "IOCTLs: the device-control handlers (and KMDF EvtIoDeviceControl, whose code is the fifth argument) are followed from\n"
        "Irp->CurrentStackLocation->IoControlCode through copies, add / sub / lea and spills; compare chains and jump tables\n"
        "give one row per code, decoded as CTL_CODE(DeviceType, Function, Method, Access), with the internal functions and kernel\n"
        "APIs the case runs. KMDF: the WDF_BIND_INFO gives the version and the WdfFunctions variable; calls through\n"
        "WdfFunctions[index] are named from the public table order (src/driver/WdfNames.h, tools/driver/gen_wdf_names.py), and the\n"
        "callback structures given to WdfDriverCreate, WdfIoQueueCreate, WdfDeviceInitSetPnpPowerEventCallbacks ... are read.\n"
        "Minifilters: FLT_REGISTRATION (operations with pre / post callbacks, contexts, unload and instance callbacks). Callbacks:\n"
        "routines passed to Ps / Cm / Ob / Io / Ke / Flt registration APIs (stack-built structures included). Names: \\Device\\,\n"
        "\\DosDevices\\, \\??\\, ports and SDDL strings tied to the functions that use them. SQL: `db <m> --driver` (drv_dispatch,\n"
        "drv_ioctls, drv_callbacks). MCP: the `driver` tool. Limits: straight-line register tracking, no flow merging; a routine\n"
        "built at run time is listed as seen-but-unresolved. Details: docs/DRIVER.md. Exit codes: 0 ok, 2 usage, 3 unreadable.\n",
        "text: sections for names, dispatch table, IOCTLs, minifilter, callbacks and imports by kernel subsystem.\n"
        "--json: {module, kind, kinds[], entry, driver_entry, slots[], dispatch[], names[], ioctls[], callbacks[], filter, kmdf, imports[], notes[]}.\n",
        "reverseme driver xvdd.sys\n"
        "    kind, entry, device names, dispatch table, IOCTLs, callbacks\n"
        "reverseme driver gameflt.sys --filter\n"
        "    the minifilter's registered operations and callbacks\n"
        "reverseme driver scan 'C:/Windows/System32/drivers' \n"
        "    one row per driver: kind, dispatch entries, IOCTLs, callbacks\n"
        "reverseme driver tpm.sys --names --apply\n"
        "    name DriverEntry, the dispatch routines and callbacks\n",
        "etw sql names sdk",
        "all"});
}

} // namespace rmhelp
