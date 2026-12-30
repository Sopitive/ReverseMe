/* fx_wdf.c -- a KMDF-shaped driver fixture: WdfVersionBind with a WDF_BIND_INFO, framework calls through the WdfFunctions table
   (slot numbers = positions in the public WDFFUNCENUM), callback structures built on the stack, an EvtIoDeviceControl switch. */
#include "fx_km.h"
typedef PVOID WDFOBJ;
typedef struct { ULONG Size; ULONG pad; PVOID Component; ULONG Major, Minor, Build, FuncCount; PVOID FuncTable; PVOID Module; } WDF_BIND_INFO;
typedef struct { ULONG Size; ULONG pad; PVOID EvtDriverDeviceAdd; PVOID EvtDriverUnload; ULONG DriverInitFlags; ULONG DriverPoolTag; } WDF_DRIVER_CONFIG;
typedef struct { ULONG Size; ULONG DispatchType; ULONG PowerManaged; UCHAR AllowZeroLength; UCHAR DefaultQueue; USHORT pad; PVOID EvtIoDefault, EvtIoRead, EvtIoWrite, EvtIoDeviceControl, EvtIoInternalDeviceControl, EvtIoStop, EvtIoResume, EvtIoCanceledOnQueue; } WDF_IO_QUEUE_CONFIG;
typedef struct { ULONG Size; ULONG pad; PVOID D0Entry, D0EntryPost, D0Exit, D0ExitPre, PrepareHardware, ReleaseHardware; } WDF_PNPPOWER_EVENT_CALLBACKS;
_Static_assert(__builtin_offsetof(WDF_IO_QUEUE_CONFIG, EvtIoDeviceControl) == 0x28, "queue cfg");
IMP NTSTATUS NTAPI WdfVersionBind(DRIVER_OBJECT*, UNICODE_STRING*, WDF_BIND_INFO*, PVOID*);

#define IDX_WdfDeviceCreate 75
#define IDX_WdfDeviceInitSetPnpPowerEventCallbacks 55
#define IDX_WdfDriverCreate 116
#define IDX_WdfIoQueueCreate 152
#define IDX_WdfRequestComplete 263
PVOID* WdfFunctions_01033;
PVOID WdfDriverGlobals;
#define WDFCALL(idx, type) ((type)WdfFunctions_01033[idx])

static WDF_BIND_INFO g_bind = { sizeof(WDF_BIND_INFO), 0, (PVOID)L"KmdfLibrary", 1, 33, 0, 458, &WdfFunctions_01033, NULL };

typedef NTSTATUS (*PFN_DRIVERCREATE)(PVOID, PVOID, PVOID, PVOID, WDF_DRIVER_CONFIG*, WDFOBJ*);
typedef NTSTATUS (*PFN_QUEUECREATE)(PVOID, WDFOBJ, WDF_IO_QUEUE_CONFIG*, PVOID, WDFOBJ*);
typedef NTSTATUS (*PFN_DEVICECREATE)(PVOID, PVOID*, PVOID, WDFOBJ*);
typedef void (*PFN_PNPCB)(PVOID, PVOID, WDF_PNPPOWER_EVENT_CALLBACKS*);
typedef void (*PFN_REQCOMPLETE)(PVOID, WDFOBJ, NTSTATUS);

static ULONG g_n;
__attribute__((noinline)) static void OpRead(WDFOBJ r) { g_n += 1; WDFCALL(IDX_WdfRequestComplete, PFN_REQCOMPLETE)(WdfDriverGlobals, r, 0); }
__attribute__((noinline)) static void OpWrite(WDFOBJ r) { g_n += 2; ZwClose(NULL); }
__attribute__((noinline)) static void OpQuery(WDFOBJ r) { g_n += 3; ZwSetEvent(NULL, NULL); }

static void EvtIoDeviceControl(WDFOBJ queue, WDFOBJ req, ULONG64 outLen, ULONG64 inLen, ULONG code) {
    switch (code) {
    case CTL_CODE(0x22, 0xA00, 0, 0): OpRead(req); break;
    case CTL_CODE(0x22, 0xA01, 0, 0): OpWrite(req); break;
    case CTL_CODE(0x22, 0xA02, 0, 0): OpQuery(req); break;
    default: WDFCALL(IDX_WdfRequestComplete, PFN_REQCOMPLETE)(WdfDriverGlobals, req, STATUS_INVALID_DEVICE_REQUEST);
    }
}
static NTSTATUS EvtD0Entry(PVOID dev, int prev) { g_n += 4; return 0; }
static NTSTATUS EvtPrepareHardware(PVOID dev, PVOID raw, PVOID tr) { g_n += 5; return 0; }

static NTSTATUS EvtDriverDeviceAdd(WDFOBJ drv, PVOID deviceInit) {
    WDF_PNPPOWER_EVENT_CALLBACKS pnp = { sizeof(pnp), 0, (PVOID)EvtD0Entry, NULL, NULL, NULL, (PVOID)EvtPrepareHardware, NULL };
    WDFCALL(IDX_WdfDeviceInitSetPnpPowerEventCallbacks, PFN_PNPCB)(WdfDriverGlobals, deviceInit, &pnp);
    PVOID init = deviceInit; WDFOBJ dev, queue;
    NTSTATUS st = WDFCALL(IDX_WdfDeviceCreate, PFN_DEVICECREATE)(WdfDriverGlobals, &init, NULL, &dev);
    if (st < 0) return st;
    WDF_IO_QUEUE_CONFIG qc = { sizeof(qc), 1, 0, 0, 1, 0, NULL, NULL, NULL, (PVOID)EvtIoDeviceControl, NULL, NULL, NULL, NULL };
    return WDFCALL(IDX_WdfIoQueueCreate, PFN_QUEUECREATE)(WdfDriverGlobals, dev, &qc, NULL, &queue);
}
static void EvtDriverUnload(WDFOBJ drv) { ZwClose(NULL); }

__attribute__((noinline)) static NTSTATUS UserDriverEntry(DRIVER_OBJECT* d, UNICODE_STRING* reg) {
    WDF_DRIVER_CONFIG cfg = { sizeof(cfg), 0, (PVOID)EvtDriverDeviceAdd, (PVOID)EvtDriverUnload, 0, 0 };
    WDFOBJ h;
    return WDFCALL(IDX_WdfDriverCreate, PFN_DRIVERCREATE)(WdfDriverGlobals, d, reg, NULL, &cfg, &h);
}

__attribute__((noinline)) NTSTATUS FxDriverEntry(DRIVER_OBJECT* d, UNICODE_STRING* reg) {
    NTSTATUS st = WdfVersionBind(d, reg, &g_bind, &WdfDriverGlobals);
    if (st < 0) return st;
    return UserDriverEntry(d, reg);
}
__attribute__((noinline)) static void InitCookie(void) { g_n = 7; }
NTSTATUS GsDriverEntry(DRIVER_OBJECT* d, UNICODE_STRING* reg) { InitCookie(); return FxDriverEntry(d, reg); }
