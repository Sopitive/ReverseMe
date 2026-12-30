/* fx_wdm.c -- a WDM driver fixture: GsDriverEntry -> DriverEntry, device + symbolic link, MajorFunction[], DriverUnload, AddDevice, a process
   notify callback and two device-control handlers (a dense 8-case switch = jump table, and a sparse compare chain). Known answers in tests/driver.sh. */
#include "fx_km.h"
static ULONG g_cookie = 0x2B992DDF;
static ULONG g_state;

static NTSTATUS Finish(IRP* irp) { IofCompleteRequest(irp, 0); return STATUS_SUCCESS; }
static NTSTATUS DispatchCreateClose(PVOID dev, IRP* irp) { g_state++; return Finish(irp); }

__attribute__((noinline)) static NTSTATUS OpQueryVersion(IRP* irp) { g_state += 1; PVOID p = ExAllocatePoolWithTag(1, 64, 'xFtC'); if (p) ExFreePoolWithTag(p, 'xFtC'); return Finish(irp); }
__attribute__((noinline)) static NTSTATUS OpReset(IRP* irp) { g_state = 0; return Finish(irp); }
__attribute__((noinline)) static NTSTATUS OpWait(IRP* irp) { KeDelayExecutionThread(0, 0, NULL); return Finish(irp); }
__attribute__((noinline)) static NTSTATUS OpClose(IRP* irp) { ZwClose(NULL); return Finish(irp); }
__attribute__((noinline)) static NTSTATUS OpEvent(IRP* irp) { PVOID h; ZwCreateEvent(&h, 0, NULL, 0, 0); return Finish(irp); }
__attribute__((noinline)) static NTSTATUS OpSetEvent(IRP* irp) { ZwSetEvent(NULL, NULL); return Finish(irp); }
__attribute__((noinline)) static NTSTATUS OpAlloc(IRP* irp) { PVOID p = ExAllocatePoolWithTag(0, 128, 'bFtC'); return p ? Finish(irp) : STATUS_INVALID_DEVICE_REQUEST; }
__attribute__((noinline)) static NTSTATUS OpFree(IRP* irp) { ExFreePoolWithTag(NULL, 'bFtC'); return Finish(irp); }

static NTSTATUS DispatchIoctl(PVOID dev, IRP* irp) {
    ULONG code = irp->CurrentStackLocation->IoControlCode;
    switch (code) {
    case CTL_CODE(0x22, 0x800, 0, 0): return OpQueryVersion(irp);
    case CTL_CODE(0x22, 0x800, 1, 0): return OpReset(irp);
    case CTL_CODE(0x22, 0x800, 2, 0): return OpWait(irp);
    case CTL_CODE(0x22, 0x800, 3, 0): return OpClose(irp);
    case CTL_CODE(0x22, 0x801, 0, 0): return OpEvent(irp);
    case CTL_CODE(0x22, 0x801, 1, 0): return OpSetEvent(irp);
    case CTL_CODE(0x22, 0x801, 2, 0): return OpAlloc(irp);
    case CTL_CODE(0x22, 0x801, 3, 0): return OpFree(irp);
    }
    return STATUS_INVALID_DEVICE_REQUEST;
}

__attribute__((noinline)) static void NoteA(void) { g_state += 10; }
__attribute__((noinline)) static void NoteB(void) { g_state += 20; ZwClose(NULL); }
__attribute__((noinline)) static void NoteC(void) { g_state += 30; ZwSetEvent(NULL, NULL); }
static NTSTATUS DispatchInternal(PVOID dev, IRP* irp) {
    ULONG code = irp->CurrentStackLocation->IoControlCode;
    if (code == CTL_CODE(0x22, 0x900, METHOD_BUFFERED, FILE_ANY_ACCESS)) NoteA();
    else if (code == CTL_CODE(0x22, 0x901, METHOD_IN_DIRECT, FILE_READ_ACCESS)) NoteB();
    else if (code == CTL_CODE(0x8001, 0x40, METHOD_BUFFERED, FILE_ANY_ACCESS)) NoteC();
    else return STATUS_INVALID_DEVICE_REQUEST;
    return Finish(irp);
}

static void ProcNotify(PVOID process, PVOID pid, PVOID info) { g_state += pid != NULL; ZwSetEvent(NULL, NULL); }
static void Unload(DRIVER_OBJECT* d) { ZwClose(NULL); }
static NTSTATUS AddDev(DRIVER_OBJECT* d, PVOID pdo) { g_state += 100; return STATUS_SUCCESS; }

__attribute__((noinline)) NTSTATUS DriverEntry(DRIVER_OBJECT* d, UNICODE_STRING* reg) {
    UNICODE_STRING dev, link; PVOID obj;
    RtlInitUnicodeString(&dev, L"\\Device\\ContosoFix");
    RtlInitUnicodeString(&link, L"\\DosDevices\\ContosoFix");
    NTSTATUS st = IoCreateDevice(d, 0, &dev, 0x22, 0, 0, &obj);
    if (st < 0) return st;
    IoCreateSymbolicLink(&link, &dev);
    d->MajorFunction[IRP_MJ_CREATE] = DispatchCreateClose;
    d->MajorFunction[IRP_MJ_CLOSE] = DispatchCreateClose;
    d->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchIoctl;
    d->MajorFunction[15] = DispatchInternal;
    d->DriverUnload = (PVOID)Unload;
    d->DriverExtension->AddDevice = (PVOID)AddDev;
    PsSetCreateProcessNotifyRoutineEx((PVOID)ProcNotify, 0);
    return STATUS_SUCCESS;
}

__attribute__((noinline)) static void InitCookie(void) { if (g_cookie == 0 || g_cookie == 0x2B992DDFA232ull) KeBugCheckEx(0xF7, 0, 0, 0, 0); g_state = ~g_cookie; }
NTSTATUS GsDriverEntry(DRIVER_OBJECT* d, UNICODE_STRING* reg) { InitCookie(); return DriverEntry(d, reg); }
