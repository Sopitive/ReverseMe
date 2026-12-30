/* fx_km.h -- the few kernel-mode types the driver fixtures need, declared here from scratch (no WDK headers) at the documented x64 layouts. */
#pragma once
typedef unsigned char UCHAR; typedef unsigned short USHORT; typedef unsigned int ULONG; typedef long NTSTATUS; typedef unsigned long long ULONG64;
typedef void* PVOID; typedef unsigned long long ULONG_PTR; typedef unsigned short WCHAR;
#define NULL ((void*)0)
#define STATUS_SUCCESS 0
#define STATUS_INVALID_DEVICE_REQUEST ((NTSTATUS)0xC0000010)
#define METHOD_BUFFERED 0
#define METHOD_IN_DIRECT 1
#define FILE_ANY_ACCESS 0
#define FILE_READ_ACCESS 1
#define CTL_CODE(t, f, m, a) (((t) << 16) | ((a) << 14) | ((f) << 2) | (m))
#define IRP_MJ_CREATE 0
#define IRP_MJ_CLOSE 2
#define IRP_MJ_DEVICE_CONTROL 14
#define IRP_MJ_PNP 27
typedef struct { USHORT Length, MaximumLength; WCHAR* Buffer; } UNICODE_STRING;
typedef struct { UCHAR MajorFunction, MinorFunction, Flags, Control; ULONG pad; ULONG64 OutputBufferLength; ULONG InputBufferLength; ULONG pad2; ULONG IoControlCode; ULONG pad3; PVOID Type3InputBuffer; } IO_STACK_LOCATION_DC;
typedef struct { char pad0[0xB8]; IO_STACK_LOCATION_DC* CurrentStackLocation; } IRP;           /* Tail.Overlay.CurrentStackLocation at +0xB8 */
struct DRIVER_EXTENSION { PVOID DriverObject; PVOID AddDevice; ULONG Count; ULONG pad; UNICODE_STRING ServiceKeyName; };
typedef struct _DRIVER_OBJECT {
    USHORT Type, Size; ULONG pad; PVOID DeviceObject; ULONG Flags; ULONG pad1; PVOID DriverStart; ULONG DriverSize; ULONG pad2; PVOID DriverSection;
    struct DRIVER_EXTENSION* DriverExtension; UNICODE_STRING DriverName; PVOID HardwareDatabase; PVOID FastIoDispatch; PVOID DriverInit; PVOID DriverStartIo; PVOID DriverUnload;
    NTSTATUS (*MajorFunction[28])(PVOID DeviceObject, IRP* Irp);
} DRIVER_OBJECT;
_Static_assert(__builtin_offsetof(DRIVER_OBJECT, DriverExtension) == 0x30, "DriverExtension");
_Static_assert(__builtin_offsetof(DRIVER_OBJECT, DriverUnload) == 0x68, "DriverUnload");
_Static_assert(__builtin_offsetof(DRIVER_OBJECT, MajorFunction) == 0x70, "MajorFunction");
_Static_assert(__builtin_offsetof(IRP, CurrentStackLocation) == 0xB8, "CurrentStackLocation");
_Static_assert(__builtin_offsetof(IO_STACK_LOCATION_DC, IoControlCode) == 0x18, "IoControlCode");
#define NTAPI __stdcall
#define IMP __declspec(dllimport)
IMP NTSTATUS NTAPI IoCreateDevice(DRIVER_OBJECT*, ULONG, UNICODE_STRING*, ULONG, ULONG, UCHAR, PVOID*);
IMP NTSTATUS NTAPI IoCreateSymbolicLink(UNICODE_STRING*, UNICODE_STRING*);
IMP void NTAPI RtlInitUnicodeString(UNICODE_STRING*, const WCHAR*);
IMP void NTAPI IofCompleteRequest(IRP*, char);
IMP void NTAPI KeBugCheckEx(ULONG, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR) __attribute__((noreturn));
IMP PVOID NTAPI ExAllocatePoolWithTag(int, ULONG_PTR, ULONG);
IMP void NTAPI ExFreePoolWithTag(PVOID, ULONG);
IMP NTSTATUS NTAPI PsSetCreateProcessNotifyRoutineEx(PVOID, UCHAR);
IMP NTSTATUS NTAPI KeDelayExecutionThread(char, UCHAR, PVOID);
IMP NTSTATUS NTAPI ZwClose(PVOID);
IMP NTSTATUS NTAPI ZwCreateEvent(PVOID*, ULONG, PVOID, int, UCHAR);
IMP NTSTATUS NTAPI ZwSetEvent(PVOID, PVOID);
