/* fx_flt.c -- a minifilter fixture: FLT_REGISTRATION with pre/post operation callbacks, unload and instance-setup callbacks and context
   registration, registered by FltRegisterFilter from DriverEntry; a communication port with three callbacks. */
#include "fx_km.h"
typedef struct { UCHAR MajorFunction; UCHAR pad[3]; ULONG Flags; PVOID PreOperation; PVOID PostOperation; PVOID Reserved1; } FLT_OPERATION_REGISTRATION;
typedef struct { USHORT ContextType; USHORT Flags; ULONG pad; PVOID Cleanup; ULONG64 Size; ULONG PoolTag; ULONG pad2; PVOID Alloc; PVOID Free; PVOID Reserved1; } FLT_CONTEXT_REGISTRATION;
typedef struct { USHORT Size; USHORT Version; ULONG Flags; const FLT_CONTEXT_REGISTRATION* Contexts; const FLT_OPERATION_REGISTRATION* Operations; PVOID Unload, InstanceSetup, QueryTeardown, TeardownStart, TeardownComplete,
    GenerateFileName, NormalizeNameComponent, NormalizeContextCleanup, Transaction, NormalizeNameComponentEx, Section; } FLT_REGISTRATION;
_Static_assert(__builtin_offsetof(FLT_REGISTRATION, Operations) == 0x10, "ops");
_Static_assert(sizeof(FLT_OPERATION_REGISTRATION) == 32, "op size");
_Static_assert(sizeof(FLT_CONTEXT_REGISTRATION) == 56, "ctx size");
IMP NTSTATUS NTAPI FltRegisterFilter(DRIVER_OBJECT*, const FLT_REGISTRATION*, PVOID*);
IMP NTSTATUS NTAPI FltStartFiltering(PVOID);
IMP NTSTATUS NTAPI FltCreateCommunicationPort(PVOID, PVOID*, PVOID, PVOID, PVOID, PVOID, PVOID, int);

static ULONG g_n;
static NTSTATUS PreCreate(PVOID data, PVOID obj, PVOID* ctx) { g_n++; ZwClose(NULL); return 0; }
static NTSTATUS PostCreate(PVOID data, PVOID obj, PVOID ctx, ULONG flags) { g_n += 2; ZwSetEvent(NULL, NULL); return 0; }
static NTSTATUS PreWrite(PVOID data, PVOID obj, PVOID* ctx) { g_n += 3; ZwClose(NULL); return 1; }
static NTSTATUS PreCleanup(PVOID data, PVOID obj, PVOID* ctx) { g_n += 4; ZwSetEvent(NULL, NULL); return 1; }
static NTSTATUS FilterUnload(ULONG flags) { ZwClose(NULL); return 0; }
static NTSTATUS InstanceSetup(PVOID obj, ULONG f, ULONG dt, ULONG fs) { g_n += 5; ZwSetEvent(NULL, NULL); return 0; }
static NTSTATUS PortConnect(PVOID a, PVOID b, PVOID c, ULONG d, PVOID* e) { g_n += 6; ZwClose(NULL); return 0; }
static void PortDisconnect(PVOID cookie) { g_n += 7; ZwSetEvent(NULL, NULL); }
static NTSTATUS PortMessage(PVOID a, PVOID b, ULONG c, PVOID d, ULONG e, ULONG* f) { g_n += 8; ZwClose(NULL); return 0; }

static const FLT_OPERATION_REGISTRATION g_ops[] = {
    { 0, {0}, 0, (PVOID)PreCreate, (PVOID)PostCreate, NULL }, { 4, {0}, 0, (PVOID)PreWrite, NULL, NULL }, { 18, {0}, 0, (PVOID)PreCleanup, NULL, NULL }, { 0x80 } };
static const FLT_CONTEXT_REGISTRATION g_ctx[] = { { 2, 0, 0, NULL, 128, 'xFtC', 0, NULL, NULL, NULL }, { 4, 0, 0, NULL, 64, 'xFtC', 0, NULL, NULL, NULL }, { 0xFFFF } };
static const FLT_REGISTRATION g_reg = { sizeof(FLT_REGISTRATION), 0x203, 0, g_ctx, g_ops, (PVOID)FilterUnload, (PVOID)InstanceSetup, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL };

__attribute__((noinline)) NTSTATUS DriverEntry(DRIVER_OBJECT* d, UNICODE_STRING* reg) {
    PVOID filter, port;
    NTSTATUS st = FltRegisterFilter(d, &g_reg, &filter);
    if (st < 0) return st;
    FltCreateCommunicationPort(filter, &port, NULL, NULL, (PVOID)PortConnect, (PVOID)PortDisconnect, (PVOID)PortMessage, 1);
    return FltStartFiltering(filter);
}
__attribute__((noinline)) static void InitCookie(void) { g_n = 9; }
NTSTATUS GsDriverEntry(DRIVER_OBJECT* d, UNICODE_STRING* reg) { InitCookie(); return DriverEntry(d, reg); }
