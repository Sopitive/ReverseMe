/* fx_etw.c -- ETW fixture, part 1: a manifest provider. Event descriptors and a registration function as a manifest compiler emits them.
   Invented names; known answers in tests/etw.sh. */
typedef unsigned char UCHAR; typedef unsigned short USHORT; typedef unsigned int ULONG; typedef unsigned long long ULONG64; typedef void* PVOID; typedef unsigned short WCHAR;
typedef struct { ULONG a; USHORT b, c; UCHAR d[8]; } GUID;
typedef struct { USHORT Id; UCHAR Version, Channel, Level, Opcode; USHORT Task; ULONG64 Keyword; } EVENT_DESCRIPTOR;
typedef struct { ULONG64 Ptr; ULONG Size; ULONG Type; } EVENT_DATA_DESCRIPTOR;
#define IMP __declspec(dllimport)
IMP ULONG __stdcall EventRegister(const GUID*, PVOID, PVOID, ULONG64*);
IMP ULONG __stdcall EventWrite(ULONG64, const EVENT_DESCRIPTOR*, ULONG, EVENT_DATA_DESCRIPTOR*);

const GUID ContosoProvider = { 0x8c4a1b2d, 0x3e5f, 0x4a60, { 0x9b, 0x7c, 0x0d, 0x1e, 0x2f, 0x3a, 0x4b, 0x5c } };
const EVENT_DESCRIPTOR EvtSessionStart = { 1, 0, 16, 4, 1, 1, 0x8000000000000001ull };
const EVENT_DESCRIPTOR EvtSessionFailed = { 2, 1, 16, 2, 0, 1, 0x8000000000000002ull };
const EVENT_DESCRIPTOR EvtTransfer = { 3, 0, 16, 4, 0, 2, 0x8000000000000001ull };
static ULONG64 g_mc;
static void Desc(EVENT_DATA_DESCRIPTOR* d, const void* p, ULONG n) { d->Ptr = (ULONG64)p; d->Size = n; d->Type = 0; }
__attribute__((noinline)) ULONG McRegister(void) { ULONG r = EventRegister(&ContosoProvider, 0, 0, &g_mc); return r ? r : (g_mc != 0 ? 0 : 1); }
__attribute__((noinline)) ULONG McWriteSessionStart(ULONG user, ULONG kind, const WCHAR* path) { EVENT_DATA_DESCRIPTOR d[3]; Desc(&d[0], &user, 4); Desc(&d[1], &kind, 4); Desc(&d[2], path, 8); return EventWrite(g_mc, &EvtSessionStart, 3, d); }
__attribute__((noinline)) ULONG McWriteSessionFailed(ULONG status, const WCHAR* why) { EVENT_DATA_DESCRIPTOR d[2]; Desc(&d[0], &status, 4); Desc(&d[1], why, 8); return EventWrite(g_mc, &EvtSessionFailed, 2, d); }
__attribute__((noinline)) ULONG McWriteTransfer(ULONG n, const void* blob) { EVENT_DATA_DESCRIPTOR d[2]; Desc(&d[0], &n, 4); Desc(&d[1], blob, n); return EventWrite(g_mc, &EvtTransfer, 2, d); }
