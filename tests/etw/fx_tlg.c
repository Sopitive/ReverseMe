/* fx_tlg.c -- ETW fixture, part 2: a TraceLogging-style provider. The metadata blobs follow the layout documented in the public
   TraceLoggingProvider.h (module header, provider blob, event blobs, end marker in sections .rdata$zETW0/1/2/9). Invented names. */
typedef unsigned char UCHAR; typedef unsigned short USHORT; typedef unsigned int ULONG; typedef unsigned long long ULONG64; typedef void* PVOID; typedef unsigned short WCHAR;
typedef struct { ULONG a; USHORT b, c; UCHAR d[8]; } GUID;
typedef struct { USHORT Id; UCHAR Version, Channel, Level, Opcode; USHORT Task; ULONG64 Keyword; } EVENT_DESCRIPTOR;
typedef struct { ULONG64 Ptr; ULONG Size; ULONG Type; } EVENT_DATA_DESCRIPTOR;
#define IMP __declspec(dllimport)
IMP ULONG __stdcall EventRegister(const GUID*, PVOID, PVOID, ULONG64*);
IMP ULONG __stdcall EventWriteTransfer(ULONG64, const EVENT_DESCRIPTOR*, const GUID*, const GUID*, ULONG, EVENT_DATA_DESCRIPTOR*);
IMP ULONG __stdcall EventSetInformation(ULONG64, int, PVOID, ULONG);
#define SEC(n) __attribute__((section(".rdata$zETW" #n)))
#pragma pack(push, 1)
typedef struct { ULONG Sig; USHORT Size; UCHAR Version, Flags; ULONG64 Magic; } Hdr;
const Hdr g_hdr SEC(0) = { 0x30575445, 16, 0, 1, 0xBB8A052B88040E86ull };
typedef struct { UCHAR Type; GUID Id; USHORT Remaining; char Name[20]; USHORT TraitSize; UCHAR TraitType; GUID Group; } Prov;
const Prov g_prov SEC(2) = { 4, { 0x1f2e3d4c, 0x5b6a, 0x4789, { 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56, 0x78 } }, sizeof(Prov) - 17, "Contoso.Fixture.Tlg",
    19, 1, { 0x4f50731a, 0x89cf, 0x4782, { 0xb3, 0xe0, 0xdc, 0xe8, 0xc9, 0x04, 0x76, 0xba } } };
typedef struct { UCHAR Type, Channel, Level, Opcode; ULONG64 Keyword; USHORT Remaining; UCHAR Tag; char Name[13]; char F0[7]; UCHAR F0t; char F1[5]; UCHAR F1t, F1o; char F2[5]; UCHAR F2t, F2o; } EvA;
const EvA g_evA SEC(1) = { 6, 11, 4, 0, 1, sizeof(EvA) - 12, 0, "SessionStart", "UserId", 8, "Path", 0x81, 2, "Mode", 0x84, 4 };
typedef struct { UCHAR Type, Channel, Level, Opcode; ULONG64 Keyword; USHORT Remaining; UCHAR Tag; char Name[14]; char F0[3]; UCHAR F0t, F0o; char F1[7]; UCHAR F1t; } EvB;
const EvB g_evB SEC(1) = { 6, 11, 2, 0, 2, sizeof(EvB) - 12, 0, "SessionFailed", "hr", 0x87, 15, "Reason", 2 };
const UCHAR g_end SEC(9) = 1;
#pragma pack(pop)
typedef struct { ULONG LevelPlus1; const USHORT* Meta; ULONG64 KwAny, KwAll, Reg; PVOID Cb, Ctx; } Handle;
static Handle g_h = { 0, &g_prov.Remaining, 0, 0, 0, 0, 0 };

__attribute__((noinline)) ULONG TlgRegister(void) {
    ULONG r = EventRegister(&g_prov.Id, 0, 0, &g_h.Reg);
    if (r == 0) EventSetInformation(g_h.Reg, 2, (PVOID)&g_prov.Remaining, g_prov.Remaining);
    return r;
}
__attribute__((noinline)) ULONG TlgSessionStart(ULONG user, const WCHAR* path, UCHAR mode) {
    EVENT_DESCRIPTOR e = { 0, 0, 11, 4, 0, 0, 1 }; EVENT_DATA_DESCRIPTOR d[5];
    d[0].Ptr = (ULONG64)&g_prov.Remaining; d[0].Size = g_prov.Remaining; d[0].Type = 2;
    d[1].Ptr = (ULONG64)&g_evA.Remaining; d[1].Size = g_evA.Remaining; d[1].Type = 1;
    d[2].Ptr = (ULONG64)&user; d[2].Size = 4; d[3].Ptr = (ULONG64)path; d[3].Size = 8; d[4].Ptr = (ULONG64)&mode; d[4].Size = 1;
    return EventWriteTransfer(g_h.Reg, &e, 0, 0, 5, d);
}
__attribute__((noinline)) ULONG TlgSessionFailed(int hr, const char* why) {
    EVENT_DESCRIPTOR e = { 0, 0, 11, 2, 0, 0, 2 }; EVENT_DATA_DESCRIPTOR d[4];
    d[0].Ptr = (ULONG64)&g_prov.Remaining; d[0].Size = g_prov.Remaining; d[0].Type = 2;
    d[1].Ptr = (ULONG64)&g_evB.Remaining; d[1].Size = g_evB.Remaining; d[1].Type = 1;
    d[2].Ptr = (ULONG64)&hr; d[2].Size = 4; d[3].Ptr = (ULONG64)why; d[3].Size = 8;
    return EventWriteTransfer(g_h.Reg, &e, 0, 0, 4, d);
}
/* a function that references the event blob but writes through a function pointer: it has no EventWrite import call (callsWrite = no), so
   it is not a thin emitter; it emits exactly one event, so it gets a low-confidence <Event>_emitter name */
typedef ULONG (*WriterFn)(const void*, ULONG);
WriterFn g_writer;
__attribute__((noinline)) ULONG TlgSessionRestart(ULONG user) { return g_writer(&g_evA.Remaining, g_evA.Remaining) + user; }
