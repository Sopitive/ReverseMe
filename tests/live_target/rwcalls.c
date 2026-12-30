// tests/live_target/rwcalls.c -- a Wine test target with KNOWN writers and KNOWN import calls, for
// `reverseme whowrites` and `reverseme calllog` (tests/whowrites_calllog.sh):
//   g_slot (exported)  written by writer_a() (values 0xA0000 + i, ~1 kHz, thread "writer-a") and by writer_b()
//                      (always 0xB0B0, every ~20 ms, thread "writer-b"); read by reader() (thread "reader")
//   "caller"           loops GetTickCount / SetEvent / ResetEvent / Sleep(1): the hot imports
//   "hanger"           calls GetCurrentProcessId + Sleep(50) for ~12 s, then blocks for good in
//                      WaitForSingleObject on an event nobody sets (the "what did it call before it hung" case)
// The import calls sit in noinline functions: a loop that calls an import directly lets the compiler load the IAT
// pointer into a register once, before the loop, and such a thread keeps calling the old target after `calllog
// start` (the documented limit of IAT logging, seen with -O1 here).
// Run it with LD_PRELOAD=ptracer_any.so so the test can ptrace it under ptrace_scope=1.
// Build: x86_64-w64-mingw32-gcc -O1 -o rwcalls.exe rwcalls.c
#include <windows.h>
#include <stdio.h>

__declspec(dllexport) volatile unsigned long long g_slot;
static volatile unsigned long long g_sink;
static HANDLE g_evt, g_never;

__declspec(dllexport) __declspec(noinline) void writer_a(unsigned i) { g_slot = 0xA0000ull + (i & 0xFFFF); }
__declspec(dllexport) __declspec(noinline) void writer_b(void) { g_slot = 0xB0B0; }
__declspec(dllexport) __declspec(noinline) unsigned long long reader(void) { return g_slot; }

static DWORD WINAPI th_writer_a(LPVOID p) { (void)p; for (unsigned i = 0;; ++i) { writer_a(i); Sleep(1); } }
static DWORD WINAPI th_writer_b(LPVOID p) { (void)p; for (;;) { writer_b(); Sleep(20); } }
static DWORD WINAPI th_reader(LPVOID p) { (void)p; for (;;) { g_sink += reader(); Sleep(5); } }
__declspec(noinline) static void caller_round(void) { g_sink += GetTickCount(); SetEvent(g_evt); ResetEvent(g_evt); Sleep(1); }
__declspec(noinline) static void hanger_round(void) { g_sink += GetCurrentProcessId(); Sleep(50); }
__declspec(noinline) static void hanger_block(void) { WaitForSingleObject(g_never, INFINITE); }
static DWORD WINAPI th_caller(LPVOID p) { (void)p; for (;;) caller_round(); }
static DWORD WINAPI th_hanger(LPVOID p) {
    (void)p;
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < 12000) hanger_round();
    hanger_block();
    return 0;
}

static void name(HANDLE h, const wchar_t* n) {
    typedef HRESULT (WINAPI *SetDesc)(HANDLE, PCWSTR);
    SetDesc f = (SetDesc)GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), "SetThreadDescription");
    if (f) f(h, n);
}

int main(void) {
    g_evt = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_never = CreateEventW(NULL, TRUE, FALSE, NULL);
    name(CreateThread(NULL, 0, th_writer_a, NULL, 0, NULL), L"writer-a");
    name(CreateThread(NULL, 0, th_writer_b, NULL, 0, NULL), L"writer-b");
    name(CreateThread(NULL, 0, th_reader, NULL, 0, NULL), L"reader");
    name(CreateThread(NULL, 0, th_caller, NULL, 0, NULL), L"caller");
    name(CreateThread(NULL, 0, th_hanger, NULL, 0, NULL), L"hanger");
    name(GetCurrentThread(), L"main");
    printf("rwcalls ready\n"); fflush(stdout);
    for (;;) Sleep(100);
}
