// tests/live_target/waits.c -- a Wine test target with a KNOWN timing structure, for `reverseme profile`:
//   "holder"   holds a Win32 mutex while burning CPU in hold_work() (~80% of the time)
//   "waiter-1"/"waiter-2" block on that mutex (ntsync mutex owned by holder -> a definite wait chain)
//   "server"   creates + closes an event in a loop (wineserver round trips, NtCreateEvent / NtClose)
//   main       "presents" a frame every ~16 ms by calling the exported present_frame(); every 10th frame
//              does extra work in slow_frame_work() so the frame takes ~40 ms (worst frames / slow signature)
// Build: x86_64-w64-mingw32-gcc -O1 -o waits.exe waits.c
#include <windows.h>
#include <stdio.h>

static HANDLE g_mtx;
static volatile unsigned long long g_sink;

__declspec(noinline) static void burn_us(int us) {
    LARGE_INTEGER f, a, b; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&a);
    do { for (int i = 0; i < 200; ++i) g_sink += i * 2654435761ull; QueryPerformanceCounter(&b); }
    while ((b.QuadPart - a.QuadPart) * 1000000ll / f.QuadPart < us);
}
__declspec(noinline) void hold_work(void) { burn_us(4000); }
__declspec(noinline) void slow_frame_work(void) { burn_us(24000); }
__declspec(noinline) void frame_work(void) { burn_us(3000); }

static DWORD WINAPI holder(LPVOID p) {
    (void)p;
    for (;;) { WaitForSingleObject(g_mtx, INFINITE); hold_work(); ReleaseMutex(g_mtx); burn_us(1000); }
}
static DWORD WINAPI waiter(LPVOID p) {
    (void)p;
    for (;;) { WaitForSingleObject(g_mtx, INFINITE); burn_us(200); ReleaseMutex(g_mtx); Sleep(1); }
}
static DWORD WINAPI server(LPVOID p) {
    (void)p;
    for (;;) { HANDLE e = CreateEventW(NULL, TRUE, FALSE, NULL); CloseHandle(e); }
}

__declspec(dllexport) __declspec(noinline) void present_frame(int n) { g_sink += n; }

static void name(HANDLE h, const wchar_t* n) {
    typedef HRESULT (WINAPI *SetDesc)(HANDLE, PCWSTR);
    SetDesc f = (SetDesc)GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), "SetThreadDescription");
    if (f) f(h, n);
}

int main(void) {
    g_mtx = CreateMutexW(NULL, FALSE, NULL);
    name(CreateThread(NULL, 0, holder, NULL, 0, NULL), L"holder");
    name(CreateThread(NULL, 0, waiter, NULL, 0, NULL), L"waiter-1");
    name(CreateThread(NULL, 0, waiter, NULL, 0, NULL), L"waiter-2");
    name(CreateThread(NULL, 0, server, NULL, 0, NULL), L"server");
    name(GetCurrentThread(), L"main");
    for (int n = 0;; ++n) {
        LARGE_INTEGER f, a, b; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&a);
        frame_work();
        if (n % 10 == 9) slow_frame_work();
        present_frame(n);
        QueryPerformanceCounter(&b);
        long long used = (b.QuadPart - a.QuadPart) * 1000ll / f.QuadPart;
        if (used < 16) Sleep((DWORD)(16 - used));
    }
}
