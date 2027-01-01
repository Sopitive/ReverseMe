// storm.c - a test target whose threads write one variable all the time (argument: how many threads, default 1).
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
volatile LONG64 g_storm;
static DWORD WINAPI writer(void* p) { (void)p; for (;;) { g_storm = g_storm + 1; for (volatile int i = 0; i < 2000; ++i) {} } }
int main(int argc, char** argv) {
    int n = argc > 1 ? atoi(argv[1]) : 1;
    printf("%lu %llx\n", GetCurrentProcessId(), (unsigned long long)&g_storm); fflush(stdout);
    for (int i = 0; i < n; ++i) CreateThread(0, 0, writer, 0, 0, 0);
    Sleep(60000); return 0;
}
