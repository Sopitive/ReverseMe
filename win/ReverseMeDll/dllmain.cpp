#include <windows.h>
#include "PipeServer.h"
#include "Util.h"
#include "Breakpoint.h"

HMODULE g_Self = nullptr;

static DWORD WINAPI InitAndRunPipe(LPVOID) {
    return PipeServerThread(nullptr);
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_Self = hinstDLL;
        DisableThreadLibraryCalls(hinstDLL);

        HANDLE t = CreateThread(nullptr, 0, InitAndRunPipe, nullptr, 0, nullptr);
        if (t) CloseHandle(t);
    }
    else if (reason == DLL_PROCESS_DETACH) {
        Util::ShutdownModuleCache();
    }
    return TRUE;
}
