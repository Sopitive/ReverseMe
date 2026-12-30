#pragma once
#include <string>
#include <windows.h>

namespace Injector {
    // Injects hook_payload.dll into the target process (if needed)
    // and waits until the DLL pipe server is ready.
    bool Attach(const std::string& processName, DWORD& outPid);

    // Optional helper if you still want it:
    bool InjectAndRun(const std::string& processName, const std::string& expr);
}
