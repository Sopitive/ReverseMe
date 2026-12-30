#pragma once
#include <string>
#include <windows.h>

namespace Session {
    bool WritePid(DWORD pid);
    bool ReadPid(DWORD& pid);
    void Clear();

    std::string PipeName(DWORD pid);

    // Debug helpers
    std::string SessionFilePath();
}
