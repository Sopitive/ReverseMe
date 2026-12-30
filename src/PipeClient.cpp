#include "PipeClient.h"
#include <windows.h>
#include <iostream>

bool PipeClient::Send(const std::string& pipeName, const std::string& cmd, std::string& response) {
    response.clear();

    // Try to wait for the pipe to be available
    if (!WaitNamedPipeA(pipeName.c_str(), 2000)) {
        return false;
    }

    HANDLE h = CreateFileA(pipeName.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    // Set to message mode
    DWORD mode = PIPE_READMODE_MESSAGE;
    if (!SetNamedPipeHandleState(h, &mode, nullptr, nullptr)) {
        CloseHandle(h); return false;
    }

    DWORD written = 0;
    BOOL ok = WriteFile(h, cmd.c_str(), (DWORD)cmd.size(), &written, nullptr);
    if (!ok) { CloseHandle(h); return false; }

    char buf[4096]{};
    DWORD read = 0;
    ok = ReadFile(h, buf, sizeof(buf) - 1, &read, nullptr);
    CloseHandle(h);

    if (!ok && GetLastError() != ERROR_MORE_DATA) return false;
    response.assign(buf, read);
    return true;
}

bool PipeClient::SendNoReply(const std::string& pipeName, const std::string& cmd) {
    if (!WaitNamedPipeA(pipeName.c_str(), 2000)) return false;

    HANDLE h = CreateFileA(pipeName.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    DWORD written = 0;
    BOOL ok = WriteFile(h, cmd.c_str(), (DWORD)cmd.size(), &written, nullptr);
    CloseHandle(h);

    return ok && written == cmd.size();
}
