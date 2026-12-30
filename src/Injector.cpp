#include "Injector.h"
#include "Session.h"
#include <windows.h>
#include <tlhelp32.h>
#include <string>
#include <iostream>

static std::wstring ToWide(const std::string& s) {
    if (s.empty()) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    if (len <= 0) return {};
    std::wstring w(len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), w.data(), len);
    return w;
}

static DWORD FindPidByName(const std::wstring& exeName) {
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, exeName.c_str()) == 0) {
                DWORD pid = pe.th32ProcessID;
                CloseHandle(snap);
                return pid;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return 0;
}

static std::string ExeDirA() {
    char exePath[MAX_PATH]{};
    GetModuleFileNameA(nullptr, exePath, MAX_PATH);
    std::string s = exePath;
    auto p = s.find_last_of("\\/");
    if (p != std::string::npos) s.resize(p);
    return s;
}

bool Injector::Attach(const std::string& processName, DWORD& outPid) {
    outPid = 0;
    DWORD pid = FindPidByName(ToWide(processName));
    if (!pid) pid = (DWORD)strtoul(processName.c_str(), nullptr, 0);
    if (!pid) return false;
    outPid = pid;

    HANDLE hProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!hProc) return false;

    const std::string dllPath = ExeDirA() + "\\ReverseMeDll.dll";
    void* remoteStr = VirtualAllocEx(hProc, nullptr, dllPath.size() + 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (remoteStr) {
        if (WriteProcessMemory(hProc, remoteStr, dllPath.c_str(), dllPath.size() + 1, nullptr)) {
            HANDLE hThread = CreateRemoteThread(hProc, nullptr, 0, (LPTHREAD_START_ROUTINE)LoadLibraryA, remoteStr, 0, nullptr);
            if (hThread) {
                // Fire and forget
                CloseHandle(hThread);
            }
        }
    }
    CloseHandle(hProc);
    return true;
}

bool Injector::InjectAndRun(const std::string& processName, const std::string& expr) {
    DWORD pid = 0;
    return Attach(processName, pid);
}
