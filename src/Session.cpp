#include "Session.h"
#include <fstream>
#include <string>

static std::string ExeDirA() {
    char path[MAX_PATH]{};
    GetModuleFileNameA(nullptr, path, MAX_PATH);
    std::string s(path);
    auto pos = s.find_last_of("\\/");
    if (pos != std::string::npos) s.resize(pos);
    return s;
}

std::string Session::SessionFilePath() {
    // Put it next to the EXE so it’s stable across runs.
    return ExeDirA() + "\\ReverseMe.session";
}

bool Session::WritePid(DWORD pid) {
    const std::string p = SessionFilePath();
    std::ofstream f(p, std::ios::trunc);
    if (!f) return false;
    f << pid << "\n";
    f.flush();
    return (bool)f;
}

bool Session::ReadPid(DWORD& pid) {
    const std::string p = SessionFilePath();
    std::ifstream f(p);
    if (!f) return false;
    f >> pid;
    return f.good() && pid != 0;
}

void Session::Clear() {
    DeleteFileA(SessionFilePath().c_str());
}

std::string Session::PipeName(DWORD pid) {
    return std::string("\\\\.\\pipe\\ReverseMeHook_") + std::to_string(pid);
}
