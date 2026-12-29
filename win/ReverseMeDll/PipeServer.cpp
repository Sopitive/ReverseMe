#include "PipeServer.h"

#include "Payload.h"
#include "Breakpoint.h"
#include "Util.h"
#include "GhidraBridge.h"
#include "MemPeek.h"

#include <windows.h>
#include <string>
#include <sstream>
#include <MinHook.h>
#include "HookLogger.h"
#include "HookManager.h"

// ------------------------------------------------------------
// Globals
// ------------------------------------------------------------

extern HMODULE g_Self;   // set in dllmain.cpp

// ------------------------------------------------------------
// Debug helper
// ------------------------------------------------------------

static void Dbg(const char* s) {
    OutputDebugStringA(s);
    OutputDebugStringA("\n");
}

// ------------------------------------------------------------
// Pipe helpers
// ------------------------------------------------------------

static std::string PipeName() {
    return "\\\\.\\pipe\\ReverseMeHook_" + std::to_string(GetCurrentProcessId());
}

static void WriteStr(HANDLE pipe, const std::string& s) {
    DWORD w = 0;
    WriteFile(pipe, s.c_str(), (DWORD)s.size(), &w, nullptr);
}

// ------------------------------------------------------------
// Main pipe server thread
// ------------------------------------------------------------

DWORD WINAPI PipeServerThread(LPVOID) {
    Dbg("[ReverseMeDll] PipeServerThread: ENTER");

    Breakpoint_Init();
    g_HookMgr.Init();
    g_HookMgr.SetLogSink([](const std::string& s) {
        g_HookLog.Push(s);
     });

    const std::string name = PipeName();
    Dbg(("[ReverseMeDll] Pipe name: " + name).c_str());

    for (;;) {
        HANDLE pipe = CreateNamedPipeA(
            name.c_str(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            8192,
            8192,
            0,
            nullptr
        );

        if (pipe == INVALID_HANDLE_VALUE) {
            Dbg("[ReverseMeDll] CreateNamedPipeA FAILED");
            Sleep(1000);
            continue;
        }

        BOOL connected = ConnectNamedPipe(pipe, nullptr) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
        if (connected) {
            Dbg("[ReverseMeDll] Client connected");

            char buf[4096]{};
            DWORD read = 0;
            if (ReadFile(pipe, buf, sizeof(buf) - 1, &read, nullptr)) {
                std::string cmd(buf, read);
                while (!cmd.empty() && (cmd.back() == '\n' || cmd.back() == '\r'))
                    cmd.pop_back();

                Dbg(("[ReverseMeDll] CMD: " + cmd).c_str());

                if (cmd.rfind("GHIDRAFUNC ", 0) == 0) {
                    std::string expr = cmd.substr(11);
                    void* addr = nullptr;
                    if (!Util::TryParseAddressExpr(expr, addr)) WriteStr(pipe, "ERR bad address\n");
                    else {
                        uint64_t va = (uint64_t)addr;
                        GhidraFunctionInfo info{};
                        if (!Ghidra_QueryFunction(va, info)) WriteStr(pipe, "ERR ghidra lookup failed\n");
                        else {
                            std::ostringstream oss;
                            oss << "FUNC " << info.name << "\nENTRY 0x" << std::hex << info.entry 
                                << "\nSIZE 0x" << info.size << "\n----\n" << info.decompiled << "\n";
                            WriteStr(pipe, oss.str());
                        }
                    }
                }
                else if (cmd.rfind("HOOK ", 0) == 0) {
                    std::string expr = cmd.substr(5);
                    void* target = nullptr;
                    if (!Util::TryParseAddressExpr(expr, target)) WriteStr(pipe, "ERR bad address\n");
                    else {
                        std::string sig; GhidraFunctionInfo info{};
                        if (Ghidra_QueryFunction((uint64_t)target, info)) sig = info.decompiled;
                        if (g_HookMgr.HookAddress(expr, target, sig)) WriteStr(pipe, "OK\n");
                        else WriteStr(pipe, "ERR HookAddress failed\n");
                    }
                }
                else if (cmd.rfind("UNHOOK ", 0) == 0) {
                    if (g_HookMgr.UnhookAddress(cmd.substr(7))) WriteStr(pipe, "OK\n");
                    else WriteStr(pipe, "ERR not hooked\n");
                }
                else if (cmd.rfind("CALLNOW ", 0) == 0) {
                    std::string out; if (CallNow_NoArgs(cmd.substr(8), out)) WriteStr(pipe, out);
                    else WriteStr(pipe, out);
                }
                else if (cmd.rfind("CALL ", 0) == 0) {
                    std::istringstream iss(cmd.substr(5)); std::string expr, slotStr;
                    if (!(iss >> expr >> slotStr)) WriteStr(pipe, "ERR bad CALL args\n");
                    else {
                        uint64_t slot = strtoull(slotStr.c_str(), nullptr, 0);
                        std::string out; if (CallFromSlot(expr, slot, out)) WriteStr(pipe, out);
                        else WriteStr(pipe, out);
                    }
                }
                else if (cmd.rfind("CALLJSON ", 0) == 0) {
                    std::string rest = cmd.substr(9);
                    while (!rest.empty() && isspace(rest[0])) rest.erase(rest.begin());
                    std::string expr, path; size_t sp = rest.find(' ');
                    if (sp == std::string::npos) path = rest;
                    else { expr = rest.substr(0, sp); path = rest.substr(sp + 1);
                        while (!path.empty() && isspace(path[0])) path.erase(path.begin());
                    }
                    std::string out; if (CallFromJson(expr, path, out)) WriteStr(pipe, out);
                    else WriteStr(pipe, out);
                }
                else if (cmd.rfind("SETMAX ", 0) == 0) {
                    uint32_t n = (uint32_t)strtoul(cmd.substr(7).c_str(), nullptr, 0);
                    std::string out; if (SetMaxFiles(n, out)) WriteStr(pipe, out);
                    else WriteStr(pipe, out);
                }
                else if (cmd.rfind("READ ", 0) == 0) {
                    std::istringstream iss(cmd.substr(5)); std::string expr, sizeStr;
                    if (!(iss >> expr >> sizeStr)) WriteStr(pipe, "ERR bad READ args\n");
                    else {
                        uint32_t size = (uint32_t)strtoul(sizeStr.c_str(), nullptr, 0);
                        std::string out; if (MemPeek_Read(expr, size, out)) WriteStr(pipe, out);
                        else WriteStr(pipe, out);
                    }
                }
                else if (cmd.rfind("WRITE ", 0) == 0) {
                    std::istringstream iss(cmd.substr(6)); std::string expr, hex;
                    if (!(iss >> expr >> hex)) WriteStr(pipe, "ERR bad WRITE args (addr hex)\n");
                    else {
                        std::string out; if (MemPeek_Write(expr, hex, out)) WriteStr(pipe, out);
                        else WriteStr(pipe, out);
                    }
                }
                else if (cmd.rfind("DEREF ", 0) == 0) {
                    std::istringstream iss(cmd.substr(6)); std::string expr, sizeStr;
                    if (!(iss >> expr >> sizeStr)) WriteStr(pipe, "ERR bad DEREF args\n");
                    else {
                        uint32_t size = (uint32_t)strtoul(sizeStr.c_str(), nullptr, 0);
                        std::string out; if (MemPeek_Deref(expr, size, out)) WriteStr(pipe, out);
                        else WriteStr(pipe, out);
                    }
                }
                else if (cmd.rfind("CHAIN ", 0) == 0) {
                    std::istringstream iss(cmd.substr(6)); std::string expr, chainStr, sizeStr;
                    if (!(iss >> expr >> chainStr >> sizeStr)) WriteStr(pipe, "ERR bad CHAIN args\n");
                    else {
                        uint32_t size = (uint32_t)strtoul(sizeStr.c_str(), nullptr, 0);
                        std::string out; if (MemPeek_Chain(expr, chainStr, size, out)) WriteStr(pipe, out);
                        else WriteStr(pipe, out);
                    }
                }
                else if (cmd.rfind("VTABLE ", 0) == 0) {
                    std::istringstream iss(cmd.substr(7)); std::string expr, countStr;
                    if (!(iss >> expr >> countStr)) WriteStr(pipe, "ERR bad VTABLE args\n");
                    else {
                        uint32_t count = (uint32_t)strtoul(countStr.c_str(), nullptr, 0);
                        std::string out; if (MemPeek_VTable(expr, count, out)) WriteStr(pipe, out);
                        else WriteStr(pipe, out);
                    }
                }
                else if (cmd.rfind("BP ", 0) == 0) {
                    std::istringstream iss(cmd.substr(3)); std::string addrExpr, next;
                    iss >> addrExpr; BreakpointType type = BreakpointType::HardwareExecute;
                    int size = 1; bool autoResume = false; std::string cond;
                    while (iss >> next) {
                        if (next == "sw") type = BreakpointType::Software;
                        else if (next == "hw") type = BreakpointType::HardwareExecute;
                        else if (next == "write") type = BreakpointType::HardwareWrite;
                        else if (next == "access") type = BreakpointType::HardwareAccess;
                        else if (next == "auto") autoResume = true;
                        else if (isdigit(next[0])) size = atoi(next.c_str());
                        else { cond = next; std::string rest; std::getline(iss, rest); cond += rest; break; }
                    }
                    void* addr = nullptr;
                    if (!Util::TryParseAddressExpr(addrExpr, addr)) WriteStr(pipe, "ERR bad address\n");
                    else {
                        std::string err;
                        if (Breakpoint_Set(addr, type, size, cond, autoResume, err)) WriteStr(pipe, "OK\n");
                        else WriteStr(pipe, err);
                    }
                }
                else if (cmd.rfind("BPCLEAR ", 0) == 0) {
                    std::string addrExpr = cmd.substr(8);
                    while(!addrExpr.empty() && isspace(addrExpr.back())) addrExpr.pop_back();
                    void* addr = nullptr;
                    if (!Util::TryParseAddressExpr(addrExpr, addr)) WriteStr(pipe, "ERR bad address\n");
                    else {
                        std::string err; if (Breakpoint_Clear(addr, err)) WriteStr(pipe, "OK\n");
                        else WriteStr(pipe, err);
                    }
                }
                else if (cmd.rfind("SIMJOIN ", 0) == 0) {
                    std::istringstream iss(cmd.substr(8));
                    uint64_t targetId, localId, xuid;
                    std::string tStr, lStr, xStr, tag;
                    if (iss >> tStr >> lStr >> xStr >> tag) {
                        targetId = strtoull(tStr.c_str(), nullptr, 0);
                        localId = strtoull(lStr.c_str(), nullptr, 0);
                        xuid = strtoull(xStr.c_str(), nullptr, 0);
                        void DoSimulatedJoin(uint64_t, uint64_t, uint64_t, const char*);
                        DoSimulatedJoin(targetId, localId, xuid, tag.c_str());
                        WriteStr(pipe, "OK\n");
                    } else WriteStr(pipe, "ERR bad args (target local xuid tag)\n");
                }
                else if (cmd == "RESUME") { Breakpoint_Resume(); WriteStr(pipe, "OK\n"); }
                else if (cmd == "STATUS") {
                    if (Breakpoint_IsPaused()) {
                        CpuState st; std::string log; Breakpoint_GetLastState(st, log);
                        WriteStr(pipe, "PAUSED\n" + log);
                    } else { WriteStr(pipe, "RUNNING\n"); }
                }
                else if (cmd == "DETACH") {
                    WriteStr(pipe, "BYE\n"); FlushFileBuffers(pipe);
                    DisconnectNamedPipe(pipe); CloseHandle(pipe);
                    MH_DisableHook(MH_ALL_HOOKS); Sleep(200);
                    MH_RemoveHook(MH_ALL_HOOKS); MH_Uninitialize();
                    FreeLibraryAndExitThread(g_Self, 0);
                    return 0; // thread exits
                }
                else if (cmd == "GETLOGS") {
                    std::string logs = g_HookLog.Drain();
                    if (logs.empty()) WriteStr(pipe, "OK (no new entries)\n");
                    else WriteStr(pipe, logs);
                }
                else { WriteStr(pipe, "ERR unknown command\n"); }
            }
        }

        FlushFileBuffers(pipe);
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    }
}
