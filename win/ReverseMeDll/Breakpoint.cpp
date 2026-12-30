#include "Breakpoint.h"
#include "Util.h"
#include "MemPeek.h"
#include "HookLogger.h"
#include <vector>
#include <sstream>
#include <iomanip>
#include <tlhelp32.h>

static std::unordered_map<void*, Breakpoint> g_Breakpoints;
static std::mutex g_Lock;

static HANDLE g_PauseEvent = nullptr;
static std::atomic<bool> g_Paused{ false };
static PVOID g_VehHandle = nullptr;

static CpuState g_LastCpuState;
static std::string g_LastLog;

static thread_local int t_SteppingSlot = -1;

static bool EvaluateCondition(const std::string& cond, const CONTEXT* ctx) {
    if (cond.empty()) return true;
    std::string c = cond;
    auto pos = c.find("==");
    if (pos == std::string::npos) return true;
    std::string reg = c.substr(0, pos);
    while(!reg.empty() && isspace(reg.back())) reg.pop_back();
    while(!reg.empty() && isspace(reg.front())) reg.erase(reg.begin());
    std::string valStr = c.substr(pos + 2);
    uint64_t targetVal = strtoull(valStr.c_str(), nullptr, 0);
    uint64_t regVal = 0;
    if (_stricmp(reg.c_str(), "rcx") == 0) regVal = ctx->Rcx;
    else if (_stricmp(reg.c_str(), "rdx") == 0) regVal = ctx->Rdx;
    else if (_stricmp(reg.c_str(), "r8") == 0)  regVal = ctx->R8;
    else if (_stricmp(reg.c_str(), "r9") == 0)  regVal = ctx->R9;
    else return true;
    return regVal == targetVal;
}

static std::string CaptureStateToString(const CONTEXT* ctx) {
    std::ostringstream oss;
    oss << "━━━━ Breakpoint Hit ━━━━━━━━━━━━━━━━━━━━━━\n";
    oss << "  RIP: " << Util::Hex64(ctx->Rip) << "\n";
    oss << "  RAX: " << Util::Hex64(ctx->Rax) << "  RCX: " << Util::Hex64(ctx->Rcx) << "\n";
    oss << "  RDX: " << Util::Hex64(ctx->Rdx) << "  R8:  " << Util::Hex64(ctx->R8) << "  R9:  " << Util::Hex64(ctx->R9) << "\n";
    
    // Stack Trace
    void* stack[16];
    USHORT frames = CaptureStackBackTrace(1, 16, stack, nullptr);
    if (frames > 1) {
        oss << "  Stack trace:\n";
        for (USHORT i = 0; i < frames; i++) {
            uint64_t addr = (uint64_t)stack[i];
            std::string mod; uint64_t off = 0;
            if (Util::RuntimeVaToImageOffset(addr, mod, off))
                oss << "    [" << std::dec << i << "] " << Util::Hex64(addr) << " (" << mod << "+" << Util::Hex64(off) << ")\n";
            else
                oss << "    [" << std::dec << i << "] " << Util::Hex64(addr) << "\n";
        }
    }

    auto Dump = [&](const char* name, uint64_t v) {
        if (!IsProbablyUserPtr(v)) return;
        std::vector<uint8_t> b;
        if (ReadRemoteLikeMemory_Safe((void*)v, 64, b)) {
            oss << "  " << name << " -> " << Util::Hex64(v) << "\n";
            oss << Util::HexDump(b.data(), b.size());
        }
    };
    Dump("*RCX", ctx->Rcx); Dump("*RDX", ctx->Rdx); Dump("*R8", ctx->R8); Dump("*R9", ctx->R9);
    return oss.str();
}

static LONG CALLBACK VehHandler(EXCEPTION_POINTERS* info) {
    DWORD code = info->ExceptionRecord->ExceptionCode;

    if (code == EXCEPTION_SINGLE_STEP && t_SteppingSlot != -1) {
        info->ContextRecord->Dr7 |= (1ULL << (2 * t_SteppingSlot));
        t_SteppingSlot = -1;
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    if (code != EXCEPTION_BREAKPOINT && code != EXCEPTION_SINGLE_STEP)
        return EXCEPTION_CONTINUE_SEARCH;

    void* hitAddr = (code == EXCEPTION_BREAKPOINT) 
        ? info->ExceptionRecord->ExceptionAddress 
        : (void*)info->ContextRecord->Rip;

    std::unique_lock<std::mutex> lock(g_Lock);
    auto it = g_Breakpoints.find(hitAddr);
    int foundSlot = -1;
    if (it == g_Breakpoints.end() && code == EXCEPTION_SINGLE_STEP) {
        if      (info->ContextRecord->Dr6 & 1) foundSlot = 0;
        else if (info->ContextRecord->Dr6 & 2) foundSlot = 1;
        else if (info->ContextRecord->Dr6 & 4) foundSlot = 2;
        else if (info->ContextRecord->Dr6 & 8) foundSlot = 3;
        if (foundSlot != -1) {
            for (auto& p : g_Breakpoints) if (p.second.hwSlot == foundSlot) { it = g_Breakpoints.find(p.first); break; }
        }
    }

    if (it == g_Breakpoints.end()) return EXCEPTION_CONTINUE_SEARCH;

    Breakpoint& bp = it->second;
    if (!EvaluateCondition(bp.condition, info->ContextRecord)) {
        if (bp.type == BreakpointType::Software) {
            *(uint8_t*)bp.address = bp.originalByte;
            info->ContextRecord->EFlags |= 0x100;
        } else {
            t_SteppingSlot = bp.hwSlot;
            info->ContextRecord->Dr7 &= ~(1ULL << (2 * bp.hwSlot));
            info->ContextRecord->EFlags |= 0x100;
        }
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    std::string logStr = CaptureStateToString(info->ContextRecord);

    if (bp.autoResume) {
        g_HookLog.Push(logStr);
        if (bp.type == BreakpointType::Software) {
            DWORD old; VirtualProtect(bp.address, 1, PAGE_EXECUTE_READWRITE, &old);
            *(uint8_t*)bp.address = bp.originalByte;
            VirtualProtect(bp.address, 1, old, &old);
            info->ContextRecord->Rip = (DWORD64)bp.address;
            info->ContextRecord->EFlags |= 0x100;
        } else {
            t_SteppingSlot = bp.hwSlot;
            info->ContextRecord->Dr7 &= ~(1ULL << (2 * bp.hwSlot));
            info->ContextRecord->EFlags |= 0x100;
        }
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    g_LastCpuState.rax = info->ContextRecord->Rax; g_LastCpuState.rip = info->ContextRecord->Rip;
    g_LastLog = logStr;
    g_Paused = true;
    ResetEvent(g_PauseEvent);
    lock.unlock();
    WaitForSingleObject(g_PauseEvent, INFINITE);
    lock.lock();

    if (bp.type == BreakpointType::Software) {
        DWORD old; VirtualProtect(bp.address, 1, PAGE_EXECUTE_READWRITE, &old);
        *(uint8_t*)bp.address = 0xCC;
        VirtualProtect(bp.address, 1, old, &old);
    } else {
        t_SteppingSlot = bp.hwSlot;
        info->ContextRecord->Dr7 &= ~(1ULL << (2 * bp.hwSlot));
        info->ContextRecord->EFlags |= 0x100;
    }

    return EXCEPTION_CONTINUE_EXECUTION;
}

bool Breakpoint_Init() {
    if (g_PauseEvent) return true;
    g_PauseEvent = CreateEventA(nullptr, TRUE, FALSE, nullptr);
    g_VehHandle = AddVectoredExceptionHandler(1, VehHandler);
    return g_VehHandle != nullptr;
}

static void SetHwBpOnThread(HANDLE hThread, int slot, void* addr, BreakpointType type, int size) {
    CONTEXT ctx{}; ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (GetThreadContext(hThread, &ctx)) {
        (&ctx.Dr0)[slot] = (DWORD64)addr;
        ctx.Dr7 &= ~(3ULL << (16 + 4 * slot)); ctx.Dr7 &= ~(3ULL << (18 + 4 * slot)); 
        uint64_t hwType = (type == BreakpointType::HardwareWrite) ? 1 : (type == BreakpointType::HardwareAccess ? 3 : 0);
        uint64_t hwSize = (size == 2) ? 1 : (size == 4 ? 3 : (size == 8 ? 2 : 0));
        ctx.Dr7 |= (hwType << (16 + 4 * slot)) | (hwSize << (18 + 4 * slot)) | (1ULL << (2 * slot)); 
        SetThreadContext(hThread, &ctx);
    }
}

bool Breakpoint_Set(void* addr, BreakpointType type, int size, const std::string& condition, bool autoResume, std::string& err) {
    std::lock_guard<std::mutex> lock(g_Lock);
    if (g_Breakpoints.count(addr)) { err = "ERR exists\n"; return false; }
    Breakpoint bp; bp.address = addr; bp.type = type; bp.size = size; bp.condition = condition; bp.autoResume = autoResume; bp.enabled = true;
    if (type == BreakpointType::Software) {
        DWORD old; VirtualProtect(addr, 1, PAGE_EXECUTE_READWRITE, &old);
        bp.originalByte = *(uint8_t*)addr; *(uint8_t*)addr = 0xCC;
        VirtualProtect(addr, 1, old, &old); FlushInstructionCache(GetCurrentProcess(), addr, 1);
    } else {
        int slot = -1; bool used[4] = {0};
        for (auto& p : g_Breakpoints) if (p.second.hwSlot != -1) used[p.second.hwSlot] = true;
        for (int i = 0; i < 4; i++) if (!used[i]) { slot = i; break; }
        if (slot == -1) { err = "ERR no HW slots\n"; return false; }
        bp.hwSlot = slot;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        THREADENTRY32 te{sizeof(te)};
        if (Thread32First(snap, &te)) {
            do {
                if (te.th32OwnerProcessID == GetCurrentProcessId()) {
                    HANDLE h = OpenThread(THREAD_ALL_ACCESS, FALSE, te.th32ThreadID);
                    if (h) { SetHwBpOnThread(h, slot, addr, type, size); CloseHandle(h); }
                }
            } while (Thread32Next(snap, &te));
        }
        CloseHandle(snap);
    }
    g_Breakpoints[addr] = bp; return true;
}

bool Breakpoint_Clear(void* addr, std::string& err) {
    std::lock_guard<std::mutex> lock(g_Lock);
    auto it = g_Breakpoints.find(addr);
    if (it == g_Breakpoints.end()) return false;
    if (it->second.type != BreakpointType::Software) {
        int slot = it->second.hwSlot;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        THREADENTRY32 te{sizeof(te)};
        if (Thread32First(snap, &te)) {
            do {
                if (te.th32OwnerProcessID == GetCurrentProcessId()) {
                    HANDLE h = OpenThread(THREAD_ALL_ACCESS, FALSE, te.th32ThreadID);
                    if (h) { 
                        CONTEXT ctx{}; ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                        if (GetThreadContext(h, &ctx)) { ctx.Dr7 &= ~(1ULL << (2 * slot)); SetThreadContext(h, &ctx); }
                        CloseHandle(h); 
                    }
                }
            } while (Thread32Next(snap, &te));
        }
        CloseHandle(snap);
    } else {
        DWORD old; VirtualProtect(addr, 1, PAGE_EXECUTE_READWRITE, &old);
        *(uint8_t*)addr = it->second.originalByte; VirtualProtect(addr, 1, old, &old);
    }
    g_Breakpoints.erase(it); return true;
}

void Breakpoint_Resume() { g_Paused = false; SetEvent(g_PauseEvent); }
bool Breakpoint_IsPaused() { return g_Paused.load(); }
bool Breakpoint_GetLastState(CpuState& state, std::string& log) { state = g_LastCpuState; log = g_LastLog; return true; }
