#pragma once
#include <windows.h>
#include <unordered_map>
#include <mutex>
#include <atomic>
#include <string>
#include <vector>

enum class BreakpointType {
    Software,
    HardwareExecute,
    HardwareWrite,
    HardwareAccess
};

struct Breakpoint {
    void* address = nullptr;
    BreakpointType type = BreakpointType::Software;
    int size = 1; // For hardware: 1, 2, 4, 8
    int hwSlot = -1; // 0-3
    uint8_t originalByte = 0;
    bool enabled = false;
    bool autoResume = false;
    std::string condition; // e.g. "rcx == 0x123"
};

struct CpuState {
    uint64_t rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp;
    uint64_t r8, r9, r10, r11, r12, r13, r14, r15;
    uint64_t rip;
};

bool Breakpoint_Init();
bool Breakpoint_Set(void* addr, BreakpointType type, int size, const std::string& condition, bool autoResume, std::string& err);
bool Breakpoint_Clear(void* addr, std::string& err);
void Breakpoint_Resume();
bool Breakpoint_IsPaused();

// For getting last hit state
bool Breakpoint_GetLastState(CpuState& state, std::string& log);
