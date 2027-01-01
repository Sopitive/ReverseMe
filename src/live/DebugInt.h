#pragma once
// live/DebugInt.h -- shared by the debugger's core (Debug.cpp) and its two backends (DebugLinux.cpp, win/DebugWin.cpp):
// the register block of a stopped thread, JSON helpers, exception names and default rules.
#include <cstdint>
#include <cstdio>
#include <string>
#ifndef _WIN32
#include <sys/user.h>
#else
// The names of Linux's <sys/user.h>, so the shared code reads one register block on both systems.
struct user_regs_struct {
    unsigned long long r15, r14, r13, r12, rbp, rbx, r11, r10, r9, r8, rax, rcx, rdx, rsi, rdi, rip, eflags, rsp, fs_base, gs_base;
};
struct user_fpregs_struct { uint32_t xmm_space[64]; };
#endif

namespace livedbg {

inline std::string Esc(const std::string& s) {
    std::string o;
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += (char)c; }
        else if (c == '\n') o += "\\n";
        else if (c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04x", c); o += b; }
        else o += (char)c;
    }
    return o;
}
bool RegOf(const user_regs_struct& r, const std::string& n, uint64_t& v);   // Debug.cpp: a register or flag by name, any width
inline std::string Hex(uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }
inline std::string Fail(const std::string& e) { return "\"ok\":false,\"error\":\"" + Esc(e) + "\""; }
inline const char* KindName(Kind k) { switch (k) { case Kind::Sw: return "sw"; case Kind::HwExec: return "hw"; case Kind::HwWrite: return "write"; default: return "access"; } }
inline const char* ActionName(Action a) { switch (a) { case Action::Break: return "break"; case Action::Log: return "log"; default: return "count"; } }
inline const char* ExcName(uint32_t c) {
    switch (c) {
        case 0xC0000005: return "access violation"; case 0xC0000006: return "in-page error"; case 0xC000001D: return "illegal instruction";
        case 0xC0000094: return "integer divide by zero"; case 0xC0000095: return "integer overflow"; case 0xC0000096: return "privileged instruction";
        case 0xC00000FD: return "stack overflow"; case 0x80000003: return "breakpoint (int3 in the program)"; case 0x80000004: return "single step";
        case 0x80000002: return "datatype misalignment"; case 0xC000008C: return "array bounds exceeded"; case 0xC000008D: return "float denormal operand";
        case 0xC000008E: return "float divide by zero"; case 0xC000008F: return "float inexact result"; case 0xC0000090: return "float invalid operation";
        case 0xC0000091: return "float overflow"; case 0xC0000092: return "float stack check"; case 0xC0000093: return "float underflow";
        case 0xC0000374: return "heap corruption"; case 0xC0000409: return "stack buffer overrun (fast fail)"; case 0xC0000420: return "assertion failure";
        case 0xE06D7363: return "C++ exception (MSVC throw)"; case 0x40010006: return "debug output (OutputDebugStringA)"; case 0x4001000A: return "debug output (OutputDebugStringW)";
        case 0x406D1388: return "thread name (SetThreadName)"; case 0x40010005: return "control-C"; case 0xC0000008: return "invalid handle";
        default: return "";
    }
}
inline bool IsHardware(uint32_t c) {
    switch (c) {
        case 0xC0000005: case 0xC0000006: case 0xC000001D: case 0xC0000094: case 0xC0000095: case 0xC0000096: case 0xC00000FD:
        case 0x80000003: case 0x80000004: case 0x80000002: case 0xC000008C: case 0xC000008D: case 0xC000008E: case 0xC000008F:
        case 0xC0000090: case 0xC0000091: case 0xC0000092: case 0xC0000093: return true;
        default: return false;
    }
}
// Without a rule: faults and the program's own int3 / single step break (whatever their severity bits say), errors
// break, C++ exceptions and informational codes are logged, thread naming is ignored.
inline const char* DefaultAction(uint32_t c) {
    if (c == 0x406D1388) return "ignore";
    if (c == 0xE06D7363 || c == 0x40010006 || c == 0x4001000A) return "log";
    if (IsHardware(c)) return "break";
    return (c >> 30) == 3 ? "break" : "log";
}

} // namespace livedbg
