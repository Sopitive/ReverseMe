// LiveSession.h — the host-side live debugging API: a persistent session on one process with
// callback breakpoints (entry + per-call exit), register / memory access inside a hit, calls
// into the target, modules and memory. The scripting layer (instrument / trace) is built on
// this; it never sees a backend.
//
// Backend-neutral: nothing here names ptrace, Wine or a socket. Session::create() returns the
// platform's implementation (Linux: LiveSessionLinux.cpp, over the ptrace agent's INSTR
// channel, src/LiveInstr.h); a Windows implementation satisfies the same interface.
//
// Threading: single-threaded. Callbacks run inside poll(), on the caller's thread, while the
// target thread that hit the breakpoint stays stopped; other target threads keep running and
// queue their hits until the callback returns. Every Session / HookContext call made inside a
// callback is served while that thread is held. A target thread that hits a breakpoint while
// nobody calls poll() stays stopped until the next poll().
#pragma once
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace live {

// A mapped PE image in the target (name = basename, [base, end) = lowest..highest mapping).
struct ModuleInfo { std::string name, path; uint64_t base = 0, end = 0; };

// Register numbering of a hit (x64). Xmm* is the low 64 bits of that register (a double, or
// a float in the low 32 bits); the upper half is not carried.
enum class Reg : int {
    Rax, Rbx, Rcx, Rdx, Rsi, Rdi, Rbp, Rsp, R8, R9, R10, R11, R12, R13, R14, R15, Rip, Eflags,
    Xmm0, Xmm1, Xmm2, Xmm3, Xmm4, Xmm5, Xmm6, Xmm7,
    Count
};
inline const char* RegName(Reg r) {               // "rax" ... "xmm7" (the wire names too)
    static const char* const n[] = { "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip", "eflags",
        "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7" };
    int i = (int)r; return i >= 0 && i < (int)Reg::Count ? n[i] : "?";
}

inline uint64_t DoubleBits(double d) { uint64_t b; memcpy(&b, &d, 8); return b; }
inline uint64_t FloatBits(float f) { uint32_t b; memcpy(&b, &f, 4); return b; }
inline double BitsDouble(uint64_t b) { double d; memcpy(&d, &b, 8); return d; }
inline float BitsFloat(uint64_t b) { uint32_t l = (uint32_t)b; float f; memcpy(&f, &l, 4); return f; }

// One argument of callFunction, by position (MS x64: positions 0-3 go in rcx/rdx/r8/r9 or
// xmm0-3 by kind, the rest on the stack).
struct CallArg {
    enum Kind : uint8_t { Int, Double, Float } kind = Int;
    uint64_t bits = 0;
    static CallArg i(uint64_t v) { return { Int, v }; }
    static CallArg d(double v) { return { Double, DoubleBits(v) }; }
    static CallArg f(float v) { return { Float, FloatBits(v) }; }
};
struct CallResult {
    bool ok = false;
    uint64_t rax = 0, xmm0 = 0;                    // integer / floating return (low 64 bits)
    std::string error;                             // !ok: why
    double asDouble() const { return BitsDouble(xmm0); }
    float asFloat() const { return BitsFloat(xmm0); }
};

// A breakpoint hit, valid only during the callback. Register changes are applied when the
// callback returns (rsp and rip cannot be changed: the exit bookkeeping depends on them).
class HookContext {
public:
    virtual ~HookContext() = default;
    virtual bool isExit() const = 0;               // false: onEnter, true: onExit
    virtual uint64_t address() const = 0;          // the breakpoint (function) address
    virtual uint64_t threadId() const = 0;         // OS thread id of the stopped thread
    virtual uint64_t winThreadId() const = 0;      // Windows thread id (0 if unknown)
    virtual uint32_t depth() const = 0;            // pending exits on this thread (recursion)
    // Entry: the caller's return address ([rsp]). Exit: the address being returned to.
    virtual uint64_t returnAddress() const = 0;
    virtual uint64_t reg(Reg r) const = 0;
    virtual bool setReg(Reg r, uint64_t v) = 0;    // false for rsp / rip
    // Integer argument i (MS x64: rcx, rdx, r8, r9, then the stack). Meaningful on entry.
    virtual uint64_t arg(int i) const = 0;
    virtual bool setArg(int i, uint64_t v) = 0;
    uint64_t returnValue() const { return reg(Reg::Rax); }          // exit
    void setReturnValue(uint64_t v) { setReg(Reg::Rax, v); }
    uint64_t returnXmm0() const { return reg(Reg::Xmm0); }          // exit, float / double
    void setReturnXmm0(uint64_t bits) { setReg(Reg::Xmm0, bits); }
    // Entry only: do not deliver onExit for this call.
    virtual void skipExit() = 0;
    virtual bool readMemory(uint64_t addr, void* dst, size_t n) = 0;
    virtual bool writeMemory(uint64_t addr, const void* src, size_t n) = 0;
    // Runs addr(args) ON the stopped thread (a safe point: it is executing the target's code)
    // and restores its registers afterwards. Breakpoints inside the call do not fire.
    virtual CallResult callFunction(uint64_t addr, const std::vector<CallArg>& args) = 0;
};
using HookFn = std::function<void(HookContext&)>;

class Session {
public:
    virtual ~Session() = default;
    // The platform's backend; nullptr when this build has none.
    static std::unique_ptr<Session> create();

    // Attach (reusing a live debugger session on pid, else starting one; a dead debugger's
    // patch journal is restored first). close(): every breakpoint of this session is removed
    // and its bytes restored; a debugger open() started is stopped and detached.
    virtual bool open(int pid, std::string& err) = 0;
    virtual void close() = 0;
    virtual bool isOpen() const = 0;
    virtual int pid() const = 0;

    // Software breakpoint at addr. onEnter runs on every hit; when onExit is set it runs
    // when that call returns (per thread, recursion-safe). One breakpoint per address.
    virtual bool addBreakpoint(uint64_t addr, HookFn onEnter, HookFn onExit, std::string& err) = 0;
    virtual bool removeBreakpoint(uint64_t addr) = 0;   // pending exits of it are dropped

    // Wait up to timeoutMs for hits and run their callbacks (0 = only what is queued).
    // Returns the number of callbacks run, -1 when the session is gone.
    virtual int poll(int timeoutMs) = 0;

    // A call outside any hit, on the target's main thread. Refused when that thread is
    // not in the target's own code right now (inside a system call); use
    // HookContext::callFunction from a callback instead.
    virtual CallResult callFunction(uint64_t addr, const std::vector<CallArg>& args) = 0;

    virtual std::vector<ModuleInfo> modules() = 0;
    // Reads show the original bytes under this session's breakpoints. Writes reach code
    // pages too; a byte under a breakpoint becomes its new original byte.
    virtual bool readMemory(uint64_t addr, void* dst, size_t n) = 0;
    virtual bool writeMemory(uint64_t addr, const void* src, size_t n) = 0;
};

} // namespace live
