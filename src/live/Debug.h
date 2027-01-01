#pragma once
// live/Debug.h -- the debugger inside `reverseme live-server` (Linux: ptrace, Windows programs under Wine run as Linux
// threads with the same registers; Windows: the debug API). x64dbg's model: a breakpoint that breaks stops EVERY thread (all-stop); a
// breakpoint that only logs or counts lets the thread go on at once (Cheat Engine's "find out what writes").
//
// One thread owns every call to the system (both kernels tie a debuggee to the thread that attached it); the server's threads
// post commands and wait for their answers. Breakpoints are complete before they are armed: kind, address, condition,
// log text, action, one-shot -- add() checks the condition and the log text and refuses a broken one.
#include "live/Record.h"
#include <atomic>
#ifndef _WIN32
#include <sys/ptrace.h>
#endif
#include <ctime>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
namespace liveos { struct SpawnArgs; }
#endif
struct user_regs_struct;     // DebugInt.h
struct user_fpregs_struct;

namespace liveexpr { struct Env; }

namespace livedbg {

enum class Kind { Sw, HwExec, HwWrite, HwAccess };
enum class Action { Break, Log, Count };

struct Accessor { uint64_t insn = 0; uint64_t count = 0; std::string text, regs; };

struct Bp {
    int id = 0;
    Kind kind = Kind::Sw;
    uint64_t addr = 0;
    int size = 1;                  // hardware data breakpoints: 1, 2, 4, 8
    std::string addrExpr;          // as the user typed it (shown back)
    std::string cond;              // empty = always
    std::string log;               // "{rcx} {[rdx+8]}" text logged on a hit that passed the condition
    Action action = Action::Break;
    bool enabled = true, oneshot = false;
    uint64_t hits = 0;             // hits that passed the condition
    // engine state
    bool inserted = false; uint8_t orig = 0; int slot = -1;
    std::map<uint64_t, Accessor> accessors;   // data breakpoints: instruction -> how often it wrote / read here
    std::string note;              // why it is not armed, a condition error at the last hit
    int role = 0;                  // 0 the user's; hidden: 1 the exception dispatcher, 2 unhandled, 3 RtlRaiseException,
                                   // 4 LdrLoadDll, 5 LdrLoadDll's return, 6 the program's entry point
};

using ReadFn = std::function<size_t(uint64_t, void*, size_t)>;
using WriteFn = std::function<bool(uint64_t, const void*, size_t)>;
using NameFn = std::function<bool(const std::string&, uint64_t&)>;

class Debugger {
public:
    Debugger(ReadFn rd, WriteFn wr, NameFn names);
    ~Debugger();

    // Every call below runs on the debugger thread and returns a JSON fragment for the server's answer
    // ("\"ok\":true,..." or "\"ok\":false,\"error\":...").
    std::string attach(int pid);
#ifdef _WIN32
    // Start a program under the debugger (Windows needs the debugging thread to create it). It waits before its first
    // instruction until setStartup().
    std::string launch(const liveos::SpawnArgs& a, int& pid);
#endif
    std::string detach();
    std::string status();
    std::string logSince(uint64_t seq);
    std::string pause();
    std::string cont();
    std::string step(const std::string& kind, int tid);   // into | over | out
    std::string runTo(uint64_t addr);
    std::string regs(int tid);
    std::string setReg(int tid, const std::string& name, const std::string& expr);
    std::string addBp(Bp b);
    std::string updateBp(int id, Bp b);
    std::string removeBp(int id);
    std::string enableBp(int id, bool on);
    std::string listBps();
    std::string accessors(int id);
    std::string eval(int tid, const std::string& expr);
    // x64dbg's suspend / resume thread: a suspended thread stays stopped when the program continues (stepping it
    // still works); resuming it lets it run with the others (or keeps it stopped with them while stopped).
    std::string suspend(int tid, bool on);
    // The thread the CPU view shows (registers, rip) while stopped.
    std::string select(int tid);
    // A stopped thread's integer registers in the x64 unwind numbering (rax rcx rdx rbx rsp rbp rsi rdi r8..r15) and rip.
    bool rawRegs(int tid, uint64_t regs[16], uint64_t& rip, uint64_t& gsBase, int& usedTid, std::string& err);

    // ---- recording and stepping backwards (DebugRec.cpp) ----
    // Every step of the shown thread is kept, and what ran between two stops is one step whose memory changes are not
    // known. record() goes on stepping by itself: code in [lo, hi) (0, 0: all) instruction by instruction, calls out of
    // it run freely. It ends at a breakpoint, pause(), after `max` instructions, or when the function returns.
    // While a recorded moment is shown the program itself stays where it stopped: registers, memory, the call stack and
    // expressions answer for that moment, nothing can be changed, and the step commands move inside the recording.
    std::string record(uint64_t max, uint64_t lo, uint64_t hi, bool untilReturn);
    std::string recordClear();
    // into | over | out | run (to a breakpoint) | to (the last time at addr) | leave (over, until rip is outside the
    // ranges: the previous C line) | begin (over, while still inside them: the start of this C line)
    using Ranges = std::vector<std::pair<uint64_t, uint64_t>>;
    std::string back(const std::string& kind, uint64_t addr, const Ranges& in);
    std::string recordGoto(uint64_t pos);               // the size of the recording = now
    std::string recordList(uint64_t from, uint64_t count);
    // Where the value in a register, or in memory, came from: the instruction that wrote it, and on through copies.
    std::string origin(const std::string& reg, uint64_t addr, int size);
    // What the function at `start` was called with, while the shown thread is inside it: the registers and stack slots of
    // the Windows x64 convention as they were at its first instruction.
    std::string entryValues(uint64_t start);
    bool inPast() const { return viewPos_ >= 0; }
    void memoryEdited();                                       // the user changed memory: the recording has not seen it

    // ---- exceptions ----
    // Faults (from signals: access violation, illegal instruction, the program's int3 ...) reach the program at
    // ntdll!KiUserExceptionDispatcher with the CONTEXT and EXCEPTION_RECORD on the stack. Software exceptions
    // (RaiseException, C++ throw, OutputDebugString) are dispatched in user mode from ntdll!RtlRaiseException (the
    // kernel path only when PEB.BeingDebugged, which a ptrace debugger does not set). One nobody handled ends in
    // UnhandledExceptionFilter. Hidden breakpoints on the three (0 = none).
    std::string setExceptionHooks(uint64_t dispatcher, uint64_t unhandled, uint64_t raise);
    // What to do per exception code: "break" | "log" | "ignore"; codes not listed: errors break, the rest are logged.
    std::string setExceptionRules(const std::map<uint32_t, std::string>& rules, bool breakUnhandled);
    std::string exceptionRules();
    // Stopped on a fault: move past the faulting instruction (the program never sees the exception).
    std::string skipException();
    // The registers of the exception the thread is stopped on, when it is shown from the dispatcher (a software
    // exception, an unhandled one): the call stack starts there.
    bool excContext(int tid, uint64_t regs[16], uint64_t& rip);

    // ---- startup and modules ----
    // Runs on the debugger thread with every thread stopped: at the program's entry point (name "") and after a
    // module was loaded through LdrLoadDll (its name). The server restores saved breakpoints and installs hooks.
    void setLoadCallback(std::function<void(const std::string&)> f);
    // A one-shot breakpoint on the program's entry point, set once the system has mapped it. brk: stop there; else the callback runs and the program goes on.
    std::string setStartup(const std::string& exe, uint32_t entryRva, bool brk);
    std::string setLoadHook(uint64_t ldrLoadDll);
    // Break after a module loads: "" never, "*" any, else a part of its name (case-insensitive).
    std::string setBreakOnLoad(const std::string& filter);
    void note(const std::string& line) { pushLog(line); }

    // Thread-safe, without the debugger thread: memory as the program sees it (int3 bytes replaced by the originals).
    // While a recorded moment is shown: as it was then; the answer is how many of the bytes are not certain.
    size_t overlay(uint64_t addr, uint8_t* buf, size_t n);
    bool attached() const { return pid_ != 0; }
    // Is one of our software breakpoints (an int3 we wrote) inside [addr, addr+n)? Thread-safe.
    bool swBpIn(uint64_t addr, size_t n);
    // A system call inside the target (an auto-assembler script's alloc / dealloc): on the debugger thread, every
    // thread stopped for it and running again afterwards if it was running. False with err when not attached.
    bool remoteSyscall(long nr, const std::vector<uint64_t>& args, uint64_t& ret, std::string& err);

private:
    struct Th { int tid = 0; bool stopped = false; int pending = -1; int resumeSig = 0; uint64_t backAt = 0, order = 0; };   // backAt: put back onto the breakpoint whose hit was queued; order: of the queued stops
    uint64_t queued_ = 0;
    enum class State { Detached, Running, Stopped, Exited, Recording };   // Recording: stopped, but the debugger keeps stepping

    std::string post(std::function<std::string()> f);
    void loop();
    void pump();
    void onEvent(int tid, int st);
    void onTrap(int tid);
    void stopAll(int except);
    void resumeAll();
    void rewindQueued();   // after stopAll, before anyone looks: queued breakpoint hits show at the breakpoint, not one byte into it
    void requeue(int tid);
    void contThread(int tid, int sig);
    bool stepOne(int tid, std::string& why);
    void stepOverBpAt(int tid);
    bool placeTemp(uint64_t at, int forTid, uint64_t sp = 0);
    bool condition(Bp& b, const liveexpr::Env& env);
    liveexpr::Env envOf(const user_regs_struct& r);
    std::string outLoop(int t);
    bool insert(Bp& b);
    void remove(Bp& b);
    bool setDr(int tid, const Bp& b, bool on);
    void armHwAll(const Bp& b, bool on);
    void stopHere(int tid, const std::string& reason);
    void pushLog(const std::string& s);
    uint64_t prevInsn(uint64_t rip, std::string& text);
    bool decode(uint64_t addr, std::string& mnem, int& size, bool& isCall, bool& isRet);
    // the system's part of the shared code
    bool getRegs(int tid, user_regs_struct& r);
    bool setRegs(int tid, const user_regs_struct& r);
    bool getFpRegs(int tid, user_fpregs_struct& f);
    uint64_t takeDr6(int tid);          // which hardware breakpoints fired; clears them
    void stepPastTemp(int tid);         // one instruction (the internal breakpoint's byte is out)
    // Where our int3s were: a thread may have run one just before it was taken out, and its trap comes later.
    std::set<uint64_t> oldSw_;
    bool wasOurs(uint64_t at) { uint8_t now = 0xCC; return oldSw_.count(at) && rd_(at, &now, 1) == 1 && now != 0xCC; }
    void passTrap(int tid);             // a trap that is not ours goes to the program
#ifdef _WIN32
    static constexpr int kPollMs = 0;   // pump() itself waits for a debug event
#else
    static constexpr int kPollMs = 1;
#endif
    std::string checkExprs(const Bp& b);
    std::string bpJson(const Bp& b);
    std::string threadName(int tid);

    ReadFn rd_; WriteFn wr_; NameFn names_;
    int pid_ = 0, mainTid_ = 0;
    State state_ = State::Detached;
    int cur_ = 0;                  // the thread the CPU view shows (the one that stopped)
    std::string reason_;
    std::map<int, Th> th_;
    std::map<int, Bp> bps_;        // by id
    int nextId_ = 1;
    std::mutex bpMu_;              // bps_ inserted / orig, for overlay() from other threads
    // internal one-shot "run to here" breakpoint (step over a call, run to cursor, step out)
    uint64_t tempAddr_ = 0; int tempTid_ = 0; uint64_t tempSp_ = 0; bool tempInserted_ = false; uint8_t tempOrig_ = 0;
    // the recording: changed on the debugger thread only, under bpMu_ (overlay() reads it from others)
    enum class Ran { No, Call, Leave, Free };          // what ran since the last recorded step
    Recording rec_;
    std::atomic<int64_t> viewPos_{-1};                 // the position shown, -1 = now
    RegBlock view_;
    Ran ran_ = Ran::No, tempRan_ = Ran::Free;
    bool recOn_ = false, recUntilRet_ = false, recFirst_ = false; int recDepth_ = 0;
    uint64_t recLeft_ = 0, recLo_ = 0, recHi_ = 0;
    bool readBlock(int tid, RegBlock& b, bool xmm);
    void catchUp(int tid);                             // a step for what happened since the last one, a new recording for a new thread
    bool recStep(int tid, std::string& why);
    void recordSome();
    void recordDone(const std::string& reason);
    void recordReset();
    InsnInfo* recInsn(uint64_t rip);
    void recheckCode();
    bool pastOf(int tid) const { return viewPos_ >= 0 && tid == rec_.tid(); }
    std::string show(uint64_t pos, const std::string& reason);
    std::string forward(const std::string& kind, uint64_t addr);
    Bp* recordedStop(uint64_t pos);
    bool viewRegs(int tid, user_regs_struct& r);
    bool viewFp(int tid, user_fpregs_struct& f);
    std::string recJson();
    // step out: keep stepping this thread until a ret has run
    int outTid_ = 0; uint64_t outSteps_ = 0;
    std::set<int> suspended_;
    struct Exc {
        bool valid = false, unhandled = false, rewound = false, hardware = false, hasCtx = true;
        int tid = 0; uint32_t code = 0; uint64_t addr = 0; std::vector<uint64_t> params;
        uint64_t ctxRegs[16] = {}; uint64_t ctxRip = 0; std::vector<uint8_t> ctx; std::string desc;
    };
    Exc exc_;
    std::map<uint32_t, std::string> excRules_;
    bool breakUnhandled_ = true;
    std::map<int, std::pair<uint32_t, uint64_t>> passOnce_;   // a fault shown at its instruction: passed when it comes again
    std::map<int, std::string> threadNames_;                   // SetThreadName (exception 406D1388)
    int recOff_ = -1;                                          // EXCEPTION_RECORD offset from the CONTEXT at the dispatcher
    void onException(int tid, int role);
    void onLoader(int tid, int role);
    std::function<void(const std::string&)> onLoad_;
    bool breakAtEntry_ = false;
    std::string breakOnLoad_;
    std::map<int, std::vector<std::string>> pendingLoads_;   // LdrLoadDll calls in flight per thread (nested loads)
    std::string excJson();
#ifndef _WIN32
    enum __ptrace_request goHow(int tid) const;
    void findImage(int tid);
    std::string startExe_; uint64_t startInode_ = 0; uint32_t startRva_ = 0; time_t startUntil_ = 0;   // a launched program not mapped yet
#endif
    uint64_t sysInsn_ = 0;         // a 0f 05 in the target's code (remoteSyscall)
    std::deque<std::pair<int, int>> deferred_;   // stops reaped while stopping everyone: handled before new events
    std::vector<std::string> log_; uint64_t logBase_ = 0;
    std::mutex logMu_;

#ifdef _WIN32
    struct Win;                    // handles, the debug event being handled (win/DebugWin.cpp)
    std::shared_ptr<Win> win_;
    enum class Stepped { Done, Exception, OurTrap, Blocked, Gone };
    bool isOurInt3(uint64_t at);
    void putBack();
    void aside();
    void settle();
    void flushLoads();
    Stepped rawStep(int tid);
    void handleEvent();
    void infoEvent();
    void onWinException(bool firstChance);
    void moduleLoaded(int tid, const std::string& path);
    void closeEvent();
    void addThread(int tid, void* handle);
#endif

    std::thread th;
    std::mutex qMu_; std::condition_variable qCv_;
    std::deque<std::function<void()>> q_;
    std::atomic<bool> quit_{false};
};

} // namespace livedbg
