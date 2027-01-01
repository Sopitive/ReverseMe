#pragma once
// live/Record.h -- what one thread did, instruction by instruction: the registers each instruction changed and the
// memory it read and wrote (with the bytes from before). From that the state at any recorded position is put together
// again, so the debugger can step backwards, run back to a breakpoint, and say which instruction a value came from.
// The debugger fills it by single-stepping (Debug.cpp, recording); nothing here touches the program.
//
// Position p is the state BEFORE recorded step p; position size() is where the thread is now. Calls that leave the
// recorded code run freely and are one step ("opaque"), and so is everything between a continue and the next stop ("free"): the registers they changed are known, the memory is not. Memory
// read back across such a gap is reported as unsure instead of being shown as if it were known.
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <unordered_map>
#include <vector>

namespace livedbg {

// Registers as one block: rax rcx rdx rbx rsp rbp rsi rdi r8..r15 (the x64 numbering), flags, rip, xmm0-15.
struct RegBlock { uint64_t g[16] = {}; uint64_t fl = 0, rip = 0; uint64_t x[32] = {}; };
constexpr int kFlagsReg = 16, kXmm0 = 17, kRegCount = 33;
const char* RegName(int r);           // "rax", "xmm3", "rflags"
int RegIndex(const std::string& n);   // any width: "eax" and "al" are rax; -1: not one

struct MemOp { int base = -1, index = -1, scale = 1; int64_t disp = 0; uint16_t size = 0; bool rd = false, wr = false, fs = false, gs = false, ripRel = false, a32 = false; };
struct InsnInfo {
    uint8_t len = 0;
    bool call = false, ret = false, xmm = false;
    bool sys = false;                 // a system call: run it with the other threads going
    bool rep = false;                 // rep-prefixed: one step is one round, none when rcx is 0
    bool blind = false;               // touches memory in a way not worked out here (xsave, gather ...)
    bool copy = false;                // moves one value unchanged (mov, movzx, movss, push, pop ...)
    bool constant = false;            // ... and the value is in the instruction (mov eax, 5 ; xor eax, eax)
    int src = -1, srcMem = -1;        // a copy: the register or the mem[] entry the value came from
    uint64_t reads = 0, writes = 0;   // bit r: register r (RegBlock numbering)
    std::vector<MemOp> mem;
    std::string text;
};
bool DecodeInsn(const uint8_t* b, size_t n, uint64_t at, InsnInfo& out);
uint64_t EffAddr(const MemOp& m, const RegBlock& r, uint64_t next, uint64_t fsBase, uint64_t gsBase);

struct Access { uint64_t addr = 0; uint16_t size = 0; bool wr = false; std::vector<uint8_t> before, after; };   // a read: before only

class Recording {
public:
    struct Step { uint64_t rip = 0; uint64_t regOff = 0; uint64_t mask = 0; uint32_t acc = 0; uint8_t accN = 0; bool opaque = false, free = false, rets = false; };
    struct Acc { uint64_t step = 0, addr = 0; uint64_t off = 0; uint16_t size = 0; bool wr = false; };   // off: the bytes before, then (a write) after

    void begin(const RegBlock& start, int tid, uint64_t fs, uint64_t gs);
    void clear();
    bool empty() const { return tid_ == 0; }
    int tid() const { return tid_; }
    uint64_t size() const { return steps_.size(); }
    uint64_t dropped() const { return dropped_; }
    void append(const RegBlock& after, const std::vector<Access>& acc);
    void appendOpaque(const RegBlock& after, bool free, bool rets, bool gap = true);   // rets: it also left the function (a call whose own instruction was recorded)
    const RegBlock& last() const { return last_; }
    void disturb();                                   // other threads ran: memory may have changed since the last step
    void keep(uint64_t n) { keep_ = n; }              // the newest n steps stay when there are twice as many
    uint64_t trimmed() { uint64_t t = trim_; trim_ = 0; return t; }   // steps dropped since the last call (positions moved down by that)

    RegBlock at(uint64_t pos) const;
    uint64_t rip(uint64_t pos) const { return pos < steps_.size() ? steps_[pos].rip : last_.rip; }
    const Step& step(uint64_t i) const { return steps_[i]; }
    const Acc* accs(uint64_t i) const { return acc_.data() + steps_[i].acc; }
    std::vector<uint8_t> bytes(const Acc& a, bool after) const;
    InsnInfo* insn(uint64_t rip) { auto it = code_.find(rip); return it == code_.end() ? nullptr : &it->second; }
    InsnInfo& setInsn(uint64_t rip, InsnInfo i) { return code_[rip] = std::move(i); }
    // Decoded instructions whose code is not there any more: same(rip, info) says whether it still is.
    template <class F> void recheck(F same) { for (auto it = code_.begin(); it != code_.end();) if (same(it->first, it->second)) ++it; else it = code_.erase(it); }
    bool isRet(uint64_t i) { InsnInfo* x = steps_[i].opaque ? nullptr : insn(steps_[i].rip); return x ? x->ret : steps_[i].rets; }
    bool isCall(uint64_t i) { InsnInfo* x = steps_[i].opaque ? nullptr : insn(steps_[i].rip); return x && x->call; }

    // The bytes at addr as they were at pos. buf comes in holding what is there now. Returns how many bytes are unsure
    // (a call that was not recorded, or other threads, may have changed them in between).
    size_t memory(uint64_t pos, uint64_t addr, uint8_t* buf, size_t n) const;
    // The last step before pos that wrote any byte of [addr, addr+n); -1 none. gap: something not recorded came later.
    int64_t lastWrite(uint64_t pos, uint64_t addr, size_t n, int64_t& gap) const;
    int64_t lastRegWrite(uint64_t pos, int reg);
    bool gapIn(uint64_t from, uint64_t to) const;     // was memory out of sight during a step of [from, to)?
    // Stepping over calls, and to the call that entered this function: the position to go to.
    uint64_t backOver(uint64_t pos), backOut(uint64_t pos), forwardOver(uint64_t pos), forwardOut(uint64_t pos);
    uint64_t fsBase = 0, gsBase = 0;

private:
    void push(const RegBlock& after, Step s);
    static constexpr uint64_t kKey = 256;             // a full copy of the registers every so many steps
    void index(uint32_t a);
    void trim();
    int tid_ = 0;
    uint64_t keep_ = 500000, dropped_ = 0, trim_ = 0;
    std::vector<Step> steps_;
    std::vector<RegBlock> keys_;                      // the state before step kKey * i
    RegBlock last_;
    std::vector<uint64_t> regPool_;
    std::vector<Acc> acc_;
    std::vector<uint8_t> bytes_;
    std::unordered_map<uint64_t, std::vector<uint32_t>> byLine_;   // address / 64 -> accesses, oldest first
    std::vector<uint64_t> gaps_;                      // steps during which memory was out of sight, ascending
    std::unordered_map<uint64_t, InsnInfo> code_;
};

} // namespace livedbg
