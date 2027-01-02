#pragma once
// dc/GoAbi.h -- Go's register calling convention (ABIInternal, amd64, Go 1.17+) for the decompiler (docs/release/GO.md).
//   arguments and results: RAX RBX RCX RDI RSI R8 R9 R10 R11 for integers and pointers, X0..X14 for floats, the rest on the stack;
//   a string is two of them (pointer, length), a slice three, an interface two.   R14 = the goroutine, X15 = zero, RDX = the closure.
//   Every register but RSP, RBP, R14 and X15 is the callee's to change.
#include <unordered_set>
#include "dc/Dc.h"
#include "dc/Passes.h"
#include "golang/GoTypes.h"
#include <memory>
#include <mutex>

namespace dc {

constexpr int kGoInt[9] = { RAX, RBX, RCX, RDI, RSI, R8, R9, R10, R11 };

struct GoLoc { int reg = 0; uint8_t size = 8; int off = 0; };   // reg: 0..8 kGoInt, 16+i Xi, -1 on the stack at entry rsp + 8 + off (params: off = its place in the argument area)
struct GoSig {
    enum Kind { Normal, StackAbi /* assembly: arguments and results in memory */, Morestack, WriteBarrier, DuffZero, DuffCopy } kind = Normal;
    std::vector<GoLoc> params, rets; bool noReturn = false; int argBytes = 0, spill = 0;   // spill: where the register arguments' own area starts
};

class GoModule {
public:
    static std::shared_ptr<GoModule> Open(const Image& im);   // null: not a Go program for amd64 with the register convention
    std::string name(uint32_t rva) const;                     // a function starting there
    std::string dataName(uint32_t rva);                       // a type descriptor or interface table
    bool bounds(uint32_t rva, uint32_t& begin, uint32_t& end) const;
    std::vector<uint32_t> functions() const { std::vector<uint32_t> v; for (auto& f : fns) v.push_back(f.begin); return v; }
    const GoSig& sig(uint32_t rva);                           // rva may be inside duffzero / duffcopy
    bool duff(uint32_t at, int& disp, int& bytes) const;      // what a call to `at` clears / copies
private:
    struct Fn { uint32_t begin = 0; const gopcln::Func* f = nullptr; };
    struct Ins { uint64_t va = 0; int size = 0; unsigned id = 0; uint32_t reads = 0, writes = 0, sets = 0; uint64_t target = 0; uint8_t width[25] = {}; int spillReg = -1, spillOff = 0; uint8_t spillSize = 0; char kind = 0; bool zeroX15 = false, frame = false; int argEnd = 0, move = 0, loadOff = -1; };   // argEnd: how far into the caller's area [rsp + 8 ...) it reaches; frame: moves rsp
    explicit GoModule(const Image& i) : im(i) {}
    int index(uint32_t rva) const;
    std::vector<Ins> decode(uint32_t begin, uint32_t end, int maxN = 1 << 20) const;
    void paramsOf(int i, GoSig& s); void resultsOf(int i, GoSig& s, int depth); bool argInfo(int i, std::vector<GoLoc>& out) const;
    bool stackWrapper(int i) const; int stackArea(int i, bool& first) const; uint32_t defined(int i, int depth);
    const std::vector<GoLoc>& params(int i); const std::vector<GoLoc>& rets(int i, int depth);
    void stackParams(int i, GoSig& s) const; void findFuncData(); const std::vector<uint32_t>& callers(uint32_t target);
    const Image& im; std::vector<uint8_t> file; gopcln::Info info; std::vector<Fn> fns; uint64_t goFunc = 0; bool old = false; std::unordered_set<uint64_t> asmFns;   // old: 1.17, whose table does not mark assembly
   
    struct State { bool haveP = false, haveR = false, busy = false; uint32_t def = 0; GoSig s; }; std::vector<State> st;
    std::vector<std::pair<uint32_t, uint32_t>> calls; bool haveCalls = false; std::vector<uint32_t> sites;
    struct Known { GoSig s; bool params = false, rets = false; }; std::unordered_map<uint32_t, Known> known;   // methods, by their types
    std::unique_ptr<gotypes::Reader> types; std::unordered_map<uint32_t, std::string> data; bool haveData = false; mutable std::recursive_mutex mu;
};

bool AnalyzeGo(Decompiler& d, const Image& im, GoModule& go, uint32_t rva, Function& fn, std::string& err, const std::function<void(const char*)>& stage);
void NameSizedStrings(Function& fn, const Image& im);   // text without a terminator, its length next to it (Go, Rust): printed as the text
Summary GoSummary(const GoSig& s);
int Placeholder(Function& fn, LocKind k, int64_t idx, uint8_t size);   // the variable that stands for a location before SSA
bool RegIndex(unsigned capstoneReg, int& kind, int& idx, int& size);   // Lift.cpp: kind 1 general, 2 xmm

} // namespace dc
