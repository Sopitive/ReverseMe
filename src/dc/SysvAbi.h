#pragma once
// dc/SysvAbi.h -- the System V x86-64 calling convention (Linux, BSD) for the decompiler (docs/release/ELF.md).
//   integers and pointers: RDI RSI RDX RCX R8 R9; floats: XMM0..XMM7, counted on their own; the rest on the stack at rsp + 8.
//   results: RAX (and RDX), XMM0 (and XMM1). The callee keeps RBX RBP R12-R15 only. AL = number of float registers of a variadic call.
// The machine code does not say in which order integers and floats were declared: they print integers first, then floats.
#include "dc/Dc.h"
#include "dc/Passes.h"
#include <memory>
#include <mutex>

namespace dc {

constexpr int kSysvInt[6] = { RDI, RSI, RDX, RCX, R8, R9 };
constexpr int kSysvCands = 14;                          // a call's candidates: 6 integers, 8 floats, then stack slots

struct SysvSig {
    uint8_t ints = 0, floats = 0, stack = 0;            // how many of each it takes
    uint8_t width[14] = {};                             // bytes read of each register (0: not read itself)
    bool variadic = false, noReturn = false;
    uint8_t ret = 0;                                    // bit 0 RAX, 1 RDX, 2 XMM0, 3 XMM1
    uint8_t retSize = 8;                                // of the first one
    bool known = false;
};

class SysvModule {
public:
    static std::shared_ptr<SysvModule> Open(const Image& im);      // null: not a converted ELF (elf/ElfPe.h)
    const SysvSig& sig(uint32_t rva);
    static SysvSig ofImport(const std::string& name);              // known = false: not in the prototype table
    const std::string* stub(uint32_t rva) const;                   // a PLT stub: the import it jumps to
    uint32_t real(uint32_t rva) const { auto i = own.find(rva); return i == own.end() ? rva : i->second; }   // a PLT stub of a function of this file: that function
    bool pointedAt(uint32_t rva) const { return std::binary_search(leas.begin(), leas.end(), rva); }   // some `lea` in the program takes this address
private:
    struct Ins { uint64_t va = 0; uint8_t size = 0; char kind = 0; uint32_t reads = 0, writes = 0, sets = 0, looks = 0; uint64_t target = 0, slot = 0, table = 0; uint8_t w[16] = {}; int argEnd = 0, move = 0; int8_t save = -1; bool testAl = false; };
    struct Body { std::vector<Ins> v; std::vector<std::vector<int>> succ; };
    struct Fn { bool params = false, rets = false, body = false; SysvSig s; std::unique_ptr<Body> b; };
    explicit SysvModule(const Image& i) : im(i) {}
    Fn* at(uint32_t rva); Body& body(uint32_t rva, Fn& f); void tables(Body& b, const std::unordered_map<uint64_t, int>& pos);
    void params(uint32_t rva); void rets(uint32_t rva, int depth);
    SysvSig callee(const Ins& c, bool withRets, int depth);
    const std::vector<uint32_t>& callers(uint32_t target);
    const Image& im; std::map<uint32_t, Fn> fns; std::map<uint32_t, std::string> stubs; std::map<uint32_t, uint32_t> own; std::vector<uint32_t> leas;
    std::unordered_map<uint32_t, std::vector<uint32_t>> calls; bool haveCalls = false; std::recursive_mutex mu;
};

Summary SysvSummary(const SysvSig& s);
bool AnalyzeSysv(Decompiler& d, const Image& im, SysvModule& abi, uint32_t rva, Function& fn, std::string& err, const std::function<void(const char*)>& stage);

} // namespace dc
