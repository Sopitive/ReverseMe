#pragma once
// ppc/lift/PpcLifter.h -- the Lifter class (internal): block discovery, per-instruction lifting, helpers.
#include "PpcLift.h"
#include "../PpcConstFlow.h"
#include <map>
#include <optional>
#include <set>
#include <unordered_map>

namespace ppc {
namespace lift {

using dc::EP; using dc::Op; using dc::LocKind;

struct FState {
    bool valid = false;
    int64_t sp = 0;                          // r1 relative to its value at entry
    std::optional<int64_t> fr[32];           // registers holding a frame address (StackAddr offset)
};

class Lifter {
public:
    const Env& env; const Analysis& A; const dc::Image& im; dc::Function& fn;
    uint32_t lo = 0, hi = 0;
    std::map<uint32_t, Insn> insns;
    std::set<uint32_t> leaders;
    std::map<uint32_t, int> blockOf_;
    std::unordered_map<uint32_t, ConstRegs> kc;   // constants known before each instruction (ConstFlow)
    std::map<int64_t, int> ph_;                   // (kind, idx) -> placeholder var
    std::vector<dc::Stmt> stmts;                  // statements of the block being lifted
    FState st;
    std::vector<FState> entry;                    // per block
    std::vector<char> done;
    std::set<uint32_t> noRetCalls;

    Lifter(const Env& e, dc::Function& f) : env(e), A(*e.A), im(*e.im), fn(f) {}
    bool run(uint32_t rva, std::string& err);

    // ---- locations / expressions (PpcLiftExpr.cpp)
    int ph(LocKind k, int64_t idx, uint8_t size);
    EP gpr(unsigned r);                    // 64-bit read
    EP gpr4(unsigned r);                   // Low32 read
    EP fpr(unsigned r);  EP cr(unsigned bit);  EP spr(int which, uint8_t size = 8);
    EP vr(unsigned r);                     // 128-bit VMX vector register read
    void setGpr(unsigned r, const EP& v, uint64_t ip);
    void setFpr(unsigned r, const EP& v, uint64_t ip);
    void setVr(unsigned r, const EP& v, uint64_t ip);
    void setCr(unsigned bit, const EP& v, uint64_t ip);
    void setSpr(int which, uint8_t size, const EP& v, uint64_t ip);
    void emit(dc::Stmt s) { stmts.push_back(std::move(s)); }
    void store(const EP& addr, const EP& val, uint8_t size, uint64_t ip);
    EP load(const EP& addr, uint8_t size);
    EP effAddr(const Operand& m, uint32_t at);
    void setCr0(const EP& result, uint64_t ip);                         // Rc=1 forms
    void setCrCmp(unsigned crf, const EP& a, const EP& b, bool sgn, uint64_t ip);
    void unsupported(const Insn& in);

    // ---- per-group lifting (PpcLiftInt.cpp, PpcLiftMem.cpp, PpcLiftBr.cpp ...)
    bool liftInt(const Insn& in);
    bool liftRot(const Insn& in);
    bool liftFloat(const Insn& in);
    bool liftVector(const Insn& in);       // VMX128 ALU ops -> vector intrinsics (PpcLiftVector.cpp)
    bool liftCarry(const Insn& in);
    bool liftMem(const Insn& in);
    bool liftCmp(const Insn& in);
    bool liftSpr(const Insn& in);
    bool liftCr(const Insn& in);
    bool liftBranch(const Insn& in, dc::Block& B);
    void liftOne(const Insn& in);                       // dispatch one non-branch instruction to its group
    bool isFrameHelper(uint32_t va);                   // __savegprlr_N / __restgprlr_N / __savefpr_N ... entry point
    void inlineHelper(uint32_t va);                    // lift the helper's loads / stores in place (frame traffic)
    void emitCall(const EP& target, uint32_t targetRva, bool tail, bool noRet, const std::string& imp, uint64_t ip);
    int blockAt(uint32_t addr) { auto it = blockOf_.find(addr); return it == blockOf_.end() ? -1 : it->second; }
};

bool LiftBlocks(Lifter& L, std::string& err);       // PpcLiftBlocks.cpp
bool LiftSwitch(Lifter& L, const Insn& in, dc::Block& B);   // PpcLiftSwitch.cpp

}  // namespace lift
}  // namespace ppc
