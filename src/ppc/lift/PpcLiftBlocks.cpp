#include "PpcLifter.h"
#include <deque>

namespace ppc {
namespace lift {

using namespace dc;

void Lifter::liftOne(const Insn& in) {
    Lifter& L = *this;
    bool ok = false;
    switch (in.cls) {
    case IC::Int: ok = L.liftInt(in) || L.liftCarry(in) || L.liftRot(in) || L.liftCmp(in) || L.liftSpr(in); break;
    case IC::Load: case IC::Store: ok = L.liftMem(in); break;
    case IC::Cr: ok = L.liftCr(in); break;
    case IC::Float: ok = L.liftFloat(in) || L.liftCmp(in); break;
    case IC::Vector: ok = L.liftVector(in); break;
    case IC::Sys: ok = false; break;
    default: ok = false;
    }
    if (!ok && in.cls == IC::Int) ok = L.liftSpr(in) || L.liftCr(in);
    if (!ok) L.unsupported(in);
}

bool LiftBlocks(Lifter& L, std::string& err) {
    Function& fn = L.fn;
    std::deque<int> work;
    L.entry[0].valid = true; work.push_back(0);
    size_t origBlocks = fn.b.size();
    fn.b.reserve(origBlocks + L.insns.size() + 16);       // synthetic tail-call / return blocks are appended while Block references are live
    while (!work.empty()) {
        int bi = work.front(); work.pop_front();
        if (L.done[bi]) continue;
        L.done[bi] = 1;
        L.st = L.entry[bi]; L.stmts.clear();
        uint32_t a = (uint32_t)fn.b[bi].start;
        uint32_t endAddr = a;
        bool term = false;
        for (; !term; a += 4) {
            auto it = L.insns.find(a);
            if (it == L.insns.end()) break;                         // data / end of the function
            if (a != fn.b[bi].start && L.blockOf_.count(a)) break;  // next block starts here
            const Insn& in = it->second;
            endAddr = a + 4;
            if (in.cls == IC::Branch && in.opc != OPC_sc) {
                Block& B = fn.b[bi];
                bool isSwitch = in.opc == OPC_bcctrx && !in.lk;
                bool tabled = false;
                if (isSwitch) for (auto& t : L.A.tables) if (t.jmp + (uint32_t)L.im.base == in.addr) tabled = true;
                term = tabled ? LiftSwitch(L, in, B) : L.liftBranch(in, B);
                continue;
            }
            L.liftOne(in);
        }
        Block& B = fn.b[bi];
        B.end = endAddr;
        if (B.t.k == TK::None) {
            int nb = L.blockAt(endAddr);
            if (nb >= 0) { B.t.k = TK::Jmp; B.succ.push_back(nb); }
            else { B.t.k = TK::Unreachable; fn.warnings.push_back("execution falls off the decoded extent"); }
        }
        B.st = L.stmts;
        for (int s : B.succ) {
            if (s < 0) continue;
            if (s < (int)L.entry.size() && !L.entry[s].valid) { L.entry[s] = L.st; L.entry[s].valid = true; }
            if (s < (int)L.done.size() && !L.done[s]) work.push_back(s);
        }
    }
    for (size_t i = 0; i < fn.b.size(); ++i) if (i < origBlocks && !L.done[i]) fn.b[i].dead = true;
    for (auto& B : fn.b) B.pred.clear();
    for (size_t i = 0; i < fn.b.size(); ++i) if (!fn.b[i].dead) for (int s : fn.b[i].succ) if (s >= 0) fn.b[s].pred.push_back((int)i);
    for (size_t i = 0; i < fn.b.size(); ++i) { Block& B = fn.b[i]; if (!B.dead && B.end > B.start) fn.liftRanges.push_back({ B.start, B.end }); }
    fn.ninsns = fn.ndecoded = L.insns.size();
    uint32_t hiRva = 0; for (auto& b : fn.b) if (!b.dead && b.end) hiRva = std::max<uint32_t>(hiRva, (uint32_t)(b.end - L.im.base));
    fn.extentEnd = hiRva;
    (void)err;
    return true;
}

}  // namespace lift
}  // namespace ppc
