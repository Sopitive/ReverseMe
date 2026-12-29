#include "PpcLifter.h"

namespace ppc {
namespace lift {

using namespace dc;

namespace {
// BO/BI -> the boolean "branch is taken"; decrements CTR when the BO field says so
EP BranchCond(Lifter& L, const Insn& in) {
    unsigned bo = (unsigned)in.ops[0].imm, bi = in.ops[1].reg;
    EP c;
    if (!(bo & 0x04)) {                                        // decrement CTR and test it
        EP ctr = Mk(Op::Sub, 8, { L.spr(kSpCtr), Cst(1, 8) });
        L.setSpr(kSpCtr, 8, ctr, in.addr);
        EP z = Mk((bo & 0x02) ? Op::Eq : Op::Ne, 1, { L.spr(kSpCtr), Cst(0, 8) });
        c = z;
    }
    if (!(bo & 0x10)) {
        EP b = (bo & 0x08) ? L.cr(bi) : Mk(Op::LNot, 1, { L.cr(bi) });
        c = c ? Mk(Op::LAnd, 1, { c, b }) : b;
    }
    return c;
}
}  // namespace

bool Lifter::liftBranch(const Insn& in, Block& B) {
    B.t.ip = in.addr;
    uint32_t tgt = 0; bool direct = BranchTarget(in, &tgt) && tgt >= im.base;
    uint32_t tr = direct ? tgt - (uint32_t)im.base : 0;
    auto inFn = [&](uint32_t va) { return va >= lo && va < hi && blockAt(va) >= 0; };
    auto retTerm = [&]() { B.t.k = TK::Ret; B.t.retVal = gpr(3); B.t.retXmm = fpr(1); };
    if (in.opc == OPC_bx) {
        if (direct && in.lk && isFrameHelper(tgt)) { inlineHelper(tgt); return false; }    // bl __savegprlr_N
        if (direct && !in.lk && !inFn(tgt) && isFrameHelper(tgt)) { inlineHelper(tgt); retTerm(); return true; }   // b __restgprlr_N
        if (in.lk) {                                        // bl
            if (A.thunkAt(tr) || !direct) { emitCall(GlobalE(tr), tr, false, false, A.thunkAt(tr) ? A.nameOf(tr) : std::string(), in.addr); return false; }
            bool nr = env.noReturn && env.noReturn(tr);
            emitCall(GlobalE(tr), tr, false, nr, "", in.addr);
            if (nr) { B.t.k = TK::Unreachable; return true; }
            return false;
        }
        if (inFn(tgt)) { B.t.k = TK::Jmp; B.succ.push_back(blockAt(tgt)); return true; }
        emitCall(GlobalE(tr), tr, true, false, A.thunkAt(tr) ? A.nameOf(tr) : std::string(), in.addr);   // b out of the function
        retTerm(); return true;
    }
    if (in.opc == OPC_bcx) {
        if (in.lk) { return false; }                        // conditional call: not produced by MSVC
        EP c = BranchCond(*this, in);
        int fb = blockAt(in.addr + 4);
        int tb = inFn(tgt) ? blockAt(tgt) : -1;
        if (tb < 0) {                                       // conditional tail call: a synthetic block
            Block sb; sb.start = sb.end = tgt; sb.t.ip = in.addr;
            std::vector<Stmt> save; save.swap(stmts);
            emitCall(GlobalE(tr), tr, true, false, A.thunkAt(tr) ? A.nameOf(tr) : std::string(), in.addr);
            sb.st.swap(stmts); stmts.swap(save);
            sb.t.k = TK::Ret; sb.t.retVal = gpr(3); sb.t.retXmm = fpr(1);
            tb = (int)fn.b.size(); fn.b.push_back(sb); entry.resize(fn.b.size()); done.resize(fn.b.size(), 1);
        }
        B.t.k = TK::Br; B.t.cond = c; B.succ = { tb, fb };
        return true;
    }
    bool toLr = in.opc == OPC_bclrx;
    bool always = IsUncondBranch(in);
    if (toLr && !in.lk) {
        if (always) { retTerm(); return true; }
        EP c = BranchCond(*this, in);                       // beqlr: conditional return
        Block sb; sb.start = sb.end = in.addr; sb.t.k = TK::Ret; sb.t.retVal = gpr(3); sb.t.retXmm = fpr(1);
        int rb = (int)fn.b.size(); fn.b.push_back(sb); entry.resize(fn.b.size()); done.resize(fn.b.size(), 1);
        B.t.k = TK::Br; B.t.cond = c; B.succ = { rb, blockAt(in.addr + 4) };
        return true;
    }
    // bctr / bctrl / blrl: through a register
    EP target = spr(toLr ? kSpLr : kSpCtr);
    if (in.lk) { emitCall(target, 0, false, false, "", in.addr); return false; }
    for (auto& t : A.tables) if (t.jmp + (uint32_t)im.base == in.addr) { return false; }   // switch: handled by the caller (PpcLiftSwitch.cpp)
    emitCall(target, 0, true, false, "", in.addr);
    retTerm(); return true;
}

}  // namespace lift
}  // namespace ppc
