#include "PpcLifter.h"

namespace ppc {
namespace lift {

using namespace dc;

// bctr with a recovered jump table (lis/addi base + slwi idx,2 + lwzx + mtctr): a Switch terminator.
bool LiftSwitch(Lifter& L, const Insn& in, Block& B) {
    const JumpTable* jt = nullptr;
    uint32_t base = (uint32_t)L.im.base;
    for (auto& t : L.A.tables) if (t.jmp + base == in.addr) jt = &t;
    if (!jt) return false;
    // the unscaled index: the source of the `slwi rX, rS, 2` feeding the lwzx, if rS is not redefined before the bctr
    int src = -1;
    for (uint32_t a = in.addr - 4; a + 4 * 16 > in.addr && a >= L.lo; a -= 4) {
        auto it = L.insns.find(a); if (it == L.insns.end()) break;
        const Insn& p = it->second;
        if (p.opc == OPC_rlwinmx && p.ops[2].imm == 2 && p.ops[3].imm == 0 && p.ops[4].imm == 29) { src = p.ops[1].reg; break; }
        if (p.cls == IC::Branch) break;
    }
    EP idx = src >= 0 ? Mk(Op::Low, 4, { L.gpr(src) }) : Mk(Op::Low, 4, { L.gpr(0) });
    if (src < 0) L.fn.warnings.push_back("switch index not recovered");
    B.t.k = TK::Switch; B.t.idx = Mk(Op::ZExt, 8, { idx }); B.t.ip = in.addr;
    std::map<uint32_t, int> succIdx; std::map<int, std::vector<int64_t>> byK;
    for (size_t k = 0; k < jt->targets.size(); ++k) {
        uint32_t va = jt->targets[k] + base; int bk = L.blockAt(va);
        if (bk < 0) continue;
        auto f = succIdx.find(va);
        int si;
        if (f == succIdx.end()) { si = (int)B.succ.size(); B.succ.push_back(bk); succIdx[va] = si; } else si = f->second;
        byK[si].push_back((int64_t)k);
    }
    for (auto& kv : byK) B.t.cases.push_back({ kv.second, kv.first });
    // default: the target of the bounds-check branch (`bgt crN, default`) that precedes the table address formation
    B.t.defaultSucc = -1;
    for (uint32_t a = in.addr - 4; a + 4 * 24 > in.addr && a >= L.lo; a -= 4) {
        auto it = L.insns.find(a); if (it == L.insns.end()) break;
        const Insn& p = it->second; uint32_t t;
        if (p.opc == OPC_bcx && !p.lk && BranchTarget(p, &t) && !succIdx.count(t) && L.blockAt(t) >= 0) {
            int bk = L.blockAt(t); B.t.defaultSucc = (int)B.succ.size(); B.succ.push_back(bk); break;
        }
    }
    return true;
}

}  // namespace lift
}  // namespace ppc
