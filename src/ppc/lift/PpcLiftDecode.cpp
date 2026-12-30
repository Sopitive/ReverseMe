#include "PpcLifter.h"

namespace ppc {
namespace lift {

using namespace dc;

// Decode [lo, hi) (skipping inline jump-table words), find the block leaders, create the empty blocks.
static bool Setup(Lifter& L, uint32_t rva, std::string& err) {
    const Fn* f = L.A.ownerAt(rva);
    if (!f) { err = "no function contains this address"; return false; }
    uint32_t base = (uint32_t)L.im.base;
    L.lo = f->b + base; L.hi = f->e + base;       // the lifter works in virtual addresses
    if (L.hi - L.lo > 4u * L.env.maxInsns) { err = "function too large"; return false; }
    std::vector<std::pair<uint32_t, uint32_t>> data;
    for (auto& t : L.A.tables) if (t.jmp + base >= L.lo && t.jmp + base < L.hi) data.push_back({ t.table + base, t.table + base + 4 * (uint32_t)t.targets.size() });
    auto isData = [&](uint32_t r) { for (auto& d : data) if (r >= d.first && r < d.second) return true; return false; };
    for (uint32_t r = L.lo; r < L.hi; r += 4) {
        if (isData(r)) continue;
        Insn in;
        if (!Fetch(*L.A.img, r - base, in) || !in.valid()) { L.fn.warnings.push_back("undecodable word at " + std::to_string(r)); continue; }
        L.insns[r] = in;
    }
    L.leaders.insert(L.lo);
    for (auto& kv : L.insns) {
        const Insn& in = kv.second; uint32_t t;
        if (in.cls != IC::Branch || in.opc == OPC_sc) continue;
        if (BranchTarget(in, &t) && !in.lk) { if (t >= L.lo && t < L.hi && L.insns.count(t)) L.leaders.insert(t); }
        if (!in.lk || IsCondBranch(in)) L.leaders.insert(kv.first + 4);
    }
    for (auto& t : L.A.tables) if (t.jmp + base >= L.lo && t.jmp + base < L.hi) for (uint32_t x : t.targets) if (L.insns.count(x + base)) L.leaders.insert(x + base);
    for (uint32_t a : L.leaders) {
        if (!L.insns.count(a)) continue;
        Block B; B.start = a;
        L.blockOf_[a] = (int)L.fn.b.size();
        L.fn.b.push_back(B);
    }
    if (L.fn.b.empty()) { err = "empty function"; return false; }
    L.entry.assign(L.fn.b.size(), FState()); L.done.assign(L.fn.b.size(), 0);
    L.fn.rva = L.lo - base; L.fn.base = L.im.base;
    return true;
}

bool Lifter::run(uint32_t rva, std::string& err) {
    if (!Setup(*this, rva, err)) return false;
    ConstFlowOpts cf; cf.tables = &A.tables;
    RunConstFlow(*A.img, lo - (uint32_t)im.base, hi - (uint32_t)im.base, cf, [&](uint32_t r, const Insn&, const ConstRegs& s) { kc.emplace(r + (uint32_t)im.base, s); });
    return LiftBlocks(*this, err);
}

}  // namespace lift
}  // namespace ppc
