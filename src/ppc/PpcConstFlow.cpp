#include "PpcConstFlow.h"
#include <algorithm>
#include <deque>
#include <map>
#include <set>

namespace ppc {

namespace {

struct Block { uint32_t b = 0, e = 0; bool seen = false; ConstRegs in; std::vector<uint32_t> succ; };

void Join(ConstRegs& a, const ConstRegs& b, bool& changed) {
    for (int i = 0; i < 32; i++)
        if (a.known[i] && !(b.known[i] && b.val[i] == a.val[i])) { a.known[i] = false; changed = true; }
}

}  // namespace

void RunConstFlow(const Image& im, uint32_t fb, uint32_t fe, const ConstFlowOpts& opt,
                  const std::function<void(uint32_t, const Insn&, const ConstRegs&)>& cb) {
    if (fe <= fb) return;
    uint32_t n = (fe - fb) / 4;
    std::vector<Insn> ins(n);
    std::set<uint32_t> leaders{fb};
    std::map<uint32_t, std::vector<uint32_t>> bctrTargets;
    if (opt.tables) for (auto& t : *opt.tables) if (t.jmp >= fb && t.jmp < fe) bctrTargets[t.jmp] = t.targets;
    std::vector<std::pair<uint32_t, uint32_t>> data;      // inline jump-table words are data
    if (opt.tables) for (auto& t : *opt.tables) if (t.jmp >= fb && t.jmp < fe) data.push_back({t.table, t.table + 4 * (uint32_t)t.targets.size()});
    auto isData = [&](uint32_t r) { for (auto& d : data) if (r >= d.first && r < d.second) return true; return false; };
    for (uint32_t i = 0; i < n; i++) {
        uint32_t r = fb + i * 4;
        if (isData(r)) { ins[i] = Insn(); continue; }
        if (!Fetch(im, r, ins[i])) { ins[i] = Insn(); continue; }
        const Insn& in = ins[i];
        if (!in.valid() || in.cls != IC::Branch || in.opc == OPC_sc) continue;
        if (!in.lk || IsCondBranch(in)) { /* block boundary after any non-call branch */ }
        uint32_t t;
        if (BranchTarget(in, &t) && t >= im.base) { uint32_t tr = t - (uint32_t)im.base; if (!in.lk && tr >= fb && tr < fe) leaders.insert(tr); }
        if (!in.lk) leaders.insert(r + 4);
        else if (IsCondBranch(in)) leaders.insert(r + 4);
        auto bt = bctrTargets.find(r);
        if (bt != bctrTargets.end()) for (uint32_t x : bt->second) if (x >= fb && x < fe) leaders.insert(x);
    }
    std::vector<Block> bl;
    std::map<uint32_t, size_t> idx;
    for (auto it = leaders.begin(); it != leaders.end(); ++it) {
        if (*it >= fe) break;
        Block b; b.b = *it; auto nx = std::next(it); b.e = (nx == leaders.end() || *nx > fe) ? fe : *nx;
        idx[b.b] = bl.size(); bl.push_back(b);
    }
    auto succs = [&](Block& b) {
        b.succ.clear();
        const Insn& last = ins[(b.e - 4 - fb) / 4];
        auto add = [&](uint32_t r) { if (r >= fb && r < fe && idx.count(r)) b.succ.push_back(r); };
        if (!last.valid()) return;
        uint32_t t;
        if (last.cls == IC::Branch && last.opc != OPC_sc) {
            if (last.lk) { add(b.e); return; }
            if (BranchTarget(last, &t) && t >= im.base) add(t - (uint32_t)im.base);
            if (IsCondBranch(last)) add(b.e);
            auto bt = bctrTargets.find(b.e - 4);
            if (bt != bctrTargets.end()) for (uint32_t x : bt->second) add(x);
            return;
        }
        add(b.e);
    };
    auto run = [&](Block& b, ConstRegs st, bool emit) {
        for (uint32_t r = b.b; r < b.e; r += 4) {
            const Insn& in = ins[(r - fb) / 4];
            if (emit) cb(r, in, st);
            if (in.valid()) st.step(in);
        }
        return st;
    };
    std::deque<size_t> work;
    bl[0].seen = true; work.push_back(0);
    size_t guard = 0;
    while (!work.empty() && guard++ < bl.size() * 64 + 1000) {
        size_t i = work.front(); work.pop_front();
        ConstRegs out = run(bl[i], bl[i].in, false);
        succs(bl[i]);
        for (uint32_t s : bl[i].succ) {
            Block& sb = bl[idx[s]];
            if (!sb.seen) { sb.seen = true; sb.in = out; work.push_back(idx[s]); }
            else { bool ch = false; Join(sb.in, out, ch); if (ch) work.push_back(idx[s]); }
        }
    }
    for (auto& b : bl) run(b, b.seen ? b.in : ConstRegs(), true);
}

}  // namespace ppc
