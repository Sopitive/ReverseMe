// hermes/HbcBody.cpp -- decode one function, split it into basic blocks, compute register liveness.
#include "hermes/HbcCfgInt.h"
#include <algorithm>
namespace hbc {

static void Mark(Body& B, std::vector<char>& lead, int idx) { if (idx >= 0 && idx < (int)lead.size()) { lead[idx] = 1; B.targets.insert(idx); } }

bool BuildBody(const Bundle& b, const Func& f, Body& B) {
    B.f = &f; B.ins.clear(); B.at.clear();
    Insn in; uint32_t off = 0;
    while (off < f.size && b.Decode(f, off, in)) { if (in.bad) return false; B.at[off] = (int)B.ins.size(); B.ins.push_back(in); off += in.len; }
    int n = (int)B.ins.size(); if (!n) return false;
    std::vector<char> lead(n + 1, 0); lead[0] = 1;
    auto idx = [&](int32_t o) { auto it = B.at.find((uint32_t)o); return it == B.at.end() ? -1 : it->second; };
    B.nregs = f.frameSize + 8;
    for (int i = 0; i < n; ++i) {
        const Insn& x = B.ins[i];
        for (int k = 0; k < x.NumOps(); ++k) if (x.Info().types[k] == 'r') B.nregs = std::max(B.nregs, x.v[k] + 1);
        for (int k = 0; k < x.NumOps(); ++k) if (x.Info().types[k] == 'R') B.nregs = std::max(B.nregs, x.v[k] + 1);
        if (IsJump(x.Info())) { int t = idx(x.Target()); Mark(B, lead, t); if (t >= 0 && t <= i) B.backFrom.resize(n), B.backFrom[t].push_back(i); lead[i + 1] = 1; }
        else if (!strcmp(x.Info().name, "SwitchImm")) {
            int32_t mn, def; for (int32_t t : SwitchTargets(b, f, x, &mn, &def)) Mark(B, lead, idx(t));
            Mark(B, lead, idx(def)); lead[i + 1] = 1; }
        else if (IsTerminator(x)) lead[i + 1] = 1;
    }
    for (const Handler& h : f.handlers) { Mark(B, lead, idx((int32_t)h.target)); Mark(B, lead, idx((int32_t)h.start)); Mark(B, lead, idx((int32_t)h.end)); }
    if (B.nregs > 4096) return false;                         // a crafted register index would make the analysis allocate gigabytes
    B.blockOf.assign(n, 0); B.blockStart.clear(); B.blockEnd.clear();
    for (int i = 0; i < n; ++i) { if (lead[i]) { if (!B.blockStart.empty()) B.blockEnd.push_back(i); B.blockStart.push_back(i); } B.blockOf[i] = (int)B.blockStart.size() - 1; }
    B.blockEnd.push_back(n);
    int nb = (int)B.blockStart.size(); B.succ.assign(nb, {});
    auto addS = [&](int bl, int insn) { if (insn >= 0 && insn < n) B.succ[bl].push_back(B.blockOf[insn]); };
    for (int bl = 0; bl < nb; ++bl) {
        int last = B.blockEnd[bl] - 1; const Insn& x = B.ins[last];
        if (IsSaveGen(x)) { addS(bl, idx(x.Target())); addS(bl, last + 1); }
        else if (IsUncondJump(x)) addS(bl, idx(x.Target()));
        else if (IsCondJump(x)) { addS(bl, idx(x.Target())); addS(bl, last + 1); }
        else if (!strcmp(x.Info().name, "SwitchImm")) { int32_t mn, def; for (int32_t t : SwitchTargets(b, f, x, &mn, &def)) addS(bl, idx(t)); addS(bl, idx(def)); }
        else if (!IsTerminator(x)) addS(bl, last + 1);
        for (const Handler& h : f.handlers) { int s = idx((int32_t)h.start), e = idx((int32_t)h.end); if (e < 0) e = n; if (s >= 0 && B.blockStart[bl] >= s && B.blockStart[bl] < e) addS(bl, idx((int32_t)h.target)); }
    }
    return true;
}

} // namespace hbc
